//! Infinite secret history for the sudo-secretspec privilege boundary.
//!
//! The boundary snapshots the manifest before every mutating operation.
//! (Dotenv and values are now managed by the provider, not the boundary).
//!
//! ## Chain
//!
//! Entries are hash-chained exactly as [`crate::audit`] chains events.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension};
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::audit::{self, AuditError, VerifyMode, ZERO_HASH, sha256_hex};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const DB_NAME: &str = "broker-history.sqlite3";

const SECRET_DB_NAME: &str = "secrets.db";
const SECRET_HISTORY_SCHEMA_VERSION: i64 = 2;

const MAX_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

/// Rows fetched per statement while verifying. Small, because each row carries
/// a whole captured manifest.
const VERIFY_CHUNK_ROWS: usize = 32;

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    #[error("history denied: {0}")]
    Denied(String),

    /// Another process held the store's lock for longer than the busy timeout.
    /// See [`AuditError::Busy`]; the wording is shared on purpose.
    #[error(
        "database is locked: another broker call is holding the history store and did not release it in time; retry shortly"
    )]
    Busy,

    #[error("database error: {0}")]
    Database(rusqlite::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for HistoryError {
    fn from(error: rusqlite::Error) -> Self {
        if audit::is_busy(&error) {
            HistoryError::Busy
        } else {
            HistoryError::Database(error)
        }
    }
}

impl From<AuditError> for HistoryError {
    fn from(error: AuditError) -> Self {
        match error {
            AuditError::Denied(message) => HistoryError::Denied(message),
            AuditError::Busy => HistoryError::Busy,
            AuditError::Database(error) => HistoryError::Database(error),
            AuditError::Io(error) => HistoryError::Io(error),
        }
    }
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CaptureRequest {
    pub transaction: uuid::Uuid,
    pub operation: String,
    pub manifest: Vec<u8>,
    pub expected_uid: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub sequence: i64,
    pub timestamp_ns: i64,
    pub transaction: uuid::Uuid,
    pub operation: String,
    pub manifest_sha256: String,
    pub previous_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone)]
pub struct EntrySummary {
    pub sequence: i64,
    pub timestamp_ns: i64,
    pub transaction: uuid::Uuid,
    pub operation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RevisionStatus {
    Restorable,
    Destroyed,
}

/// Metadata summary for one captured revision of a secret in `secrets.db`.
///
/// Carries no secret bytes, no `blob_id`, and no `value_sha256` by
/// construction: hashes of low-entropy secrets act as equality/guessing
/// oracles, so only non-secret revision metadata crosses this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretRevisionSummary {
    pub sequence: i64,
    pub timestamp_ns: i64,
    pub timestamp: String,
    pub name: String,
    pub item: String,
    pub operation: String,
    pub status: RevisionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destroyed_by: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct VerifyResult {
    pub entries: u64,
    pub hash: String,
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

fn ensure_schema(conn: &Connection) -> Result<(), HistoryError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS entries (\
           sequence        INTEGER PRIMARY KEY AUTOINCREMENT,\
           timestamp_ns    INTEGER NOT NULL,\
           transaction_id  TEXT    NOT NULL,\
           operation       TEXT    NOT NULL,\
           manifest_blob   BLOB    NOT NULL,\
           manifest_sha256 TEXT    NOT NULL,\
           previous_hash   TEXT    NOT NULL,\
           entry_hash      TEXT    NOT NULL UNIQUE\
         ) STRICT;\
         CREATE TABLE IF NOT EXISTS head (\
           singleton  INTEGER PRIMARY KEY CHECK (singleton = 1),\
           sequence   INTEGER NOT NULL,\
           entry_hash TEXT    NOT NULL\
         ) STRICT;",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Canonical serialisation
// ---------------------------------------------------------------------------

fn canonical_entry_json(entry: &Entry) -> String {
    let mut map = BTreeMap::new();
    map.insert("sequence", serde_json::Value::Number(entry.sequence.into()));
    map.insert(
        "timestamp_ns",
        serde_json::Value::Number(entry.timestamp_ns.into()),
    );
    map.insert(
        "transaction",
        serde_json::Value::String(entry.transaction.to_string()),
    );
    map.insert(
        "operation",
        serde_json::Value::String(entry.operation.clone()),
    );
    map.insert(
        "manifest_sha256",
        serde_json::Value::String(entry.manifest_sha256.clone()),
    );
    map.insert(
        "previous_hash",
        serde_json::Value::String(entry.previous_hash.clone()),
    );

    serde_json::to_string(&map).unwrap()
}

fn compute_entry_hash(previous_hash: &str, entry: &Entry) -> String {
    let canonical = canonical_entry_json(entry);
    sha256_hex(format!("{previous_hash}\n{canonical}").as_bytes())
}

// ---------------------------------------------------------------------------
// Chain verification
// ---------------------------------------------------------------------------

/// One `entries` row exactly as stored, before any check has run on it.
type RawEntry = (
    i64,     // sequence
    i64,     // timestamp_ns
    String,  // transaction_id
    String,  // operation
    Vec<u8>, // manifest_blob
    String,  // manifest_sha256
    String,  // previous_hash
    String,  // entry_hash
);

fn read_raw_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawEntry> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
    ))
}

/// Fetch up to `limit` entries numbered after `after`, in order, and finish the
/// statement before returning, so the read lock it needed is already released.
fn fetch_entries_after(
    conn: &Connection,
    after: i64,
    limit: usize,
) -> rusqlite::Result<Vec<RawEntry>> {
    let mut stmt = conn.prepare(
        "SELECT sequence, timestamp_ns, transaction_id, operation,\
                manifest_blob, manifest_sha256, previous_hash, entry_hash \
         FROM entries WHERE sequence > ?1 ORDER BY sequence LIMIT ?2",
    )?;
    let rows: Vec<RawEntry> = stmt
        .query_map(rusqlite::params![after, limit as i64], read_raw_entry)?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Check one entry against the hash of the entry before it. Returns the entry's
/// own hash and sequence, which become the next call's `previous`.
fn check_entry(previous: &str, raw: RawEntry) -> Result<(String, i64), HistoryError> {
    let (
        sequence,
        timestamp_ns,
        transaction_id,
        operation,
        manifest_blob,
        manifest_sha256,
        stored_previous,
        entry_hash,
    ) = raw;

    if sha256_hex(&manifest_blob) != manifest_sha256 {
        return Err(HistoryError::Denied(
            "history manifest does not match its digest".into(),
        ));
    }

    let transaction = uuid::Uuid::parse_str(&transaction_id)
        .map_err(|e| HistoryError::Denied(format!("invalid transaction UUID in history: {e}")))?;

    let entry = Entry {
        sequence,
        timestamp_ns,
        transaction,
        operation,
        manifest_sha256,
        previous_hash: stored_previous.clone(),
        entry_hash: entry_hash.clone(),
    };

    if stored_previous != previous || entry_hash != compute_entry_hash(previous, &entry) {
        return Err(HistoryError::Denied("history chain is invalid".into()));
    }

    Ok((entry_hash, sequence))
}

/// Verify every entry numbered after `after`, chaining from `previous` (the hash
/// of entry `after`, or [`ZERO_HASH`] when `after` is 0). Returns the new tip as
/// `(hash, sequence)`, which is the inputs unchanged when nothing follows.
///
/// Rows are read [`VERIFY_CHUNK_ROWS`] at a time and each statement is finished
/// before its rows are hashed; see [`audit`]'s "Locking" section for why. Called
/// with no transaction open, no lock is held while the hashing runs.
fn verify_chain_after(
    conn: &Connection,
    mut after: i64,
    mut previous: String,
) -> Result<(String, i64), HistoryError> {
    loop {
        let rows = fetch_entries_after(conn, after, VERIFY_CHUNK_ROWS)?;
        let fetched = rows.len();
        for raw in rows {
            let (hash, sequence) = check_entry(&previous, raw)?;
            previous = hash;
            after = sequence;
        }
        if fetched < VERIFY_CHUNK_ROWS {
            return Ok((previous, after));
        }
    }
}

/// Check that the `head` row names the tip the chain actually ended on (or is
/// absent when there are no entries).
fn check_head(conn: &Connection, count: i64, tip_hash: &str) -> Result<(), HistoryError> {
    let head: Option<(i64, String)> = conn
        .query_row(
            "SELECT sequence, entry_hash FROM head WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let expected_head = if count == 0 {
        None
    } else {
        Some((count, tip_hash.to_string()))
    };
    if head != expected_head {
        return Err(HistoryError::Denied("history head is invalid".into()));
    }
    Ok(())
}

/// Verify the whole chain and the head inside the caller's transaction.
fn verify_rows(conn: &Connection) -> Result<(String, i64), HistoryError> {
    let (previous, count) = verify_chain_after(conn, 0, ZERO_HASH.to_string())?;
    check_head(conn, count, &previous)?;
    Ok((previous, count))
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

pub fn verify(directory: &Path, expected_uid: Option<u32>) -> Result<VerifyResult, HistoryError> {
    verify_with(directory, expected_uid, VerifyMode::ReadWrite)
}

pub fn verify_read_only(
    directory: &Path,
    expected_uid: Option<u32>,
) -> Result<VerifyResult, HistoryError> {
    verify_with(directory, expected_uid, VerifyMode::ReadOnly)
}

fn store_present(
    directory: &Path,
    db_name: &str,
    expected_uid: Option<u32>,
) -> Result<bool, HistoryError> {
    audit::require_protected_dir(directory, expected_uid)?;
    let db_path = directory.join(db_name);
    match std::fs::symlink_metadata(&db_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(HistoryError::Denied("ledger is a symlink".into()));
            }
            if !meta.file_type().is_file() {
                return Err(HistoryError::Denied(
                    "ledger path must be a regular file".into(),
                ));
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(HistoryError::Denied(format!(
            "cannot inspect {db_name}: {error}"
        ))),
    }
}

fn verify_with(
    directory: &Path,
    expected_uid: Option<u32>,
    mode: VerifyMode,
) -> Result<VerifyResult, HistoryError> {
    if !store_present(directory, DB_NAME, expected_uid)? {
        return Ok(VerifyResult {
            entries: 0,
            hash: ZERO_HASH.into(),
        });
    }

    let conn = audit::open_protected_db(directory, DB_NAME, expected_uid, mode)?;
    let result = (|| -> Result<VerifyResult, HistoryError> {
        if mode == VerifyMode::ReadWrite {
            ensure_schema(&conn)?;
        }
        conn.execute(
            match mode {
                VerifyMode::ReadWrite => "BEGIN IMMEDIATE",
                VerifyMode::ReadOnly => "BEGIN",
            },
            [],
        )?;
        let (hash, count) = verify_rows(&conn)?;

        let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if integrity != "ok" {
            return Err(HistoryError::Denied(
                "history integrity check failed".into(),
            ));
        }

        conn.execute("COMMIT", [])?;
        Ok(VerifyResult {
            entries: count as u64,
            hash,
        })
    })();

    match result {
        Ok(r) => Ok(r),
        Err(e) => {
            let _ = conn.execute("ROLLBACK", []);
            Err(e)
        }
    }
}

/// Summarise the captured entries. Never returns a captured manifest, only the
/// metadata identifying it.
///
/// There is deliberately no per-name filter. This store archives the *manifest*
/// — declarations, not values — so it has no name to filter on; names live in
/// the provider's own history inside `secrets.db`. The parameter used to exist
/// and was silently discarded, which is the same shape as every defect this
/// module has already produced: an argument a caller can pass, believing it
/// narrows the result, that does nothing. Removing it makes the absence a
/// compile error instead of a wrong answer.
pub fn list(
    directory: &Path,
    expected_uid: Option<u32>,
) -> Result<Vec<EntrySummary>, HistoryError> {
    if !store_present(directory, DB_NAME, expected_uid)? {
        return Ok(Vec::new());
    }

    let conn = audit::open_protected_db(directory, DB_NAME, expected_uid, VerifyMode::ReadOnly)?;
    let result = (|| -> Result<Vec<EntrySummary>, HistoryError> {
        conn.execute("BEGIN", [])?;
        verify_rows(&conn)?;

        let mut stmt = conn.prepare(
            "SELECT sequence, timestamp_ns, transaction_id, operation \
             FROM entries ORDER BY sequence",
        )?;
        let rows: Vec<(i64, i64, String, String)> = stmt
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<Result<_, _>>()?;

        let mut out = Vec::new();
        for (sequence, timestamp_ns, transaction_id, operation) in rows {
            let transaction = uuid::Uuid::parse_str(&transaction_id).map_err(|e| {
                HistoryError::Denied(format!("invalid transaction UUID in history: {e}"))
            })?;
            out.push(EntrySummary {
                sequence,
                timestamp_ns,
                transaction,
                operation,
            });
        }

        conn.execute("COMMIT", [])?;
        Ok(out)
    })();

    match result {
        Ok(entries) => Ok(entries),
        Err(e) => {
            let _ = conn.execute("ROLLBACK", []);
            Err(e)
        }
    }
}

/// True for a secret name accepted by the broker (`^[A-Z][A-Z0-9_]*$`).
#[must_use]
pub fn is_valid_secret_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_uppercase() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

/// Keep at most the `limit` most recent entries, preserving ascending order.
#[must_use]
pub fn apply_limit<T>(mut entries: Vec<T>, limit: Option<usize>) -> Vec<T> {
    if let Some(limit) = limit {
        let drop_count = entries.len().saturating_sub(limit);
        entries.drain(..drop_count);
    }
    entries
}

fn bare_secret_name(item: &str) -> &str {
    item.rsplit('/').next().unwrap_or(item)
}

fn format_timestamp_ns(timestamp_ns: i64) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(timestamp_ns))
        .ok()
        .and_then(|dt| dt.format(&Rfc3339).ok())
        .unwrap_or_else(|| timestamp_ns.to_string())
}

fn table_exists(conn: &Connection, table: &str) -> Result<bool, HistoryError> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            rusqlite::params![table],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn secret_entry_hash(
    previous_hash: &str,
    sequence: i64,
    timestamp_ns: i64,
    operation: &str,
    values: &[(String, String)],
) -> String {
    let mut map = BTreeMap::new();
    map.insert(
        "operation",
        serde_json::Value::String(operation.to_string()),
    );
    map.insert(
        "previous_hash",
        serde_json::Value::String(previous_hash.to_string()),
    );
    map.insert("sequence", serde_json::Value::Number(sequence.into()));
    map.insert(
        "timestamp_ns",
        serde_json::Value::Number(timestamp_ns.into()),
    );
    let values_json = values
        .iter()
        .map(|(item, value_sha256)| {
            let mut pair = serde_json::Map::new();
            pair.insert("item".into(), serde_json::Value::String(item.clone()));
            pair.insert(
                "value_sha256".into(),
                serde_json::Value::String(value_sha256.clone()),
            );
            serde_json::Value::Object(pair)
        })
        .collect();
    map.insert("values", serde_json::Value::Array(values_json));
    let canonical = serde_json::to_string(&map).unwrap();
    sha256_hex(format!("{previous_hash}\n{canonical}").as_bytes())
}

fn verify_secret_history_chain(conn: &Connection) -> Result<(), HistoryError> {
    let schema_version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;

    let mut entries_stmt = conn.prepare(
        "SELECT sequence, timestamp_ns, operation, previous_hash, entry_hash \
         FROM entries ORDER BY sequence",
    )?;
    let stored: Vec<(i64, i64, String, String, String)> = entries_stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?
        .collect::<Result<_, _>>()?;

    let mut values_stmt = conn.prepare(
        "SELECT item, value_sha256 FROM captured_values \
         WHERE sequence = ?1 ORDER BY item",
    )?;

    let mut previous_hash = ZERO_HASH.to_string();
    for (expected_sequence, (sequence, timestamp_ns, operation, entry_previous_hash, entry_hash)) in
        (1i64..).zip(stored.iter())
    {
        if *sequence != expected_sequence || entry_previous_hash != &previous_hash {
            return Err(HistoryError::Denied(
                "secret history chain is invalid".into(),
            ));
        }
        // `value_sha256` is read solely in memory to verify the entry hash and
        // is never returned, logged, or included in error text.
        let values: Vec<(String, String)> = values_stmt
            .query_map(rusqlite::params![sequence], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<Result<_, _>>()?;
        if secret_entry_hash(&previous_hash, *sequence, *timestamp_ns, operation, &values)
            != *entry_hash
        {
            return Err(HistoryError::Denied(
                "secret history chain is invalid".into(),
            ));
        }
        previous_hash = entry_hash.clone();
    }

    let head: Option<(i64, String)> = conn
        .query_row(
            "SELECT sequence, entry_hash FROM head WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let expected_head = stored.last().map(|entry| (entry.0, previous_hash));
    if head != expected_head {
        return Err(HistoryError::Denied(
            "secret history head is invalid".into(),
        ));
    }
    if schema_version != SECRET_HISTORY_SCHEMA_VERSION {
        return Err(HistoryError::Denied(
            "secret history schema version is unsupported".into(),
        ));
    }
    Ok(())
}

/// List verified revision metadata for one secret name from `secrets.db`.
///
/// Opens `secrets.db` read-only with the same vault protections as [`list`],
/// verifies the provider history chain before returning rows, and never reads
/// `value_blobs` or emits secret values or value digests. Sequence numbers
/// match `sudo-secretspec restore <NAME> --to <SEQUENCE>`.
pub fn list_secret_revisions(
    directory: &Path,
    name: &str,
    expected_uid: Option<u32>,
) -> Result<Vec<SecretRevisionSummary>, HistoryError> {
    if !is_valid_secret_name(name) {
        return Err(HistoryError::Denied("invalid secret name".into()));
    }

    if !store_present(directory, SECRET_DB_NAME, expected_uid)? {
        return Ok(Vec::new());
    }

    let conn = audit::open_protected_db(
        directory,
        SECRET_DB_NAME,
        expected_uid,
        VerifyMode::ReadOnly,
    )?;
    let result = (|| -> Result<Vec<SecretRevisionSummary>, HistoryError> {
        conn.execute("BEGIN", [])?;

        let has_entries = table_exists(&conn, "entries")?;
        let has_captured = table_exists(&conn, "captured_values")?;
        let has_head = table_exists(&conn, "head")?;
        if !has_entries && !has_captured && !has_head {
            conn.execute("COMMIT", [])?;
            return Ok(Vec::new());
        }
        if !(has_entries && has_captured && has_head) {
            return Err(HistoryError::Denied(
                "secret history schema is incomplete".into(),
            ));
        }

        verify_secret_history_chain(&conn)?;

        let mut stmt = conn.prepare(
            "SELECT e.sequence, e.timestamp_ns, e.operation, cv.item, cv.destroyed_by \
             FROM captured_values cv \
             JOIN entries e ON e.sequence = cv.sequence \
             ORDER BY e.sequence, cv.item",
        )?;
        let rows: Vec<(i64, i64, String, String, Option<i64>)> = stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?
            .collect::<Result<_, _>>()?;

        let mut out = Vec::new();
        for (sequence, timestamp_ns, operation, item, destroyed_by) in rows {
            if bare_secret_name(&item) != name {
                continue;
            }
            let status = if destroyed_by.is_some() {
                RevisionStatus::Destroyed
            } else {
                RevisionStatus::Restorable
            };
            out.push(SecretRevisionSummary {
                sequence,
                timestamp_ns,
                timestamp: format_timestamp_ns(timestamp_ns),
                name: name.to_string(),
                item,
                operation,
                status,
                destroyed_by,
            });
        }

        conn.execute("COMMIT", [])?;
        Ok(out)
    })();

    match result {
        Ok(entries) => Ok(entries),
        Err(e) => {
            let _ = conn.execute("ROLLBACK", []);
            Err(e)
        }
    }
}

#[derive(Serialize)]
struct ManifestEntryView<'a> {
    sequence: i64,
    timestamp_ns: i64,
    timestamp: String,
    transaction: String,
    operation: &'a str,
}

#[derive(Serialize)]
struct ManifestHistoryOutput<'a> {
    store: &'static str,
    entries: Vec<ManifestEntryView<'a>>,
}

#[derive(Serialize)]
struct SecretHistoryOutput<'a> {
    store: &'static str,
    name: &'a str,
    entries: &'a [SecretRevisionSummary],
}

/// Format manifest history summaries from [`list`] as metadata-only text or JSON.
#[must_use]
pub fn format_manifest_history(entries: &[EntrySummary], json: bool) -> String {
    if json {
        let payload = ManifestHistoryOutput {
            store: "broker-history",
            entries: entries
                .iter()
                .map(|entry| ManifestEntryView {
                    sequence: entry.sequence,
                    timestamp_ns: entry.timestamp_ns,
                    timestamp: format_timestamp_ns(entry.timestamp_ns),
                    transaction: entry.transaction.to_string(),
                    operation: &entry.operation,
                })
                .collect(),
        };
        return format!("{}\n", serde_json::to_string_pretty(&payload).unwrap());
    }
    if entries.is_empty() {
        return "no history entries recorded\n".to_string();
    }
    let mut out = String::from(
        "# broker-history (manifest snapshots; pass NAME for restorable secret revisions)\n",
    );
    out.push_str(&format!(
        "{:<6}  {:<30}  {:<24}  TRANSACTION\n",
        "SEQ", "TIMESTAMP", "OPERATION"
    ));
    for entry in entries {
        out.push_str(&format!(
            "{:<6}  {:<30}  {:<24}  {}\n",
            entry.sequence,
            format_timestamp_ns(entry.timestamp_ns),
            entry.operation,
            entry.transaction
        ));
    }
    out
}

/// Format per-secret revision summaries from [`list_secret_revisions`] as
/// metadata-only text or JSON.
#[must_use]
pub fn format_secret_history(name: &str, entries: &[SecretRevisionSummary], json: bool) -> String {
    if json {
        let payload = SecretHistoryOutput {
            store: "secret-history",
            name,
            entries,
        };
        return format!("{}\n", serde_json::to_string_pretty(&payload).unwrap());
    }
    if entries.is_empty() {
        return format!("no history revisions found for {name}\n");
    }
    let mut out = format!("# secret-history for {name} (sequences match restore --to)\n");
    out.push_str(&format!(
        "{:<6}  {:<30}  {:<18}  {:<16}  ITEM\n",
        "SEQ", "TIMESTAMP", "STATUS", "OPERATION"
    ));
    for entry in entries {
        let status = match (entry.status, entry.destroyed_by) {
            (RevisionStatus::Restorable, _) => "restorable".to_string(),
            (RevisionStatus::Destroyed, Some(by)) => format!("destroyed(by={by})"),
            (RevisionStatus::Destroyed, None) => "destroyed".to_string(),
        };
        out.push_str(&format!(
            "{:<6}  {:<30}  {:<18}  {:<16}  {}\n",
            entry.sequence, entry.timestamp, status, entry.operation, entry.item
        ));
    }
    out
}

/// Archive one manifest. The write lock is held only around the insert: the
/// chain is verified first with no transaction open (see [`audit`]'s "Locking"
/// section). Waits up to [`audit::WRITE_BUSY_TIMEOUT`] for another writer, then
/// fails with [`HistoryError::Busy`] having stored nothing.
pub fn capture(directory: &Path, request: CaptureRequest) -> Result<Entry, HistoryError> {
    capture_waiting(directory, request, audit::WRITE_BUSY_TIMEOUT)
}

/// [`capture`] with the busy timeout given, so a test can show the bound
/// without waiting out the production one.
pub(crate) fn capture_waiting(
    directory: &Path,
    request: CaptureRequest,
    busy_timeout: Duration,
) -> Result<Entry, HistoryError> {
    if request.manifest.len() > MAX_CAPTURE_BYTES {
        return Err(HistoryError::Denied(
            "captured file exceeds the history size limit".into(),
        ));
    }
    if request.operation.is_empty()
        || !request
            .operation
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(HistoryError::Denied("invalid operation".into()));
    }

    let manifest_sha256 = sha256_hex(&request.manifest);

    let conn = audit::open_protected_db_waiting(
        directory,
        DB_NAME,
        request.expected_uid,
        VerifyMode::ReadWrite,
        busy_timeout,
    )?;

    let result = (|| -> Result<Entry, HistoryError> {
        ensure_schema(&conn)?;

        // Verify before locking, and under the lock check only what landed since.
        let (verified_hash, verified_sequence) =
            verify_chain_after(&conn, 0, ZERO_HASH.to_string())?;

        conn.execute("BEGIN IMMEDIATE", [])?;

        let (previous_hash, count) = verify_chain_after(&conn, verified_sequence, verified_hash)?;
        check_head(&conn, count, &previous_hash)?;
        let sequence = count + 1;

        let timestamp_ns = {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| HistoryError::Denied(format!("clock error: {e}")))?;
            now.as_nanos() as i64
        };

        let mut entry = Entry {
            sequence,
            timestamp_ns,
            transaction: request.transaction,
            operation: request.operation.clone(),
            manifest_sha256,
            previous_hash: previous_hash.clone(),
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_entry_hash(&previous_hash, &entry);

        conn.execute(
            "INSERT INTO entries (\
                sequence, timestamp_ns, transaction_id, operation,\
                manifest_blob, manifest_sha256, previous_hash, entry_hash\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                entry.sequence,
                entry.timestamp_ns,
                entry.transaction.to_string(),
                entry.operation,
                request.manifest,
                entry.manifest_sha256,
                entry.previous_hash,
                entry.entry_hash,
            ],
        )?;

        conn.execute(
            "INSERT INTO head (singleton, sequence, entry_hash) VALUES (1, ?1, ?2) \
             ON CONFLICT(singleton) DO UPDATE SET \
             sequence = excluded.sequence, entry_hash = excluded.entry_hash",
            rusqlite::params![entry.sequence, entry.entry_hash],
        )?;

        conn.execute("COMMIT", [])?;
        Ok(entry)
    })();

    match result {
        Ok(entry) => Ok(entry),
        Err(e) => {
            let _ = conn.execute("ROLLBACK", []);
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn vault() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    const MANIFEST: &[u8] = b"[project]\nname = \"fixture\"\nrevision = \"1.0\"\n";

    fn request(transaction: uuid::Uuid) -> CaptureRequest {
        CaptureRequest {
            transaction,
            operation: "source-set".into(),
            manifest: MANIFEST.to_vec(),
            expected_uid: None,
        }
    }

    #[test]
    fn an_absent_store_verifies_as_empty_rather_than_damaged() {
        let dir = vault();
        let result = verify(dir.path(), None).unwrap();
        assert_eq!(result.entries, 0);
        assert_eq!(result.hash, ZERO_HASH);
    }

    #[test]
    fn a_capture_stores_the_manifest_and_advances_the_chain() {
        let dir = vault();
        let entry = capture(dir.path(), request(uuid::Uuid::new_v4())).unwrap();

        assert_eq!(entry.sequence, 1);
        assert_eq!(entry.manifest_sha256, sha256_hex(MANIFEST));

        let result = verify(dir.path(), None).unwrap();
        assert_eq!(result.entries, 1);
        assert_eq!(result.hash, entry.entry_hash);
    }

    // -----------------------------------------------------------------------
    // Tamper evidence
    // -----------------------------------------------------------------------
    //
    // The chain is the entire reason this store is not a plain table, and none
    // of what follows was covered. `audit.rs` has the analogous tests; this
    // module had two, neither of which altered a row. A hash chain nothing ever
    // tries to break is an assertion, not a guarantee.

    /// Capture `count` entries and return the open connection to the store, so
    /// a test can corrupt exactly one row and re-verify.
    fn captured(dir: &std::path::Path, count: usize) -> Connection {
        for _ in 0..count {
            capture(dir, request(uuid::Uuid::new_v4())).unwrap();
        }
        Connection::open(dir.join(DB_NAME)).unwrap()
    }

    fn denied(result: Result<VerifyResult, HistoryError>) -> String {
        match result {
            Err(HistoryError::Denied(message)) => message,
            other => panic!("expected a denial, got {other:?}"),
        }
    }

    #[test]
    fn an_edited_manifest_is_caught_by_its_own_digest() {
        // The blob and its digest are stored side by side, so rewriting the
        // archived declarations without also rewriting the digest is the
        // cheapest possible tamper. It must not survive.
        let dir = vault();
        let conn = captured(dir.path(), 2);
        conn.execute(
            "UPDATE entries SET manifest_blob = ?1 WHERE sequence = 1",
            rusqlite::params![&b"[project]\nname = \"forged\"\n"[..]],
        )
        .unwrap();
        drop(conn);

        assert_eq!(
            denied(verify(dir.path(), None)),
            "history manifest does not match its digest"
        );
    }

    #[test]
    fn rewriting_a_manifest_and_its_digest_together_still_breaks_the_chain() {
        // The previous test's tamper is defeated by updating both columns — so
        // this is the one that matters. `entry_hash` covers `manifest_sha256`,
        // which is what makes a consistent-looking row still detectable.
        let dir = vault();
        let conn = captured(dir.path(), 2);
        let forged = b"[project]\nname = \"forged\"\n";
        conn.execute(
            "UPDATE entries SET manifest_blob = ?1, manifest_sha256 = ?2 WHERE sequence = 1",
            rusqlite::params![&forged[..], sha256_hex(forged)],
        )
        .unwrap();
        drop(conn);

        assert_eq!(denied(verify(dir.path(), None)), "history chain is invalid");
    }

    #[test]
    fn deleting_an_entry_from_the_middle_breaks_the_chain() {
        // Removal, not alteration: the surviving successor still records the
        // deleted entry's hash as its predecessor, so the chain no longer links
        // up. This is what makes the history append-only in practice rather
        // than by convention.
        let dir = vault();
        let conn = captured(dir.path(), 3);
        conn.execute("DELETE FROM entries WHERE sequence = 2", [])
            .unwrap();
        drop(conn);

        assert_eq!(denied(verify(dir.path(), None)), "history chain is invalid");
    }

    #[test]
    fn truncating_the_newest_entry_is_caught_by_the_head() {
        // Deleting from the *end* leaves a chain that verifies row by row —
        // every remaining entry still links to its predecessor. Only the head
        // pointer, recorded separately, still names the entry that is gone.
        // Without that check, discarding recent history would be undetectable.
        let dir = vault();
        let conn = captured(dir.path(), 3);
        conn.execute("DELETE FROM entries WHERE sequence = 3", [])
            .unwrap();
        drop(conn);

        assert_eq!(denied(verify(dir.path(), None)), "history head is invalid");
    }

    #[test]
    fn moving_the_head_to_hide_a_forged_entry_is_also_caught() {
        // The complement of the previous test: leave the rows alone and rewrite
        // the head instead. Neither half of the pair is sufficient on its own.
        let dir = vault();
        let conn = captured(dir.path(), 2);
        conn.execute(
            "UPDATE head SET sequence = 1, entry_hash = \
             (SELECT entry_hash FROM entries WHERE sequence = 1) WHERE singleton = 1",
            [],
        )
        .unwrap();
        drop(conn);

        assert_eq!(denied(verify(dir.path(), None)), "history head is invalid");
    }

    #[test]
    fn a_tampered_store_refuses_to_list_rather_than_reporting_what_it_holds() {
        // `list` verifies before it reads. A summary of a chain known to be
        // broken would be a report of unproven contents presented as history.
        let dir = vault();
        let conn = captured(dir.path(), 2);
        conn.execute("DELETE FROM entries WHERE sequence = 1", [])
            .unwrap();
        drop(conn);

        assert!(matches!(
            list(dir.path(), None),
            Err(HistoryError::Denied(_))
        ));
    }

    // -----------------------------------------------------------------------
    // Chain continuity and the capture guard
    // -----------------------------------------------------------------------

    #[test]
    fn each_capture_links_to_the_one_before_it() {
        let dir = vault();
        let first = capture(dir.path(), request(uuid::Uuid::new_v4())).unwrap();
        let second = capture(dir.path(), request(uuid::Uuid::new_v4())).unwrap();

        assert_eq!(first.previous_hash, ZERO_HASH);
        assert_eq!(second.previous_hash, first.entry_hash);
        assert_eq!(second.sequence, 2);

        let result = verify(dir.path(), None).unwrap();
        assert_eq!(result.entries, 2);
        assert_eq!(result.hash, second.entry_hash);
    }

    #[test]
    fn list_summarises_every_entry_and_returns_no_captured_bytes() {
        // `EntrySummary` carries no manifest and no digest by construction; this
        // pins that `list` reports the entries in order and identifies each one
        // by the transaction the audit ledger records, which is the only thing
        // joining the two stores.
        let dir = vault();
        let first = uuid::Uuid::new_v4();
        let second = uuid::Uuid::new_v4();
        capture(dir.path(), request(first)).unwrap();
        capture(dir.path(), request(second)).unwrap();

        let entries = list(dir.path(), None).unwrap();

        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].sequence, 1);
        assert_eq!(entries[0].transaction, first);
        assert_eq!(entries[1].sequence, 2);
        assert_eq!(entries[1].transaction, second);
        assert!(entries.iter().all(|e| e.operation == "source-set"));
    }

    #[test]
    fn an_absent_store_lists_as_empty_rather_than_failing() {
        assert!(list(vault().path(), None).unwrap().is_empty());
    }

    #[test]
    fn capture_refuses_an_operation_name_it_cannot_vouch_for() {
        // `operation` is written into the canonical JSON the entry hash covers,
        // so it is constrained at the door rather than escaped later.
        let dir = vault();
        for bad in [
            "",
            "source set",
            "SOURCE-SET",
            "source_set",
            "source-set;--",
        ] {
            let mut req = request(uuid::Uuid::new_v4());
            req.operation = bad.into();
            assert!(
                matches!(capture(dir.path(), req), Err(HistoryError::Denied(_))),
                "operation {bad:?} must be refused"
            );
        }
        // Nothing was written by any of the refusals.
        assert_eq!(verify(dir.path(), None).unwrap().entries, 0);
    }

    #[test]
    fn capture_refuses_a_manifest_larger_than_the_limit() {
        let dir = vault();
        let mut req = request(uuid::Uuid::new_v4());
        req.manifest = vec![b'x'; MAX_CAPTURE_BYTES + 1];

        assert!(matches!(
            capture(dir.path(), req),
            Err(HistoryError::Denied(_))
        ));
        assert_eq!(verify(dir.path(), None).unwrap().entries, 0);
    }

    #[test]
    fn read_only_verification_agrees_and_creates_nothing() {
        // `doctor` runs the read-only path. It must not be the thing that brings
        // a store into existence, or a missing history would silently become an
        // empty one the first time anybody looked.
        let dir = vault();
        assert_eq!(verify_read_only(dir.path(), None).unwrap().entries, 0);
        assert!(
            !dir.path().join(DB_NAME).exists(),
            "read-only verification must not create the store"
        );

        let entry = capture(dir.path(), request(uuid::Uuid::new_v4())).unwrap();
        let read_only = verify_read_only(dir.path(), None).unwrap();
        assert_eq!(read_only.entries, 1);
        assert_eq!(read_only.hash, entry.entry_hash);

        let conn = Connection::open(dir.path().join(DB_NAME)).unwrap();
        conn.execute("DELETE FROM entries WHERE sequence = 1", [])
            .unwrap();
        drop(conn);
        assert!(matches!(
            verify_read_only(dir.path(), None),
            Err(HistoryError::Denied(_))
        ));
    }

    #[test]
    fn a_capture_waits_out_a_held_write_lock_and_then_succeeds() {
        use crate::audit::test_support::ThreadLock;

        let dir = vault();
        capture(dir.path(), request(uuid::Uuid::new_v4())).unwrap();

        let held = ThreadLock::hold(&dir.path().join(DB_NAME));
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(600));
            held.release();
        });

        let started = std::time::Instant::now();
        let entry = capture_waiting(
            dir.path(),
            request(uuid::Uuid::new_v4()),
            Duration::from_secs(30),
        )
        .expect("contention must be waited out, not reported as a failure");
        let waited = started.elapsed();
        releaser.join().unwrap();

        assert!(
            waited >= Duration::from_millis(300),
            "returned after {waited:?}: the capture never waited for the lock"
        );
        assert_eq!(entry.sequence, 2);
        let result = verify(dir.path(), None).unwrap();
        assert_eq!(result.entries, 2);
        assert_eq!(result.hash, entry.entry_hash);
    }

    #[test]
    fn a_capture_gives_up_after_the_bound_with_a_clear_error_and_stores_nothing() {
        use crate::audit::test_support::ThreadLock;

        let dir = vault();
        capture(dir.path(), request(uuid::Uuid::new_v4())).unwrap();
        let held = ThreadLock::hold(&dir.path().join(DB_NAME));

        let err = capture_waiting(
            dir.path(),
            request(uuid::Uuid::new_v4()),
            Duration::from_millis(400),
        )
        .expect_err("the lock is held for the whole call, so this cannot succeed");

        assert!(matches!(err, HistoryError::Busy), "{err}");
        let text = err.to_string();
        assert!(text.contains("database is locked"), "{text}");
        assert!(text.contains("retry"), "{text}");

        held.release();
        assert_eq!(verify(dir.path(), None).unwrap().entries, 1);
    }

    #[test]
    fn a_capture_still_refuses_a_store_whose_history_was_altered() {
        // Verification runs before the write lock now. It must still stop the
        // capture before anything is written.
        let dir = vault();
        let conn = captured(dir.path(), 2);
        conn.execute(
            "UPDATE entries SET manifest_blob = ?1 WHERE sequence = 1",
            rusqlite::params![&b"[project]\nname = \"forged\"\n"[..]],
        )
        .unwrap();
        drop(conn);

        let err = capture(dir.path(), request(uuid::Uuid::new_v4()))
            .expect_err("a forged manifest must fail closed");
        assert!(matches!(err, HistoryError::Denied(_)), "{err}");

        let conn = Connection::open(dir.path().join(DB_NAME)).unwrap();
        let rows: i64 = conn
            .query_row("SELECT count(*) FROM entries", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 2, "a refused capture must add nothing");
    }

    // -----------------------------------------------------------------------
    // User-facing history listing, filtering, limiting, formatting, leakage
    // -----------------------------------------------------------------------

    fn secret_vault_with_revisions(
        manifest_sentinel: &str,
        secret_v1: &str,
        secret_v2: &str,
        other_secret: &str,
    ) -> tempfile::TempDir {
        let dir = vault();
        let manifest_text = format!(
            "[project]\nname = \"fixture\"\nrevision = \"1.0\"\n\n\
             [profiles.default]\n\
             API_KEY = {{ description = \"api key {manifest_sentinel}\", required = false }}\n\
             API_KEY_ALT = {{ description = \"alt key\", required = false }}\n\
             OTHER_TOKEN = {{ description = \"other token\", required = false }}\n"
        );
        let manifest_path = dir.path().join("secretspec.toml");
        fs::write(&manifest_path, &manifest_text).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();

        let db_path = dir.path().join(SECRET_DB_NAME);
        let spec = secretspec::Spec::try_from(manifest_path.as_path()).unwrap();
        let mut secrets = secretspec::Secrets::from_spec(spec).unwrap();
        secrets.set_provider(format!("sqlite://{}?history=true", db_path.display()));
        secrets.set_profile("default".to_string());
        secrets.set_ignore_ambient_scope(true);

        secrets.set_text("API_KEY", secret_v1).unwrap(); // seq 1
        secrets.set_text("API_KEY_ALT", other_secret).unwrap(); // seq 2
        secrets.set_text("API_KEY", secret_v2).unwrap(); // seq 3
        secrets.set_text("OTHER_TOKEN", other_secret).unwrap(); // seq 4
        secrets.delete("API_KEY").unwrap(); // seq 5 (no API_KEY row)

        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
        dir
    }

    #[test]
    fn manifest_history_formats_empty_limit_json_and_never_leaks_manifest_bytes() {
        let dir = vault();
        let empty = list(dir.path(), None).unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            format_manifest_history(&empty, false),
            "no history entries recorded\n"
        );
        let empty_json: serde_json::Value =
            serde_json::from_str(&format_manifest_history(&empty, true)).unwrap();
        assert_eq!(empty_json["store"], "broker-history");
        assert_eq!(empty_json["entries"].as_array().unwrap().len(), 0);

        let sentinel = "MANIFEST_SENTINEL_DO_NOT_LEAK_9f8e";
        let sentinel_digest = sha256_hex(sentinel.as_bytes());
        let manifest = format!("[project]\nname = \"fixture\"\nrevision = \"1.0\"\n# {sentinel}\n")
            .into_bytes();
        let manifest_digest = sha256_hex(&manifest);

        let mut req1 = request(uuid::Uuid::new_v4());
        req1.operation = "source-add".into();
        req1.manifest = manifest.clone();
        let e1 = capture(dir.path(), req1).unwrap();

        let mut req2 = request(uuid::Uuid::new_v4());
        req2.operation = "source-set".into();
        req2.manifest = manifest.clone();
        let e2 = capture(dir.path(), req2).unwrap();

        let mut req3 = request(uuid::Uuid::new_v4());
        req3.operation = "source-delete".into();
        req3.manifest = manifest;
        let e3 = capture(dir.path(), req3).unwrap();

        let all = list(dir.path(), None).unwrap();
        assert_eq!(all.len(), 3);

        let limited = apply_limit(all.clone(), Some(2));
        assert_eq!(
            limited.iter().map(|e| e.sequence).collect::<Vec<_>>(),
            vec![e2.sequence, e3.sequence]
        );
        assert!(apply_limit(all.clone(), Some(0)).is_empty());
        assert_eq!(apply_limit(all.clone(), Some(10)).len(), 3);

        let text = format_manifest_history(&limited, false);
        let json_str = format_manifest_history(&limited, true);
        let json: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(json["store"], "broker-history");
        let rows = json["entries"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["sequence"], e2.sequence);
        assert_eq!(rows[0]["operation"], "source-set");
        assert_eq!(rows[0]["transaction"], e2.transaction.to_string());
        assert_eq!(rows[1]["sequence"], e3.sequence);
        assert_eq!(rows[1]["operation"], "source-delete");
        assert_eq!(rows[1]["transaction"], e3.transaction.to_string());
        assert!(!text.contains(&e1.transaction.to_string()));
        assert!(text.contains(&e2.transaction.to_string()));
        assert!(text.contains(&e3.transaction.to_string()));

        for output in [&text, &json_str] {
            for forbidden in [
                sentinel,
                sentinel_digest.as_str(),
                manifest_digest.as_str(),
                e1.entry_hash.as_str(),
                e2.entry_hash.as_str(),
                e3.entry_hash.as_str(),
                "manifest_blob",
                "manifest_sha256",
                "entry_hash",
                "previous_hash",
            ] {
                assert!(
                    !output.contains(forbidden),
                    "manifest history output leaked {forbidden:?}:\n{output}"
                );
            }
        }
    }

    #[test]
    fn secret_revisions_filter_by_name_limit_and_never_leak_values_or_digests() {
        let manifest_sentinel = "MANIFEST_DESC_SENTINEL_7a6b";
        let secret_v1 = "SUPER_SECRET_ALPHA_V1_xK9pQ2";
        let secret_v2 = "SUPER_SECRET_ALPHA_V2_mR4tW8";
        let other_secret = "SUPER_SECRET_OTHER_zL7nV5";
        let dir =
            secret_vault_with_revisions(manifest_sentinel, secret_v1, secret_v2, other_secret);

        let all_api = list_secret_revisions(dir.path(), "API_KEY", None).unwrap();
        // API_KEY was present in sequences 1 (v1), 2 (before v2), 3 (v2), 4 (while OTHER_TOKEN set),
        // and absent from sequence 5 (after delete). API_KEY_ALT and OTHER_TOKEN must not match.
        assert_eq!(
            all_api.iter().map(|r| r.sequence).collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        assert!(all_api.iter().all(|r| r.name == "API_KEY"));
        assert!(all_api.iter().all(|r| r.item == "fixture/default/API_KEY"));
        assert!(
            all_api
                .iter()
                .all(|r| r.status == RevisionStatus::Restorable && r.destroyed_by.is_none())
        );

        let alt = list_secret_revisions(dir.path(), "API_KEY_ALT", None).unwrap();
        assert_eq!(
            alt.iter().map(|r| r.sequence).collect::<Vec<_>>(),
            vec![2, 3, 4, 5]
        );
        assert!(alt.iter().all(|r| r.item == "fixture/default/API_KEY_ALT"));

        let missing = list_secret_revisions(dir.path(), "NO_SUCH_SECRET", None).unwrap();
        assert!(missing.is_empty());
        assert_eq!(
            format_secret_history("NO_SUCH_SECRET", &missing, false),
            "no history revisions found for NO_SUCH_SECRET\n"
        );

        let limited = apply_limit(all_api.clone(), Some(2));
        assert_eq!(
            limited.iter().map(|r| r.sequence).collect::<Vec<_>>(),
            vec![3, 4]
        );
        assert!(apply_limit(all_api.clone(), Some(0)).is_empty());

        // Tombstone sequence 1 so status=destroyed and destroyed_by serialization are exercised.
        let conn = Connection::open(dir.path().join(SECRET_DB_NAME)).unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        conn.execute(
            "UPDATE captured_values SET destroyed_by = 5 \
             WHERE sequence = 1 AND item = 'fixture/default/API_KEY'",
            [],
        )
        .unwrap();
        drop(conn);

        let after_tombstone = list_secret_revisions(dir.path(), "API_KEY", None).unwrap();
        assert_eq!(after_tombstone[0].status, RevisionStatus::Destroyed);
        assert_eq!(after_tombstone[0].destroyed_by, Some(5));
        assert_eq!(after_tombstone[1].status, RevisionStatus::Restorable);
        assert_eq!(after_tombstone[1].destroyed_by, None);

        let text = format_secret_history("API_KEY", &after_tombstone, false);
        let json_str = format_secret_history("API_KEY", &after_tombstone, true);
        let json: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(json["store"], "secret-history");
        assert_eq!(json["name"], "API_KEY");
        let rows = json["entries"].as_array().unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0]["status"], "destroyed");
        assert_eq!(rows[0]["destroyed_by"], 5);
        assert_eq!(rows[1]["status"], "restorable");
        assert!(rows[1].get("destroyed_by").is_none());
        assert!(text.contains("destroyed(by=5)"));
        assert!(text.contains("restorable"));
        assert!(!text.contains("API_KEY_ALT"));
        assert!(!text.contains("OTHER_TOKEN"));

        let v1_sha = sha256_hex(secret_v1.as_bytes());
        let v2_sha = sha256_hex(secret_v2.as_bytes());
        let other_sha = sha256_hex(other_secret.as_bytes());
        for output in [&text, &json_str] {
            for forbidden in [
                secret_v1,
                secret_v2,
                other_secret,
                manifest_sentinel,
                v1_sha.as_str(),
                v2_sha.as_str(),
                other_sha.as_str(),
                "value_blob",
                "value_sha256",
                "blob_id",
                "entry_hash",
                "previous_hash",
            ] {
                assert!(
                    !output.contains(forbidden),
                    "secret history output leaked {forbidden:?}:\n{output}"
                );
            }
        }
    }

    #[test]
    fn secret_revisions_handle_absent_plain_invalid_and_tampered_stores() {
        let absent = vault();
        assert!(
            list_secret_revisions(absent.path(), "API_KEY", None)
                .unwrap()
                .is_empty()
        );
        assert!(!absent.path().join(SECRET_DB_NAME).exists());

        for bad in [
            "",
            "api_key",
            "API-KEY",
            "A/B",
            "../API_KEY",
            "API KEY",
            "1KEY",
        ] {
            assert!(
                matches!(
                    list_secret_revisions(absent.path(), bad, None),
                    Err(HistoryError::Denied(_))
                ),
                "invalid name {bad:?} must be refused"
            );
        }

        // Plain sqlite DB with no history tables reports empty rather than failing.
        let plain = vault();
        let plain_path = plain.path().join(SECRET_DB_NAME);
        let conn = Connection::open(&plain_path).unwrap();
        conn.execute(
            "CREATE TABLE secrets (item TEXT PRIMARY KEY, value BLOB)",
            [],
        )
        .unwrap();
        drop(conn);
        fs::set_permissions(&plain_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            list_secret_revisions(plain.path(), "API_KEY", None)
                .unwrap()
                .is_empty()
        );

        // Incomplete history schema fails closed.
        let partial = vault();
        let partial_path = partial.path().join(SECRET_DB_NAME);
        let conn = Connection::open(&partial_path).unwrap();
        conn.execute("CREATE TABLE entries (sequence INTEGER PRIMARY KEY)", [])
            .unwrap();
        drop(conn);
        fs::set_permissions(&partial_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            list_secret_revisions(partial.path(), "API_KEY", None),
            Err(HistoryError::Denied(_))
        ));

        // Tampered hash chain in secrets.db fails closed.
        let tampered = secret_vault_with_revisions("m", "v1", "v2", "v3");
        let conn = Connection::open(tampered.path().join(SECRET_DB_NAME)).unwrap();
        conn.execute(
            "UPDATE entries SET operation = 'forged' WHERE sequence = 1",
            [],
        )
        .unwrap();
        drop(conn);
        assert!(matches!(
            list_secret_revisions(tampered.path(), "API_KEY", None),
            Err(HistoryError::Denied(_))
        ));
    }

    #[test]
    fn dangling_and_live_symlinks_fail_closed_with_denied() {
        // 1. Dangling symlink at broker-history.sqlite3 must NOT fail open as empty.
        let dangling_hist = vault();
        let hist_link = dangling_hist.path().join(DB_NAME);
        std::os::unix::fs::symlink(
            dangling_hist.path().join("nonexistent-target.sqlite3"),
            &hist_link,
        )
        .unwrap();
        assert!(!hist_link.exists(), "fixture must be a dangling symlink");
        assert!(matches!(
            verify_read_only(dangling_hist.path(), None),
            Err(HistoryError::Denied(_))
        ));
        assert!(matches!(
            list(dangling_hist.path(), None),
            Err(HistoryError::Denied(_))
        ));

        // 2. Live symlink at broker-history.sqlite3 also fails closed with Denied.
        let live_hist = vault();
        let target = live_hist.path().join("real.sqlite3");
        fs::write(&target, b"").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, live_hist.path().join(DB_NAME)).unwrap();
        assert!(matches!(
            verify_read_only(live_hist.path(), None),
            Err(HistoryError::Denied(_))
        ));
        assert!(matches!(
            list(live_hist.path(), None),
            Err(HistoryError::Denied(_))
        ));

        // 3. Dangling and live symlinks at secrets.db fail closed with Denied.
        let dangling_sec = vault();
        let sec_link = dangling_sec.path().join(SECRET_DB_NAME);
        std::os::unix::fs::symlink(
            dangling_sec.path().join("nonexistent-secrets.db"),
            &sec_link,
        )
        .unwrap();
        assert!(!sec_link.exists(), "fixture must be a dangling symlink");
        assert!(matches!(
            list_secret_revisions(dangling_sec.path(), "API_KEY", None),
            Err(HistoryError::Denied(_))
        ));

        let live_sec = vault();
        let sec_target = live_sec.path().join("real-secrets.db");
        fs::write(&sec_target, b"").unwrap();
        fs::set_permissions(&sec_target, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&sec_target, live_sec.path().join(SECRET_DB_NAME)).unwrap();
        assert!(matches!(
            list_secret_revisions(live_sec.path(), "API_KEY", None),
            Err(HistoryError::Denied(_))
        ));

        // 4. Non-regular file (directory) at DB_NAME / SECRET_DB_NAME fails closed with Denied.
        let dir_store = vault();
        fs::create_dir(dir_store.path().join(DB_NAME)).unwrap();
        fs::create_dir(dir_store.path().join(SECRET_DB_NAME)).unwrap();
        assert!(matches!(
            list(dir_store.path(), None),
            Err(HistoryError::Denied(_))
        ));
        assert!(matches!(
            list_secret_revisions(dir_store.path(), "API_KEY", None),
            Err(HistoryError::Denied(_))
        ));
    }
}
