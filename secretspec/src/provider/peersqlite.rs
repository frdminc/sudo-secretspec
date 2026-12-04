//! Peer-CRDT SQLite provider (0.22+).
//!
//! Shared secret instances that multiple people and machines can update
//! offline, then merge by exchanging an append-only operation log. Each
//! replica is ordinary system SQLite (same linking rules as [`super::sqlite`]);
//! convergence is application-level LWW-Register CRDT semantics in the spirit
//! of cr-sqlite / Corrosion, without requiring a native loadable extension.
//! Local writes use a hybrid wall clock advanced past any previously observed
//! operation timestamp so a rotation after syncing an ahead peer still wins.
//!
//! Compose with private local stores through ordinary provider aliases:
//!
//! ```toml
//! [providers]
//! private = "sqlite:./private.db"
//! shared  = "peersqlite:./team.db?site=alice"
//!
//! [profiles.default]
//! PERSONAL_TOKEN = { providers = ["private"] }
//! DATABASE_URL   = { providers = ["shared"] }
//! ```
//!
//! Change bundles that leave a trust boundary should be sealed. Pass the
//! `seal_passphrase` provider credential (or `SECRETSPEC_PEER_SEAL_PASSPHRASE`)
//! and use [`PeerSqliteProvider::export_sealed_changes`] /
//! [`PeerSqliteProvider::import_sealed_changes`] so peers exchange ciphertext
//! only (encrypt-then-sync). Plain [`PeerSqliteProvider::export_changes`] is
//! for same-host tests and already-trusted channels.

use super::{Address, Provider, ProviderCredentials, ProviderUrl, credential_or_env};
use crate::SecretBytes;
use crate::config::{NativeAddress, expand_tilde};
use crate::{Result, SecretSpecError};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const URI_SHAPE_ERROR: &str = "peersqlite provider URIs take a database path and optional \
     '?site=NAME' (replica identity); other query parameters are not supported";

/// One CRDT operation in the grow-only log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerChange {
    /// Stable operation id: `{site_id}:{counter}`.
    pub op_id: String,
    pub item: String,
    /// Secret bytes, or `None` when `deleted` is true.
    pub value: Option<Vec<u8>>,
    pub wall_ms: i64,
    pub counter: i64,
    pub site_id: String,
    pub deleted: bool,
}

/// Configuration for a peer-CRDT SQLite replica.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSqliteConfig {
    pub path: PathBuf,
    /// Optional fixed site id from the URI (`?site=`). When absent, the
    /// replica invents and persists a UUID on first open.
    pub site: Option<String>,
}

impl TryFrom<&ProviderUrl> for PeerSqliteConfig {
    type Error = SecretSpecError;

    fn try_from(url: &ProviderUrl) -> Result<Self> {
        if url.scheme() != "peersqlite" {
            return Err(operation_error(format!(
                "Invalid scheme '{}' for peersqlite provider",
                url.scheme()
            )));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(operation_error(URI_SHAPE_ERROR));
        }

        let mut site = None;
        if url.has_query() {
            for (key, value) in url.query_pairs() {
                match key.as_ref() {
                    "site" => {
                        if value.is_empty()
                            || value.contains(['/', '\\', '\0', ':'])
                            || value.len() > 128
                        {
                            return Err(operation_error(
                                "peersqlite 'site' must be a non-empty identity without \
                                 '/', '\\\\', NUL, or ':'",
                            ));
                        }
                        site = Some(value.into_owned());
                    }
                    _ => return Err(operation_error(URI_SHAPE_ERROR)),
                }
            }
        }

        let uri_path = url.path();
        #[cfg(windows)]
        let uri_path = if uri_path.as_bytes().first() == Some(&b'/')
            && uri_path.as_bytes().get(2) == Some(&b':')
            && uri_path
                .as_bytes()
                .get(1)
                .is_some_and(u8::is_ascii_alphabetic)
        {
            uri_path[1..].to_string()
        } else {
            uri_path
        };
        let path = match url.host() {
            Some(host) => format!("{host}{uri_path}"),
            None => uri_path,
        };
        if path.is_empty() || path == "/" {
            return Err(operation_error(
                "No peersqlite database path given. Use peersqlite:./team.db or \
                 peersqlite:///absolute/path/team.db.",
            ));
        }

        Ok(Self {
            path: PathBuf::from(path),
            site,
        })
    }
}

/// Shared SQLite-shaped store with peer CRDT merge.
pub struct PeerSqliteProvider {
    config: PeerSqliteConfig,
    credentials: ProviderCredentials,
}

crate::register_provider! {
    struct: PeerSqliteProvider,
    config: PeerSqliteConfig,
    metadata: &super::catalog::PEERSQLITE,
}

impl PeerSqliteProvider {
    pub fn new(mut config: PeerSqliteConfig) -> Self {
        config.path = expand_tilde(config.path);
        Self {
            config,
            credentials: ProviderCredentials::new(),
        }
    }

    fn seal_passphrase(&self) -> Option<SecretBytes> {
        credential_or_env(
            &self.credentials,
            "seal_passphrase",
            "SECRETSPEC_PEER_SEAL_PASSPHRASE",
        )
    }

    #[cfg(unix)]
    fn create_private_directory(path: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }

    #[cfg(not(unix))]
    fn create_private_directory(path: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(path)
    }

    #[cfg(unix)]
    fn restrict_file(path: &Path) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .and_then(|info| {
                if info.permissions().mode() & 0o7777 == 0o600 {
                    Ok(())
                } else {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                }
            })
            .map_err(|error| {
                operation_error(format!(
                    "failed to restrict permissions for peersqlite database '{}': {error}",
                    path.display()
                ))
            })
    }

    #[cfg(not(unix))]
    fn restrict_file(_path: &Path) -> Result<()> {
        Ok(())
    }

    fn connection(&self) -> Result<Connection> {
        if let Some(parent) = self.config.path.parent()
            && !parent.as_os_str().is_empty()
        {
            Self::create_private_directory(parent).map_err(|error| {
                operation_error(format!(
                    "failed to create peersqlite directory '{}': {error}",
                    parent.display()
                ))
            })?;
        }

        let mut conn = Connection::open(&self.config.path).map_err(|error| {
            operation_error(format!(
                "failed to open peersqlite database '{}': {error}",
                self.config.path.display()
            ))
        })?;
        conn.busy_timeout(BUSY_TIMEOUT).map_err(|error| {
            operation_error(format!(
                "failed to configure peersqlite database '{}': {error}",
                self.config.path.display()
            ))
        })?;
        conn.execute_batch(
            "PRAGMA foreign_keys=ON;\
             PRAGMA secure_delete=ON;\
             PRAGMA journal_mode=DELETE;\
             PRAGMA synchronous=FULL;\
             PRAGMA trusted_schema=OFF;\
             CREATE TABLE IF NOT EXISTS peer_ops (\
                 op_id TEXT PRIMARY KEY,\
                 item TEXT NOT NULL,\
                 value BLOB,\
                 wall_ms INTEGER NOT NULL,\
                 counter INTEGER NOT NULL,\
                 site_id TEXT NOT NULL,\
                 deleted INTEGER NOT NULL CHECK (deleted IN (0, 1)),\
                 CHECK (deleted = 1 OR value IS NOT NULL)\
             ) STRICT;\
             CREATE INDEX IF NOT EXISTS peer_ops_item ON peer_ops(item);\
             CREATE INDEX IF NOT EXISTS peer_ops_site_counter ON peer_ops(site_id, counter);\
             CREATE TABLE IF NOT EXISTS secrets (\
                 item TEXT PRIMARY KEY,\
                 value BLOB,\
                 wall_ms INTEGER NOT NULL,\
                 counter INTEGER NOT NULL,\
                 site_id TEXT NOT NULL,\
                 deleted INTEGER NOT NULL CHECK (deleted IN (0, 1))\
             ) STRICT;\
             CREATE TABLE IF NOT EXISTS local_meta (\
                 key TEXT PRIMARY KEY,\
                 value TEXT NOT NULL\
             ) STRICT;",
        )
        .map_err(|error| {
            operation_error(format!(
                "failed to prepare peersqlite database '{}': {error}",
                self.config.path.display()
            ))
        })?;
        self.ensure_site_id(&mut conn)?;
        Self::restrict_file(&self.config.path)?;
        Ok(conn)
    }

    fn ensure_site_id(&self, conn: &mut Connection) -> Result<String> {
        // Lookup + site_id/next_counter inserts must be atomic and serialized
        // so a crash or concurrent first-open cannot leave a replica with a
        // site identity but no counter (or two writers racing init).
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| {
                operation_error(format!(
                    "failed to start peersqlite metadata transaction: {e}"
                ))
            })?;

        let existing: Option<String> = tx
            .query_row(
                "SELECT value FROM local_meta WHERE key = 'site_id'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| operation_error(e.to_string()))?;

        let site = if let Some(existing) = existing {
            if let Some(wanted) = &self.config.site
                && wanted != &existing
            {
                return Err(operation_error(format!(
                    "peersqlite database '{}' already has site_id '{existing}', \
                     which does not match URI site '{wanted}'",
                    self.config.path.display()
                )));
            }
            let has_counter: bool = tx
                .query_row(
                    "SELECT 1 FROM local_meta WHERE key = 'next_counter'",
                    [],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| operation_error(e.to_string()))?
                .unwrap_or(false);
            if !has_counter {
                // Heal replicas interrupted between historical non-atomic inserts.
                // Advance past any ops already logged for this site — never reset to 1.
                Self::ensure_next_counter_at_least(&tx, &existing, 1)?;
            }
            existing
        } else {
            let site = self
                .config
                .site
                .clone()
                .unwrap_or_else(|| Uuid::new_v4().to_string());
            tx.execute(
                "INSERT INTO local_meta (key, value) VALUES ('site_id', ?1)",
                params![site],
            )
            .map_err(|e| operation_error(e.to_string()))?;
            tx.execute(
                "INSERT INTO local_meta (key, value) VALUES ('next_counter', '1')",
                [],
            )
            .map_err(|e| operation_error(e.to_string()))?;
            site
        };

        tx.commit().map_err(|e| {
            operation_error(format!("failed to commit peersqlite metadata: {e}"))
        })?;
        Ok(site)
    }

    fn site_id(&self, conn: &Connection) -> Result<String> {
        conn.query_row(
            "SELECT value FROM local_meta WHERE key = 'site_id'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| operation_error(e.to_string()))
    }

    fn allocate_counter(conn: &Connection) -> Result<i64> {
        let current: i64 = conn
            .query_row(
                "SELECT CAST(value AS INTEGER) FROM local_meta WHERE key = 'next_counter'",
                [],
                |row| row.get(0),
            )
            .map_err(|e| operation_error(e.to_string()))?;
        let next = current
            .checked_add(1)
            .ok_or_else(|| operation_error("peersqlite counter overflow"))?;
        conn.execute(
            "UPDATE local_meta SET value = ?1 WHERE key = 'next_counter'",
            params![next.to_string()],
        )
        .map_err(|e| operation_error(e.to_string()))?;
        Ok(current)
    }

    /// Ensure `next_counter` exists and is at least `max(floor, max(site counters)+1)`.
    fn ensure_next_counter_at_least(conn: &Connection, site_id: &str, floor: i64) -> Result<()> {
        let max_site: Option<i64> = conn
            .query_row(
                "SELECT MAX(counter) FROM peer_ops WHERE site_id = ?1",
                params![site_id],
                |row| row.get(0),
            )
            .map_err(|e| operation_error(e.to_string()))?;
        let needed = max_site
            .map(|m| m.saturating_add(1))
            .unwrap_or(1)
            .max(floor);
        let current: Option<i64> = conn
            .query_row(
                "SELECT CAST(value AS INTEGER) FROM local_meta WHERE key = 'next_counter'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| operation_error(e.to_string()))?;
        match current {
            None => {
                conn.execute(
                    "INSERT INTO local_meta (key, value) VALUES ('next_counter', ?1)",
                    params![needed.to_string()],
                )
                .map_err(|e| operation_error(e.to_string()))?;
            }
            Some(c) if c < needed => {
                conn.execute(
                    "UPDATE local_meta SET value = ?1 WHERE key = 'next_counter'",
                    params![needed.to_string()],
                )
                .map_err(|e| operation_error(e.to_string()))?;
            }
            _ => {}
        }
        Ok(())
    }

    fn now_wall_ms() -> Result<i64> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| operation_error(format!("clock error: {e}")))?;
        i64::try_from(now.as_millis()).map_err(|_| operation_error("clock overflow"))
    }

    /// Hybrid wall timestamp for a new local op: at least wall-clock now, and
    /// strictly greater than any previously observed op so a write after syncing
    /// an ahead peer (or after local clock rollback) still rematerializes.
    /// Uses saturating arithmetic so an extreme imported timestamp cannot
    /// permanently block local writes (counter still advances for LWW).
    fn next_wall_ms(conn: &Connection) -> Result<i64> {
        let now = Self::now_wall_ms()?;
        // MAX() always returns a row; NULL when the op log is empty.
        let max_observed: Option<i64> = conn
            .query_row("SELECT MAX(wall_ms) FROM peer_ops", [], |row| row.get(0))
            .map_err(|e| operation_error(e.to_string()))?;
        Ok(match max_observed {
            Some(observed) if observed >= now => observed.saturating_add(1),
            _ => now,
        })
    }

    fn validate_imported_change(change: &PeerChange) -> Result<()> {
        if change.item.is_empty() || change.site_id.is_empty() || change.op_id.is_empty() {
            return Err(operation_error(
                "peersqlite change is missing item, site_id, or op_id",
            ));
        }
        if change.wall_ms < 0 || change.counter < 0 {
            return Err(operation_error(
                "peersqlite change wall_ms and counter must be non-negative",
            ));
        }
        Ok(())
    }

    fn clock_beats(a_wall: i64, a_counter: i64, a_site: &str, b_wall: i64, b_counter: i64, b_site: &str) -> bool {
        (a_wall, a_counter, a_site) > (b_wall, b_counter, b_site)
    }

    fn rematerialize_item(conn: &Connection, item: &str) -> Result<()> {
        let mut stmt = conn
            .prepare(
                "SELECT value, wall_ms, counter, site_id, deleted FROM peer_ops \
                 WHERE item = ?1",
            )
            .map_err(|e| operation_error(e.to_string()))?;
        let rows = stmt
            .query_map(params![item], |row| {
                Ok((
                    row.get::<_, Option<Vec<u8>>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(|e| operation_error(e.to_string()))?;

        let mut best: Option<(Option<Vec<u8>>, i64, i64, String, i64)> = None;
        for row in rows {
            let candidate = row.map_err(|e| operation_error(e.to_string()))?;
            match &best {
                None => best = Some(candidate),
                Some(current) => {
                    if Self::clock_beats(
                        candidate.1,
                        candidate.2,
                        &candidate.3,
                        current.1,
                        current.2,
                        &current.3,
                    ) {
                        best = Some(candidate);
                    }
                }
            }
        }

        match best {
            None => {
                conn.execute("DELETE FROM secrets WHERE item = ?1", params![item])
                    .map_err(|e| operation_error(e.to_string()))?;
            }
            Some((value, wall_ms, counter, site_id, deleted)) => {
                conn.execute(
                    "INSERT INTO secrets (item, value, wall_ms, counter, site_id, deleted) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                     ON CONFLICT(item) DO UPDATE SET \
                       value = excluded.value, \
                       wall_ms = excluded.wall_ms, \
                       counter = excluded.counter, \
                       site_id = excluded.site_id, \
                       deleted = excluded.deleted",
                    params![item, value, wall_ms, counter, site_id, deleted],
                )
                .map_err(|e| operation_error(e.to_string()))?;
            }
        }
        Ok(())
    }

    fn apply_op(conn: &Connection, change: &PeerChange) -> Result<bool> {
        let inserted = conn
            .execute(
                "INSERT OR IGNORE INTO peer_ops \
                 (op_id, item, value, wall_ms, counter, site_id, deleted) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    change.op_id,
                    change.item,
                    change.value,
                    change.wall_ms,
                    change.counter,
                    change.site_id,
                    if change.deleted { 1 } else { 0 },
                ],
            )
            .map_err(|e| operation_error(e.to_string()))?;
        if inserted > 0 {
            Self::rematerialize_item(conn, &change.item)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn append_local_op(
        &self,
        conn: &Connection,
        item: &str,
        value: Option<&SecretBytes>,
        deleted: bool,
    ) -> Result<()> {
        let site_id = self.site_id(conn)?;
        let wall_ms = Self::next_wall_ms(conn)?;
        // When the hybrid wall clock saturates at i64::MAX, LWW can only advance
        // via counter. Floor next_counter past every op already at that wall so
        // this write beats them regardless of site_id tie-break.
        let mut counter_floor = 1i64;
        if wall_ms == i64::MAX {
            let max_at_wall: Option<i64> = conn
                .query_row(
                    "SELECT MAX(counter) FROM peer_ops WHERE wall_ms = ?1",
                    params![i64::MAX],
                    |row| row.get(0),
                )
                .map_err(|e| operation_error(e.to_string()))?;
            if let Some(m) = max_at_wall {
                counter_floor = m.saturating_add(1).max(1);
            }
        }
        // Never reuse an op_id already present for this site.
        Self::ensure_next_counter_at_least(conn, &site_id, counter_floor)?;
        let counter = Self::allocate_counter(conn)?;
        let op_id = format!("{site_id}:{counter}");
        let change = PeerChange {
            op_id: op_id.clone(),
            item: item.to_string(),
            value: value.map(|v| v.expose_secret().to_vec()),
            wall_ms,
            counter,
            site_id,
            deleted,
        };
        if !Self::apply_op(conn, &change)? {
            return Err(operation_error(format!(
                "peersqlite local op_id '{op_id}' collided with an existing operation; \
                 refusing to report success for a dropped write"
            )));
        }
        Ok(())
    }

    /// Export operations not already known to be below `after_counter` for
    /// this replica's own site filter. When `after_op_ids` is empty, exports
    /// every operation (typical first sync). When non-empty, skips those ids.
    pub fn export_changes(&self, known_op_ids: &[String]) -> Result<Vec<PeerChange>> {
        if !self.config.path.exists() {
            return Ok(Vec::new());
        }
        let conn = self.connection()?;
        let mut stmt = conn
            .prepare(
                "SELECT op_id, item, value, wall_ms, counter, site_id, deleted \
                 FROM peer_ops ORDER BY wall_ms, counter, site_id",
            )
            .map_err(|e| operation_error(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(PeerChange {
                    op_id: row.get(0)?,
                    item: row.get(1)?,
                    value: row.get(2)?,
                    wall_ms: row.get(3)?,
                    counter: row.get(4)?,
                    site_id: row.get(5)?,
                    deleted: row.get::<_, i64>(6)? != 0,
                })
            })
            .map_err(|e| operation_error(e.to_string()))?;

        let known: std::collections::HashSet<&str> =
            known_op_ids.iter().map(String::as_str).collect();
        let mut out = Vec::new();
        for row in rows {
            let change = row.map_err(|e| operation_error(e.to_string()))?;
            if !known.contains(change.op_id.as_str()) {
                out.push(change);
            }
        }
        Ok(out)
    }

    /// Merge peer operations into this replica. Idempotent.
    pub fn import_changes(&self, changes: &[PeerChange]) -> Result<usize> {
        let mut conn = self.connection()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| operation_error(format!("failed to start peersqlite transaction: {e}")))?;
        let local_site = self.site_id(&tx)?;
        let mut applied = 0usize;
        for change in changes {
            Self::validate_imported_change(change)?;
            if Self::apply_op(&tx, change)? {
                applied += 1;
            }
        }
        // Imported ops for *this* site must advance next_counter so a later
        // local write cannot reuse an op_id and get INSERT OR IGNORE'd.
        Self::ensure_next_counter_at_least(&tx, &local_site, 1)?;
        tx.commit()
            .map_err(|e| operation_error(format!("failed to commit peersqlite sync: {e}")))?;
        Ok(applied)
    }

    /// Bidirectional sync helper: pull from `peer`, push local ops, return
    /// how many ops each side newly applied.
    pub fn sync_with(&self, peer: &PeerSqliteProvider) -> Result<(usize, usize)> {
        let theirs = peer.export_changes(&[])?;
        let mine = self.export_changes(&[])?;
        let applied_here = self.import_changes(&theirs)?;
        let applied_there = peer.import_changes(&mine)?;
        Ok((applied_here, applied_there))
    }

    /// Encrypt-then-sync export: age-encrypts the JSON change bundle with the
    /// configured seal passphrase so replicas can cross a trust boundary.
    #[cfg(feature = "age")]
    pub fn export_sealed_changes(&self, known_op_ids: &[String]) -> Result<Vec<u8>> {
        let passphrase = self.seal_passphrase_utf8()?;
        let changes = self.export_changes(known_op_ids)?;
        let plaintext = serde_json::to_vec(&changes).map_err(|e| {
            operation_error(format!("failed to serialize peersqlite changes: {e}"))
        })?;
        let secret = age::secrecy::SecretString::from(passphrase);
        let recipient = age::scrypt::Recipient::new(secret);
        age::encrypt(&recipient, &plaintext)
            .map_err(|e| operation_error(format!("failed to seal peersqlite changes: {e}")))
    }

    #[cfg(feature = "age")]
    pub fn import_sealed_changes(&self, sealed: &[u8]) -> Result<usize> {
        let passphrase = self.seal_passphrase_utf8()?;
        let identity = age::scrypt::Identity::new(age::secrecy::SecretString::from(passphrase));
        let plaintext = age::decrypt(&identity, sealed)
            .map_err(|e| operation_error(format!("failed to unseal peersqlite bundle: {e}")))?;
        let changes: Vec<PeerChange> = serde_json::from_slice(&plaintext).map_err(|e| {
            operation_error(format!("failed to parse unsealed peersqlite changes: {e}"))
        })?;
        self.import_changes(&changes)
    }

    #[cfg(feature = "age")]
    fn seal_passphrase_utf8(&self) -> Result<String> {
        let passphrase = self.seal_passphrase().ok_or_else(|| {
            operation_error(
                "peersqlite sealed sync requires the 'seal_passphrase' credential \
                 or SECRETSPEC_PEER_SEAL_PASSPHRASE",
            )
        })?;
        std::str::from_utf8(passphrase.expose_secret())
            .map(str::to_owned)
            .map_err(|_| operation_error("peersqlite seal_passphrase must be UTF-8"))
    }

    /// Persistent site id for this replica (after first open).
    pub fn site_identity(&self) -> Result<String> {
        let conn = self.connection()?;
        self.site_id(&conn)
    }
}

impl Provider for PeerSqliteProvider {
    fn convention_address(&self, project: &str, profile: &str, key: &str) -> Result<NativeAddress> {
        Ok(NativeAddress {
            item: format!("{project}/{profile}/{key}"),
            ..Default::default()
        })
    }

    fn get(&self, addr: Address<'_>) -> Result<Option<SecretBytes>> {
        let item = super::flat_item(self, addr)?;
        if !self.config.path.exists() {
            return Ok(None);
        }
        let conn = self.connection()?;
        let row: Option<(Option<Vec<u8>>, i64)> = conn
            .query_row(
                "SELECT value, deleted FROM secrets WHERE item = ?1",
                params![item.as_ref()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| {
                operation_error(format!(
                    "failed to read peersqlite entry '{item}': {error}"
                ))
            })?;
        match row {
            Some((Some(value), 0)) => Ok(Some(SecretBytes::from_vec(value))),
            _ => Ok(None),
        }
    }

    fn describe_write_target(&self, addr: Address<'_>) -> Result<String> {
        let item = super::flat_item(self, addr)?;
        Ok(format!(
            "{} (peersqlite item '{item}')",
            self.config.path.display()
        ))
    }

    fn set(&self, addr: Address<'_>, value: &SecretBytes) -> Result<()> {
        self.check_writable(addr)?;
        let item = super::flat_item(self, addr)?;
        let mut conn = self.connection()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| {
                operation_error(format!("failed to start peersqlite transaction: {error}"))
            })?;
        self.append_local_op(&tx, item.as_ref(), Some(value), false)?;
        tx.commit().map_err(|error| {
            operation_error(format!("failed to commit peersqlite transaction: {error}"))
        })?;
        Ok(())
    }

    fn delete(&self, addr: Address<'_>) -> Result<bool> {
        let item = super::flat_item(self, addr)?;
        if !self.config.path.exists() {
            return Ok(false);
        }
        // Idempotent: if the secret is already absent (never set, or already
        // tombstoned), do not forge a newer delete that could outrank a peer
        // write that beat the original tombstone.
        if self.get(addr)?.is_none() {
            return Ok(false);
        }
        let mut conn = self.connection()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| {
                operation_error(format!("failed to start peersqlite transaction: {error}"))
            })?;
        // Re-check inside the transaction against the materialized row.
        let live: bool = tx
            .query_row(
                "SELECT deleted FROM secrets WHERE item = ?1",
                params![item.as_ref()],
                |row| row.get::<_, i64>(0).map(|d| d == 0),
            )
            .optional()
            .map_err(|e| operation_error(e.to_string()))?
            .unwrap_or(false);
        if !live {
            return Ok(false);
        }
        self.append_local_op(&tx, item.as_ref(), None, true)?;
        tx.commit().map_err(|error| {
            operation_error(format!("failed to commit peersqlite transaction: {error}"))
        })?;
        Ok(true)
    }

    fn supports_delete(&self) -> bool {
        true
    }

    fn name(&self) -> &str {
        Self::PROVIDER_NAME
    }

    fn with_credentials(&mut self, credentials: ProviderCredentials) {
        self.credentials = credentials;
    }

    fn uri(&self) -> String {
        let path = ProviderUrl::encode(&self.config.path.display().to_string());
        match &self.config.site {
            Some(site) => format!(
                "peersqlite:{path}?site={}",
                ProviderUrl::encode_query(site)
            ),
            None => format!("peersqlite:{path}"),
        }
    }

    fn storage_identity(&self) -> String {
        format!(
            "peersqlite:{}",
            ProviderUrl::encode(&self.config.path.display().to_string())
        )
    }

    fn physical_store_path(&self) -> Option<&Path> {
        Some(&self.config.path)
    }

    fn with_base_dir(&mut self, base_dir: &Path) {
        if self.config.path.is_relative() {
            self.config.path = base_dir.join(&self.config.path);
        }
    }

    fn get_many(&self, requests: &[(&str, Address<'_>)]) -> Result<HashMap<String, SecretBytes>> {
        let mut items = Vec::with_capacity(requests.len());
        for (name, addr) in requests {
            items.push((*name, super::flat_item(self, *addr)?));
        }
        if !self.config.path.exists() {
            return Ok(HashMap::new());
        }
        let conn = self.connection()?;
        let mut statement = conn
            .prepare("SELECT value, deleted FROM secrets WHERE item = ?1")
            .map_err(|error| {
                operation_error(format!("failed to query peersqlite database: {error}"))
            })?;
        let mut results = HashMap::new();
        for (name, item) in items {
            let row: Option<(Option<Vec<u8>>, i64)> = statement
                .query_row(params![item.as_ref()], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()
                .map_err(|error| {
                    operation_error(format!(
                        "failed to read peersqlite entry '{item}': {error}"
                    ))
                })?;
            if let Some((Some(value), 0)) = row {
                results.insert(name.to_string(), SecretBytes::from_vec(value));
            }
        }
        Ok(results)
    }
}

fn operation_error(message: impl Into<String>) -> SecretSpecError {
    SecretSpecError::ProviderOperationFailed(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::Provider;
    use tempfile::TempDir;
    use url::Url;

    fn provider_url(value: &str) -> ProviderUrl {
        ProviderUrl::new(Url::parse(value).unwrap())
    }

    fn convention<'a>(key: &'a str) -> Address<'a> {
        Address::convention("plektra", "ci", key)
    }

    fn replica(path: PathBuf, site: &str) -> PeerSqliteProvider {
        PeerSqliteProvider::new(PeerSqliteConfig {
            path,
            site: Some(site.to_string()),
        })
    }

    #[test]
    fn config_parses_site_and_rejects_unknown_query() {
        let ok = PeerSqliteConfig::try_from(&provider_url("peersqlite:./team.db?site=alice")).unwrap();
        assert_eq!(ok.path, PathBuf::from("./team.db"));
        assert_eq!(ok.site.as_deref(), Some("alice"));
        assert!(PeerSqliteConfig::try_from(&provider_url("peersqlite:./t.db?history=true")).is_err());
    }

    #[test]
    fn registry_builds_documented_uri() {
        let provider = Box::<dyn Provider>::try_from("peersqlite:./team.db?site=bob").unwrap();
        assert_eq!(provider.name(), "peersqlite");
    }

    #[test]
    fn private_sqlite_and_shared_peersqlite_compose_as_aliases() {
        // Exercises the product topology: private local sqlite + shared peer
        // replica selected per secret via ordinary provider construction.
        let temp = TempDir::new().unwrap();
        let private = Box::<dyn Provider>::try_from(
            format!("sqlite:{}", temp.path().join("private.db").display()).as_str(),
        )
        .unwrap();
        let shared = Box::<dyn Provider>::try_from(
            format!(
                "peersqlite:{}?site=laptop",
                temp.path().join("shared.db").display()
            )
            .as_str(),
        )
        .unwrap();

        private
            .set(
                Address::convention("plektra", "ci", "PERSONAL_TOKEN"),
                &SecretBytes::from_utf8("mine-only"),
            )
            .unwrap();
        shared
            .set(
                Address::convention("plektra", "ci", "OPENAI_API_KEY"),
                &SecretBytes::from_utf8("team-key"),
            )
            .unwrap();

        assert!(
            shared
                .get(Address::convention("plektra", "ci", "PERSONAL_TOKEN"))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            private
                .get(Address::convention("plektra", "ci", "PERSONAL_TOKEN"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"mine-only"
        );
        assert_eq!(
            shared
                .get(Address::convention("plektra", "ci", "OPENAI_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"team-key"
        );
    }

    #[test]
    fn concurrent_offline_writers_converge_via_peer_sync() {
        let temp = TempDir::new().unwrap();
        let alice = replica(temp.path().join("alice.db"), "alice");
        let bob = replica(temp.path().join("bob.db"), "bob");
        assert_eq!(alice.site_identity().unwrap(), "alice");
        assert_eq!(bob.site_identity().unwrap(), "bob");

        // Offline: Alice rotates the speech key; Bob adds the OpenRouter key.
        alice
            .set(
                convention("OPENAI_API_KEY"),
                &SecretBytes::from_utf8("sk-alice"),
            )
            .unwrap();
        bob.set(
            convention("OPENROUTER_API_KEY"),
            &SecretBytes::from_utf8("or-bob"),
        )
        .unwrap();

        assert!(
            alice
                .get(convention("OPENROUTER_API_KEY"))
                .unwrap()
                .is_none()
        );
        assert!(bob.get(convention("OPENAI_API_KEY")).unwrap().is_none());

        let (to_alice, to_bob) = alice.sync_with(&bob).unwrap();
        assert!(to_alice >= 1);
        assert!(to_bob >= 1);

        assert_eq!(
            alice
                .get(convention("OPENAI_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"sk-alice"
        );
        assert_eq!(
            alice
                .get(convention("OPENROUTER_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"or-bob"
        );
        assert_eq!(
            bob.get(convention("OPENAI_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"sk-alice"
        );
        assert_eq!(
            bob.get(convention("OPENROUTER_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"or-bob"
        );

        // Second sync is a no-op (idempotent merge).
        let (again_a, again_b) = alice.sync_with(&bob).unwrap();
        assert_eq!(again_a, 0);
        assert_eq!(again_b, 0);
    }

    #[test]
    fn same_key_concurrent_edits_converge_deterministically() {
        let temp = TempDir::new().unwrap();
        let alice = replica(temp.path().join("alice.db"), "alice");
        let bob = replica(temp.path().join("bob.db"), "bob");

        alice
            .set(convention("OPENAI_API_KEY"), &SecretBytes::from_utf8("a"))
            .unwrap();
        // Ensure Bob's wall clock can win even on a coarse clock; if equal,
        // site_id tie-break still decides deterministically.
        std::thread::sleep(Duration::from_millis(2));
        bob.set(convention("OPENAI_API_KEY"), &SecretBytes::from_utf8("b"))
            .unwrap();

        alice.sync_with(&bob).unwrap();
        let a = alice
            .get(convention("OPENAI_API_KEY"))
            .unwrap()
            .unwrap()
            .expose_secret()
            .to_vec();
        let b = bob
            .get(convention("OPENAI_API_KEY"))
            .unwrap()
            .unwrap()
            .expose_secret()
            .to_vec();
        assert_eq!(a, b);
        assert!(a == b"a" || a == b"b");
    }

    #[test]
    fn delete_tombstone_replicates() {
        let temp = TempDir::new().unwrap();
        let alice = replica(temp.path().join("alice.db"), "alice");
        let bob = replica(temp.path().join("bob.db"), "bob");
        alice
            .set(convention("OPENAI_API_KEY"), &SecretBytes::from_utf8("x"))
            .unwrap();
        alice.sync_with(&bob).unwrap();
        assert!(bob.delete(convention("OPENAI_API_KEY")).unwrap());
        alice.sync_with(&bob).unwrap();
        assert!(alice.get(convention("OPENAI_API_KEY")).unwrap().is_none());
        assert!(bob.get(convention("OPENAI_API_KEY")).unwrap().is_none());
    }

    #[cfg(feature = "age")]
    #[test]
    fn sealed_sync_encrypts_before_crossing_hosts() {
        let temp = TempDir::new().unwrap();
        let mut alice = replica(temp.path().join("alice.db"), "alice");
        let mut bob = replica(temp.path().join("bob.db"), "bob");
        let mut creds = ProviderCredentials::new();
        creds.insert(
            "seal_passphrase".into(),
            SecretBytes::from_utf8("plektra-team-seal"),
        );
        alice.with_credentials(creds.clone());
        bob.with_credentials(creds);

        alice
            .set(
                convention("OPENAI_API_KEY"),
                &SecretBytes::from_utf8("sk-live"),
            )
            .unwrap();
        let sealed = alice.export_sealed_changes(&[]).unwrap();
        assert!(!sealed.is_empty());
        // Ciphertext must not contain the plaintext secret.
        assert!(!sealed.windows(7).any(|w| w == b"sk-live"));
        let applied = bob.import_sealed_changes(&sealed).unwrap();
        assert_eq!(applied, 1);
        assert_eq!(
            bob.get(convention("OPENAI_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"sk-live"
        );
    }

    #[cfg(unix)]
    #[test]
    fn database_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("team.db");
        replica(path.clone(), "alice")
            .set(convention("K"), &SecretBytes::from_utf8("v"))
            .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn local_write_after_ahead_peer_sync_still_wins() {
        // Peer ops stamped far ahead of local wall clock must not make a later
        // local rotation appear to succeed while rematerialize keeps the old value.
        let temp = TempDir::new().unwrap();
        let alice = replica(temp.path().join("alice.db"), "alice");
        let ahead = PeerChange {
            op_id: "bob:1".into(),
            item: "plektra/ci/OPENAI_API_KEY".into(),
            value: Some(b"from-future-peer".to_vec()),
            wall_ms: 9_000_000_000_000, // well ahead of current Unix ms
            counter: 1,
            site_id: "bob".into(),
            deleted: false,
        };
        assert_eq!(alice.import_changes(&[ahead]).unwrap(), 1);
        assert_eq!(
            alice
                .get(convention("OPENAI_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"from-future-peer"
        );

        alice
            .set(
                convention("OPENAI_API_KEY"),
                &SecretBytes::from_utf8("rotated-locally"),
            )
            .unwrap();
        assert_eq!(
            alice
                .get(convention("OPENAI_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"rotated-locally"
        );

        // Delete after an ahead tombstone from another site must also stick.
        let tombstone = PeerChange {
            op_id: "bob:2".into(),
            item: "plektra/ci/OPENAI_API_KEY".into(),
            value: None,
            wall_ms: 9_000_000_000_001,
            counter: 2,
            site_id: "bob".into(),
            deleted: true,
        };
        // Local rotation already beat bob:1; import a still-ahead delete then
        // re-set so the hybrid clock advances again past that delete.
        assert_eq!(alice.import_changes(&[tombstone]).unwrap(), 1);
        assert!(alice.get(convention("OPENAI_API_KEY")).unwrap().is_none());
        alice
            .set(
                convention("OPENAI_API_KEY"),
                &SecretBytes::from_utf8("after-tombstone"),
            )
            .unwrap();
        assert_eq!(
            alice
                .get(convention("OPENAI_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"after-tombstone"
        );
    }

    #[test]
    fn metadata_init_is_atomic_and_heals_missing_counter() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("team.db");
        let alice = replica(path.clone(), "alice");
        // Force first open / metadata creation.
        assert_eq!(alice.site_identity().unwrap(), "alice");

        // Simulate a historical crash: site_id present, next_counter gone.
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute("DELETE FROM local_meta WHERE key = 'next_counter'", [])
                .unwrap();
            let site: String = conn
                .query_row(
                    "SELECT value FROM local_meta WHERE key = 'site_id'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(site, "alice");
            let counter = conn
                .query_row(
                    "SELECT value FROM local_meta WHERE key = 'next_counter'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .unwrap();
            assert!(counter.is_none());
        }

        // Re-open must heal and allow writes.
        alice
            .set(convention("OPENAI_API_KEY"), &SecretBytes::from_utf8("ok"))
            .unwrap();
        assert_eq!(
            alice
                .get(convention("OPENAI_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"ok"
        );

        let conn = Connection::open(&path).unwrap();
        let counter: String = conn
            .query_row(
                "SELECT value FROM local_meta WHERE key = 'next_counter'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(counter, "2"); // allocated 1 for the write, next is 2
    }

    #[test]
    fn import_advances_counter_past_same_site_ops() {
        let temp = TempDir::new().unwrap();
        let alice = replica(temp.path().join("alice.db"), "alice");
        // Force metadata creation before importing "historical" same-site ops.
        assert_eq!(alice.site_identity().unwrap(), "alice");

        let historical = [
            PeerChange {
                op_id: "alice:1".into(),
                item: "plektra/ci/OPENAI_API_KEY".into(),
                value: Some(b"v1".to_vec()),
                wall_ms: 1_000,
                counter: 1,
                site_id: "alice".into(),
                deleted: false,
            },
            PeerChange {
                op_id: "alice:2".into(),
                item: "plektra/ci/OPENAI_API_KEY".into(),
                value: Some(b"v2".to_vec()),
                wall_ms: 2_000,
                counter: 2,
                site_id: "alice".into(),
                deleted: false,
            },
        ];
        assert_eq!(alice.import_changes(&historical).unwrap(), 2);

        // Without advancing next_counter, the next local write would reuse
        // alice:1 / alice:2 and INSERT OR IGNORE would drop it.
        alice
            .set(
                convention("OPENAI_API_KEY"),
                &SecretBytes::from_utf8("v3-local"),
            )
            .unwrap();
        assert_eq!(
            alice
                .get(convention("OPENAI_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"v3-local"
        );

        let ops = alice.export_changes(&[]).unwrap();
        assert!(ops.iter().any(|op| op.op_id == "alice:3"));
    }

    #[test]
    fn delete_is_idempotent_and_does_not_outrank_peer_revive() {
        let temp = TempDir::new().unwrap();
        let alice = replica(temp.path().join("alice.db"), "alice");
        let bob = replica(temp.path().join("bob.db"), "bob");

        alice
            .set(convention("OPENAI_API_KEY"), &SecretBytes::from_utf8("x"))
            .unwrap();
        assert!(alice.delete(convention("OPENAI_API_KEY")).unwrap());
        // Already tombstoned / absent: no forged newer delete.
        assert!(!alice.delete(convention("OPENAI_API_KEY")).unwrap());
        assert!(!alice.delete(convention("OPENAI_API_KEY")).unwrap());

        alice.sync_with(&bob).unwrap();
        bob.set(
            convention("OPENAI_API_KEY"),
            &SecretBytes::from_utf8("revived"),
        )
        .unwrap();
        // Alice has not pulled Bob's revive yet; local get is still none, so
        // delete must stay a no-op rather than minting a tombstone that would
        // beat Bob after the next sync.
        assert!(!alice.delete(convention("OPENAI_API_KEY")).unwrap());
        alice.sync_with(&bob).unwrap();
        assert_eq!(
            alice
                .get(convention("OPENAI_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"revived"
        );
    }

    #[test]
    fn extreme_wall_ms_does_not_block_local_writes() {
        let temp = TempDir::new().unwrap();
        let alice = replica(temp.path().join("alice.db"), "alice");
        let poison = PeerChange {
            op_id: "bob:1".into(),
            item: "plektra/ci/OPENAI_API_KEY".into(),
            value: Some(b"poison".to_vec()),
            wall_ms: i64::MAX,
            counter: 1,
            site_id: "bob".into(),
            deleted: false,
        };
        assert_eq!(alice.import_changes(&[poison]).unwrap(), 1);
        alice
            .set(
                convention("OPENAI_API_KEY"),
                &SecretBytes::from_utf8("still-writable"),
            )
            .unwrap();
        assert_eq!(
            alice
                .get(convention("OPENAI_API_KEY"))
                .unwrap()
                .unwrap()
                .expose_secret(),
            b"still-writable"
        );
    }

    #[test]
    fn site_query_round_trips_special_characters() {
        let temp = TempDir::new().unwrap();
        let site = "a+b&c%d#e";
        let path = temp.path().join("team.db");
        let provider = PeerSqliteProvider::new(PeerSqliteConfig {
            path: path.clone(),
            site: Some(site.to_string()),
        });
        let uri = provider.uri();
        assert!(uri.contains("site="));
        assert!(!uri.contains("site=a+b&"));
        let parsed = PeerSqliteConfig::try_from(&provider_url(&uri)).unwrap();
        assert_eq!(parsed.site.as_deref(), Some(site));
        assert_eq!(parsed.path, path);
    }

    #[test]
    fn auto_site_id_is_uuid_v4() {
        let temp = TempDir::new().unwrap();
        let provider = PeerSqliteProvider::new(PeerSqliteConfig {
            path: temp.path().join("team.db"),
            site: None,
        });
        let site = provider.site_identity().unwrap();
        let parsed = Uuid::parse_str(&site).expect("auto site id should be a UUID");
        assert_eq!(parsed.get_version(), Some(uuid::Version::Random));
    }
}
