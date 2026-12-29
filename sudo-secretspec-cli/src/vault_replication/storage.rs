//! Durable application of a verified batch in a local SQLite vault.
//!
//! The broker supplies a protected, history-enabled provider connection,
//! locally authorized slot mappings and an audited request. It must reconcile
//! the resulting receipt before exposing the new state.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use age::x25519::Identity;
use ed25519_dalek::SigningKey;
use rusqlite::{
    Connection, DatabaseName, OpenFlags, OptionalExtension, TransactionBehavior, params,
};
use secretspec::SecretBytes;
use secretspec::sqlite_history::{capture_history, write_live_value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::verify_successful_operation;

use super::Cursor;
use super::enrollment::VerifiedEnrollment;
use super::payload::{
    BATCH_HEADER_LEN, Batch, BatchError, BatchKind, Change, OpenedBatch, encoded_size_with,
};

const STATE_TABLE: &str = "
CREATE TABLE IF NOT EXISTS replica_position (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    enrollment BLOB NOT NULL CHECK (length(enrollment) = 32),
    layout BLOB NOT NULL CHECK (length(layout) = 32),
    sequence BLOB NOT NULL CHECK (length(sequence) = 8),
    commitment BLOB NOT NULL CHECK (length(commitment) = 32),
    audit_id BLOB NOT NULL CHECK (length(audit_id) = 16),
    pending INTEGER NOT NULL CHECK (pending IN (0, 1))
) STRICT;";

pub const IMPORT_OPERATION: &str = "replica-import";
pub const CAPTURE_OPERATION: &str = "replica-capture";

const OUTBOX_TABLE: &str = "
CREATE TABLE IF NOT EXISTS replica_outbox (
    sequence BLOB PRIMARY KEY CHECK (length(sequence) = 8),
    enrollment BLOB NOT NULL CHECK (length(enrollment) = 32),
    layout BLOB NOT NULL CHECK (length(layout) = 32),
    commitment BLOB NOT NULL CHECK (length(commitment) = 32),
    audit_id BLOB UNIQUE NOT NULL CHECK (length(audit_id) = 16),
    sealed BLOB NOT NULL,
    pending INTEGER NOT NULL CHECK (pending IN (0, 1))
) STRICT;";

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error(transparent)]
    Batch(#[from] BatchError),
    #[error("replication requires a protected SQLite connection with durable settings")]
    Connection,
    #[error("installed credential slots do not match replica enrollment")]
    Layout,
    #[error("replication bootstrap requires a complete checkpoint and empty enrolled slots")]
    Bootstrap,
    #[error("replication is waiting for audit reconciliation")]
    PendingAudit,
    #[error("checkpoint capture requires the enrolled writer")]
    Writer,
    #[error("replication storage operation failed")]
    Store,
}

impl From<rusqlite::Error> for StorageError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Store
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyOutcome {
    Replay,
    AwaitingAudit,
}

pub struct LocalReplica<'a> {
    enrollment: &'a VerifiedEnrollment,
    items: BTreeMap<Uuid, String>,
    layout_digest: [u8; 32],
}

struct Position {
    cursor: Cursor,
    audit: Uuid,
    pending: bool,
}

impl<'a> LocalReplica<'a> {
    /// `items` maps the enrolled slots to distinct, locally resolved SQLite
    /// provider addresses. Remote packets never contain SQLite item names.
    pub fn new(
        enrollment: &'a VerifiedEnrollment,
        items: BTreeMap<Uuid, String>,
    ) -> Result<Self, StorageError> {
        if items.len() != enrollment.slots().len()
            || enrollment
                .slots()
                .iter()
                .any(|slot| !items.contains_key(slot))
            || items.values().any(String::is_empty)
            || items.values().collect::<HashSet<_>>().len() != items.len()
        {
            return Err(StorageError::Layout);
        }
        let mut hash = Sha256::new();
        hash.update(b"sudo-secretspec replica SQLite layout v1\0");
        for (slot, item) in &items {
            hash.update(slot.as_bytes());
            hash.update((item.len() as u64).to_be_bytes());
            hash.update(item.as_bytes());
        }
        Ok(Self {
            enrollment,
            items,
            layout_digest: hash.finalize().into(),
        })
    }

    /// Apply a complete input buffer after the caller records its audit attempt.
    /// A successful new write is durable but cannot be acknowledged until the
    /// caller reconciles the audit ledger and clears the pending receipt.
    pub fn apply(
        &self,
        db: &mut Connection,
        envelope: &[u8],
        identity: &Identity,
        audit: Uuid,
    ) -> Result<ApplyOutcome, StorageError> {
        require_connection(db)?;
        let path = db
            .path()
            .map(PathBuf::from)
            .ok_or(StorageError::Connection)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if has_table(&tx, "replica_outbox")? {
            return Err(StorageError::Layout);
        }
        tx.execute_batch(STATE_TABLE)?;
        let previous = self.position(&tx)?;
        if previous.as_ref().is_some_and(|position| position.pending) {
            return Err(StorageError::PendingAudit);
        }
        let cursor = previous
            .as_ref()
            .map_or(Cursor::default(), |position| position.cursor);
        let OpenedBatch::Next { batch, next } =
            self.enrollment.open_batch(cursor, envelope, identity)?
        else {
            return Ok(ApplyOutcome::Replay);
        };

        if previous.is_none() {
            if batch.kind != BatchKind::Checkpoint {
                return Err(StorageError::Bootstrap);
            }
            for item in self.items.values() {
                let occupied: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM secrets WHERE item = ?1)",
                    [item],
                    |row| row.get(0),
                )?;
                if occupied {
                    return Err(StorageError::Bootstrap);
                }
            }
        }

        for change in batch.changes {
            let item = self.items.get(&change.slot).ok_or(StorageError::Layout)?;
            if let Some(value) = change.value {
                write_live_value(&tx, &path, item, &value).map_err(|_| StorageError::Store)?;
            } else {
                tx.execute("DELETE FROM secrets WHERE item = ?1", [item])?;
            }
        }
        capture_history(&tx, "replica-apply").map_err(|_| StorageError::Store)?;
        tx.execute(
            "INSERT INTO replica_position
                (singleton, enrollment, layout, sequence, commitment, audit_id, pending)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, 1)
             ON CONFLICT(singleton) DO UPDATE SET
                sequence = excluded.sequence, commitment = excluded.commitment,
                audit_id = excluded.audit_id, pending = 1",
            params![
                self.enrollment.digest().as_slice(),
                self.layout_digest.as_slice(),
                next.sequence.to_be_bytes().as_slice(),
                next.commitment.as_slice(),
                audit.as_bytes().as_slice(),
            ],
        )?;
        tx.commit()?;
        Ok(ApplyOutcome::AwaitingAudit)
    }

    /// Recover the local attempt identifier after an ambiguous reply.
    pub fn pending_audit(&self, db: &Connection) -> Result<Option<Uuid>, StorageError> {
        if !has_table(db, "replica_position")? {
            return Ok(None);
        }
        Ok(self
            .position(db)?
            .filter(|position| position.pending)
            .map(|position| position.audit))
    }

    /// Clear the receipt after verifying success in the installed audit ledger.
    pub fn confirm_audit(
        &self,
        db: &Connection,
        audit_directory: &Path,
        audit_uid: u32,
        audit: Uuid,
    ) -> Result<(), StorageError> {
        require_connection(db)?;
        verify_successful_operation(audit_directory, audit_uid, audit, IMPORT_OPERATION)
            .map_err(|_| StorageError::PendingAudit)?;
        if db.execute(
            "UPDATE replica_position SET pending = 0
             WHERE singleton = 1 AND enrollment = ?1 AND layout = ?2 AND audit_id = ?3",
            params![
                self.enrollment.digest().as_slice(),
                self.layout_digest.as_slice(),
                audit.as_bytes().as_slice(),
            ],
        )? != 1
        {
            return Err(StorageError::PendingAudit);
        }
        Ok(())
    }

    /// Seal a consistent snapshot of the exact enrolled slots. Keep the bytes
    /// in a durable outbox until the broker verifies its terminal audit event.
    /// As with apply, the caller must have recorded an audit attempt first.
    pub fn capture_checkpoint(
        &self,
        db: &mut Connection,
        signer: &SigningKey,
        audit: Uuid,
    ) -> Result<u64, StorageError> {
        if !self.enrollment.is_writer(signer) {
            return Err(StorageError::Writer);
        }
        require_connection(db)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if has_table(&tx, "replica_position")? {
            return Err(StorageError::Layout);
        }
        tx.execute_batch(OUTBOX_TABLE)?;
        let previous = self.latest_outbound(&tx)?;
        if previous.as_ref().is_some_and(|position| position.pending) {
            return Err(StorageError::PendingAudit);
        }
        let cursor = previous.map_or(Cursor::default(), |position| position.cursor);
        let mut changes = Vec::with_capacity(self.items.len());
        let mut size = BATCH_HEADER_LEN;
        for (&slot, item) in &self.items {
            let rowid: Option<i64> = tx
                .query_row("SELECT rowid FROM secrets WHERE item = ?1", [item], |row| {
                    row.get(0)
                })
                .optional()?;
            let value = if let Some(rowid) = rowid {
                // The incremental column API gives us the physical byte size
                // of TEXT and BLOB without materializing the value to size it.
                let mut blob = tx.blob_open(DatabaseName::Main, "secrets", "value", rowid, true)?;
                let length = blob.len();
                size = encoded_size_with(size, Some(length))?;
                let mut value = Zeroizing::new(vec![0; length]);
                blob.read_exact(&mut value)
                    .map_err(|_| StorageError::Store)?;
                Some(SecretBytes::from_vec(std::mem::take(&mut *value)))
            } else {
                size = encoded_size_with(size, None)?;
                None
            };
            changes.push(Change { slot, value });
        }
        let batch = Batch {
            kind: BatchKind::Checkpoint,
            changes,
        };
        let sealed = self.enrollment.seal_batch(cursor, &batch, signer)?;
        tx.execute(
            "INSERT INTO replica_outbox
                (sequence, enrollment, layout, commitment, audit_id, sealed, pending)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
            params![
                sealed.next.sequence.to_be_bytes().as_slice(),
                self.enrollment.digest().as_slice(),
                self.layout_digest.as_slice(),
                sealed.next.commitment.as_slice(),
                audit.as_bytes().as_slice(),
                sealed.bytes,
            ],
        )?;
        tx.commit()?;
        Ok(sealed.next.sequence)
    }

    pub fn pending_capture_audit(&self, db: &Connection) -> Result<Option<Uuid>, StorageError> {
        if !has_table(db, "replica_outbox")? {
            return Ok(None);
        }
        Ok(self
            .latest_outbound(db)?
            .filter(|position| position.pending)
            .map(|position| position.audit))
    }

    /// Release one checkpoint for transport after the broker verifies its
    /// matching terminal audit event.
    pub fn confirm_capture(
        &self,
        db: &Connection,
        audit_directory: &Path,
        audit_uid: u32,
        audit: Uuid,
    ) -> Result<(), StorageError> {
        require_connection(db)?;
        verify_successful_operation(audit_directory, audit_uid, audit, CAPTURE_OPERATION)
            .map_err(|_| StorageError::PendingAudit)?;
        if db.execute(
            "UPDATE replica_outbox SET pending = 0
             WHERE enrollment = ?1 AND layout = ?2 AND audit_id = ?3",
            params![
                self.enrollment.digest().as_slice(),
                self.layout_digest.as_slice(),
                audit.as_bytes().as_slice(),
            ],
        )? != 1
        {
            return Err(StorageError::PendingAudit);
        }
        Ok(())
    }

    /// Read only previously confirmed ciphertext. The returned bytes are
    /// stable across retries and can be handed to an unprivileged transport.
    pub fn outbound(
        &self,
        db: &Connection,
        sequence: u64,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        if !has_table(db, "replica_outbox")? {
            return Ok(None);
        }
        Ok(db
            .query_row(
                "SELECT sealed FROM replica_outbox
             WHERE sequence = ?1 AND enrollment = ?2 AND layout = ?3 AND pending = 0",
                params![
                    sequence.to_be_bytes().as_slice(),
                    self.enrollment.digest().as_slice(),
                    self.layout_digest.as_slice(),
                ],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Return the latest applied sequence on this follower (0 if none yet).
    pub(crate) fn applied_sequence(&self, db: &Connection) -> Result<u64, StorageError> {
        if !has_table(db, "replica_position")? {
            return Ok(0);
        }
        Ok(self.position(db)?.map_or(0, |p| p.cursor.sequence))
    }

    /// Return the latest captured sequence in this writer's outbox (0 if none yet).
    pub(crate) fn latest_outbound_sequence(&self, db: &Connection) -> Result<u64, StorageError> {
        if !has_table(db, "replica_outbox")? {
            return Ok(0);
        }
        Ok(self.latest_outbound(db)?.map_or(0, |p| p.cursor.sequence))
    }

    fn position(&self, db: &Connection) -> Result<Option<Position>, StorageError> {
        self.read_position(
            db,
            "SELECT enrollment, layout, sequence, commitment, audit_id, pending
             FROM replica_position WHERE singleton = 1",
        )
    }

    fn latest_outbound(&self, db: &Connection) -> Result<Option<Position>, StorageError> {
        self.read_position(
            db,
            "SELECT enrollment, layout, sequence, commitment, audit_id, pending
             FROM replica_outbox ORDER BY sequence DESC LIMIT 1",
        )
    }

    fn read_position(
        &self,
        db: &Connection,
        query: &str,
    ) -> Result<Option<Position>, StorageError> {
        db.query_row(query, [], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, bool>(5)?,
            ))
        })
        .optional()?
        .map(
            |(enrollment, layout, sequence, commitment, audit_id, pending)| {
                if enrollment != self.enrollment.digest() || layout != self.layout_digest {
                    return Err(StorageError::Layout);
                }
                Ok(Position {
                    cursor: Cursor {
                        sequence: u64::from_be_bytes(
                            sequence.try_into().map_err(|_| StorageError::Store)?,
                        ),
                        commitment: commitment.try_into().map_err(|_| StorageError::Store)?,
                    },
                    audit: Uuid::from_slice(&audit_id).map_err(|_| StorageError::Store)?,
                    pending,
                })
            },
        )
        .transpose()
    }
}

fn has_table(db: &Connection, name: &str) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name = ?1 AND type = 'table')",
        [name],
        |row| row.get(0),
    )
}

/// Inspect `<vault>/secrets.db` read-only for any unconfirmed replication
/// audit receipt (`pending != 0` in `replica_position` or `replica_outbox`).
///
/// Called by `audit-rotate` while holding the exclusive vault directory lock
/// and `BEGIN EXCLUSIVE` on the audit ledger so rotating the audit chain can
/// never orphan a pending replica receipt.
pub(crate) fn pending_receipt_table(db_path: &Path) -> Result<Option<&'static str>, StorageError> {
    match std::fs::symlink_metadata(db_path) {
        Ok(meta) if !meta.is_symlink() && meta.is_file() => {}
        Ok(_) => return Err(StorageError::Connection),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(StorageError::Connection),
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::ZERO)?;
    for table in ["replica_position", "replica_outbox"] {
        if has_table(&conn, table)? {
            let query = format!("SELECT EXISTS (SELECT 1 FROM {table} WHERE pending != 0)");
            let pending: bool = conn.query_row(&query, [], |row| row.get(0))?;
            if pending {
                return Ok(Some(table));
            }
        }
    }
    Ok(None)
}

fn require_connection(db: &Connection) -> Result<(), StorageError> {
    let encoding: String = db.pragma_query_value(None, "encoding", |row| row.get(0))?;
    let journal: String = db.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    let synchronous: i64 = db.pragma_query_value(None, "synchronous", |row| row.get(0))?;
    let secure_delete: i64 = db.pragma_query_value(None, "secure_delete", |row| row.get(0))?;
    let foreign_keys: bool = db.pragma_query_value(None, "foreign_keys", |row| row.get(0))?;
    let trusted_schema: bool = db.pragma_query_value(None, "trusted_schema", |row| row.get(0))?;
    if encoding != "UTF-8"
        || journal != "delete"
        || synchronous < 2
        || secure_delete != 1
        || !foreign_keys
        || trusted_schema
    {
        return Err(StorageError::Connection);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::super::enrollment::Enrollment;
    use super::super::payload::{Batch, Change};
    use super::super::relay::{DirectoryRelay, Published};
    use super::*;
    use crate::audit::{AppendEventRequest, ClientFamily, Outcome, append_event};
    use ed25519_dalek::SigningKey;
    use secretspec::{Secrets, Spec};
    use std::num::NonZeroU64;

    fn fixture_database(path: &std::path::Path) -> (Secrets, Connection) {
        let manifest = Spec::from_toml(
            "[project]\nname = \"fixture\"\nrevision = \"1.0\"\n\
             [profiles.default]\n\
             ALPHA = { description = \"enrolled fixture\", required = false }\n\
             UNRELATED = { description = \"fixture placeholder\", required = false }\n",
        )
        .unwrap();
        let mut secrets = Secrets::from_spec(manifest)
            .unwrap()
            .with_reason("synthetic replica test");
        secrets.set_provider(format!("sqlite://{}?history=true", path.display()));
        secrets.set_profile("default");
        secrets
            .set(
                "UNRELATED",
                SecretBytes::from_slice(b"synthetic placeholder"),
            )
            .unwrap();
        let db = Connection::open(path).unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")
            .unwrap();
        (secrets, db)
    }

    fn fixture_enrollment() -> (VerifiedEnrollment, Uuid, SigningKey, Identity) {
        let root = SigningKey::from_bytes(&[1; 32]);
        let writer = SigningKey::from_bytes(&[2; 32]);
        let identity = Identity::generate();
        let group = Uuid::new_v4();
        let slot = Uuid::new_v4();
        let document = Enrollment {
            group,
            epoch: NonZeroU64::MIN,
            previous: [0; 32],
            writer: writer.verifying_key().to_bytes(),
            recipients: vec![identity.to_public().to_string()],
            slots: vec![slot],
        }
        .sign(&root)
        .unwrap();
        let enrollment = VerifiedEnrollment::from_pin(
            &document,
            root.verifying_key(),
            group,
            Sha256::digest(&document).into(),
        )
        .unwrap();
        (enrollment, slot, writer, identity)
    }

    fn fixture_ledger() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn audit_event(directory: &Path, operation: &str, transaction: Uuid, phase: Outcome) -> u32 {
        let uid = directory.metadata().unwrap().uid();
        append_event(
            directory,
            AppendEventRequest {
                operation: operation.into(),
                phase,
                transaction,
                actor: "fixture".into(),
                client: ClientFamily::Unknown,
                reason_sha256: Some("a".repeat(64)),
                command_basename: None,
                names: Vec::new(),
                result_code: match phase {
                    Outcome::Attempt => None,
                    Outcome::Success => Some(0),
                    _ => Some(1),
                },
                expected_uid: Some(uid),
            },
        )
        .unwrap();
        uid
    }

    #[test]
    fn batch_history_cursor_and_audit_receipt_commit_or_roll_back_together() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = fixture_ledger();
        let path = dir.path().join("fixture.db");
        let (_, mut db) = fixture_database(&path);
        let original_history: i64 = db
            .query_row("SELECT count(*) FROM entries", [], |row| row.get(0))
            .unwrap();

        let (enrollment, slot, writer, identity) = fixture_enrollment();
        let item = "fixture/default/ALPHA";
        let replica =
            LocalReplica::new(&enrollment, BTreeMap::from([(slot, item.into())])).unwrap();
        let value = SecretBytes::from_slice(b"synthetic replica value\0");
        let batch = Batch {
            kind: BatchKind::Checkpoint,
            changes: vec![Change {
                slot,
                value: Some(value.clone()),
            }],
        };
        let sealed = enrollment
            .seal_batch(Cursor::default(), &batch, &writer)
            .unwrap();
        let transaction = Uuid::new_v4();

        db.execute_batch(
            "CREATE TRIGGER stop_capture BEFORE INSERT ON entries
             BEGIN SELECT RAISE(ABORT, 'fixture capture failure'); END;",
        )
        .unwrap();
        assert!(matches!(
            replica.apply(&mut db, &sealed.bytes, &identity, transaction),
            Err(StorageError::Store)
        ));
        assert_eq!(replica.pending_audit(&db).unwrap(), None);
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM secrets WHERE item = ?1",
                [item],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        db.execute_batch("DROP TRIGGER stop_capture").unwrap();

        assert_eq!(
            replica
                .apply(&mut db, &sealed.bytes, &identity, transaction)
                .unwrap(),
            ApplyOutcome::AwaitingAudit
        );
        assert_eq!(replica.pending_audit(&db).unwrap(), Some(transaction));
        assert!(matches!(
            replica.apply(&mut db, &sealed.bytes, &identity, Uuid::new_v4()),
            Err(StorageError::PendingAudit)
        ));
        let uid = audit_event(
            ledger.path(),
            IMPORT_OPERATION,
            transaction,
            Outcome::Attempt,
        );
        assert!(matches!(
            replica.confirm_audit(&db, ledger.path(), uid, transaction),
            Err(StorageError::PendingAudit)
        ));
        audit_event(
            ledger.path(),
            IMPORT_OPERATION,
            transaction,
            Outcome::Success,
        );
        assert!(
            replica
                .confirm_audit(&db, ledger.path(), uid, Uuid::new_v4())
                .is_err()
        );
        replica
            .confirm_audit(&db, ledger.path(), uid, transaction)
            .unwrap();
        assert_eq!(
            replica
                .apply(&mut db, &sealed.bytes, &identity, transaction)
                .unwrap(),
            ApplyOutcome::Replay
        );
        let stored: Vec<u8> = db
            .query_row("SELECT value FROM secrets WHERE item = ?1", [item], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(SecretBytes::from_vec(stored), value);
        assert_eq!(
            db.query_row("SELECT count(*) FROM entries", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            original_history + 1
        );
    }

    #[test]
    fn confirmed_writer_checkpoints_reach_a_separate_replica_through_the_relay() {
        let dir = tempfile::tempdir().unwrap();
        let writer_ledger = fixture_ledger();
        let follower_ledger = fixture_ledger();
        let (secrets, mut writer_db) = fixture_database(&dir.path().join("writer.db"));
        let (_, mut follower_db) = fixture_database(&dir.path().join("follower.db"));
        let (enrollment, slot, writer, follower) = fixture_enrollment();
        let item = "fixture/default/ALPHA";
        let replica =
            LocalReplica::new(&enrollment, BTreeMap::from([(slot, item.into())])).unwrap();
        let relay_path = dir.path().join("relay");
        std::fs::create_dir(&relay_path).unwrap();
        let relay = DirectoryRelay::open(&relay_path, enrollment.digest()).unwrap();
        let value = SecretBytes::from_slice(b"synthetic writer value\0");
        secrets.set("ALPHA", value.clone()).unwrap();

        for expected in [Some(value), None] {
            if expected.is_none() {
                secrets.delete("ALPHA").unwrap();
            }
            let writer_audit = Uuid::new_v4();
            let writer_uid = audit_event(
                writer_ledger.path(),
                CAPTURE_OPERATION,
                writer_audit,
                Outcome::Attempt,
            );
            let sequence = replica
                .capture_checkpoint(&mut writer_db, &writer, writer_audit)
                .unwrap();
            assert_eq!(
                replica.pending_capture_audit(&writer_db).unwrap(),
                Some(writer_audit)
            );
            assert!(replica.outbound(&writer_db, sequence).unwrap().is_none());
            assert!(matches!(
                replica.capture_checkpoint(&mut writer_db, &writer, Uuid::new_v4()),
                Err(StorageError::PendingAudit)
            ));
            assert!(matches!(
                replica.confirm_capture(&writer_db, writer_ledger.path(), writer_uid, writer_audit),
                Err(StorageError::PendingAudit)
            ));
            audit_event(
                writer_ledger.path(),
                CAPTURE_OPERATION,
                writer_audit,
                Outcome::Success,
            );
            replica
                .confirm_capture(&writer_db, writer_ledger.path(), writer_uid, writer_audit)
                .unwrap();

            let bytes = replica.outbound(&writer_db, sequence).unwrap().unwrap();
            let position = NonZeroU64::new(sequence).unwrap();
            assert_eq!(relay.publish(position, &bytes).unwrap(), Published::Added);
            let incoming = relay.fetch(position).unwrap().unwrap();
            let import_audit = Uuid::new_v4();
            let follower_uid = audit_event(
                follower_ledger.path(),
                IMPORT_OPERATION,
                import_audit,
                Outcome::Attempt,
            );
            assert_eq!(
                replica
                    .apply(&mut follower_db, &incoming, &follower, import_audit)
                    .unwrap(),
                ApplyOutcome::AwaitingAudit
            );
            audit_event(
                follower_ledger.path(),
                IMPORT_OPERATION,
                import_audit,
                Outcome::Success,
            );
            replica
                .confirm_audit(
                    &follower_db,
                    follower_ledger.path(),
                    follower_uid,
                    import_audit,
                )
                .unwrap();
            let stored = follower_db
                .query_row("SELECT value FROM secrets WHERE item = ?1", [item], |row| {
                    Ok(SecretBytes::from_slice(row.get_ref(0)?.as_bytes()?))
                })
                .optional()
                .unwrap();
            assert_eq!(stored, expected);
        }
    }

    #[test]
    fn invalid_audit_never_releases_a_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let (_, mut db) = fixture_database(&dir.path().join("writer.db"));
        let (enrollment, slot, writer, _) = fixture_enrollment();
        let replica = LocalReplica::new(
            &enrollment,
            BTreeMap::from([(slot, "fixture/default/ALPHA".into())]),
        )
        .unwrap();
        let transaction = Uuid::new_v4();
        let sequence = replica
            .capture_checkpoint(&mut db, &writer, transaction)
            .unwrap();

        for (operation, phases) in [
            (IMPORT_OPERATION, [Outcome::Attempt, Outcome::Success]),
            (CAPTURE_OPERATION, [Outcome::Attempt, Outcome::Unknown]),
        ] {
            let ledger = fixture_ledger();
            let uid = audit_event(ledger.path(), operation, transaction, phases[0]);
            audit_event(ledger.path(), operation, transaction, phases[1]);
            assert!(matches!(
                replica.confirm_capture(&db, ledger.path(), uid, transaction),
                Err(StorageError::PendingAudit)
            ));
            audit_event(ledger.path(), operation, transaction, Outcome::Success);
            assert!(
                replica
                    .confirm_capture(&db, ledger.path(), uid, transaction)
                    .is_err()
            );
            assert!(replica.outbound(&db, sequence).unwrap().is_none());
        }

        let ledger = fixture_ledger();
        let uid = audit_event(
            ledger.path(),
            CAPTURE_OPERATION,
            transaction,
            Outcome::Attempt,
        );
        audit_event(
            ledger.path(),
            CAPTURE_OPERATION,
            transaction,
            Outcome::Success,
        );
        let tampered = Connection::open(ledger.path().join(crate::audit::DB_NAME)).unwrap();
        tampered
            .execute(
                "INSERT INTO events (
                    sequence, timestamp_ns, transaction_id, phase, operation,
                    actor, client, reason_sha256, command_basename, names_json,
                    result_code, previous_hash, event_hash
                ) SELECT 0, timestamp_ns, ?1, phase, operation,
                    actor, client, reason_sha256, command_basename, names_json,
                    result_code, previous_hash, event_hash || '0'
                  FROM events WHERE sequence = 1",
                [Uuid::new_v4().to_string()],
            )
            .unwrap();
        assert!(
            replica
                .confirm_capture(&db, ledger.path(), uid, transaction)
                .is_err()
        );
        tampered
            .execute("DELETE FROM events WHERE sequence = 0", [])
            .unwrap();
        tampered
            .execute(
                "UPDATE events SET actor = 'different' WHERE sequence = 1",
                [],
            )
            .unwrap();
        assert!(
            replica
                .confirm_capture(&db, ledger.path(), uid, transaction)
                .is_err()
        );
        assert!(replica.outbound(&db, sequence).unwrap().is_none());
    }

    #[test]
    fn capture_refuses_an_oversized_slot_without_creating_an_outbox_position() {
        let dir = tempfile::tempdir().unwrap();
        let (enrollment, slot, writer, _) = fixture_enrollment();
        let item = "fixture/default/ALPHA";
        let replica =
            LocalReplica::new(&enrollment, BTreeMap::from([(slot, item.into())])).unwrap();
        for legacy_text in [false, true] {
            let (_, mut db) = fixture_database(&dir.path().join(format!("large-{legacy_text}.db")));
            let insert = if legacy_text {
                db.execute_batch(
                    "DROP TABLE secrets;
                     CREATE TABLE secrets (item TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;",
                )
                .unwrap();
                "INSERT INTO secrets (item, value) VALUES (?1, CAST(zeroblob(?2) AS TEXT))"
            } else {
                "INSERT INTO secrets (item, value) VALUES (?1, zeroblob(?2))"
            };
            db.execute(insert, params![item, super::super::MAX_PAYLOAD as i64 + 1])
                .unwrap();
            assert!(matches!(
                replica.capture_checkpoint(&mut db, &writer, Uuid::new_v4()),
                Err(StorageError::Batch(BatchError::Oversize))
            ));
            assert_eq!(replica.pending_capture_audit(&db).unwrap(), None);
        }
    }
}
