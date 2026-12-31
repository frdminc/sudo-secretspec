//! Day-one schema gates for the broker's own SQLite stores.
//!
//! The audit ledger and the manifest-history ledger are hash-chained and
//! currently have exactly one shape, so the first step of the skip-version
//! upgrade contract only records what exists. The gate runs **before** any
//! persistent PRAGMA or DDL: an unsupported store — newer than this build, or
//! a legacy file whose columns do not match — is refused with its bytes
//! untouched. Accepted opens stamp the current version inside one immediate
//! transaction, so a crash leaves the previous stamp, and the validation that
//! justified the stamp commits with it.
//!
//! The registry is empty today: there are no hops. Before the first
//! schema-changing hop ships, the rollback schema guard (snapshot metadata
//! recording per-store maximum versions) is an explicit release dependency,
//! and every planned hop needs a checked implementation before any write.

use rusqlite::{Connection, TransactionBehavior};

/// A store's schema contract: what version it stamps, the DDL that creates it
/// fresh, and the columns every required table must already have.
pub(crate) struct StoreGate {
    /// Human-readable store name for refusal messages.
    pub store: &'static str,
    /// Current on-disk schema version.
    pub current: i64,
    /// `CREATE TABLE IF NOT EXISTS` DDL, run only for a fresh database.
    pub ddl: &'static str,
    /// First table name in `required`, probed to tell a fresh database from
    /// a legacy one at version 0.
    pub probe_table: &'static str,
    /// `(table, columns)` that must all exist before anything is stamped.
    pub required: &'static [(&'static str, &'static [&'static str])],
}

/// Gate one open.
///
/// `ReadWrite` runs everything in one immediate transaction: read the live
/// stamp under the writer lock, refuse unsupported versions, validate the
/// legacy shape read-only (or create the schema for a fresh database), then
/// stamp — validation and stamp commit together. `ReadOnly` only refuses a
/// newer-than-self stamp; it never writes, and an unstamped legacy ledger
/// stays verifiable by the existing readers.
pub(crate) fn open_gate(
    conn: &mut Connection,
    gate: &StoreGate,
    read_only: bool,
) -> Result<(), String> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|e| format!("{}: cannot read schema version: {e}", gate.store))?;
    if version > gate.current {
        return Err(format!(
            "{} was written by a newer version (schema {version}, this build understands {})",
            gate.store, gate.current
        ));
    }
    if read_only {
        return Ok(());
    }
    // Steady state: already stamped current by a previous open. No write, no
    // lock: an append or verify that races another writer must fail (or wait)
    // at its own operation, not at the gate.
    if version == gate.current {
        return Ok(());
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("{}: cannot begin schema transaction: {e}", gate.store))?;
    let result = gate_write(&tx, gate);
    match result {
        Ok(()) => tx
            .commit()
            .map_err(|e| format!("{}: cannot commit schema stamp: {e}", gate.store)),
        Err(message) => {
            // Dropping the transaction rolls back; the explicit rollback keeps
            // the intent visible.
            let _ = tx.rollback();
            Err(message)
        }
    }
}

fn gate_write(tx: &Connection, gate: &StoreGate) -> Result<(), String> {
    // Re-read the stamp inside the writer transaction: it is the live value
    // this transaction serializes against.
    let version: i64 = tx
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|e| format!("{}: cannot read schema version: {e}", gate.store))?;
    if version > gate.current {
        return Err(format!(
            "{} was written by a newer version (schema {version}, this build understands {})",
            gate.store, gate.current
        ));
    }
    if version > 0 && version < gate.current {
        // No hop is registered for any intermediate version yet (the registry
        // is empty): stamping over an unknown intermediate shape would be
        // exactly the silent corruption this contract refuses.
        return Err(format!(
            "{} predates the current schema (version {version}) and no upgrade step is \
             registered for it; the store was not modified",
            gate.store
        ));
    }
    if version == 0 {
        let exists = table_exists(tx, gate.probe_table)?;
        if exists {
            validate_columns(tx, gate)?;
        } else if table_count(tx)? > 0 {
            // Tables exist but the probed one does not: a legacy shape this
            // contract does not recognize.
            return Err(format!(
                "{} predates the current schema ({} missing) and cannot be upgraded in \
                 place. Export its contents with a build that matches it and re-import them \
                 into a new store.",
                gate.store, gate.probe_table
            ));
        } else {
            tx.execute_batch(gate.ddl)
                .map_err(|e| format!("{}: cannot create schema: {e}", gate.store))?;
        }
    } else {
        // The stamp promises this shape; verify cheaply anyway, read-only.
        validate_columns(tx, gate)?;
    }
    if version != gate.current {
        tx.execute_batch(&format!("PRAGMA user_version = {};", gate.current))
            .map_err(|e| format!("{}: cannot stamp schema version: {e}", gate.store))?;
    }
    Ok(())
}

fn table_exists(tx: &Connection, table: &str) -> Result<bool, String> {
    let count: i64 = tx
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get(0),
        )
        .map_err(|e| format!("cannot inspect {table}: {e}"))?;
    Ok(count > 0)
}

fn table_count(tx: &Connection) -> Result<i64, String> {
    tx.query_row(
        "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        [],
        |row| row.get(0),
    )
    .map_err(|e| format!("cannot inspect the schema: {e}"))
}

fn validate_columns(tx: &Connection, gate: &StoreGate) -> Result<(), String> {
    for (table, columns) in gate.required {
        let names = columns_of(tx, gate.store, table)?;
        for column in *columns {
            if !names.iter().any(|name| name == column) {
                return Err(format!(
                    "{} predates the current schema ({table}.{column} missing) and cannot \
                     be upgraded in place. Export its contents with a build that matches it \
                     and re-import them into a new store.",
                    gate.store
                ));
            }
        }
    }
    Ok(())
}

fn columns_of(tx: &Connection, store: &'static str, table: &str) -> Result<Vec<String>, String> {
    let mut stmt = tx
        .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
        .map_err(|e| format!("{store}: cannot inspect {table}: {e}"))?;
    stmt.query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| format!("{store}: cannot inspect {table}: {e}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|e| format!("{store}: cannot inspect {table}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DDL: &str = "CREATE TABLE IF NOT EXISTS events (\
           sequence INTEGER PRIMARY KEY AUTOINCREMENT,\
           timestamp_ns INTEGER NOT NULL,\
           transaction_id TEXT NOT NULL,\
           operation TEXT NOT NULL,\
           actor TEXT NOT NULL,\
           command_basename TEXT,\
           names_json TEXT NOT NULL,\
           result_code INTEGER,\
           previous_hash TEXT NOT NULL,\
           entry_hash TEXT NOT NULL UNIQUE\
         ) STRICT;\
         CREATE TABLE IF NOT EXISTS head (\
           singleton INTEGER PRIMARY KEY CHECK (singleton = 1),\
           sequence INTEGER NOT NULL,\
           entry_hash TEXT NOT NULL\
         ) STRICT;";

    fn gate() -> StoreGate {
        StoreGate {
            store: "the test ledger",
            current: 1,
            ddl: DDL,
            probe_table: "events",
            required: &[(
                "events",
                &[
                    "sequence",
                    "timestamp_ns",
                    "transaction_id",
                    "operation",
                    "actor",
                    "command_basename",
                    "names_json",
                    "result_code",
                    "previous_hash",
                    "entry_hash",
                ],
            )],
        }
    }

    fn stamp(conn: &Connection, version: i64) {
        conn.execute_batch(&format!("PRAGMA user_version = {version};"))
            .unwrap();
    }

    fn read_version(conn: &Connection) -> i64 {
        conn.query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn a_fresh_database_is_created_and_stamped_in_one_transaction() {
        let mut conn = Connection::open_in_memory().unwrap();
        open_gate(&mut conn, &gate(), false).unwrap();
        assert_eq!(read_version(&conn), 1);
        assert!(table_exists(&conn, "events").unwrap());
        // Idempotent: a stamped, current-shape gate is a no-op.
        open_gate(&mut conn, &gate(), false).unwrap();
        assert_eq!(read_version(&conn), 1);
    }

    #[test]
    fn a_legacy_missing_column_is_refused_before_any_ddl_or_stamp() {
        let mut conn = Connection::open_in_memory().unwrap();
        // A legacy events table carrying every column except result_code: the
        // review-named columns must be part of the validated shape, and the
        // refusal must land before any DDL or stamp.
        conn.execute_batch(
            "CREATE TABLE events (\
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,\
                timestamp_ns INTEGER NOT NULL,\
                transaction_id TEXT NOT NULL,\
                operation TEXT NOT NULL,\
                actor TEXT NOT NULL,\
                command_basename TEXT,\
                names_json TEXT NOT NULL,\
                previous_hash TEXT NOT NULL,\
                entry_hash TEXT NOT NULL UNIQUE\
            ) STRICT;",
        )
        .unwrap();
        let error = open_gate(&mut conn, &gate(), false).unwrap_err();
        assert!(error.contains("predates the current schema"), "{error}");
        assert!(error.contains("result_code"), "{error}");
        assert_eq!(
            read_version(&conn),
            0,
            "a refused store must not be stamped"
        );
    }

    #[test]
    fn a_steady_state_open_takes_no_write_lock() {
        // Steady state (already stamped current) must not begin a write
        // transaction: an append racing another writer fails at its own
        // operation with the bound, not at the gate.
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(DDL).unwrap();
        stamp(&conn, 1);
        open_gate(&mut conn, &gate(), false).unwrap();
        assert_eq!(read_version(&conn), 1);
    }

    #[test]
    fn a_newer_version_is_refused_and_a_read_only_open_never_writes() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(DDL).unwrap();
        stamp(&conn, 2);
        let error = open_gate(&mut conn, &gate(), false).unwrap_err();
        assert!(error.contains("newer version"), "{error}");
        // Read-only: the newer stamp is refused, the legacy stamp is not.
        let error = open_gate(&mut conn, &gate(), true).unwrap_err();
        assert!(error.contains("newer version"), "{error}");
        stamp(&conn, 0);
        open_gate(&mut conn, &gate(), true).unwrap();
        assert_eq!(read_version(&conn), 0, "a read-only gate must not stamp");
    }

    #[test]
    fn an_unrecognized_legacy_shape_with_other_tables_is_refused() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE something_else (x INTEGER);")
            .unwrap();
        let error = open_gate(&mut conn, &gate(), false).unwrap_err();
        assert!(error.contains("events missing"), "{error}");
        assert_eq!(read_version(&conn), 0);
    }
}
