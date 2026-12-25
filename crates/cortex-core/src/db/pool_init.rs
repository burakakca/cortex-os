//! SQLite connection-init PRAGMA helpers, mutation counter readers, and schema initialization
//! shared by [`super::SqlitePool`].

#![forbid(unsafe_code)]

use super::code_migrations::migrate_code_db_namespace_isolation;
use super::code_search::ensure_scip_symbols_fts;
use super::migrations::{self, run_cortex_migrations};
use crate::schema::{
    CONNECTION_INIT_PRAGMAS, CORTEX_CODE_SQLITE_DDL, CORTEX_SCHEMA_VERSION, CORTEX_SQLITE_DDL,
};
use crate::tensor::active_quant_profile_id;
use rusqlite::{Connection, params};

pub(super) const READONLY_CONNECTION_PRAGMAS: &str = "\
PRAGMA query_only = ON;
PRAGMA busy_timeout = 5000;
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionPragmaState {
    pub foreign_keys: i64,
    pub recursive_triggers: i64,
    pub synchronous: i64,
    pub busy_timeout: i64,
    pub journal_mode: String,
}

/// Apply the mandatory connection-init PRAGMA block on creation and pool checkout.
pub fn apply_connection_init_hook(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(CONNECTION_INIT_PRAGMAS)
}

/// Inspect active PRAGMA settings on a connection to verify pool hook compliance.
pub fn query_connection_pragmas(conn: &Connection) -> rusqlite::Result<ConnectionPragmaState> {
    let foreign_keys: i64 = conn.query_row("PRAGMA foreign_keys;", [], |r| r.get(0))?;
    let recursive_triggers: i64 =
        conn.query_row("PRAGMA recursive_triggers;", [], |r| r.get(0))?;
    let synchronous: i64 = conn.query_row("PRAGMA synchronous;", [], |r| r.get(0))?;
    let busy_timeout: i64 = conn.query_row("PRAGMA busy_timeout;", [], |r| r.get(0))?;
    let journal_mode: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
    Ok(ConnectionPragmaState {
        foreign_keys,
        recursive_triggers,
        synchronous,
        busy_timeout,
        journal_mode: journal_mode.to_ascii_lowercase(),
    })
}

/// Read `(total_changes(), PRAGMA schema_version)` propagating SQLite busy/interrupt errors
/// rather than substituting sentinel zeroes.
pub(super) fn try_query_conn_mutation_counters(conn: &Connection) -> rusqlite::Result<(i64, i64)> {
    let total_changes: i64 = conn.query_row("SELECT total_changes();", [], |r| r.get(0))?;
    let schema_version: i64 = conn.query_row("PRAGMA schema_version;", [], |r| r.get(0))?;
    Ok((total_changes, schema_version))
}

pub(super) fn query_conn_mutation_counters(conn: &Connection) -> (i64, i64) {
    try_query_conn_mutation_counters(conn).unwrap_or((0, 0))
}

pub(super) fn init_cortex_schema(conn: &Connection, is_file: bool) -> rusqlite::Result<()> {
    let existing_tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        [],
        |r| r.get(0),
    )?;
    let is_fresh_db = existing_tables == 0;
    if is_fresh_db {
        conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
    }
    if is_file {
        let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))?;
    }
    apply_connection_init_hook(conn)?;

    if is_fresh_db {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS cortex_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                schema_version TEXT NOT NULL,
                model_id TEXT NOT NULL,
                next_wal_seq INTEGER NOT NULL DEFAULT 1,
                snapshot_epoch INTEGER NOT NULL DEFAULT 0
            );",
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO cortex_meta (id, schema_version, model_id, next_wal_seq, snapshot_epoch)
             VALUES (1, ?1, ?2, 1, 0);",
            params![CORTEX_SCHEMA_VERSION, active_quant_profile_id()],
        )?;
        for ddl in [
            CORTEX_SQLITE_DDL,
            crate::schema_v5::SHADOW_RULE_CANDIDATES_DDL,
            crate::schema_v6::SCHEMA_V6_DDL,
        ] {
            conn.execute_batch(ddl)?;
        }
        migrations::run_cortex_migrations_fresh(conn)?;
    } else {
        let has_nodes: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nodes')",
            [],
            |r| r.get(0),
        )?;
        if !has_nodes {
            for ddl in [
                CORTEX_SQLITE_DDL,
                crate::schema_v5::SHADOW_RULE_CANDIDATES_DDL,
                crate::schema_v6::SCHEMA_V6_DDL,
            ] {
                conn.execute_batch(ddl)?;
            }
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS cortex_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                schema_version TEXT NOT NULL,
                model_id TEXT NOT NULL,
                next_wal_seq INTEGER NOT NULL DEFAULT 1,
                snapshot_epoch INTEGER NOT NULL DEFAULT 0
            );",
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO cortex_meta (id, schema_version, model_id, next_wal_seq, snapshot_epoch)
             VALUES (1, ?1, ?2, 1, 0);",
            params![CORTEX_SCHEMA_VERSION, active_quant_profile_id()],
        )?;
        run_cortex_migrations(conn)?;
        for ddl in [
            CORTEX_SQLITE_DDL,
            crate::schema_v5::SHADOW_RULE_CANDIDATES_DDL,
            crate::schema_v6::SCHEMA_V6_DDL,
        ] {
            conn.execute_batch(ddl)?;
        }
    }
    Ok(())
}

pub(super) fn init_code_schema(conn: &Connection, is_file: bool) -> rusqlite::Result<()> {
    if is_file {
        let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))?;
    }
    apply_connection_init_hook(conn)?;
    let _ = migrate_code_db_namespace_isolation(conn)?;
    conn.execute_batch(CORTEX_CODE_SQLITE_DDL)?;
    ensure_scip_symbols_fts(conn)?;
    Ok(())
}
