//! Idempotent upgrade migration for `cortex_code.sqlite` (`#11`).
//!
//! Guards via `PRAGMA table_info(scip_symbols)` / `scip_relationships` / `scip_occurrences` and
//! atomically upgrades pre-namespace databases so composite `(namespace, file_path, symbol)` PK/FK
//! constraints and fail-closed `sensitivity DEFAULT 'local_only'` are enforced without data loss.

#![forbid(unsafe_code)]

use crate::schema::CORTEX_CODE_SQLITE_DDL;
use rusqlite::Connection;
use std::collections::HashSet;

fn table_columns(conn: &Connection, table: &str) -> rusqlite::Result<HashSet<String>> {
    let sql = format!("PRAGMA table_info({table});");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    let mut cols = HashSet::new();
    for row in rows {
        cols.insert(row?);
    }
    Ok(cols)
}

/// Upgrade an existing pre-namespace `cortex_code.sqlite` database in-place inside a `SAVEPOINT`
/// when `scip_symbols` exists without `namespace`/`sensitivity` or child tables lack `namespace`.
///
/// Returns `Ok(true)` if an upgrade migration was performed, `Ok(false)` when already up to date
/// or on a fresh database.
pub fn migrate_code_db_namespace_isolation(conn: &Connection) -> rusqlite::Result<bool> {
    let sym_cols = table_columns(conn, "scip_symbols")?;
    if sym_cols.is_empty() {
        // Fresh DB: `CORTEX_CODE_SQLITE_DDL` will create all tables cleanly.
        return Ok(false);
    }

    let rel_cols = table_columns(conn, "scip_relationships")?;
    let occ_cols = table_columns(conn, "scip_occurrences")?;

    let sym_ok = sym_cols.contains("namespace") && sym_cols.contains("sensitivity");
    let rel_ok = rel_cols.is_empty() || rel_cols.contains("namespace");
    let occ_ok = occ_cols.is_empty() || occ_cols.contains("namespace");
    if sym_ok && rel_ok && occ_ok {
        return Ok(false);
    }

    let sym_ns_expr = if sym_cols.contains("namespace") {
        "COALESCE(namespace, '')"
    } else {
        "''"
    };
    let sym_sens_expr = if sym_cols.contains("sensitivity") {
        "CASE WHEN sensitivity IN ('public','shareable','local_only') THEN sensitivity ELSE 'local_only' END"
    } else {
        "'local_only'"
    };
    let rel_ns_expr = if rel_cols.contains("namespace") {
        "COALESCE(namespace, '')"
    } else {
        "''"
    };
    let occ_ns_expr = if occ_cols.contains("namespace") {
        "COALESCE(namespace, '')"
    } else {
        "''"
    };

    conn.execute_batch("SAVEPOINT cortex_code_mig_ns;")?;
    let step_res = (|| -> rusqlite::Result<()> {
        conn.execute_batch(&format!(
            "DROP TABLE IF EXISTS temp._mig_scip_symbols;
             DROP TABLE IF EXISTS temp._mig_scip_relationships;
             DROP TABLE IF EXISTS temp._mig_scip_occurrences;
             CREATE TEMP TABLE _mig_scip_symbols AS
                 SELECT {sym_ns_expr} AS namespace, file_path, symbol, kind, display_name, doc_summary,
                        {sym_sens_expr} AS sensitivity
                 FROM scip_symbols;"
        ))?;

        if !rel_cols.is_empty() {
            conn.execute_batch(&format!(
                "CREATE TEMP TABLE _mig_scip_relationships AS
                     SELECT {rel_ns_expr} AS namespace, src_file_path, src_symbol,
                            dst_file_path, dst_symbol, rel_kind
                     FROM scip_relationships;"
            ))?;
        }
        if !occ_cols.is_empty() {
            conn.execute_batch(&format!(
                "CREATE TEMP TABLE _mig_scip_occurrences AS
                     SELECT {occ_ns_expr} AS namespace, file_path, symbol,
                            start_line, start_col, end_line, end_col, role_flags
                     FROM scip_occurrences;"
            ))?;
        }

        // Drop FTS + triggers and child tables before parent so `PRAGMA foreign_keys = ON` stays satisfied.
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS trg_scip_symbols_fts_ai;
             DROP TRIGGER IF EXISTS trg_scip_symbols_fts_ad;
             DROP TRIGGER IF EXISTS trg_scip_symbols_fts_au;
             DROP TABLE IF EXISTS scip_symbols_fts;
             DROP TABLE IF EXISTS scip_occurrences;
             DROP TABLE IF EXISTS scip_relationships;
             DROP TABLE IF EXISTS scip_symbols;",
        )?;

        conn.execute_batch(CORTEX_CODE_SQLITE_DDL)?;

        conn.execute_batch(
            "INSERT OR IGNORE INTO scip_symbols (
                 namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity
             )
             SELECT namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity
             FROM temp._mig_scip_symbols;",
        )?;

        if !rel_cols.is_empty() {
            conn.execute_batch(
                "INSERT OR IGNORE INTO scip_relationships (
                     namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind
                 )
                 SELECT namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind
                 FROM temp._mig_scip_relationships;",
            )?;
        }
        if !occ_cols.is_empty() {
            conn.execute_batch(
                "INSERT OR IGNORE INTO scip_occurrences (
                     namespace, file_path, symbol, start_line, start_col, end_line, end_col, role_flags
                 )
                 SELECT namespace, file_path, symbol, start_line, start_col, end_line, end_col, role_flags
                 FROM temp._mig_scip_occurrences;",
            )?;
        }

        conn.execute_batch(
            "DROP TABLE IF EXISTS temp._mig_scip_occurrences;
             DROP TABLE IF EXISTS temp._mig_scip_relationships;
             DROP TABLE IF EXISTS temp._mig_scip_symbols;",
        )?;
        Ok(())
    })();

    match step_res {
        Ok(()) => {
            conn.execute_batch("RELEASE SAVEPOINT cortex_code_mig_ns;")?;
            Ok(true)
        }
        Err(err) => {
            let _ = conn.execute_batch(
                "ROLLBACK TO SAVEPOINT cortex_code_mig_ns; RELEASE SAVEPOINT cortex_code_mig_ns;",
            );
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        SqlitePool, apply_connection_init_hook, search_code_symbols, upsert_scip_symbol_for_namespace,
    };
    use crate::schema::{ScipSymbol, Sensitivity};
    use std::fs;

    #[test]
    fn upgrades_legacy_code_db_without_namespace_and_defaults_to_local_only() {
        let dir = std::env::temp_dir().join(format!("cx_code_mig_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex_code.sqlite");

        // Provision a legacy v3.3 `cortex_code.sqlite` lacking `namespace` & `sensitivity`.
        {
            let conn = Connection::open(&db_path).expect("open legacy");
            apply_connection_init_hook(&conn).expect("pragmas");
            conn.execute_batch(
                "CREATE TABLE scip_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    scip_version TEXT NOT NULL,
                    commit_sha TEXT NOT NULL,
                    indexed_at TEXT NOT NULL
                );
                CREATE TABLE scip_symbols (
                    file_path TEXT NOT NULL,
                    symbol TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    doc_summary TEXT,
                    PRIMARY KEY (file_path, symbol)
                );
                CREATE TABLE scip_relationships (
                    src_file_path TEXT NOT NULL,
                    src_symbol TEXT NOT NULL,
                    dst_file_path TEXT NOT NULL,
                    dst_symbol TEXT NOT NULL,
                    rel_kind TEXT NOT NULL,
                    PRIMARY KEY (src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind),
                    FOREIGN KEY (src_file_path, src_symbol)
                        REFERENCES scip_symbols(file_path, symbol)
                        ON DELETE CASCADE
                );
                CREATE TABLE scip_occurrences (
                    file_path TEXT NOT NULL,
                    symbol TEXT NOT NULL,
                    start_line INTEGER NOT NULL,
                    start_col INTEGER NOT NULL,
                    end_line INTEGER NOT NULL,
                    end_col INTEGER NOT NULL,
                    role_flags INTEGER NOT NULL,
                    PRIMARY KEY (file_path, symbol, start_line, start_col),
                    FOREIGN KEY (file_path, symbol)
                        REFERENCES scip_symbols(file_path, symbol)
                        ON DELETE CASCADE
                );
                INSERT INTO scip_symbols (file_path, symbol, kind, display_name, doc_summary)
                VALUES ('src/lib.rs', 'legacy/secret_fn().', 'Function', 'secret_fn', 'Legacy doc');
                INSERT INTO scip_relationships (src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind)
                VALUES ('src/lib.rs', 'legacy/secret_fn().', '<external>', 'ext/call().', 'CALLS');
                INSERT INTO scip_occurrences (file_path, symbol, start_line, start_col, end_line, end_col, role_flags)
                VALUES ('src/lib.rs', 'legacy/secret_fn().', 1, 0, 1, 9, 1);",
            )
            .expect("seed legacy");
        }

        let pool = SqlitePool::open_code(&db_path, 2).expect("open upgraded code pool");
        let conn = pool.acquire().expect("conn");

        // Second migration call is a no-op.
        assert!(!migrate_code_db_namespace_isolation(&conn).expect("idempotent"));

        // Migrated legacy symbol lives in `namespace = ''` with fail-closed `sensitivity = 'local_only'`.
        let cloud_hits =
            search_code_symbols(&conn, "", "cloud_llm", "secret_fn", 4).expect("cloud");
        assert!(cloud_hits.is_empty(), "migrated local_only symbol must be hidden from cloud_llm");

        let local_hits =
            search_code_symbols(&conn, "", "strictly_local", "secret_fn", 4).expect("local");
        assert_eq!(local_hits.len(), 1);
        assert_eq!(local_hits[0].outgoing_relations.len(), 1);

        // Another namespace can now store the SAME `(file_path, symbol)` without PK collision!
        upsert_scip_symbol_for_namespace(
            &conn,
            "repo-b",
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "src/lib.rs".to_string(),
                symbol: "legacy/secret_fn().".to_string(),
                kind: "Function".to_string(),
                display_name: "secret_fn".to_string(),
                doc_summary: Some("Repo B".to_string()),
            },
        )
        .expect("repo-b same file_path/symbol must not collide");

        let repo_b_cloud =
            search_code_symbols(&conn, "repo-b", "cloud_llm", "secret_fn", 4).expect("repo-b");
        assert_eq!(repo_b_cloud.len(), 1);
        assert_eq!(repo_b_cloud[0].doc_summary.as_deref(), Some("Repo B"));

        let _ = fs::remove_dir_all(&dir);
    }
}
