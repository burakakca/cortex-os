//! Idempotent upgrade migration for `cortex_code.sqlite` (`#11`, `C4`, `H17`).
//!
//! Guards via `PRAGMA table_info(...)` and `sqlite_master` DDL inspection and atomically upgrades:
//! - pre-namespace `scip_symbols` / `scip_relationships` / `scip_occurrences` to composite
//!   `(namespace, file_path, symbol)` PK/FK + fail-closed `sensitivity DEFAULT 'local_only'`;
//! - singleton `scip_meta(id = 1)` to per-workspace `scip_meta(namespace TEXT PRIMARY KEY NOT NULL)`
//!   (migrating any legacy row under `namespace = ''` to match legacy `scip_symbols` and `code_search.rs`);
//! - `scip_relationships.rel_kind` `CHECK` constraint to include `'TYPE_REF'`.

#![forbid(unsafe_code)]

use crate::schema::CORTEX_CODE_SQLITE_DDL;
use rusqlite::{Connection, OptionalExtension};
use std::collections::HashSet;

/// Additive lookup indexes accelerating `(namespace, symbol)`, Reference `lower(display_name)`,
/// and covering searchable-definition `display_name` DF scans without a schema version bump.
pub const SCIP_SYMBOLS_NS_SYMBOL_INDEX_DDL: &str =
    "CREATE INDEX IF NOT EXISTS idx_scip_sym_ns_symbol ON scip_symbols(namespace, symbol);
     CREATE INDEX IF NOT EXISTS idx_scip_sym_ns_kind_lower_dn ON scip_symbols(namespace, kind, lower(display_name));
     CREATE INDEX IF NOT EXISTS idx_scip_sym_def_df
         ON scip_symbols(namespace, sensitivity, kind, file_path, display_name, symbol)
         WHERE kind NOT IN ('Reference', 'Field', 'Parameter', 'Local', 'Variable')
           AND substr(symbol, 1, 6) != 'local '
           AND instr(symbol, '/tests/') = 0
           AND NOT ((instr(symbol, '/impl#[') > 0 OR instr(symbol, ' impl#[') > 0 OR substr(symbol, 1, 6) = 'impl#[') AND substr(symbol, length(symbol), 1) = ']');";

fn def_df_index_needs_upgrade(conn: &Connection) -> rusqlite::Result<bool> {
    let existing_def_df_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_scip_sym_def_df'",
            [],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()
        .map(Option::flatten)?;
    Ok(existing_def_df_sql.as_deref().is_some_and(|sql| {
        !sql.contains("'/tests/'")
            || !sql.contains(", symbol)")
            || !sql.contains("' impl#['")
            || !sql.contains("substr(symbol, 1, 6) = 'impl#['")
    }))
}

/// Ensure additive `scip_symbols` lookup and partial covering DF indexes exist and match the
/// current predicate definition, atomically replacing any older `idx_scip_sym_def_df` predicate
/// under a write lock with post-lock re-check.
pub fn ensure_scip_symbol_indexes(conn: &Connection) -> rusqlite::Result<()> {
    if def_df_index_needs_upgrade(conn)? {
        let use_savepoint = !conn.is_autocommit();
        conn.execute_batch(if use_savepoint {
            "SAVEPOINT sp_scip_idx_migrate;"
        } else {
            "BEGIN IMMEDIATE;"
        })?;
        let res: rusqlite::Result<()> = (|| {
            if def_df_index_needs_upgrade(conn)? {
                conn.execute_batch("DROP INDEX IF EXISTS idx_scip_sym_def_df;")?;
            }
            conn.execute_batch(SCIP_SYMBOLS_NS_SYMBOL_INDEX_DDL)
        })();
        if let Err(err) = res {
            let _ = conn.execute_batch(if use_savepoint {
                "ROLLBACK TO SAVEPOINT sp_scip_idx_migrate; RELEASE SAVEPOINT sp_scip_idx_migrate;"
            } else {
                "ROLLBACK;"
            });
            return Err(err);
        }
        return conn.execute_batch(if use_savepoint {
            "RELEASE SAVEPOINT sp_scip_idx_migrate;"
        } else {
            "COMMIT;"
        });
    }
    conn.execute_batch(SCIP_SYMBOLS_NS_SYMBOL_INDEX_DDL)
}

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

fn table_ddl_sql(conn: &Connection, table: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table],
        |r| r.get::<_, Option<String>>(0),
    )
    .optional()
    .map(Option::flatten)
}

/// Upgrade an existing `cortex_code.sqlite` database in-place inside a `SAVEPOINT` when:
/// - `scip_symbols` / `scip_relationships` / `scip_occurrences` lack namespace/sensitivity columns,
/// - `scip_meta` uses the legacy singleton `id = 1` schema instead of `namespace TEXT PRIMARY KEY`,
/// - or `scip_relationships.rel_kind` lacks `'TYPE_REF'`.
///
/// Returns `Ok(true)` if an upgrade migration was performed, `Ok(false)` when already up to date
/// or on a fresh database.
pub fn migrate_code_db_namespace_isolation(conn: &Connection) -> rusqlite::Result<bool> {
    let meta_cols = table_columns(conn, "scip_meta")?;
    let sym_cols = table_columns(conn, "scip_symbols")?;
    let rel_cols = table_columns(conn, "scip_relationships")?;
    let occ_cols = table_columns(conn, "scip_occurrences")?;

    if meta_cols.is_empty() && sym_cols.is_empty() && rel_cols.is_empty() && occ_cols.is_empty() {
        // Fresh DB: `CORTEX_CODE_SQLITE_DDL` will create all tables cleanly.
        return Ok(false);
    }

    let meta_ok = meta_cols.is_empty() || meta_cols.contains("namespace");
    let sym_ok =
        sym_cols.is_empty() || (sym_cols.contains("namespace") && sym_cols.contains("sensitivity"));
    let rel_cols_ok = rel_cols.is_empty() || rel_cols.contains("namespace");
    let rel_type_ref_ok = if rel_cols.is_empty() {
        true
    } else {
        table_ddl_sql(conn, "scip_relationships")?
            .is_some_and(|sql| sql.contains("'TYPE_REF'"))
    };
    let occ_ok = occ_cols.is_empty() || occ_cols.contains("namespace");

    if meta_ok && sym_ok && rel_cols_ok && rel_type_ref_ok && occ_ok {
        if !sym_cols.is_empty() && sym_cols.contains("namespace") {
            ensure_scip_symbol_indexes(conn)?;
        }
        return Ok(false);
    }

    let needs_sym_rebuild = !sym_ok || !rel_cols_ok || !occ_ok;
    let needs_rel_only_rebuild = !needs_sym_rebuild && !rel_type_ref_ok;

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

    let use_savepoint = !conn.is_autocommit();
    conn.execute_batch(if use_savepoint { "SAVEPOINT cortex_code_mig_ns;" } else { "BEGIN IMMEDIATE;" })?;
    let step_res = (|| -> rusqlite::Result<()> {
        if !meta_ok {
            conn.execute_batch(
                "DROP TABLE IF EXISTS temp._mig_scip_meta;
                 CREATE TEMP TABLE _mig_scip_meta AS
                     SELECT '' AS namespace, scip_version, commit_sha, indexed_at
                     FROM scip_meta;
                 DROP TABLE IF EXISTS scip_meta;",
            )?;
        }

        if needs_sym_rebuild {
            conn.execute_batch(
                "DROP TABLE IF EXISTS temp._mig_scip_symbols;
                 DROP TABLE IF EXISTS temp._mig_scip_relationships;
                 DROP TABLE IF EXISTS temp._mig_scip_occurrences;",
            )?;
            if !sym_cols.is_empty() {
                conn.execute_batch(&format!(
                    "CREATE TEMP TABLE _mig_scip_symbols AS
                         SELECT {sym_ns_expr} AS namespace, file_path, symbol, kind, display_name, doc_summary,
                                {sym_sens_expr} AS sensitivity
                         FROM scip_symbols;"
                ))?;
            }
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
        } else if needs_rel_only_rebuild {
            conn.execute_batch(
                "DROP TABLE IF EXISTS temp._mig_scip_relationships;
                 CREATE TEMP TABLE _mig_scip_relationships AS
                     SELECT namespace, src_file_path, src_symbol,
                            dst_file_path, dst_symbol, rel_kind
                     FROM scip_relationships;
                 DROP TABLE IF EXISTS scip_relationships;",
            )?;
        }

        conn.execute_batch(CORTEX_CODE_SQLITE_DDL)?;
        ensure_scip_symbol_indexes(conn)?;

        if !meta_ok {
            conn.execute_batch(
                "INSERT OR IGNORE INTO scip_meta (namespace, scip_version, commit_sha, indexed_at)
                 SELECT namespace, scip_version, commit_sha, indexed_at
                 FROM temp._mig_scip_meta;
                 DROP TABLE IF EXISTS temp._mig_scip_meta;",
            )?;
        }

        if needs_sym_rebuild {
            if !sym_cols.is_empty() {
                conn.execute_batch(
                    "INSERT OR IGNORE INTO scip_symbols (
                         namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity
                     )
                     SELECT namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity
                     FROM temp._mig_scip_symbols;",
                )?;
            }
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
        } else if needs_rel_only_rebuild {
            conn.execute_batch(
                "INSERT OR IGNORE INTO scip_relationships (
                     namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind
                 )
                 SELECT namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind
                 FROM temp._mig_scip_relationships;
                 DROP TABLE IF EXISTS temp._mig_scip_relationships;",
            )?;
        }

        Ok(())
    })();

    match step_res {
        Ok(()) => {
            conn.execute_batch(if use_savepoint { "RELEASE SAVEPOINT cortex_code_mig_ns;" } else { "COMMIT;" })?;
            Ok(true)
        }
        Err(err) => {
            let _ = conn.execute_batch(if use_savepoint {
                "ROLLBACK TO SAVEPOINT cortex_code_mig_ns; RELEASE SAVEPOINT cortex_code_mig_ns;"
            } else {
                "ROLLBACK;"
            });
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        SqlitePool, apply_connection_init_hook, search_code_symbols,
        upsert_scip_relationship_for_namespace, upsert_scip_symbol_for_namespace,
    };
    use crate::schema::{ScipRelationship, ScipSymbol, Sensitivity};
    use std::fs;

    #[test]
    fn upgrades_legacy_code_db_without_namespace_and_defaults_to_local_only() {
        let dir = std::env::temp_dir().join(format!("cx_code_mig_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex_code.sqlite");

        // Provision a legacy v3.3 `cortex_code.sqlite` lacking `namespace` & `sensitivity`
        // and using singleton `scip_meta(id = 1)`.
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
                INSERT INTO scip_meta (id, scip_version, commit_sha, indexed_at)
                VALUES (1, '0.3.1', 'deadbeef00', '2026-01-01T00:00:00Z');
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
        let has_ns_sym_idx: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_scip_sym_ns_symbol')",
                [],
                |r| r.get(0),
            )
            .expect("check idx_scip_sym_ns_symbol");
        assert!(has_ns_sym_idx, "idx_scip_sym_ns_symbol must exist after code DB init/migration");

        // Legacy `scip_meta(id = 1)` row is migrated to `namespace = ''` matching legacy `scip_symbols`.
        let (ver, sha, ts): (String, String, String) = conn
            .query_row(
                "SELECT scip_version, commit_sha, indexed_at FROM scip_meta WHERE namespace = ''",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("migrated legacy scip_meta");
        assert_eq!(ver, "0.3.1");
        assert_eq!(sha, "deadbeef00");
        assert_eq!(ts, "2026-01-01T00:00:00Z");

        // Multiple namespaces coexist independently in `scip_meta`.
        conn.execute(
            "INSERT INTO scip_meta (namespace, scip_version, commit_sha, indexed_at)
             VALUES ('repo-b', '0.4.0', 'cafebabe99', '2026-02-02T00:00:00Z')",
            [],
        )
        .expect("insert repo-b scip_meta");
        let meta_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM scip_meta", [], |r| r.get(0))
            .expect("count");
        assert_eq!(meta_count, 2);

        // Migrated legacy symbol lives in `namespace = ''` with fail-closed `sensitivity = 'local_only'`.
        let cloud_hits =
            search_code_symbols(&conn, "", "cloud_llm", "secret_fn", 4).expect("cloud");
        assert!(cloud_hits.is_empty(), "migrated local_only symbol must be hidden from cloud_llm");

        let local_hits =
            search_code_symbols(&conn, "", "strictly_local", "secret_fn", 4).expect("local");
        assert_eq!(local_hits.len(), 1);
        assert_eq!(local_hits[0].outgoing_relations.len(), 1);

        // Another namespace can now store the SAME `(file_path, symbol)` without PK collision
        // and emit `TYPE_REF` relationships cleanly.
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
        upsert_scip_relationship_for_namespace(
            &conn,
            "repo-b",
            &ScipRelationship {
                src_file_path: "src/lib.rs".to_string(),
                src_symbol: "legacy/secret_fn().".to_string(),
                dst_file_path: "<external>".to_string(),
                dst_symbol: "std/String#".to_string(),
                rel_kind: "TYPE_REF".to_string(),
            },
        )
        .expect("TYPE_REF rel_kind allowed after upgrade");

        let repo_b_cloud =
            search_code_symbols(&conn, "repo-b", "cloud_llm", "secret_fn", 4).expect("repo-b");
        assert_eq!(repo_b_cloud.len(), 1);
        assert_eq!(repo_b_cloud[0].doc_summary.as_deref(), Some("Repo B"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn upgrades_v37_namespaced_code_db_scip_meta_and_type_ref_check_preserving_data() {
        let dir = std::env::temp_dir().join(format!("cx_code_mig_v37_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex_code.sqlite");

        {
            let conn = Connection::open(&db_path).expect("open v37");
            apply_connection_init_hook(&conn).expect("pragmas");
            conn.execute_batch(
                "CREATE TABLE scip_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    scip_version TEXT NOT NULL,
                    commit_sha TEXT NOT NULL,
                    indexed_at TEXT NOT NULL
                );
                CREATE TABLE scip_symbols (
                    namespace TEXT NOT NULL DEFAULT '',
                    file_path TEXT NOT NULL,
                    symbol TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    doc_summary TEXT,
                    sensitivity TEXT NOT NULL DEFAULT 'local_only' CHECK (sensitivity IN ('public','shareable','local_only')),
                    PRIMARY KEY (namespace, file_path, symbol)
                );
                CREATE TABLE scip_relationships (
                    namespace TEXT NOT NULL DEFAULT '',
                    src_file_path TEXT NOT NULL,
                    src_symbol TEXT NOT NULL,
                    dst_file_path TEXT NOT NULL,
                    dst_symbol TEXT NOT NULL,
                    rel_kind TEXT NOT NULL CHECK (rel_kind IN ('CALLS','IMPLEMENTS','REFERENCES','TYPE_DEF','EXPORTS')),
                    PRIMARY KEY (namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind),
                    FOREIGN KEY (namespace, src_file_path, src_symbol)
                        REFERENCES scip_symbols(namespace, file_path, symbol)
                        ON DELETE CASCADE
                );
                CREATE TABLE scip_occurrences (
                    namespace TEXT NOT NULL DEFAULT '',
                    file_path TEXT NOT NULL,
                    symbol TEXT NOT NULL,
                    start_line INTEGER NOT NULL,
                    start_col INTEGER NOT NULL,
                    end_line INTEGER NOT NULL,
                    end_col INTEGER NOT NULL,
                    role_flags INTEGER NOT NULL,
                    PRIMARY KEY (namespace, file_path, symbol, start_line, start_col),
                    FOREIGN KEY (namespace, file_path, symbol)
                        REFERENCES scip_symbols(namespace, file_path, symbol)
                        ON DELETE CASCADE
                );
                INSERT INTO scip_meta (id, scip_version, commit_sha, indexed_at)
                VALUES (1, '0.3.2', 'v37sha', '2026-06-01T00:00:00Z');
                INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity)
                VALUES ('ws:a', 'src/a.rs', 'a/fn().', 'Function', 'fn', 'doc', 'shareable');
                INSERT INTO scip_relationships (namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind)
                VALUES ('ws:a', 'src/a.rs', 'a/fn().', '<external>', 'b/fn().', 'CALLS');",
            )
            .expect("seed v37");
        }

        let pool = SqlitePool::open_code(&db_path, 2).expect("open upgraded v37 pool");
        let conn = pool.acquire().expect("conn");
        assert!(!migrate_code_db_namespace_isolation(&conn).expect("idempotent"));

        let sha: String = conn
            .query_row(
                "SELECT commit_sha FROM scip_meta WHERE namespace = ''",
                [],
                |r| r.get(0),
            )
            .expect("legacy scip_meta row");
        assert_eq!(sha, "v37sha");

        upsert_scip_relationship_for_namespace(
            &conn,
            "ws:a",
            &ScipRelationship {
                src_file_path: "src/a.rs".to_string(),
                src_symbol: "a/fn().".to_string(),
                dst_file_path: "<external>".to_string(),
                dst_symbol: "core/Type#".to_string(),
                rel_kind: "TYPE_REF".to_string(),
            },
        )
        .expect("TYPE_REF accepted");

        let rel_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM scip_relationships WHERE namespace = 'ws:a'", [], |r| r.get(0))
            .expect("rel count");
        assert_eq!(rel_count, 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
