//! `cortex_code.sqlite` write/cache-stamp helpers, `scip_symbols_fts` DDL/provisioning,
//! and per-namespace SCIP metadata/symbol/relationship upserts (`D3`, `C4`, `#11`).

#![forbid(unsafe_code)]

use crate::ipc_auth::validate_scip_relative_path;
use crate::schema::{ScipRelationship, ScipSymbol, Sensitivity};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};

const PATH_STATS_CACHE_CAPACITY: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PathStatsCacheKey {
    pub(crate) conn_id: u64,
    pub(crate) namespace: String,
    pub(crate) effective_egress: &'static str,
    pub(crate) data_version: i64,
    pub(crate) schema_version: i64,
    pub(crate) write_epoch: u64,
}

/// Bounded LRU cache of `Arc<WorkspacePathStats>` owned by a `SqlitePool` (`cortex_code.sqlite`).
/// Keyed by `(conn_id, namespace, effective_egress, PRAGMA data_version, PRAGMA schema_version,
/// write_epoch)` because SQLite `PRAGMA data_version` is per-connection; LIFO pool checkout reuses
/// the hot connection across consecutive lookups while external SQL writes, same-pool writes, and
/// egress transitions invalidate in `O(1)`.
#[derive(Debug, Default)]
pub(crate) struct PathStatsLruCache {
    entries: Mutex<VecDeque<(PathStatsCacheKey, Arc<super::code_search_paths::WorkspacePathStats>)>>,
}

impl PathStatsLruCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn get(
        &self,
        key: &PathStatsCacheKey,
    ) -> Option<Arc<super::code_search_paths::WorkspacePathStats>> {
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let pos = guard.iter().position(|(k, _)| k == key)?;
        let (k, v) = guard.remove(pos)?;
        let out = Arc::clone(&v);
        guard.push_front((k, v));
        Some(out)
    }

    pub(crate) fn insert(
        &self,
        key: PathStatsCacheKey,
        stats: Arc<super::code_search_paths::WorkspacePathStats>,
    ) {
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(pos) = guard.iter().position(|(k, _)| k == &key) {
            guard.remove(pos);
        }
        guard.push_front((key, stats));
        while guard.len() > PATH_STATS_CACHE_CAPACITY {
            guard.pop_back();
        }
    }
}

static CODE_DB_WRITE_EPOCH: AtomicU64 = AtomicU64::new(1);

/// Increment the in-process `cortex_code.sqlite` write epoch so `QueryLruCache` immediately
/// invalidates cached `code_symbols` after SCIP symbol or relationship writes.
#[inline]
pub fn bump_code_db_write_epoch() {
    CODE_DB_WRITE_EPOCH.fetch_add(1, Ordering::Release);
}

/// Live cache-invalidation stamp for `cortex_code.sqlite` covering external/other-connection writes
/// (`PRAGMA data_version`), in-process API writes (`CODE_DB_WRITE_EPOCH`), same-connection direct
/// SQL mutations (`total_changes()`), and per-connection identity (`conn_id`).
///
/// For file-backed WAL databases (`conn.is_in_memory() == false`), this is strictly `O(1)` (`0`
/// `COUNT(*)` table scans across 100k+ SCIP rows); shared-cache in-memory test databases retain
/// exact row counts because `PRAGMA data_version` does not track cross-connection memory writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodeDbCacheStamp {
    pub conn_id: u64,
    pub data_version: i64,
    pub schema_version: i64,
    pub write_epoch: u64,
    pub conn_total_changes: i64,
    pub mem_counts: Option<(i64, i64, i64)>,
}

fn query_code_db_counts(conn: &Connection, namespace: &str) -> rusqlite::Result<(i64, i64, i64)> {
    let total_symbols: i64 = conn.query_row(
        "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1",
        params![namespace],
        |r| r.get(0),
    )?;
    let local_only_symbols: i64 = conn.query_row(
        "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1 AND sensitivity = 'local_only'",
        params![namespace],
        |r| r.get(0),
    )?;
    let total_rels: i64 = conn.query_row(
        "SELECT COUNT(*) FROM scip_relationships WHERE namespace = ?1",
        params![namespace],
        |r| r.get(0),
    )?;
    Ok((total_symbols, local_only_symbols, total_rels))
}

/// `O(1)` cache-invalidation stamp for pooled file-backed `cortex_code.sqlite` connections
/// (falling back to exact row counts strictly for shared-memory in-memory pools).
pub fn query_code_db_cache_stamp_for_pool(
    conn: &crate::db::PooledConnection,
    namespace: &str,
) -> rusqlite::Result<CodeDbCacheStamp> {
    let data_version: i64 = conn.query_row("PRAGMA data_version;", [], |r| r.get(0))?;
    let schema_version: i64 = conn.query_row("PRAGMA schema_version;", [], |r| r.get(0))?;
    let write_epoch = conn.pool_write_epoch();
    let conn_total_changes: i64 = conn.query_row("SELECT total_changes();", [], |r| r.get(0))?;
    let mem_counts = if conn.is_in_memory() {
        Some(query_code_db_counts(conn, namespace)?)
    } else {
        None
    };
    Ok(CodeDbCacheStamp {
        conn_id: conn.conn_id(),
        data_version,
        schema_version,
        write_epoch,
        conn_total_changes,
        mem_counts,
    })
}

/// Direct-connection fallback stamp for callers outside [`crate::db::SqlitePool`].
pub fn query_code_db_cache_stamp(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<CodeDbCacheStamp> {
    let data_version: i64 = conn.query_row("PRAGMA data_version;", [], |r| r.get(0))?;
    let schema_version: i64 = conn.query_row("PRAGMA schema_version;", [], |r| r.get(0))?;
    let write_epoch = CODE_DB_WRITE_EPOCH.load(Ordering::Acquire);
    let conn_total_changes: i64 = conn.query_row("SELECT total_changes();", [], |r| r.get(0))?;
    let mem_counts = Some(query_code_db_counts(conn, namespace)?);
    Ok(CodeDbCacheStamp {
        conn_id: 0,
        data_version,
        schema_version,
        write_epoch,
        conn_total_changes,
        mem_counts,
    })
}

/// RAII guard installing a bounded synchronous SQLite `progress_handler` deadline on a
/// connection and unconditionally clearing it on scope exit.
pub struct SqliteDeadlineGuard<'a> {
    conn: &'a Connection,
}

impl<'a> SqliteDeadlineGuard<'a> {
    pub fn install(conn: &'a Connection, deadline_opt: Option<std::time::Instant>) -> Self {
        if let Some(deadline) = deadline_opt {
            conn.progress_handler(1000, Some(move || std::time::Instant::now() >= deadline));
        }
        Self { conn }
    }
}

impl Drop for SqliteDeadlineGuard<'_> {
    fn drop(&mut self) {
        self.conn.progress_handler(0, None::<fn() -> bool>);
    }
}

/// Returns `true` strictly when `err` is `SQLITE_INTERRUPT` (`ErrorCode::OperationInterrupted`).
#[inline]
pub fn is_sqlite_interrupted(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(inner, _)
            if inner.code == rusqlite::ErrorCode::OperationInterrupted
    )
}

/// Content-storing `FTS5` virtual table and filtered synchronization triggers for `scip_symbols`.
///
/// Drops non-searchable `Reference`, `Local`, `Parameter`, anonymous `local %`, synthetic Rust
/// `impl#` / `crate`, and blank-name stubs at index time while keeping `Field` and `Variable`
/// indexed for secondary definition fallback. The `AFTER UPDATE` trigger deletes unconditionally
/// before conditionally inserting so `Function -> Reference` updates never leave ghost FTS rows.
pub const SCIP_SYMBOLS_FTS_DDL: &str = r#"
CREATE VIRTUAL TABLE IF NOT EXISTS scip_symbols_fts USING fts5(
    symbol,
    display_name,
    file_path,
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS trg_scip_symbols_fts_ai
AFTER INSERT ON scip_symbols
WHEN NEW.kind NOT IN ('Reference', 'Local', 'Parameter')
  AND NEW.symbol NOT LIKE 'local %'
  AND NEW.symbol NOT LIKE '%/impl#[%]'
  AND trim(NEW.display_name) != ''
  AND NOT (lower(NEW.display_name) = 'crate'
    AND (NEW.symbol LIKE 'rust-analyzer %' OR NEW.symbol LIKE 'scip-rust %'))
BEGIN
    DELETE FROM scip_symbols_fts WHERE rowid = NEW.rowid;
    INSERT INTO scip_symbols_fts(rowid, symbol, display_name, file_path)
    VALUES (NEW.rowid, NEW.symbol, NEW.display_name, NEW.file_path);
END;

CREATE TRIGGER IF NOT EXISTS trg_scip_symbols_fts_ad
AFTER DELETE ON scip_symbols
BEGIN
    DELETE FROM scip_symbols_fts WHERE rowid = OLD.rowid;
END;

CREATE TRIGGER IF NOT EXISTS trg_scip_symbols_fts_au
AFTER UPDATE ON scip_symbols
BEGIN
    DELETE FROM scip_symbols_fts WHERE rowid = OLD.rowid;
    INSERT INTO scip_symbols_fts(rowid, symbol, display_name, file_path)
    SELECT NEW.rowid, NEW.symbol, NEW.display_name, NEW.file_path
    WHERE NEW.kind NOT IN ('Reference', 'Local', 'Parameter')
      AND NEW.symbol NOT LIKE 'local %'
      AND NEW.symbol NOT LIKE '%/impl#[%]'
      AND trim(NEW.display_name) != ''
      AND NOT (lower(NEW.display_name) = 'crate'
        AND (NEW.symbol LIKE 'rust-analyzer %' OR NEW.symbol LIKE 'scip-rust %'));
END;
"#;

const SCIP_SYMBOLS_FTS_BACKFILL_SQL: &str = r#"
INSERT INTO scip_symbols_fts(rowid, symbol, display_name, file_path)
SELECT rowid, symbol, display_name, file_path
FROM scip_symbols
WHERE kind NOT IN ('Reference', 'Local', 'Parameter')
  AND symbol NOT LIKE 'local %'
  AND symbol NOT LIKE '%/impl#[%]'
  AND trim(display_name) != ''
  AND NOT (lower(display_name) = 'crate'
    AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'));
"#;

const SCIP_SYMBOLS_HAS_INDEXABLE_SQL: &str = r#"
SELECT EXISTS(
    SELECT 1 FROM scip_symbols
    WHERE kind NOT IN ('Reference', 'Local', 'Parameter')
      AND symbol NOT LIKE 'local %'
      AND symbol NOT LIKE '%/impl#[%]'
      AND trim(display_name) != ''
      AND NOT (lower(display_name) = 'crate'
        AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
    LIMIT 1
)
"#;

/// Provision `scip_symbols_fts` + filtered triggers, migrate legacy unfiltered triggers atomically
/// on pre-existing databases, add `(namespace, symbol)` lookup index, and backfill indexable rows.
pub fn ensure_scip_symbols_fts(conn: &Connection) -> rusqlite::Result<()> {
    let existing_ai_sql: Option<String> = rusqlite::OptionalExtension::optional(conn.query_row(
        "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_scip_symbols_fts_ai'",
        [],
        |r| r.get(0),
    ))?;
    let needs_trigger_upgrade = match existing_ai_sql.as_deref() {
        Some(sql) => !sql.contains("'Reference'") || !sql.contains("trim(NEW.display_name)"),
        None => false,
    };

    if needs_trigger_upgrade {
        conn.execute_batch("SAVEPOINT sp_scip_fts_migrate;")?;
        let migrate_res: rusqlite::Result<()> = (|| {
            conn.execute_batch(
                "DROP TRIGGER IF EXISTS trg_scip_symbols_fts_ai;
                 DROP TRIGGER IF EXISTS trg_scip_symbols_fts_ad;
                 DROP TRIGGER IF EXISTS trg_scip_symbols_fts_au;",
            )?;
            conn.execute_batch(SCIP_SYMBOLS_FTS_DDL)?;
            conn.execute_batch("DELETE FROM scip_symbols_fts;")?;
            conn.execute_batch(SCIP_SYMBOLS_FTS_BACKFILL_SQL)?;
            Ok(())
        })();
        if let Err(err) = migrate_res {
            let _ = conn.execute_batch(
                "ROLLBACK TO SAVEPOINT sp_scip_fts_migrate; RELEASE SAVEPOINT sp_scip_fts_migrate;",
            );
            return Err(err);
        }
        conn.execute_batch("RELEASE SAVEPOINT sp_scip_fts_migrate;")?;
        conn.execute_batch(crate::db::code_migrations::SCIP_SYMBOLS_NS_SYMBOL_INDEX_DDL)?;
        return Ok(());
    }

    conn.execute_batch(SCIP_SYMBOLS_FTS_DDL)?;
    conn.execute_batch(crate::db::code_migrations::SCIP_SYMBOLS_NS_SYMBOL_INDEX_DDL)?;
    let has_indexable: bool =
        conn.query_row(SCIP_SYMBOLS_HAS_INDEXABLE_SQL, [], |r| r.get(0))?;
    if has_indexable {
        let has_fts_rows: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM scip_symbols_fts LIMIT 1)",
            [],
            |r| r.get(0),
        )?;
        if !has_fts_rows {
            conn.execute_batch(SCIP_SYMBOLS_FTS_BACKFILL_SQL)?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipMetaRecord {
    pub namespace: String,
    pub scip_version: String,
    pub commit_sha: String,
    pub indexed_at: String,
}

/// Upsert per-namespace SCIP index metadata in `cortex_code.sqlite::scip_meta` (`C4`).
pub fn upsert_scip_meta_for_namespace(
    conn: &Connection,
    namespace: &str,
    scip_version: &str,
    commit_sha: &str,
    indexed_at: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO scip_meta (namespace, scip_version, commit_sha, indexed_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(namespace) DO UPDATE SET
             scip_version = excluded.scip_version,
             commit_sha = excluded.commit_sha,
             indexed_at = excluded.indexed_at",
        params![namespace, scip_version, commit_sha, indexed_at],
    )?;
    bump_code_db_write_epoch();
    Ok(())
}

/// Read per-namespace SCIP index metadata from `cortex_code.sqlite::scip_meta` (`C4`).
pub fn get_scip_meta_for_namespace(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<Option<ScipMetaRecord>> {
    let mut stmt = conn.prepare(
        "SELECT namespace, scip_version, commit_sha, indexed_at
         FROM scip_meta
         WHERE namespace = ?1",
    )?;
    let mut rows = stmt.query_map(params![namespace], |r| {
        Ok(ScipMetaRecord {
            namespace: r.get(0)?,
            scip_version: r.get(1)?,
            commit_sha: r.get(2)?,
            indexed_at: r.get(3)?,
        })
    })?;
    match rows.next() {
        Some(row) => Ok(Some(row?)),
        None => Ok(None),
    }
}

/// Upsert a SCIP symbol scoped to `namespace` with explicit `sensitivity` (`#11`).
pub fn upsert_scip_symbol_for_namespace(
    conn: &Connection,
    namespace: &str,
    sensitivity: Sensitivity,
    sym: &ScipSymbol,
) -> rusqlite::Result<()> {
    validate_scip_relative_path(&sym.file_path).map_err(|msg| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK),
            Some(msg.to_string()),
        )
    })?;
    conn.execute(
        "INSERT INTO scip_symbols (
            namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(namespace, file_path, symbol) DO UPDATE SET
             kind = excluded.kind,
             display_name = excluded.display_name,
             doc_summary = excluded.doc_summary,
             sensitivity = excluded.sensitivity",
        params![
            namespace,
            sym.file_path,
            sym.symbol,
            sym.kind,
            sym.display_name,
            sym.doc_summary,
            sensitivity.as_str(),
        ],
    )?;
    bump_code_db_write_epoch();
    Ok(())
}

pub fn upsert_scip_symbol(conn: &Connection, sym: &ScipSymbol) -> rusqlite::Result<()> {
    upsert_scip_symbol_for_namespace(conn, "", Sensitivity::LocalOnly, sym)
}

/// Upsert a SCIP relationship scoped to `namespace` (`#11`).
pub fn upsert_scip_relationship_for_namespace(
    conn: &Connection,
    namespace: &str,
    rel: &ScipRelationship,
) -> rusqlite::Result<()> {
    validate_scip_relative_path(&rel.src_file_path).map_err(|msg| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK),
            Some(msg.to_string()),
        )
    })?;
    if rel.dst_file_path != "<external>" {
        validate_scip_relative_path(&rel.dst_file_path).map_err(|msg| {
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK),
                Some(msg.to_string()),
            )
        })?;
    }
    conn.execute(
        "INSERT OR IGNORE INTO scip_relationships (
            namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            namespace,
            rel.src_file_path,
            rel.src_symbol,
            rel.dst_file_path,
            rel.dst_symbol,
            rel.rel_kind
        ],
    )?;
    bump_code_db_write_epoch();
    Ok(())
}

pub fn upsert_scip_relationship(conn: &Connection, rel: &ScipRelationship) -> rusqlite::Result<()> {
    upsert_scip_relationship_for_namespace(conn, "", rel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::CORTEX_CODE_SQLITE_DDL;

    #[test]
    fn scip_fts_migration_filters_bloat_keeps_fields_and_variables_and_avoids_ghost_rows_on_update() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(CORTEX_CODE_SQLITE_DDL).unwrap();
        ensure_scip_symbols_fts(&conn).unwrap();

        // Simulate a legacy unfiltered `trg_scip_symbols_fts_ai` trigger with bloated FTS rows.
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS trg_scip_symbols_fts_ai;
             DROP TRIGGER IF EXISTS trg_scip_symbols_fts_ad;
             DROP TRIGGER IF EXISTS trg_scip_symbols_fts_au;
             CREATE TRIGGER trg_scip_symbols_fts_ai AFTER INSERT ON scip_symbols BEGIN
                 INSERT INTO scip_symbols_fts(rowid, symbol, display_name, file_path)
                 VALUES (NEW.rowid, NEW.symbol, NEW.display_name, NEW.file_path);
             END;",
        )
        .unwrap();

        let rows = [
            ("src/a.rs", "sym/fn_one()", "Function", "alpha_fn"),
            ("src/a.rs", "sym/field_one", "Field", "beta_field"),
            ("src/a.rs", "sym/var_one", "Variable", "gamma_var"),
            ("src/a.rs", "sym/ref_one", "Reference", "delta_ref"),
            ("src/a.rs", "local 42", "Local", "eps_local"),
            ("src/a.rs", "sym/param_one", "Parameter", "zeta_param"),
            ("src/a.rs", "rust-analyzer cargo demo 0.1.0 crate/", "Module", "crate"),
            ("src/a.rs", "sym/blank", "Function", "   "),
        ];
        for (fp, sym, kind, dn) in rows {
            conn.execute(
                "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity)
                 VALUES ('ws:t', ?1, ?2, ?3, ?4, '', 'shareable')",
                params![fp, sym, kind, dn],
            )
            .unwrap();
        }
        let pre_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM scip_symbols_fts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(pre_count, 8, "legacy trigger should have indexed all 8 rows");

        // Atomic migration replaces triggers and rebuilds `scip_symbols_fts` with only indexable rows.
        ensure_scip_symbols_fts(&conn).unwrap();
        let post_names: Vec<String> = {
            let mut st = conn
                .prepare("SELECT display_name FROM scip_symbols_fts ORDER BY display_name ASC")
                .unwrap();
            st.query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert_eq!(post_names, vec!["alpha_fn", "beta_field", "gamma_var"]);

        // Updating an indexed Function into a Reference must leave zero ghost rows in FTS.
        conn.execute(
            "UPDATE scip_symbols SET kind = 'Reference' WHERE symbol = 'sym/fn_one()'",
            [],
        )
        .unwrap();
        let after_update_names: Vec<String> = {
            let mut st = conn
                .prepare("SELECT display_name FROM scip_symbols_fts ORDER BY display_name ASC")
                .unwrap();
            st.query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert_eq!(after_update_names, vec!["beta_field", "gamma_var"]);
    }

    #[test]
    fn sqlite_deadline_guard_interrupts_expired_query_and_clears_progress_handler_on_drop() {
        let conn = Connection::open_in_memory().unwrap();
        {
            let expired = std::time::Instant::now()
                .checked_sub(std::time::Duration::from_millis(5))
                .unwrap_or_else(std::time::Instant::now);
            let _guard = SqliteDeadlineGuard::install(&conn, Some(expired));
            let res: rusqlite::Result<i64> = conn.query_row(
                "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 200000)
                 SELECT SUM(x) FROM cnt",
                [],
                |r| r.get(0),
            );
            let err = res.expect_err("expired deadline must interrupt recursive query");
            assert!(is_sqlite_interrupted(&err), "expected SQLITE_INTERRUPT, got {err:?}");
        }
        // After guard drop, the connection must execute queries normally without spurious interrupts.
        let ok_sum: i64 = conn
            .query_row(
                "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 5000)
                 SELECT SUM(x) FROM cnt",
                [],
                |r| r.get(0),
            )
            .expect("connection must be clean after deadline guard drops");
        assert_eq!(ok_sum, 5000 * 5001 / 2);
    }
}
