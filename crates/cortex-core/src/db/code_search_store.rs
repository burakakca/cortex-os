//! `cortex_code.sqlite` write/cache-stamp helpers, `scip_symbols_fts` DDL/provisioning,
//! and per-namespace SCIP metadata/symbol/relationship upserts (`D3`, `C4`, `#11`).

#![forbid(unsafe_code)]

use super::code_search_warmup::{SharedWitness, WitnessFileInfo, WitnessStamp};
use crate::ipc_auth::validate_scip_relative_path;
use crate::schema::{ScipRelationship, ScipSymbol, Sensitivity};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const PATH_STATS_CACHE_CAPACITY: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PathStatsCacheKey {
    /// `0` when validated by the pool's shared witness (`witness_epoch > 0`),
    /// or `conn.conn_id()` when falling back to per-connection `PRAGMA data_version`.
    pub(crate) conn_id: u64,
    pub(crate) witness_epoch: u64,
    pub(crate) namespace: String,
    pub(crate) effective_egress: &'static str,
    pub(crate) data_version: i64,
    pub(crate) schema_version: i64,
    pub(crate) write_epoch: u64,
}

/// Bounded LRU cache of `Arc<WorkspacePathStats>` owned by a `SqlitePool` (`cortex_code.sqlite`).
/// When backed by a file-based WAL database, entries are validated through a dedicated read-only
/// witness connection so all pooled connections and background warmup workers share cache entries
/// while external SQL writes, same-pool commits, and egress transitions invalidate in `O(1)`.
#[derive(Debug, Default)]
pub(crate) struct PathStatsLruCache {
    entries: Mutex<VecDeque<(PathStatsCacheKey, Arc<super::code_search_paths::WorkspacePathStats>)>>,
    witness: Option<SharedWitness>,
}

impl PathStatsLruCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn open_with_witness(db_path: &Path, write_epoch: Arc<AtomicU64>) -> Self {
        Self {
            entries: Mutex::new(VecDeque::new()),
            witness: SharedWitness::open(db_path, write_epoch),
        }
    }

    #[inline]
    pub(crate) fn has_witness(&self) -> bool {
        self.witness.is_some()
    }

    #[inline]
    pub(crate) fn witness_matches_file_id(&self, conn_file_id: Option<(u64, u64)>) -> bool {
        self.witness
            .as_ref()
            .is_some_and(|w| w.matches_file_id(conn_file_id))
    }

    pub(crate) fn read_witness_stamp(&self) -> rusqlite::Result<WitnessStamp> {
        let Some(witness) = self.witness.as_ref() else {
            return Err(rusqlite::Error::InvalidQuery);
        };
        witness.read_stamp()
    }

    pub(crate) fn witness_file_info(&self) -> Option<WitnessFileInfo> {
        self.witness.as_ref().map(SharedWitness::file_info)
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

    pub(crate) fn has_ready_entry(&self, key: &PathStatsCacheKey) -> bool {
        let guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        guard.iter().any(|(k, v)| k == key && v.symbol_df_ready)
    }

    pub(crate) fn insert(
        &self,
        key: PathStatsCacheKey,
        stats: Arc<super::code_search_paths::WorkspacePathStats>,
    ) {
        let mut guard = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(pos) = guard.iter().position(|(k, _)| k == &key) {
            if guard[pos].1.symbol_df_ready && !stats.symbol_df_ready {
                if let Some(existing) = guard.remove(pos) {
                    guard.push_front(existing);
                }
                return;
            }
            guard.remove(pos);
        }
        if key.witness_epoch > 0 {
            let has_newer = guard.iter().any(|(k, _)| {
                k.conn_id == key.conn_id
                    && k.witness_epoch == key.witness_epoch
                    && k.namespace == key.namespace
                    && k.effective_egress == key.effective_egress
                    && (k.write_epoch > key.write_epoch
                        || k.data_version > key.data_version
                        || k.schema_version > key.schema_version)
            });
            if has_newer {
                return;
            }
            guard.retain(|(k, _)| {
                !(k.conn_id == key.conn_id
                    && k.witness_epoch == key.witness_epoch
                    && k.namespace == key.namespace
                    && k.effective_egress == key.effective_egress)
            });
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
    pub mem_meta_hash: Option<u64>,
}

fn query_in_memory_scip_meta_hash(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<Option<u64>> {
    let sha_opt = super::code_search_stats::load_indexed_commit_sha_fail_open(conn, namespace)?;
    Ok(sha_opt.map(|sha| {
        let digest = blake3::hash(sha.as_bytes());
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&digest.as_bytes()[..8]);
        u64::from_le_bytes(bytes)
    }))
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
    let (mem_counts, mem_meta_hash) = if conn.is_in_memory() {
        (
            Some(query_code_db_counts(conn, namespace)?),
            query_in_memory_scip_meta_hash(conn, namespace)?,
        )
    } else {
        (None, None)
    };
    Ok(CodeDbCacheStamp {
        conn_id: conn.conn_id(),
        data_version,
        schema_version,
        write_epoch,
        conn_total_changes,
        mem_counts,
        mem_meta_hash,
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
    let mem_meta_hash = query_in_memory_scip_meta_hash(conn, namespace)?;
    Ok(CodeDbCacheStamp {
        conn_id: 0,
        data_version,
        schema_version,
        write_epoch,
        conn_total_changes,
        mem_counts,
        mem_meta_hash,
    })
}

/// RAII guard installing a bounded synchronous SQLite `progress_handler` deadline and clamped
/// `busy_timeout` (`<= 50 ms`, never widening tighter existing timeouts) on a connection, restoring
/// prior deadline/timeout state on drop. When `deadline_opt` is `None`, the guard is a strict
/// no-op and leaves any pre-existing `progress_handler` untouched.
pub struct SqliteDeadlineGuard<'a> {
    conn: &'a Connection,
    deadline: Option<std::time::Instant>,
    restore_deadline: Option<std::time::Instant>,
    restore_busy_timeout_ms: Option<i64>,
    max_busy_clamp: std::time::Duration,
}

const MAX_GUARD_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);

impl<'a> SqliteDeadlineGuard<'a> {
    pub fn install(conn: &'a Connection, deadline_opt: Option<std::time::Instant>) -> Self {
        Self::install_with_restore_and_clamp(conn, deadline_opt, None, None)
    }

    #[cfg(test)]
    pub(crate) fn install_with_restore(
        conn: &'a Connection,
        deadline_opt: Option<std::time::Instant>,
        restore_deadline: Option<std::time::Instant>,
    ) -> Self {
        Self::install_with_restore_and_clamp(conn, deadline_opt, restore_deadline, None)
    }

    fn install_with_restore_and_clamp(
        conn: &'a Connection,
        deadline_opt: Option<std::time::Instant>,
        restore_deadline: Option<std::time::Instant>,
        max_busy_clamp_override: Option<std::time::Duration>,
    ) -> Self {
        let (restore_busy_timeout_ms, max_busy_clamp) = if let Some(deadline) = deadline_opt {
            let (prev_ms, ceiling) = if restore_deadline.is_none() {
                let prev = conn
                    .query_row("PRAGMA busy_timeout;", [], |r| r.get::<_, i64>(0))
                    .ok()
                    .unwrap_or(5000);
                let prev_dur = std::time::Duration::from_millis(prev.max(0) as u64);
                (Some(prev), prev_dur.min(MAX_GUARD_BUSY_TIMEOUT))
            } else {
                (None, max_busy_clamp_override.unwrap_or(MAX_GUARD_BUSY_TIMEOUT))
            };
            let clamp = deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(ceiling);
            let _ = conn.busy_timeout(clamp);
            conn.progress_handler(1000, Some(move || std::time::Instant::now() >= deadline));
            (prev_ms, ceiling)
        } else {
            (None, MAX_GUARD_BUSY_TIMEOUT)
        };
        Self {
            conn,
            deadline: deadline_opt,
            restore_deadline,
            restore_busy_timeout_ms,
            max_busy_clamp,
        }
    }

    #[inline]
    pub(crate) fn deadline(&self) -> Option<std::time::Instant> {
        self.deadline
    }

    #[inline]
    pub(crate) fn is_for_connection(&self, conn: &Connection) -> bool {
        std::ptr::eq(self.conn, conn)
    }

    /// Install a strictly tighter nested deadline bound to this outer guard's lifetime so the
    /// outer deadline and clamped `busy_timeout` are restored unconditionally on drop.
    pub(crate) fn install_inner(
        &self,
        inner_deadline: std::time::Instant,
    ) -> SqliteDeadlineGuard<'_> {
        let effective = match self.deadline {
            Some(outer) => inner_deadline.min(outer),
            None => inner_deadline,
        };
        Self::install_with_restore_and_clamp(
            self.conn,
            Some(effective),
            self.deadline,
            Some(self.max_busy_clamp),
        )
    }
}

impl Drop for SqliteDeadlineGuard<'_> {
    fn drop(&mut self) {
        if self.deadline.is_none() {
            return;
        }
        if let Some(restore) = self.restore_deadline {
            let clamp = restore
                .saturating_duration_since(std::time::Instant::now())
                .min(self.max_busy_clamp);
            let _ = self.conn.busy_timeout(clamp);
            self.conn
                .progress_handler(1000, Some(move || std::time::Instant::now() >= restore));
        } else {
            self.conn.progress_handler(0, None::<fn() -> bool>);
            if let Some(prev_ms) = self.restore_busy_timeout_ms {
                let _ = self
                    .conn
                    .busy_timeout(std::time::Duration::from_millis(prev_ms.max(0) as u64));
            }
        }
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

/// Returns `true` when `err` is `SQLITE_BUSY` or `SQLITE_LOCKED`.
#[inline]
pub fn is_sqlite_busy_or_locked(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(inner, _)
            if matches!(
                inner.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
}

/// Returns `true` when `err` is either `SQLITE_INTERRUPT` or `SQLITE_BUSY` / `SQLITE_LOCKED`.
#[inline]
pub fn is_sqlite_interrupted_or_busy(err: &rusqlite::Error) -> bool {
    is_sqlite_interrupted(err) || is_sqlite_busy_or_locked(err)
}

/// Bounded stage/reason classification for soft-failed `cortex_code.sqlite` SCIP lookups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeDbTimeoutCause {
    AcquireBusy,
    AugmentTimeout,
    AugmentBusy,
    PreStampTimeout,
    PreStampBusy,
    PostEmbedTimeout,
    PostEmbedBusy,
}

impl CodeDbTimeoutCause {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AcquireBusy => "acquire_busy",
            Self::AugmentTimeout => "augment_timeout",
            Self::AugmentBusy => "augment_busy",
            Self::PreStampTimeout => "pre_stamp_timeout",
            Self::PreStampBusy => "pre_stamp_busy",
            Self::PostEmbedTimeout => "post_embed_timeout",
            Self::PostEmbedBusy => "post_embed_busy",
        }
    }
}

/// Cache-state classification observed by `PathStatsLruCache` during a SCIP lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathStatsCacheState {
    WarmReady,
    WarmPartial,
    ColdComplete,
    ColdPartial,
    ColdTimeout,
    WitnessBusy,
    Bypass,
}

impl PathStatsCacheState {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WarmReady => "warm_ready",
            Self::WarmPartial => "warm_partial",
            Self::ColdComplete => "cold_complete",
            Self::ColdPartial => "cold_partial",
            Self::ColdTimeout => "cold_timeout",
            Self::WitnessBusy => "witness_busy",
            Self::Bypass => "bypass",
        }
    }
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
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS trg_scip_symbols_fts_ai
AFTER INSERT ON scip_symbols
WHEN NEW.kind NOT IN ('Reference', 'Local', 'Parameter')
  AND NEW.symbol NOT LIKE 'local %'
  AND NEW.symbol NOT LIKE '%/impl#[%]'
  AND NEW.symbol NOT LIKE '% impl#[%]'
  AND NEW.symbol NOT LIKE 'impl#[%]'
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
      AND NEW.symbol NOT LIKE '% impl#[%]'
      AND NEW.symbol NOT LIKE 'impl#[%]'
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
  AND symbol NOT LIKE '% impl#[%]'
  AND symbol NOT LIKE 'impl#[%]'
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
      AND symbol NOT LIKE '% impl#[%]'
      AND symbol NOT LIKE 'impl#[%]'
      AND trim(display_name) != ''
      AND NOT (lower(display_name) = 'crate'
        AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
    LIMIT 1
)
"#;

fn inspect_scip_fts_upgrade_state(conn: &Connection) -> rusqlite::Result<(bool, bool)> {
    let existing_fts_sql: Option<String> = rusqlite::OptionalExtension::optional(conn.query_row(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'scip_symbols_fts'",
        [],
        |r| r.get(0),
    ))?;
    let existing_ai_sql: Option<String> = rusqlite::OptionalExtension::optional(conn.query_row(
        "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_scip_symbols_fts_ai'",
        [],
        |r| r.get(0),
    ))?;
    let needs_table_rebuild = existing_fts_sql
        .as_deref()
        .is_some_and(|sql| !sql.contains("remove_diacritics 2"));
    let needs_trigger_upgrade = existing_ai_sql.as_deref().is_some_and(|sql| {
        !sql.contains("'Reference'")
            || !sql.contains("trim(NEW.display_name)")
            || !sql.contains("'% impl#[%]'")
    });
    Ok((needs_table_rebuild, needs_trigger_upgrade))
}

/// Provision `scip_symbols_fts` (`unicode61 remove_diacritics 2`) + filtered triggers, migrate
/// legacy tokenizers or triggers atomically under `BEGIN IMMEDIATE` (with post-lock re-check to
/// avoid WAL `SQLITE_BUSY_SNAPSHOT` and redundant concurrent rebuilds), ensure lookup/DF indexes,
/// and backfill indexable rows.
pub fn ensure_scip_symbols_fts(conn: &Connection) -> rusqlite::Result<()> {
    let (needs_table_rebuild, needs_trigger_upgrade) = inspect_scip_fts_upgrade_state(conn)?;

    if needs_table_rebuild || needs_trigger_upgrade {
        let use_savepoint = !conn.is_autocommit();
        conn.execute_batch(if use_savepoint {
            "SAVEPOINT sp_scip_fts_migrate;"
        } else {
            "BEGIN IMMEDIATE;"
        })?;
        let migrate_res: rusqlite::Result<()> = (|| {
            // Re-check inside the write lock so a concurrent opener never executes a duplicate rebuild.
            let (still_table, still_trigger) = inspect_scip_fts_upgrade_state(conn)?;
            if !still_table && !still_trigger {
                return Ok(());
            }
            conn.execute_batch(
                "DROP TRIGGER IF EXISTS trg_scip_symbols_fts_ai;
                 DROP TRIGGER IF EXISTS trg_scip_symbols_fts_ad;
                 DROP TRIGGER IF EXISTS trg_scip_symbols_fts_au;",
            )?;
            if still_table {
                conn.execute_batch("DROP TABLE IF EXISTS scip_symbols_fts;")?;
            }
            conn.execute_batch(SCIP_SYMBOLS_FTS_DDL)?;
            if !still_table {
                conn.execute_batch("DELETE FROM scip_symbols_fts;")?;
            }
            conn.execute_batch(SCIP_SYMBOLS_FTS_BACKFILL_SQL)?;
            Ok(())
        })();
        if let Err(err) = migrate_res {
            let _ = conn.execute_batch(if use_savepoint {
                "ROLLBACK TO SAVEPOINT sp_scip_fts_migrate; RELEASE SAVEPOINT sp_scip_fts_migrate;"
            } else {
                "ROLLBACK;"
            });
            return Err(err);
        }
        conn.execute_batch(if use_savepoint {
            "RELEASE SAVEPOINT sp_scip_fts_migrate;"
        } else {
            "COMMIT;"
        })?;
        crate::db::code_migrations::ensure_scip_symbol_indexes(conn)?;
        return Ok(());
    }

    conn.execute_batch(SCIP_SYMBOLS_FTS_DDL)?;
    crate::db::code_migrations::ensure_scip_symbol_indexes(conn)?;
    let has_indexable: bool =
        conn.query_row(SCIP_SYMBOLS_HAS_INDEXABLE_SQL, [], |r| r.get(0))?;
    if has_indexable {
        let has_fts_rows: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM scip_symbols_fts LIMIT 1)",
            [],
            |r| r.get(0),
        )?;
        if !has_fts_rows {
            let use_savepoint = !conn.is_autocommit();
            conn.execute_batch(if use_savepoint {
                "SAVEPOINT sp_scip_fts_backfill;"
            } else {
                "BEGIN IMMEDIATE;"
            })?;
            let bf_res: rusqlite::Result<()> = (|| {
                let still_empty: bool = !conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM scip_symbols_fts LIMIT 1)",
                    [],
                    |r| r.get::<_, bool>(0),
                )?;
                if still_empty {
                    conn.execute_batch(SCIP_SYMBOLS_FTS_BACKFILL_SQL)?;
                }
                Ok(())
            })();
            if let Err(err) = bf_res {
                let _ = conn.execute_batch(if use_savepoint {
                    "ROLLBACK TO SAVEPOINT sp_scip_fts_backfill; RELEASE SAVEPOINT sp_scip_fts_backfill;"
                } else {
                    "ROLLBACK;"
                });
                return Err(err);
            }
            conn.execute_batch(if use_savepoint {
                "RELEASE SAVEPOINT sp_scip_fts_backfill;"
            } else {
                "COMMIT;"
            })?;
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

    #[test]
    fn sqlite_deadline_guard_install_with_restore_reinstates_outer_deadline_on_inner_drop() {
        let conn = Connection::open_in_memory().unwrap();
        let outer_deadline = std::time::Instant::now() + std::time::Duration::from_millis(25);
        {
            let _outer = SqliteDeadlineGuard::install(&conn, Some(outer_deadline));
            {
                let expired_inner = std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_millis(5))
                    .unwrap_or_else(std::time::Instant::now);
                let _inner = SqliteDeadlineGuard::install_with_restore(
                    &conn,
                    Some(expired_inner),
                    Some(outer_deadline),
                );
                let inner_res: rusqlite::Result<i64> = conn.query_row(
                    "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 500000)
                     SELECT SUM(x) FROM cnt",
                    [],
                    |r| r.get(0),
                );
                let err = inner_res.expect_err("inner deadline must interrupt recursive query");
                assert!(is_sqlite_interrupted(&err), "expected SQLITE_INTERRUPT, got {err:?}");
            }
            // Inner guard dropped: outer deadline must be restored (NOT cleared!).
            let quick: i64 = conn
                .query_row("SELECT 42", [], |r| r.get(0))
                .expect("quick query must succeed while outer deadline still has remaining budget");
            assert_eq!(quick, 42);

            let long_res: rusqlite::Result<i64> = conn.query_row(
                "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 50000000)
                 SELECT SUM(x) FROM cnt",
                [],
                |r| r.get(0),
            );
            let err = long_res.expect_err("restored outer deadline must interrupt runaway query");
            assert!(is_sqlite_interrupted(&err), "expected SQLITE_INTERRUPT, got {err:?}");
        }
        // Outer guard dropped: connection must have no lingering progress handler.
        let clean: i64 = conn
            .query_row(
                "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 5000)
                 SELECT SUM(x) FROM cnt",
                [],
                |r| r.get(0),
            )
            .expect("connection must be clean after outer guard drops");
        assert_eq!(clean, 5000 * 5001 / 2);
    }

    #[test]
    fn path_stats_lru_cache_prevents_downgrade_and_evicts_superseded_versions() {
        use std::collections::{HashMap, HashSet};

        let cache = PathStatsLruCache::new();
        let make_stats = |ready: bool, path: &str| {
            Arc::new(super::super::code_search_paths::WorkspacePathStats {
                ubiquitous_path_tokens: HashSet::new(),
                ubiquitous_symbol_tokens: HashSet::new(),
                indexed_paths_lower: vec![path.to_string()],
                indexed_paths_raw_by_lower: HashMap::new(),
                symbol_df_ready: ready,
                has_fts: true,
                exceeds_small_cap: false,
                indexed_commit_sha: None,
            })
        };
        let key_v1 = PathStatsCacheKey {
            conn_id: 0,
            witness_epoch: 7,
            namespace: "ws:evict".to_string(),
            effective_egress: "cloud_llm",
            data_version: 1,
            schema_version: 3,
            write_epoch: 1,
        };
        let key_v1_local = PathStatsCacheKey {
            effective_egress: "strictly_local",
            ..key_v1.clone()
        };
        let key_v2 = PathStatsCacheKey {
            data_version: 2,
            ..key_v1.clone()
        };

        let ready_v1 = make_stats(true, "src/v1.rs");
        let partial_v1 = make_stats(false, "src/v1_partial.rs");
        let ready_local = make_stats(true, "src/local.rs");
        let ready_v2 = make_stats(true, "src/v2.rs");

        cache.insert(key_v1.clone(), Arc::clone(&ready_v1));
        cache.insert(key_v1_local.clone(), Arc::clone(&ready_local));
        // Inserting a partial entry at the same key must NOT downgrade an existing ready entry.
        cache.insert(key_v1.clone(), Arc::clone(&partial_v1));
        let got_v1 = cache.get(&key_v1).expect("v1 entry must remain");
        assert!(Arc::ptr_eq(&got_v1, &ready_v1), "ready entry must not be downgraded to partial");
        assert!(got_v1.symbol_df_ready);

        // Inserting a newer version at the same (namespace, effective_egress) must evict v1 while
        // preserving the strictly_local entry.
        cache.insert(key_v2.clone(), Arc::clone(&ready_v2));
        assert!(
            cache.get(&key_v1).is_none(),
            "superseded version for same namespace + egress must be evicted"
        );
        let got_v2 = cache.get(&key_v2).expect("v2 entry present");
        assert!(Arc::ptr_eq(&got_v2, &ready_v2));
        let got_local = cache.get(&key_v1_local).expect("other egress entry must remain");
        assert!(Arc::ptr_eq(&got_local, &ready_local));

        // A delayed older-version insert arriving after v2 must NOT evict v2 or re-insert v1.
        cache.insert(key_v1.clone(), Arc::clone(&ready_v1));
        assert!(
            cache.get(&key_v1).is_none(),
            "delayed older-version insert must be dropped when a newer version is already cached"
        );
        let still_v2 = cache.get(&key_v2).expect("v2 entry must remain intact");
        assert!(Arc::ptr_eq(&still_v2, &ready_v2));
    }

    #[test]
    fn sqlite_busy_and_timeout_cause_helpers_classify_transient_errors_only() {
        let busy = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            None,
        );
        let locked = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED),
            None,
        );
        let interrupted = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_INTERRUPT),
            None,
        );
        let corrupt = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            None,
        );

        assert!(is_sqlite_busy_or_locked(&busy));
        assert!(is_sqlite_busy_or_locked(&locked));
        assert!(!is_sqlite_busy_or_locked(&interrupted));
        assert!(!is_sqlite_busy_or_locked(&corrupt));

        assert!(is_sqlite_interrupted_or_busy(&busy));
        assert!(is_sqlite_interrupted_or_busy(&locked));
        assert!(is_sqlite_interrupted_or_busy(&interrupted));
        assert!(!is_sqlite_interrupted_or_busy(&corrupt));

        assert_eq!(CodeDbTimeoutCause::AcquireBusy.as_str(), "acquire_busy");
        assert_eq!(CodeDbTimeoutCause::AugmentTimeout.as_str(), "augment_timeout");
        assert_eq!(CodeDbTimeoutCause::AugmentBusy.as_str(), "augment_busy");
        assert_eq!(CodeDbTimeoutCause::PreStampTimeout.as_str(), "pre_stamp_timeout");
        assert_eq!(CodeDbTimeoutCause::PreStampBusy.as_str(), "pre_stamp_busy");
        assert_eq!(CodeDbTimeoutCause::PostEmbedTimeout.as_str(), "post_embed_timeout");
        assert_eq!(CodeDbTimeoutCause::PostEmbedBusy.as_str(), "post_embed_busy");
    }

    #[test]
    fn ensure_scip_symbols_fts_upgrades_legacy_tokenizer_and_excludes_crate_root_impl() {
        let conn = Connection::open_in_memory().expect("open mem");
        conn.execute_batch(crate::schema::CORTEX_CODE_SQLITE_DDL)
            .expect("ddl");
        // Simulate pre-upgrade `tokenize='unicode61'` table and old trigger.
        conn.execute_batch(
            "CREATE VIRTUAL TABLE scip_symbols_fts USING fts5(
                symbol, display_name, file_path, tokenize='unicode61'
             );
             CREATE TRIGGER trg_scip_symbols_fts_ai
             AFTER INSERT ON scip_symbols
             WHEN NEW.kind NOT IN ('Reference', 'Local', 'Parameter')
               AND NEW.symbol NOT LIKE 'local %'
               AND NEW.symbol NOT LIKE '%/impl#[%]'
               AND trim(NEW.display_name) != ''
             BEGIN
                 INSERT INTO scip_symbols_fts(rowid, symbol, display_name, file_path)
                 VALUES (NEW.rowid, NEW.symbol, NEW.display_name, NEW.file_path);
             END;",
        )
        .expect("legacy fts");

        conn.execute(
            "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, sensitivity)
             VALUES ('ns-tr', 'src/islem.rs', 'rust-analyzer cargo app 0.1.0 islem/islem_handler().', 'Function', 'islem_handler', 'public'),
                    ('ns-tr', 'src/lib.rs', 'rust-analyzer cargo app 0.1.0 impl#[RootType]', 'TypeAlias', '[RootType]', 'public')",
            [],
        )
        .expect("seed");

        ensure_scip_symbols_fts(&conn).expect("upgrade fts");

        let fts_sql: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'scip_symbols_fts'",
                [],
                |r| r.get(0),
            )
            .expect("fts sql");
        assert!(
            fts_sql.contains("remove_diacritics 2"),
            "upgraded FTS table must use remove_diacritics 2: {fts_sql}"
        );

        let fts_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM scip_symbols_fts", [], |r| r.get(0))
            .expect("count");
        assert_eq!(fts_count, 1, "crate-root impl#[RootType] must be excluded from FTS backfill");

        let matched: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM scip_symbols_fts WHERE scip_symbols_fts MATCH '\"işlem\"'",
                [],
                |r| r.get(0),
            )
            .expect("turkish match");
        assert_eq!(matched, 1, "remove_diacritics 2 must match Turkish işlem against ASCII islem_handler");
    }

    #[test]
    fn deadline_guard_clamps_and_restores_busy_timeout_including_nested_and_custom() {
        use std::time::{Duration, Instant};

        let conn = Connection::open_in_memory().expect("open mem");
        let read_busy_ms = |c: &Connection| -> i64 {
            c.query_row("PRAGMA busy_timeout;", [], |r| r.get(0))
                .expect("read busy_timeout")
        };

        conn.execute_batch("PRAGMA busy_timeout = 5000;")
            .expect("set 5000ms busy_timeout");
        assert_eq!(read_busy_ms(&conn), 5000);

        {
            let outer = SqliteDeadlineGuard::install(
                &conn,
                Some(Instant::now() + Duration::from_secs(1)),
            );
            let outer_ms = read_busy_ms(&conn);
            assert!(
                outer_ms <= 50,
                "outer deadline guard must clamp busy_timeout <= 50ms, got {outer_ms}"
            );
            {
                let _inner = SqliteDeadlineGuard::install_inner(
                    &outer,
                    Instant::now() + Duration::from_millis(8),
                );
                let inner_ms = read_busy_ms(&conn);
                assert!(
                    inner_ms <= 8,
                    "inner deadline guard must tighten busy_timeout <= 8ms, got {inner_ms}"
                );
            }
            let after_inner_ms = read_busy_ms(&conn);
            assert!(
                after_inner_ms <= 50 && after_inner_ms == outer_ms,
                "dropping inner guard must restore outer clamped busy_timeout ({outer_ms}ms), got {after_inner_ms}ms"
            );
        }
        assert_eq!(
            read_busy_ms(&conn),
            5000,
            "dropping outer guard must restore original 5000ms busy_timeout"
        );

        // Custom busy_timeout must also round-trip cleanly.
        conn.execute_batch("PRAGMA busy_timeout = 123;")
            .expect("set custom busy_timeout");
        {
            let _guard = SqliteDeadlineGuard::install(
                &conn,
                Some(Instant::now() + Duration::from_millis(30)),
            );
            assert!(read_busy_ms(&conn) <= 30);
        }
        assert_eq!(read_busy_ms(&conn), 123);

        // Tighter pre-existing busy_timeout (5ms) must never be widened by outer or inner guards.
        conn.execute_batch("PRAGMA busy_timeout = 5;")
            .expect("set tight busy_timeout");
        {
            let outer = SqliteDeadlineGuard::install(
                &conn,
                Some(Instant::now() + Duration::from_millis(40)),
            );
            assert_eq!(read_busy_ms(&conn), 5);
            {
                let _inner = SqliteDeadlineGuard::install_inner(
                    &outer,
                    Instant::now() + Duration::from_millis(2),
                );
                assert!(read_busy_ms(&conn) <= 2);
            }
            assert_eq!(read_busy_ms(&conn), 5);
        }
        assert_eq!(read_busy_ms(&conn), 5);

        // A no-op guard (`deadline_opt = None`) must not clear a caller's active progress_handler.
        conn.progress_handler(1, Some(|| true));
        {
            let _noop = SqliteDeadlineGuard::install(&conn, None);
        }
        let interrupted = conn.query_row("SELECT 1;", [], |r| r.get::<_, i64>(0));
        assert!(
            matches!(interrupted, Err(ref e) if is_sqlite_interrupted(e)),
            "None-deadline guard drop must preserve pre-existing progress_handler, got {interrupted:?}"
        );
        conn.progress_handler(0, None::<fn() -> bool>);
    }
}
