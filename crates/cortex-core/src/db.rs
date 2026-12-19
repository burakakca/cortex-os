//! SQLite WAL connection pool with mandatory per-connection PRAGMA init hook (`AC-01.2`, `AC-01.3`),
//! additive `schema_migrations`, `scip_symbols_fts`, and `events.sqlite` (`EventsStore`).

#![forbid(unsafe_code)]

pub mod code_migrations;
pub mod code_search;
pub(crate) mod code_search_paths;
pub(crate) mod code_search_rank;
pub(crate) mod code_search_stats;
pub(crate) mod code_search_store;
pub(crate) mod code_search_warmup;
pub mod edges_ops;
pub mod events_store;
pub mod maintenance;
pub mod migration_v5;
pub mod migrations;
pub mod nodes;
pub mod promote_tx;
pub mod revoked;
pub mod runtime_guard;
pub mod shadow_ops;

pub use code_migrations::migrate_code_db_namespace_isolation;
pub use code_search::{
    CodeContextSymbolHit, CodeDbCacheStamp, SCIP_SYMBOLS_FTS_DDL, bump_code_db_write_epoch,
    ensure_scip_symbols_fts, lookup_scip_symbol_exact_or_query, query_code_db_cache_stamp,
    query_code_db_cache_stamp_for_pool, search_code_symbols, upsert_scip_relationship,
    upsert_scip_relationship_for_namespace, upsert_scip_symbol, upsert_scip_symbol_for_namespace,
};
pub use edges_ops::{
    clear_pending_compaction_ops, enqueue_outbox_with_inherited_sensitivity, get_edge_by_id,
    get_transcript_watermark, get_transcript_watermark_with_path, insert_edge, list_active_edges,
    list_edges_since_wal_seq, log_pending_compaction_op, upsert_transcript_watermark,
};
pub use events_store::{
    DEFAULT_EVENTS_RETENTION_DAYS, EventsStore, GovernanceEventRecord, QueuedEventEnvelope,
    TokenStatsSummary, TokenSurfaceBreakdown, TokenUsageEventRecord, append_event_jsonl_line,
    grant_audit_action,
};
pub use maintenance::{
    GcMaintenanceReport, batch_insert_nodes_immediate, batch_insert_nodes_immediate_attested,
    run_cortex_gc,
};
pub use migration_v5::{backup_sqlite_pre_v5, restore_pre_v5_backup};
pub use migrations::{
    HitlApprovalRecord, MIGRATION_001_HITL_APPROVALS_DDL,
    MIGRATION_002_HARDEN_NODES_HITL_TRIGGERS_DDL, MIGRATION_004_V4_TRIGGERS_AND_INDEXES_DDL,
    PendingMigrationInfo, SCHEMA_MIGRATIONS_DDL, SchemaMigrationRecord, apply_pending_migrations,
    backup_sqlite_pre_v4, count_hitl_approvals_for_mutation, list_applied_migrations,
    list_hitl_approvals_for_mutation, pending_migrations, record_hitl_approval,
    restore_pre_v4_backup, run_cortex_migrations,
};
pub use nodes::{
    ApprovalAttestation, DEFAULT_REVOKED_DECISIONS_LIMIT, PendingHitlMutationRow,
    approve_hitl_mutation, deprecate_node, get_hitl_mutation_row, get_hitl_mutation_target_uid,
    get_node_by_namespace_and_uid, get_node_by_uid, has_approved_hitl_for_uid,
    list_nodes_by_namespace_and_uid_ci, namespace_has_uid_ci,
    has_pending_hitl_mutation_for_namespace, has_verified_hitl_lineage_for_uid, insert_node,
    insert_node_attested, list_active_recall_nodes, list_nodes_since_wal_seq,
    list_pending_hitl_mutations, list_revoked_decisions, promote_provisional_teach_rule,
    promote_provisional_teach_rule_in_namespace, read_cortex_meta, reject_hitl_mutation,
    request_hitl_mutation, request_hitl_mutation_for_namespace,
    request_hitl_mutation_for_namespace_v5, request_hitl_mutation_for_namespace_v5_if_absent,
    search_revoked_decisions_relevant,
    search_revoked_decisions_strict, set_snapshot_epoch,
};
pub use promote_tx::{
    PromoteTeachRuleOutcome, PromoteTeachRuleRequest, apply_promotion_outcome_to_rcu,
    promote_teach_rule_atomic, promote_teach_rule_in_tx, validate_supersedes_target_in_namespace,
};
pub use runtime_guard::{
    RuntimeCapabilityTier, ScopedRuntimeCapabilityGuard, effective_runtime_capability,
    enforce_ml_model_load_allowed, enforce_sqlite_open_allowed, enter_scoped_runtime_capability,
    process_runtime_capability, set_process_runtime_capability,
};
pub use shadow_ops::{
    MAX_SHADOW_GENERATIONS, SHADOW_CONSOLIDATE_LEGACY_DOMAIN, SHADOW_PROMOTE_DOMAIN,
    ShadowCandidateRow, ShadowPromotionRequest, ShadowPromotionResult, ShadowRelatedEvidence,
    ShadowUpsertInput, ShadowUpsertOutcome, canonicalize_shadow_utc_iso, decode_embedding_q8,
    encode_embedding_q8, get_shadow_candidate_by_namespace_and_id,
    get_unpromoted_active_shadow_candidate_by_id, list_shadow_candidates,
    prune_expired_shadow_candidates, stage_shadow_promotion,
    upsert_or_corroborate_shadow_candidate, upsert_or_corroborate_shadow_candidate_with_stats,
};

use crate::schema::{
    CONNECTION_INIT_PRAGMAS, CORTEX_CODE_SQLITE_DDL, CORTEX_SCHEMA_VERSION, CORTEX_SQLITE_DDL,
    NodeRecord,
};
use crate::tensor::active_quant_profile_id;
use rusqlite::{Connection, OpenFlags, params};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

static MEM_DB_COUNTER: AtomicU64 = AtomicU64::new(1);
static POOL_CONN_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_pool_conn_id() -> u64 {
    POOL_CONN_ID_COUNTER.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionPragmaState {
    pub foreign_keys: i64,
    pub recursive_triggers: i64,
    pub synchronous: i64,
    pub busy_timeout: i64,
    pub journal_mode: String,
}

/// Apply the mandatory connection-init PRAGMA block (§4.2).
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

const READONLY_CONNECTION_PRAGMAS: &str = "\
PRAGMA query_only = ON;
PRAGMA busy_timeout = 5000;
";

#[derive(Debug, Clone)]
enum DbTarget {
    File(PathBuf),
    ReadOnlyFile(PathBuf),
    SharedMemoryUri(String),
}

fn query_conn_mutation_counters(conn: &Connection) -> (i64, i64) {
    let total_changes = conn
        .query_row("SELECT total_changes();", [], |r| r.get(0))
        .unwrap_or(0);
    let schema_version = conn
        .query_row("PRAGMA schema_version;", [], |r| r.get(0))
        .unwrap_or(0);
    (total_changes, schema_version)
}

fn capture_file_id_for_target(target: &DbTarget) -> Option<(u64, u64)> {
    match target {
        DbTarget::File(path) => code_search_warmup::capture_db_file_identity(path),
        DbTarget::ReadOnlyFile(_) | DbTarget::SharedMemoryUri(_) => None,
    }
}

type IdlePoolEntry = (u64, i64, i64, Option<(u64, u64)>, Connection);

struct PoolInner {
    idle: Vec<IdlePoolEntry>,
    total_created: usize,
    max_size: usize,
}

/// Bounded SQLite connection pool guaranteeing `CONNECTION_INIT_PRAGMAS` on every connection
/// creation and checkout (`on_acquire`).
#[derive(Clone)]
pub struct SqlitePool {
    target: DbTarget,
    write_epoch: Arc<AtomicU64>,
    track_write_epoch: bool,
    /// Declared before `path_stats_cache` and `state` so dropping the final pool or checkout
    /// drains background warmup workers before closing the witness and pooled handles.
    warmup_lifecycle: Arc<code_search_warmup::WarmupLifecycle>,
    path_stats_cache: Arc<code_search_store::PathStatsLruCache>,
    state: Arc<(Mutex<PoolInner>, Condvar)>,
    /// Keeps shared-memory databases alive for the lifetime of the pool even if idle connections drain.
    _anchor: Option<Arc<Mutex<Connection>>>,
}

struct PoolSlotGuard {
    state: Arc<(Mutex<PoolInner>, Condvar)>,
    armed: bool,
}

impl PoolSlotGuard {
    fn new(state: Arc<(Mutex<PoolInner>, Condvar)>) -> Self {
        Self { state, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PoolSlotGuard {
    fn drop(&mut self) {
        if self.armed {
            let (lock, cvar) = &*self.state;
            let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
            g.total_created = g.total_created.saturating_sub(1);
            cvar.notify_one();
        }
    }
}

pub struct PooledConnection {
    conn_id: u64,
    is_in_memory: bool,
    file_id: Option<(u64, u64)>,
    checkout_total_changes: i64,
    checkout_schema_version: i64,
    track_write_epoch: bool,
    write_epoch: Arc<AtomicU64>,
    warmup_lifecycle: Arc<code_search_warmup::WarmupLifecycle>,
    path_stats_cache: Arc<code_search_store::PathStatsLruCache>,
    conn: Option<Connection>,
    state: Arc<(Mutex<PoolInner>, Condvar)>,
}

impl PooledConnection {
    #[inline]
    pub fn conn_id(&self) -> u64 {
        self.conn_id
    }

    #[inline]
    pub fn is_in_memory(&self) -> bool {
        self.is_in_memory
    }

    #[inline]
    pub(crate) fn file_id(&self) -> Option<(u64, u64)> {
        self.file_id
    }

    /// Pool-local monotonic write epoch incremented whenever a connection checked out from this
    /// pool returns with altered `total_changes()` or `PRAGMA schema_version`.
    #[inline]
    pub fn pool_write_epoch(&self) -> u64 {
        self.write_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn checkout_total_changes(&self) -> i64 {
        self.checkout_total_changes
    }

    #[inline]
    pub(crate) fn checkout_schema_version(&self) -> i64 {
        self.checkout_schema_version
    }

    #[inline]
    pub(crate) fn tracks_write_epoch(&self) -> bool {
        self.track_write_epoch
    }

    #[inline]
    pub(crate) fn path_stats_cache(&self) -> &code_search_store::PathStatsLruCache {
        &self.path_stats_cache
    }

    #[inline]
    pub(crate) fn is_path_stats_warmup_in_flight(
        &self,
        namespace: &str,
        effective_egress: &'static str,
    ) -> bool {
        self.warmup_lifecycle
            .control()
            .is_key_in_flight(namespace, effective_egress)
    }

    #[inline]
    pub(crate) fn trigger_path_stats_warmup(&self, namespace: &str, effective_egress: &'static str) {
        code_search_warmup::spawn_path_stats_warmup(
            self.warmup_lifecycle.control(),
            &self.path_stats_cache,
            namespace,
            effective_egress,
            false,
        );
    }
}

impl Deref for PooledConnection {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("pooled connection active")
    }
}

impl DerefMut for PooledConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.conn.as_mut().expect("pooled connection active")
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            // Defensively clear any active SQLite progress handler before returning the handle
            // to the idle pool so an expired deadline can never poison subsequent checkouts.
            conn.progress_handler(0, None::<fn() -> bool>);
            let (tc, sv) = if self.track_write_epoch {
                let (cur_tc, cur_sv) = query_conn_mutation_counters(&conn);
                if cur_tc != self.checkout_total_changes || cur_sv != self.checkout_schema_version {
                    self.write_epoch.fetch_add(1, Ordering::Release);
                }
                (cur_tc, cur_sv)
            } else {
                (self.checkout_total_changes, self.checkout_schema_version)
            };
            let (lock, cvar) = &*self.state;
            if let Ok(mut guard) = lock.lock() {
                guard
                    .idle
                    .push((self.conn_id, tc, sv, self.file_id, conn));
                cvar.notify_one();
            }
        }
    }
}

impl SqlitePool {
    fn open_raw_connection(target: &DbTarget) -> rusqlite::Result<Connection> {
        let label = match target {
            DbTarget::File(path) => path.display().to_string(),
            DbTarget::ReadOnlyFile(path) => format!("readonly:{}", path.display()),
            DbTarget::SharedMemoryUri(uri) => uri.clone(),
        };
        enforce_sqlite_open_allowed(&label)?;
        match target {
            DbTarget::File(path) => {
                let conn = Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_WRITE
                        | OpenFlags::SQLITE_OPEN_CREATE
                        | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                apply_connection_init_hook(&conn)?;
                Ok(conn)
            }
            DbTarget::ReadOnlyFile(path) => {
                let conn = Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                conn.execute_batch(READONLY_CONNECTION_PRAGMAS)?;
                Ok(conn)
            }
            DbTarget::SharedMemoryUri(uri) => {
                let conn = Connection::open_with_flags(
                    uri,
                    OpenFlags::SQLITE_OPEN_READ_WRITE
                        | OpenFlags::SQLITE_OPEN_CREATE
                        | OpenFlags::SQLITE_OPEN_URI
                        | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                apply_connection_init_hook(&conn)?;
                Ok(conn)
            }
        }
    }

    fn init_cortex_schema(conn: &Connection, is_file: bool) -> rusqlite::Result<()> {
        let existing_tables: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        let is_fresh_db = existing_tables == 0;
        if is_fresh_db {
            // Enable `INCREMENTAL` auto-vacuum before creating the first table (`C4`, `M14`).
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
            // Seed initial `cortex_meta.model_id` with canonical target neural `active_quant_profile_id()`
            // (`MODEL_ID_CANDLE_F16` / `MODEL_ID_ORT_QINT8` / `MODEL_ID_TRACT_QINT8`);
            // `CortexEngine::open_with_embedder` reconciles this to the live active `embedder.model_id()`.
            conn.execute(
                "INSERT OR IGNORE INTO cortex_meta (id, schema_version, model_id, next_wal_seq, snapshot_epoch)
                 VALUES (1, ?1, ?2, 1, 0);",
                params![CORTEX_SCHEMA_VERSION, active_quant_profile_id()],
            )?;
            conn.execute_batch(CORTEX_SQLITE_DDL)?;
            conn.execute_batch(crate::schema_v5::SHADOW_RULE_CANDIDATES_DDL)?;
            migrations::run_cortex_migrations_fresh(conn)?;
        } else {
            let has_nodes: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nodes')",
                [],
                |r| r.get(0),
            )?;
            if !has_nodes {
                conn.execute_batch(CORTEX_SQLITE_DDL)?;
                conn.execute_batch(crate::schema_v5::SHADOW_RULE_CANDIDATES_DDL)?;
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
            // Seed initial `cortex_meta.model_id` with canonical target neural `active_quant_profile_id()`
            // (`MODEL_ID_CANDLE_F16` / `MODEL_ID_ORT_QINT8` / `MODEL_ID_TRACT_QINT8`);
            // `CortexEngine::open_with_embedder` reconciles this to the live active `embedder.model_id()`.
            conn.execute(
                "INSERT OR IGNORE INTO cortex_meta (id, schema_version, model_id, next_wal_seq, snapshot_epoch)
                 VALUES (1, ?1, ?2, 1, 0);",
                params![CORTEX_SCHEMA_VERSION, active_quant_profile_id()],
            )?;
            run_cortex_migrations(conn)?;
            // Ensure any additive tables (e.g. `outbox_queue`, `transcript_watermarks`, `shadow_rule_candidates`) exist.
            conn.execute_batch(CORTEX_SQLITE_DDL)?;
            conn.execute_batch(crate::schema_v5::SHADOW_RULE_CANDIDATES_DDL)?;
        }
        Ok(())
    }

    fn init_code_schema(conn: &Connection, is_file: bool) -> rusqlite::Result<()> {
        if is_file {
            let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))?;
        }
        apply_connection_init_hook(conn)?;
        let _ = migrate_code_db_namespace_isolation(conn)?;
        conn.execute_batch(CORTEX_CODE_SQLITE_DDL)?;
        ensure_scip_symbols_fts(conn)?;
        Ok(())
    }

    /// Open a file-backed `cortex.sqlite` pool in WAL mode with frozen §4.3 DDL + additive migrations.
    pub fn open_cortex(path: &Path, max_connections: usize) -> rusqlite::Result<Self> {
        enforce_sqlite_open_allowed(&path.display().to_string())?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let max_size = max_connections.max(1);
        let target = DbTarget::File(path.to_path_buf());
        let init_conn = Self::open_raw_connection(&target)?;
        Self::init_cortex_schema(&init_conn, true)?;

        Ok(Self {
            target,
            write_epoch: Arc::new(AtomicU64::new(1)),
            track_write_epoch: false,
            warmup_lifecycle: Arc::new(code_search_warmup::WarmupLifecycle::new()),
            path_stats_cache: Arc::new(code_search_store::PathStatsLruCache::new()),
            state: Arc::new((
                Mutex::new(PoolInner {
                    idle: vec![(next_pool_conn_id(), 0, 0, None, init_conn)],
                    total_created: 1,
                    max_size,
                }),
                Condvar::new(),
            )),
            _anchor: None,
        })
    }

    /// Open a strictly read-only file-backed `cortex.sqlite` pool (`SQLITE_OPEN_READ_ONLY |
    /// SQLITE_OPEN_NO_MUTEX` + `PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;`) for
    /// zero-contention concurrent readers.
    pub fn open_cortex_readonly(path: &Path, max_connections: usize) -> rusqlite::Result<Self> {
        let max_size = max_connections.max(1);
        let target = DbTarget::ReadOnlyFile(path.to_path_buf());
        let init_conn = Self::open_raw_connection(&target)?;

        Ok(Self {
            target,
            write_epoch: Arc::new(AtomicU64::new(1)),
            track_write_epoch: false,
            warmup_lifecycle: Arc::new(code_search_warmup::WarmupLifecycle::new()),
            path_stats_cache: Arc::new(code_search_store::PathStatsLruCache::new()),
            state: Arc::new((
                Mutex::new(PoolInner {
                    idle: vec![(next_pool_conn_id(), 0, 0, None, init_conn)],
                    total_created: 1,
                    max_size,
                }),
                Condvar::new(),
            )),
            _anchor: None,
        })
    }

    /// Open an isolated shared-memory `cortex.sqlite` pool for fast concurrent unit tests.
    pub fn open_cortex_in_memory(max_connections: usize) -> rusqlite::Result<Self> {
        let id = MEM_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let uri = format!("file:cortex_mem_{id}?mode=memory&cache=shared");
        let max_size = max_connections.max(1);
        let target = DbTarget::SharedMemoryUri(uri);
        let anchor_conn = Self::open_raw_connection(&target)?;
        Self::init_cortex_schema(&anchor_conn, false)?;

        Ok(Self {
            target,
            write_epoch: Arc::new(AtomicU64::new(1)),
            track_write_epoch: false,
            warmup_lifecycle: Arc::new(code_search_warmup::WarmupLifecycle::new()),
            path_stats_cache: Arc::new(code_search_store::PathStatsLruCache::new()),
            state: Arc::new((
                Mutex::new(PoolInner {
                    idle: Vec::new(),
                    total_created: 0,
                    max_size,
                }),
                Condvar::new(),
            )),
            _anchor: Some(Arc::new(Mutex::new(anchor_conn))),
        })
    }

    /// Open a file-backed `cortex_code.sqlite` pool in WAL mode with frozen §4.4 DDL + `scip_symbols_fts`.
    pub fn open_code(path: &Path, max_connections: usize) -> rusqlite::Result<Self> {
        enforce_sqlite_open_allowed(&path.display().to_string())?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let max_size = max_connections.max(1);
        let target = DbTarget::File(path.to_path_buf());
        let init_conn = Self::open_raw_connection(&target)?;
        Self::init_code_schema(&init_conn, true)?;
        let (init_tc, init_sv) = query_conn_mutation_counters(&init_conn);
        let init_file_id = code_search_warmup::capture_db_file_identity(path);
        let write_epoch = Arc::new(AtomicU64::new(1));
        let path_stats_cache = Arc::new(code_search_store::PathStatsLruCache::open_with_witness(
            path,
            Arc::clone(&write_epoch),
        ));

        Ok(Self {
            target,
            write_epoch,
            track_write_epoch: true,
            warmup_lifecycle: Arc::new(code_search_warmup::WarmupLifecycle::new()),
            path_stats_cache,
            state: Arc::new((
                Mutex::new(PoolInner {
                    idle: vec![(next_pool_conn_id(), init_tc, init_sv, init_file_id, init_conn)],
                    total_created: 1,
                    max_size,
                }),
                Condvar::new(),
            )),
            _anchor: None,
        })
    }

    /// Open an isolated shared-memory `cortex_code.sqlite` pool for unit tests.
    pub fn open_code_in_memory(max_connections: usize) -> rusqlite::Result<Self> {
        let id = MEM_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let uri = format!("file:cortex_code_mem_{id}?mode=memory&cache=shared");
        let max_size = max_connections.max(1);
        let target = DbTarget::SharedMemoryUri(uri);
        let anchor_conn = Self::open_raw_connection(&target)?;
        Self::init_code_schema(&anchor_conn, false)?;

        Ok(Self {
            target,
            write_epoch: Arc::new(AtomicU64::new(1)),
            track_write_epoch: true,
            warmup_lifecycle: Arc::new(code_search_warmup::WarmupLifecycle::new()),
            path_stats_cache: Arc::new(code_search_store::PathStatsLruCache::new()),
            state: Arc::new((
                Mutex::new(PoolInner {
                    idle: Vec::new(),
                    total_created: 0,
                    max_size,
                }),
                Condvar::new(),
            )),
            _anchor: Some(Arc::new(Mutex::new(anchor_conn))),
        })
    }

    /// Acquire a connection from the pool, strictly enforcing `CONNECTION_INIT_PRAGMAS` on checkout.
    /// Wraps slot reservation in an RAII [`PoolSlotGuard`] so init-hook or open errors never leak
    /// pool permits (`M14`).
    pub fn acquire(&self) -> rusqlite::Result<PooledConnection> {
        let is_in_memory = matches!(self.target, DbTarget::SharedMemoryUri(_));
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some((conn_id, tc, sv, file_id, conn)) = guard.idle.pop() {
                let mut slot_guard = PoolSlotGuard::new(Arc::clone(&self.state));
                drop(guard);
                match &self.target {
                    DbTarget::ReadOnlyFile(_) => {
                        conn.execute_batch(READONLY_CONNECTION_PRAGMAS)?;
                    }
                    DbTarget::File(_) | DbTarget::SharedMemoryUri(_) => {
                        apply_connection_init_hook(&conn)?;
                    }
                }
                let checkout_sv = if self.track_write_epoch {
                    conn.query_row("PRAGMA schema_version;", [], |r| r.get(0))?
                } else {
                    sv
                };
                slot_guard.disarm();
                return Ok(PooledConnection {
                    conn_id,
                    is_in_memory,
                    file_id,
                    checkout_total_changes: tc,
                    checkout_schema_version: checkout_sv,
                    track_write_epoch: self.track_write_epoch,
                    write_epoch: Arc::clone(&self.write_epoch),
                    warmup_lifecycle: Arc::clone(&self.warmup_lifecycle),
                    path_stats_cache: Arc::clone(&self.path_stats_cache),
                    conn: Some(conn),
                    state: Arc::clone(&self.state),
                });
            }
            if guard.total_created < guard.max_size {
                guard.total_created += 1;
                let mut slot_guard = PoolSlotGuard::new(Arc::clone(&self.state));
                drop(guard);
                let id_before = if self.track_write_epoch {
                    capture_file_id_for_target(&self.target)
                } else {
                    None
                };
                let conn = Self::open_raw_connection(&self.target)?;
                let file_id = if self.track_write_epoch {
                    let id_after = capture_file_id_for_target(&self.target);
                    if id_before.is_some() && id_before == id_after {
                        id_after
                    } else {
                        None
                    }
                } else {
                    None
                };
                let (tc, sv) = if self.track_write_epoch {
                    query_conn_mutation_counters(&conn)
                } else {
                    (0, 0)
                };
                let conn_id = next_pool_conn_id();
                slot_guard.disarm();
                return Ok(PooledConnection {
                    conn_id,
                    is_in_memory,
                    file_id,
                    checkout_total_changes: tc,
                    checkout_schema_version: sv,
                    track_write_epoch: self.track_write_epoch,
                    write_epoch: Arc::clone(&self.write_epoch),
                    warmup_lifecycle: Arc::clone(&self.warmup_lifecycle),
                    path_stats_cache: Arc::clone(&self.path_stats_cache),
                    conn: Some(conn),
                    state: Arc::clone(&self.state),
                });
            }
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Spawn a non-blocking singleflight background warmup for `(namespace, egress_mode)` in
    /// `PathStatsLruCache`. If a worker is already scanning the same key, marks it for a bounded
    /// post-mutation rescan so freshly ingested SCIP symbols are never skipped.
    pub fn spawn_path_stats_warmup(&self, namespace: &str, egress_mode: &str) {
        code_search_warmup::spawn_path_stats_warmup(
            self.warmup_lifecycle.control(),
            &self.path_stats_cache,
            namespace,
            egress_mode,
            true,
        );
    }

    /// Spawn a single non-blocking daemon startup pre-warm worker over real indexed namespaces
    /// from `scip_meta` (optionally sorting `priority_namespace` first) across `egress_modes`.
    pub fn spawn_startup_path_stats_prewarm(
        &self,
        priority_namespace: Option<String>,
        egress_modes: &[&'static str],
        max_namespaces: usize,
    ) {
        code_search_warmup::spawn_startup_path_stats_prewarm(
            self.warmup_lifecycle.control(),
            &self.path_stats_cache,
            priority_namespace,
            egress_modes,
            max_namespaces,
        );
    }

    /// Cooperatively cancel and drain active background path-stats warmup workers up to `timeout`.
    pub fn cancel_and_drain_warmups(&self, timeout: Duration) {
        self.warmup_lifecycle.control().cancel_and_drain(timeout);
    }

    /// Search `DEPRECATED` verified decisions matching `query` via `nodes_fts` first, backfilling
    /// up to `limit` (defaults to `4` when `0` is not desired by caller; `limit == 0` returns empty)
    /// with the most recent `DEPRECATED` decisions in `namespace`.
    pub fn search_revoked_decisions_relevant(
        &self,
        namespace: &str,
        query: &str,
        limit: usize,
    ) -> rusqlite::Result<Vec<NodeRecord>> {
        let conn = self.acquire()?;
        nodes::search_revoked_decisions_relevant(&conn, namespace, query, "strictly_local", limit)
    }

    /// Strictly relevance-gated lookup of `DEPRECATED` verified decisions (zero unrelated backfill
    /// on non-empty queries; falls back to recent revoked only when `query.trim().is_empty()`).
    pub fn search_revoked_decisions_strict(
        &self,
        namespace: &str,
        query: &str,
        limit: usize,
    ) -> rusqlite::Result<Vec<NodeRecord>> {
        let conn = self.acquire()?;
        nodes::search_revoked_decisions_strict(&conn, namespace, query, "strictly_local", limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m14_pool_slot_guard_releases_permit_on_open_or_init_error() {
        let dir = std::env::temp_dir().join(format!("cx_pool_raii_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let missing_readonly = dir.join("does_not_exist.sqlite");

        // Build a max_size=1 pool pointing at a non-existent ReadOnlyFile so `open_raw_connection` fails.
        let pool = SqlitePool {
            target: DbTarget::ReadOnlyFile(missing_readonly),
            write_epoch: Arc::new(AtomicU64::new(1)),
            track_write_epoch: false,
            warmup_lifecycle: Arc::new(code_search_warmup::WarmupLifecycle::new()),
            path_stats_cache: Arc::new(code_search_store::PathStatsLruCache::default()),
            state: Arc::new((
                Mutex::new(PoolInner {
                    idle: Vec::new(),
                    total_created: 0,
                    max_size: 1,
                }),
                Condvar::new(),
            )),
            _anchor: None,
        };

        // Call acquire() multiple times: if `PoolSlotGuard` leaked on Err, the 2nd call would deadlock!
        for _ in 0..5 {
            assert!(pool.acquire().is_err());
            let guard = pool.state.0.lock().unwrap();
            assert_eq!(guard.total_created, 0, "failed acquire must never leak a pool slot");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn code_pool_write_epoch_is_isolated_per_pool_and_tracks_dml_and_ddl() {
        let pool_a = SqlitePool::open_code_in_memory(2).expect("pool a");
        let pool_b = SqlitePool::open_code_in_memory(2).expect("pool b");

        let epoch_a0 = pool_a.acquire().expect("a0").pool_write_epoch();
        // Read-only checkout on pool_a must NOT bump epoch_a.
        assert_eq!(pool_a.acquire().expect("a1").pool_write_epoch(), epoch_a0);

        // Mutating pool_b must NOT bump pool_a's write epoch.
        {
            let conn_b = pool_b.acquire().expect("b");
            upsert_scip_symbol_for_namespace(
                &conn_b,
                "ns-b",
                crate::schema::Sensitivity::Shareable,
                &crate::schema::ScipSymbol {
                    file_path: "src/b.rs".to_string(),
                    symbol: "app b/fn_b().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "fn_b".to_string(),
                    doc_summary: None,
                },
            )
            .expect("upsert b");
        }
        assert_eq!(
            pool_a.acquire().expect("a2").pool_write_epoch(),
            epoch_a0,
            "writes on pool_b must never invalidate pool_a"
        );

        // DML on pool_a bumps pool_a's write epoch on connection return.
        {
            let conn_a = pool_a.acquire().expect("a dml");
            upsert_scip_symbol_for_namespace(
                &conn_a,
                "ns-a",
                crate::schema::Sensitivity::Shareable,
                &crate::schema::ScipSymbol {
                    file_path: "src/a.rs".to_string(),
                    symbol: "app a/fn_a().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "fn_a".to_string(),
                    doc_summary: None,
                },
            )
            .expect("upsert a");
        }
        let epoch_a1 = pool_a.acquire().expect("a3").pool_write_epoch();
        assert!(epoch_a1 > epoch_a0, "DML on pool_a must bump pool_a write epoch");

        // DDL on pool_a also bumps pool_a's write epoch on connection return.
        {
            let conn_a = pool_a.acquire().expect("a ddl");
            conn_a
                .execute_batch("CREATE TABLE IF NOT EXISTS _epoch_probe (id INTEGER PRIMARY KEY);")
                .expect("ddl");
        }
        let epoch_a2 = pool_a.acquire().expect("a4").pool_write_epoch();
        assert!(epoch_a2 > epoch_a1, "DDL on pool_a must bump pool_a write epoch");
    }
}
