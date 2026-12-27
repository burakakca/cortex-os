//! SQLite WAL connection pool with mandatory per-connection PRAGMA init hook (`AC-01.2`, `AC-01.3`),
//! additive `schema_migrations`, `scip_symbols_fts`, and `events.sqlite` (`EventsStore`).

#![forbid(unsafe_code)]

pub mod adr_epistemic_ops;
pub mod code_migrations;
pub mod code_search;
pub(crate) mod code_search_exact;
pub(crate) mod code_search_paths;
pub(crate) mod code_search_rank;
pub(crate) mod code_search_stats;
pub(crate) mod code_search_store;
pub(crate) mod code_search_warmup;
pub mod conflicts_ops;
pub mod edges_ops;
pub mod events_store;
pub mod maintenance;
pub mod migration_v5;
pub mod migration_v6;
pub mod migrations;
pub mod nodes;
mod pool_init;
pub mod promote_tx;
pub mod reject_tx;
pub mod revoked;
pub mod runtime_guard;
pub mod shadow_ops;

pub use pool_init::{
    ConnectionPragmaState, apply_connection_init_hook, query_connection_pragmas,
};
use pool_init::{
    READONLY_CONNECTION_PRAGMAS, init_code_schema, init_cortex_schema,
    query_conn_mutation_counters, try_query_conn_mutation_counters,
};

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
pub use migration_v6::{backup_sqlite_pre_v6, restore_pre_v6_backup};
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
    promote_provisional_teach_rule_in_namespace, read_cortex_meta,
    reconstruct_node_at_revision_for_hitl, reject_hitl_mutation,
    reject_hitl_mutation_in_namespace, request_hitl_mutation, request_hitl_mutation_for_namespace,
    request_hitl_mutation_for_namespace_v5, request_hitl_mutation_for_namespace_v5_if_absent,
    search_revoked_decisions_relevant,
    search_revoked_decisions_strict, set_snapshot_epoch,
};
pub use promote_tx::{
    PromoteTeachRuleOutcome, PromoteTeachRuleRequest, apply_promotion_outcome_to_rcu,
    apply_promotion_outcome_to_rcu_checked, promote_teach_rule_atomic, promote_teach_rule_in_tx,
    validate_supersedes_target_for_node_type_in_namespace, validate_supersedes_target_in_namespace,
};
pub use runtime_guard::{
    RuntimeCapabilityTier, ScopedRuntimeCapabilityGuard, effective_runtime_capability,
    enforce_ml_model_load_allowed, enforce_sqlite_open_allowed, enter_scoped_runtime_capability,
    process_runtime_capability, set_process_runtime_capability,
};
pub use shadow_ops::{
    MAX_RELATED_PENDING_SIBLINGS, MAX_SHADOW_GENERATIONS, MAX_SHADOW_VARIANT_SIBLINGS,
    PriorLifecycleVerdict, RecentRejectedProvisionalNode, RejectedBodyEmbeddingCache,
    SHADOW_CONSOLIDATE_LEGACY_DOMAIN, SHADOW_PROMOTE_DOMAIN, SHADOW_RECENT_REJECTED_SCAN_LIMIT,
    SHADOW_REJECTION_COOLDOWN_DAYS, SHADOW_REJECTION_COOLDOWN_SECS, SemanticRejectedMatch,
    ShadowCandidateRow, ShadowCorroborationSummary, ShadowPromotionRequest, ShadowPromotionResult,
    ShadowRelatedEvidence, ShadowSemanticScanState, ShadowUpsertCheckedOutcome, ShadowUpsertInput,
    ShadowUpsertOutcome, ShadowVariantSiblingRow, StagedShadowEvidenceInput, UGateIngestGuard,
    build_staged_shadow_evidence_json, canonicalize_shadow_utc_iso,
    compute_shadow_corroboration_map, decode_embedding_q8, decode_embedding_q8_any_dim,
    deterministic_lifecycle_uids, encode_embedding_q8, get_shadow_candidate_by_namespace_and_id,
    get_unpromoted_active_shadow_candidate_by_id, is_shadow_cooldown_scan_deferred_error,
    is_shadow_promotion_live, list_recent_rejected_provisional_nodes, list_shadow_candidates,
    list_unpromoted_shadow_candidates, preview_shadow_promotion_candidate,
    prune_expired_shadow_candidates, resolve_prior_lifecycle_in_tx,
    scan_semantic_rejected_matches_out_of_lock, stage_shadow_promotion,
    upsert_or_corroborate_shadow_candidate, upsert_or_corroborate_shadow_candidate_checked,
    upsert_or_corroborate_shadow_candidate_with_stats,
};

use crate::schema::NodeRecord;
use rusqlite::{Connection, OpenFlags};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

static MEM_DB_COUNTER: AtomicU64 = AtomicU64::new(1);
static POOL_CONN_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_pool_conn_id() -> u64 {
    POOL_CONN_ID_COUNTER.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, Clone)]
enum DbTarget {
    File(PathBuf),
    ReadOnlyFile(PathBuf),
    SharedMemoryUri(String),
}

#[derive(Clone, Copy)]
enum AcquireWait {
    Blocking,
    NonBlocking,
    Until(Instant),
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

struct PoolSharedState {
    inner: Mutex<PoolInner>,
    cvar: Condvar,
    dropped_open_tx_rollbacks: AtomicU64,
    dropped_poisoned_connections: AtomicU64,
}

impl PoolSharedState {
    fn new(idle: Vec<IdlePoolEntry>, max_size: usize) -> Arc<Self> {
        let total_created = idle.len();
        Arc::new(Self {
            inner: Mutex::new(PoolInner {
                idle,
                total_created,
                max_size,
            }),
            cvar: Condvar::new(),
            dropped_open_tx_rollbacks: AtomicU64::new(0),
            dropped_poisoned_connections: AtomicU64::new(0),
        })
    }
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
    state: Arc<PoolSharedState>,
    /// Keeps shared-memory databases alive for the lifetime of the pool even if idle connections drain.
    _anchor: Option<Arc<Mutex<Connection>>>,
}

struct PoolSlotGuard {
    state: Arc<PoolSharedState>,
    armed: bool,
}

impl PoolSlotGuard {
    fn new(state: Arc<PoolSharedState>) -> Self {
        Self { state, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PoolSlotGuard {
    fn drop(&mut self) {
        if self.armed {
            {
                let mut g = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
                g.total_created = g.total_created.saturating_sub(1);
            }
            self.state.cvar.notify_one();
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
    state: Arc<PoolSharedState>,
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
            // Defensively clear any active SQLite progress handler before rollback or return
            // so an expired deadline can never interrupt cleanup or poison subsequent checkouts.
            conn.progress_handler(0, None::<fn() -> bool>);

            // Roll back any uncommitted transaction left open on drop before reading mutation
            // counters or returning the handle to the idle pool.
            if !conn.is_autocommit() {
                let rollback_res = conn.execute_batch("ROLLBACK;");
                self.state
                    .dropped_open_tx_rollbacks
                    .fetch_add(1, Ordering::Release);
                if rollback_res.is_err() || !conn.is_autocommit() {
                    self.state
                        .dropped_poisoned_connections
                        .fetch_add(1, Ordering::Release);
                    if self.track_write_epoch {
                        self.write_epoch.fetch_add(1, Ordering::Release);
                    }
                    // Close the poisoned handle before releasing its pool slot so SQLite drops
                    // any held transaction lock before a waiting acquirer opens a replacement.
                    drop(conn);
                    {
                        let mut guard = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
                        guard.total_created = guard.total_created.saturating_sub(1);
                    }
                    self.state.cvar.notify_one();
                    return;
                }
            }

            let (tc, sv) = if self.track_write_epoch {
                // `total_changes()` is connection-local and lock-free; read it before clamping
                // `busy_timeout = 0` for `PRAGMA schema_version` so a busy error never returns
                // a stale `total_changes()` to the idle pool.
                let cur_tc = conn
                    .query_row("SELECT total_changes();", [], |r| r.get::<_, i64>(0))
                    .unwrap_or(self.checkout_total_changes);
                let _ = conn.busy_timeout(Duration::ZERO);
                let sv_res = conn.query_row("PRAGMA schema_version;", [], |r| r.get::<_, i64>(0));
                let _ = conn.busy_timeout(Duration::from_millis(5000));
                match sv_res {
                    Ok(cur_sv) => {
                        if cur_tc != self.checkout_total_changes
                            || cur_sv != self.checkout_schema_version
                        {
                            self.write_epoch.fetch_add(1, Ordering::Release);
                        }
                        (cur_tc, cur_sv)
                    }
                    Err(_) => {
                        self.write_epoch.fetch_add(1, Ordering::Release);
                        (cur_tc, self.checkout_schema_version)
                    }
                }
            } else {
                (self.checkout_total_changes, self.checkout_schema_version)
            };
            {
                let mut guard = self.state.inner.lock().unwrap_or_else(|p| p.into_inner());
                guard
                    .idle
                    .push((self.conn_id, tc, sv, self.file_id, conn));
            }
            self.state.cvar.notify_one();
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
        init_cortex_schema(conn, is_file)
    }

    fn init_code_schema(conn: &Connection, is_file: bool) -> rusqlite::Result<()> {
        init_code_schema(conn, is_file)
    }

    fn ensure_file_parent_dir(path: &Path) -> rusqlite::Result<()> {
        enforce_sqlite_open_allowed(&path.display().to_string())?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        Ok(())
    }

    fn from_parts(
        target: DbTarget,
        write_epoch: Arc<AtomicU64>,
        track_write_epoch: bool,
        path_stats_cache: Arc<code_search_store::PathStatsLruCache>,
        idle: Vec<IdlePoolEntry>,
        max_size: usize,
        anchor: Option<Connection>,
    ) -> Self {
        Self {
            target,
            write_epoch,
            track_write_epoch,
            warmup_lifecycle: Arc::new(code_search_warmup::WarmupLifecycle::new()),
            path_stats_cache,
            state: PoolSharedState::new(idle, max_size),
            _anchor: anchor.map(|c| Arc::new(Mutex::new(c))),
        }
    }

    fn new_default(
        target: DbTarget,
        track_write_epoch: bool,
        idle: Vec<IdlePoolEntry>,
        max_connections: usize,
        anchor: Option<Connection>,
    ) -> Self {
        Self::from_parts(
            target,
            Arc::new(AtomicU64::new(1)),
            track_write_epoch,
            Arc::new(code_search_store::PathStatsLruCache::new()),
            idle,
            max_connections.max(1),
            anchor,
        )
    }

    fn wrap_connection(
        &self,
        conn_id: u64,
        is_in_memory: bool,
        file_id: Option<(u64, u64)>,
        checkout_total_changes: i64,
        checkout_schema_version: i64,
        conn: Connection,
    ) -> PooledConnection {
        PooledConnection {
            conn_id,
            is_in_memory,
            file_id,
            checkout_total_changes,
            checkout_schema_version,
            track_write_epoch: self.track_write_epoch,
            write_epoch: Arc::clone(&self.write_epoch),
            warmup_lifecycle: Arc::clone(&self.warmup_lifecycle),
            path_stats_cache: Arc::clone(&self.path_stats_cache),
            conn: Some(conn),
            state: Arc::clone(&self.state),
        }
    }

    /// Open a file-backed `cortex.sqlite` pool in WAL mode with frozen §4.3 DDL + additive migrations.
    pub fn open_cortex(path: &Path, max_connections: usize) -> rusqlite::Result<Self> {
        Self::ensure_file_parent_dir(path)?;
        let target = DbTarget::File(path.to_path_buf());
        let init_conn = Self::open_raw_connection(&target)?;
        Self::init_cortex_schema(&init_conn, true)?;
        let idle = vec![(next_pool_conn_id(), 0, 0, None, init_conn)];
        Ok(Self::new_default(target, false, idle, max_connections, None))
    }

    /// Open a strictly read-only file-backed `cortex.sqlite` pool (`SQLITE_OPEN_READ_ONLY |
    /// SQLITE_OPEN_NO_MUTEX` + `PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;`) for
    /// zero-contention concurrent readers.
    pub fn open_cortex_readonly(path: &Path, max_connections: usize) -> rusqlite::Result<Self> {
        let target = DbTarget::ReadOnlyFile(path.to_path_buf());
        let init_conn = Self::open_raw_connection(&target)?;
        let idle = vec![(next_pool_conn_id(), 0, 0, None, init_conn)];
        Ok(Self::new_default(target, false, idle, max_connections, None))
    }

    /// Open an isolated shared-memory `cortex.sqlite` pool for fast concurrent unit tests.
    pub fn open_cortex_in_memory(max_connections: usize) -> rusqlite::Result<Self> {
        let id = MEM_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let target =
            DbTarget::SharedMemoryUri(format!("file:cortex_mem_{id}?mode=memory&cache=shared"));
        let anchor = Self::open_raw_connection(&target)?;
        Self::init_cortex_schema(&anchor, false)?;
        Ok(Self::new_default(target, false, Vec::new(), max_connections, Some(anchor)))
    }

    /// Open a file-backed `cortex_code.sqlite` pool in WAL mode with frozen §4.4 DDL + `scip_symbols_fts`.
    pub fn open_code(path: &Path, max_connections: usize) -> rusqlite::Result<Self> {
        Self::ensure_file_parent_dir(path)?;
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
        let idle = vec![(next_pool_conn_id(), init_tc, init_sv, init_file_id, init_conn)];
        Ok(Self::from_parts(
            target,
            write_epoch,
            true,
            path_stats_cache,
            idle,
            max_connections.max(1),
            None,
        ))
    }

    /// Open an isolated shared-memory `cortex_code.sqlite` pool for unit tests.
    pub fn open_code_in_memory(max_connections: usize) -> rusqlite::Result<Self> {
        let id = MEM_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let target =
            DbTarget::SharedMemoryUri(format!("file:cortex_code_mem_{id}?mode=memory&cache=shared"));
        let anchor = Self::open_raw_connection(&target)?;
        Self::init_code_schema(&anchor, false)?;
        Ok(Self::new_default(target, true, Vec::new(), max_connections, Some(anchor)))
    }

    /// Return the on-disk file path for file-backed pools (`None` for shared-memory pools)
    /// without acquiring a SQLite connection or taking any lock.
    pub fn db_file_path(&self) -> Option<&Path> {
        match &self.target {
            DbTarget::File(p) | DbTarget::ReadOnlyFile(p) => Some(p.as_path()),
            DbTarget::SharedMemoryUri(_) => None,
        }
    }

    /// Monotonic count of pooled connections dropped outside autocommit mode
    /// (`!conn.is_autocommit()`) where `PooledConnection::drop` attempted a cleanup `ROLLBACK`.
    #[inline]
    pub fn dropped_open_tx_rollbacks(&self) -> u64 {
        self.state
            .dropped_open_tx_rollbacks
            .load(Ordering::Acquire)
    }

    /// Monotonic count of pooled connections discarded on drop because cleanup `ROLLBACK`
    /// returned an error or left the connection outside autocommit mode.
    #[inline]
    pub fn dropped_poisoned_connections(&self) -> u64 {
        self.state
            .dropped_poisoned_connections
            .load(Ordering::Acquire)
    }

    /// Acquire a connection from the pool, enforcing `CONNECTION_INIT_PRAGMAS` on checkout.
    pub fn acquire(&self) -> rusqlite::Result<PooledConnection> {
        self.acquire_inner(AcquireWait::Blocking)
            .map(|opt| opt.expect("blocking pool acquire"))
    }

    /// Non-blocking checkout: returns `Ok(None)` immediately when all pool permits are busy.
    pub fn try_acquire(&self) -> rusqlite::Result<Option<PooledConnection>> {
        self.acquire_inner(AcquireWait::NonBlocking)
    }

    /// Bounded checkout waiting up to `timeout` for a permit and clamping checkout SQLite
    /// metadata queries to the same deadline so external exclusive locks fail fast.
    pub fn acquire_timeout(&self, timeout: Duration) -> rusqlite::Result<Option<PooledConnection>> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        self.acquire_inner(AcquireWait::Until(deadline))
    }

    fn acquire_inner(&self, wait: AcquireWait) -> rusqlite::Result<Option<PooledConnection>> {
        let is_in_memory = matches!(self.target, DbTarget::SharedMemoryUri(_));
        let deadline_opt = match wait {
            AcquireWait::Until(dl) => Some(dl),
            AcquireWait::Blocking | AcquireWait::NonBlocking => None,
        };
        let mut guard = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some((conn_id, tc, sv, file_id, conn)) = guard.idle.pop() {
                let mut slot_guard = PoolSlotGuard::new(Arc::clone(&self.state));
                drop(guard);
                match &self.target {
                    DbTarget::ReadOnlyFile(_) => conn.execute_batch(READONLY_CONNECTION_PRAGMAS)?,
                    DbTarget::File(_) | DbTarget::SharedMemoryUri(_) => {
                        apply_connection_init_hook(&conn)?;
                    }
                }
                let (checkout_tc, checkout_sv) = if self.track_write_epoch {
                    let cur_tc = conn
                        .query_row("SELECT total_changes();", [], |r| r.get::<_, i64>(0))
                        .unwrap_or(tc);
                    let sv_res = {
                        let _dl_guard =
                            code_search_store::SqliteDeadlineGuard::install(&conn, deadline_opt);
                        conn.query_row("PRAGMA schema_version;", [], |r| r.get(0))
                    };
                    match sv_res {
                        Ok(v) => (cur_tc, v),
                        Err(err) if code_search_store::is_sqlite_interrupted_or_busy(&err) => {
                            {
                                let mut g =
                                    self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
                                g.idle.push((conn_id, cur_tc, sv, file_id, conn));
                            }
                            slot_guard.disarm();
                            self.state.cvar.notify_one();
                            return Err(err);
                        }
                        Err(err) => return Err(err),
                    }
                } else {
                    (tc, sv)
                };
                slot_guard.disarm();
                return Ok(Some(
                    self.wrap_connection(
                        conn_id,
                        is_in_memory,
                        file_id,
                        checkout_tc,
                        checkout_sv,
                        conn,
                    ),
                ));
            }
            if guard.total_created < guard.max_size {
                guard.total_created += 1;
                let mut slot_guard = PoolSlotGuard::new(Arc::clone(&self.state));
                drop(guard);
                let id_before = self
                    .track_write_epoch
                    .then(|| capture_file_id_for_target(&self.target))
                    .flatten();
                let conn = Self::open_raw_connection(&self.target)?;
                let file_id = if self.track_write_epoch {
                    let id_after = capture_file_id_for_target(&self.target);
                    (id_before.is_some() && id_before == id_after)
                        .then_some(id_after)
                        .flatten()
                } else {
                    None
                };
                let (tc, sv) = if self.track_write_epoch {
                    if let Some(dl) = deadline_opt {
                        let _dl_guard =
                            code_search_store::SqliteDeadlineGuard::install(&conn, Some(dl));
                        try_query_conn_mutation_counters(&conn)?
                    } else {
                        query_conn_mutation_counters(&conn)
                    }
                } else {
                    (0, 0)
                };
                let conn_id = next_pool_conn_id();
                slot_guard.disarm();
                return Ok(Some(
                    self.wrap_connection(conn_id, is_in_memory, file_id, tc, sv, conn),
                ));
            }
            match wait {
                AcquireWait::NonBlocking => return Ok(None),
                AcquireWait::Blocking => {
                    guard = self.state.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                }
                AcquireWait::Until(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Ok(None);
                    }
                    let (next_guard, _) = self
                        .state
                        .cvar
                        .wait_timeout(guard, rem)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = next_guard;
                }
            }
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

    /// Spawn a non-blocking background warmup only when `(namespace, egress_mode)` does not
    /// already have a ready `PathStatsLruCache` entry for the live witness stamp.
    pub fn spawn_path_stats_warmup_if_cold(&self, namespace: &str, egress_mode: &str) {
        code_search_warmup::spawn_path_stats_warmup(
            self.warmup_lifecycle.control(),
            &self.path_stats_cache,
            namespace,
            egress_mode,
            false,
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
        let pool = SqlitePool::from_parts(
            DbTarget::ReadOnlyFile(missing_readonly),
            Arc::new(AtomicU64::new(1)),
            false,
            Arc::new(code_search_store::PathStatsLruCache::default()),
            Vec::new(),
            1,
            None,
        );

        // Call acquire() multiple times: if `PoolSlotGuard` leaked on Err, the 2nd call would deadlock!
        for _ in 0..5 {
            assert!(pool.acquire().is_err());
            let guard = pool.state.inner.lock().unwrap();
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

    #[test]
    fn pooled_connection_drop_rolls_back_open_tx_savepoint_and_unwind() {
        let pool = SqlitePool::open_cortex_in_memory(1).expect("cortex pool");
        assert_eq!(pool.dropped_open_tx_rollbacks(), 0);
        assert_eq!(pool.dropped_poisoned_connections(), 0);

        // Clean autocommit checkout must not increment rollback telemetry.
        let first_conn_id = {
            let conn = pool.acquire().expect("clean acquire");
            let epoch: i64 = conn
                .query_row("SELECT snapshot_epoch FROM cortex_meta WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .expect("read epoch");
            assert_eq!(epoch, 0);
            conn.conn_id()
        };
        assert_eq!(pool.dropped_open_tx_rollbacks(), 0);
        assert_eq!(pool.dropped_poisoned_connections(), 0);

        // Dropping an uncommitted BEGIN IMMEDIATE transaction rolls it back and reuses the handle.
        {
            let conn = pool.acquire().expect("tx acquire");
            assert_eq!(conn.conn_id(), first_conn_id);
            conn.execute_batch(
                "BEGIN IMMEDIATE; UPDATE cortex_meta SET snapshot_epoch = 999 WHERE id = 1;",
            )
            .expect("begin and update");
            assert!(!conn.is_autocommit());
        }
        assert_eq!(pool.dropped_open_tx_rollbacks(), 1);
        assert_eq!(pool.dropped_poisoned_connections(), 0);

        {
            let conn = pool.acquire().expect("post-rollback acquire");
            assert_eq!(conn.conn_id(), first_conn_id);
            assert!(conn.is_autocommit(), "returned connection must be autocommit");
            let epoch: i64 = conn
                .query_row("SELECT snapshot_epoch FROM cortex_meta WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .expect("read rolled-back epoch");
            assert_eq!(epoch, 0, "uncommitted write must be rolled back on drop");

            // Fresh committed transaction on the recovered handle must succeed cleanly.
            conn.execute_batch(
                "BEGIN IMMEDIATE; UPDATE cortex_meta SET snapshot_epoch = 42 WHERE id = 1; COMMIT;",
            )
            .expect("commit after recovery");
            assert!(conn.is_autocommit());
        }
        assert_eq!(pool.dropped_open_tx_rollbacks(), 1);

        // Dropping an unclosed top-level SAVEPOINT also rolls back cleanly.
        {
            let conn = pool.acquire().expect("savepoint acquire");
            conn.execute_batch(
                "SAVEPOINT leaked_sp; UPDATE cortex_meta SET snapshot_epoch = 777 WHERE id = 1;",
            )
            .expect("savepoint update");
            assert!(!conn.is_autocommit());
        }
        assert_eq!(pool.dropped_open_tx_rollbacks(), 2);
        assert_eq!(pool.dropped_poisoned_connections(), 0);

        // Dropping nested savepoints inside BEGIN IMMEDIATE cancels the entire transaction stack.
        {
            let conn = pool.acquire().expect("nested savepoint acquire");
            conn.execute_batch(
                "BEGIN IMMEDIATE; \
                 SAVEPOINT outer_sp; UPDATE cortex_meta SET snapshot_epoch = 701 WHERE id = 1; \
                 SAVEPOINT inner_sp; UPDATE cortex_meta SET snapshot_epoch = 702 WHERE id = 1;",
            )
            .expect("nested savepoints");
            assert!(!conn.is_autocommit());
        }
        assert_eq!(pool.dropped_open_tx_rollbacks(), 3);
        assert_eq!(pool.dropped_poisoned_connections(), 0);

        // Unwinding from a panic inside an open transaction rolls back without poisoning the pool.
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let conn = pool.acquire().expect("panic tx acquire");
            conn.execute_batch(
                "BEGIN IMMEDIATE; UPDATE cortex_meta SET snapshot_epoch = 888 WHERE id = 1;",
            )
            .expect("begin before panic");
            panic!("simulated failure inside open transaction");
        }));
        assert!(panic_res.is_err());
        assert_eq!(pool.dropped_open_tx_rollbacks(), 4);
        assert_eq!(pool.dropped_poisoned_connections(), 0);

        let conn = pool.acquire().expect("post-panic acquire");
        assert_eq!(conn.conn_id(), first_conn_id);
        assert!(conn.is_autocommit());
        let epoch: i64 = conn
            .query_row("SELECT snapshot_epoch FROM cortex_meta WHERE id = 1", [], |r| {
                r.get(0)
            })
            .expect("read committed epoch");
        assert_eq!(epoch, 42);
    }

    #[test]
    fn pooled_connection_drop_clears_progress_handler_before_rollback() {
        let pool = SqlitePool::open_cortex_in_memory(1).expect("cortex pool");
        {
            let conn = pool.acquire().expect("acquire");
            conn.execute_batch(
                "BEGIN IMMEDIATE; UPDATE cortex_meta SET snapshot_epoch = 555 WHERE id = 1;",
            )
            .expect("begin and update");
            // Install an always-interrupting progress handler; if drop failed to clear it first,
            // cleanup ROLLBACK would fail with SQLITE_INTERRUPT.
            conn.progress_handler(1, Some(|| true));
            let interrupted = conn.query_row("SELECT COUNT(*) FROM cortex_meta", [], |r| {
                r.get::<_, i64>(0)
            });
            assert!(
                matches!(
                    interrupted,
                    Err(rusqlite::Error::SqliteFailure(err, _))
                        if err.code == rusqlite::ErrorCode::OperationInterrupted
                ),
                "expected active progress handler to interrupt query, got {interrupted:?}"
            );
            assert!(!conn.is_autocommit());
        }
        assert_eq!(pool.dropped_open_tx_rollbacks(), 1);
        assert_eq!(pool.dropped_poisoned_connections(), 0);

        let conn = pool.acquire().expect("reacquire after interrupted open tx");
        assert!(conn.is_autocommit());
        let epoch: i64 = conn
            .query_row("SELECT snapshot_epoch FROM cortex_meta WHERE id = 1", [], |r| {
                r.get(0)
            })
            .expect("query succeeds after progress handler cleared");
        assert_eq!(epoch, 0);
    }

    #[test]
    fn pooled_connection_drop_rolls_back_before_write_epoch_counters() {
        let pool = SqlitePool::open_code_in_memory(1).expect("code pool");
        let epoch0 = pool.acquire().expect("initial acquire").pool_write_epoch();

        // Uncommitted DDL must roll back before PRAGMA schema_version is sampled.
        {
            let conn = pool.acquire().expect("ddl tx acquire");
            conn.execute_batch(
                "BEGIN IMMEDIATE; CREATE TABLE _uncommitted_ddl_table (id INTEGER PRIMARY KEY);",
            )
            .expect("begin uncommitted ddl");
            assert!(!conn.is_autocommit());
        }
        assert_eq!(pool.dropped_open_tx_rollbacks(), 1);
        assert_eq!(pool.dropped_poisoned_connections(), 0);

        {
            let conn = pool.acquire().expect("post-ddl acquire");
            assert!(conn.is_autocommit());
            assert_eq!(
                conn.pool_write_epoch(),
                epoch0,
                "rolled-back DDL must not leave a stale schema_version or bump write_epoch"
            );
            let exists: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_uncommitted_ddl_table'",
                    [],
                    |r| r.get(0),
                )
                .expect("check rolled-back table");
            assert_eq!(exists, 0);
        }

        // Uncommitted DML rolls back row changes and records post-rollback total_changes()
        // so subsequent clean checkouts do not repeatedly bump write_epoch.
        {
            let conn = pool.acquire().expect("dml tx acquire");
            conn.execute_batch("BEGIN IMMEDIATE;").expect("begin dml tx");
            upsert_scip_symbol_for_namespace(
                &conn,
                "ns-rollback",
                crate::schema::Sensitivity::Shareable,
                &crate::schema::ScipSymbol {
                    file_path: "src/rolled_back.rs".to_string(),
                    symbol: "app rb/fn_rb().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "fn_rb".to_string(),
                    doc_summary: None,
                },
            )
            .expect("insert inside uncommitted tx");
            assert!(!conn.is_autocommit());
        }
        assert_eq!(pool.dropped_open_tx_rollbacks(), 2);
        assert_eq!(pool.dropped_poisoned_connections(), 0);

        let epoch_after_dml_rollback = {
            let conn = pool.acquire().expect("post-dml acquire");
            assert!(conn.is_autocommit());
            let count: i64 = conn
                .query_row("SELECT COUNT(*) FROM scip_symbols", [], |r| r.get(0))
                .expect("count scip_symbols");
            assert_eq!(count, 0, "uncommitted DML must be rolled back on drop");
            conn.pool_write_epoch()
        };
        assert_eq!(
            pool.acquire().expect("subsequent clean acquire").pool_write_epoch(),
            epoch_after_dml_rollback,
            "subsequent clean checkout must not spuriously bump write_epoch"
        );
    }

    #[test]
    fn pooled_connection_drop_discards_poisoned_handle_and_wakes_waiter() {
        let pool = SqlitePool::open_code_in_memory(1).expect("code pool");
        let conn = pool.acquire().expect("acquire initial handle");
        let poisoned_conn_id = conn.conn_id();
        let epoch_before = conn.pool_write_epoch();

        conn.execute_batch("BEGIN IMMEDIATE;").expect("begin tx");
        upsert_scip_symbol_for_namespace(
            &conn,
            "ns-poison",
            crate::schema::Sensitivity::Shareable,
            &crate::schema::ScipSymbol {
                file_path: "src/poisoned.rs".to_string(),
                symbol: "app poison/fn_p().".to_string(),
                kind: "Function".to_string(),
                display_name: "fn_p".to_string(),
                doc_summary: None,
            },
        )
        .expect("insert inside tx");
        assert!(!conn.is_autocommit());

        // Deny ROLLBACK via SQLite's authorizer hook so cleanup ROLLBACK fails while
        // `!conn.is_autocommit()` remains true, exercising the poisoned-handle discard path.
        conn.authorizer(Some(|ctx: rusqlite::hooks::AuthContext<'_>| {
            if matches!(
                ctx.action,
                rusqlite::hooks::AuthAction::Transaction {
                    operation: rusqlite::hooks::TransactionOperation::Rollback
                }
            ) {
                rusqlite::hooks::Authorization::Deny
            } else {
                rusqlite::hooks::Authorization::Allow
            }
        }));

        let waiter_pool = pool.clone();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let _ = entered_tx.send(());
            let replacement = waiter_pool
                .acquire()
                .expect("waiter must acquire fresh replacement handle");
            assert!(replacement.is_autocommit());
            let count: i64 = replacement
                .query_row("SELECT COUNT(*) FROM scip_symbols", [], |r| r.get(0))
                .expect("count after poisoned discard");
            assert_eq!(count, 0, "closing poisoned handle must roll back uncommitted write");
            replacement
                .execute_batch("BEGIN IMMEDIATE; COMMIT;")
                .expect("replacement handle must support fresh transactions");
            let _ = done_tx.send((replacement.conn_id(), replacement.pool_write_epoch()));
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("waiter thread started");
        std::thread::sleep(Duration::from_millis(25));

        // Dropping the poisoned handle must discard it, decrement total_created, bump write_epoch,
        // and notify the blocked waiter without leaking the pool slot.
        drop(conn);

        let (replacement_conn_id, epoch_after) = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("waiter must wake up instead of deadlocking on leaked slot");
        waiter.join().expect("waiter thread clean exit");

        assert_ne!(
            replacement_conn_id, poisoned_conn_id,
            "poisoned connection must be discarded and replaced by a new handle"
        );
        assert!(
            epoch_after > epoch_before,
            "discarding a poisoned handle on a write-epoch pool must conservatively bump write_epoch"
        );
        assert_eq!(pool.dropped_open_tx_rollbacks(), 1);
        assert_eq!(pool.dropped_poisoned_connections(), 1);

        let guard = pool.state.inner.lock().unwrap();
        assert_eq!(guard.total_created, 1);
        assert_eq!(guard.idle.len(), 1);
    }

    #[test]
    fn pooled_connection_drop_releases_wal_write_lock_for_sibling_connection() {
        let dir = std::env::temp_dir().join(format!(
            "cx_pool_wal_drop_{}_{}",
            std::process::id(),
            next_pool_conn_id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex.sqlite");

        let pool = SqlitePool::open_cortex(&db_path, 2).expect("open wal pool");
        let conn_a = pool.acquire().expect("acquire conn a");
        let conn_b = pool.acquire().expect("acquire conn b");
        assert_ne!(conn_a.conn_id(), conn_b.conn_id());

        // Set a tiny busy timeout on conn_b so a leaked WAL write lock fails fast.
        conn_b
            .execute_batch("PRAGMA busy_timeout = 50;")
            .expect("set short busy timeout");
        conn_a
            .execute_batch(
                "BEGIN IMMEDIATE; UPDATE cortex_meta SET snapshot_epoch = 606 WHERE id = 1;",
            )
            .expect("conn_a acquires WAL write lock");
        assert!(
            conn_b.execute_batch("BEGIN IMMEDIATE;").is_err(),
            "conn_b must observe WAL write lock while conn_a holds an open write tx"
        );

        // Dropping conn_a must roll back and release the WAL write lock immediately.
        drop(conn_a);
        assert_eq!(pool.dropped_open_tx_rollbacks(), 1);
        assert_eq!(pool.dropped_poisoned_connections(), 0);

        conn_b
            .execute_batch(
                "BEGIN IMMEDIATE; UPDATE cortex_meta SET snapshot_epoch = 77 WHERE id = 1; COMMIT;",
            )
            .expect("conn_b must acquire WAL write lock immediately after conn_a drop");
        let epoch: i64 = conn_b
            .query_row("SELECT snapshot_epoch FROM cortex_meta WHERE id = 1", [], |r| {
                r.get(0)
            })
            .expect("read committed epoch");
        assert_eq!(epoch, 77);

        drop(conn_b);
        drop(pool);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pooled_connection_drop_rolls_back_readonly_read_transaction() {
        let dir = std::env::temp_dir().join(format!(
            "cx_pool_ro_drop_{}_{}",
            std::process::id(),
            next_pool_conn_id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex.sqlite");

        {
            let rw_pool = SqlitePool::open_cortex(&db_path, 1).expect("open rw pool");
            let _ = rw_pool.acquire().expect("rw init");
        }

        let ro_pool = SqlitePool::open_cortex_readonly(&db_path, 1).expect("open ro pool");
        let first_ro_id = {
            let conn = ro_pool.acquire().expect("ro acquire");
            conn.execute_batch("BEGIN;").expect("begin read tx");
            let epoch: i64 = conn
                .query_row("SELECT snapshot_epoch FROM cortex_meta WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .expect("read inside read tx");
            assert_eq!(epoch, 0);
            assert!(!conn.is_autocommit());
            conn.conn_id()
        };
        assert_eq!(ro_pool.dropped_open_tx_rollbacks(), 1);
        assert_eq!(ro_pool.dropped_poisoned_connections(), 0);

        {
            let conn = ro_pool.acquire().expect("ro reacquire");
            assert_eq!(conn.conn_id(), first_ro_id);
            assert!(conn.is_autocommit());
            conn.execute_batch("BEGIN; COMMIT;")
                .expect("fresh read transaction after rollback-on-drop");
        }

        drop(ro_pool);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exclusive_lock_contention_fast_fails_deadline_acquire_and_drop_without_stalling() {
        let dir = std::env::temp_dir().join(format!(
            "cx_pool_excl_lock_{}_{}",
            std::process::id(),
            next_pool_conn_id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex_code.sqlite");

        let target = DbTarget::File(db_path.clone());
        let init_conn = SqlitePool::open_raw_connection(&target).expect("open init conn");
        SqlitePool::init_code_schema(&init_conn, false).expect("init code schema");
        init_conn
            .execute_batch("PRAGMA journal_mode = DELETE;")
            .expect("switch journal mode for exclusive lock test");
        let (init_tc, init_sv) = query_conn_mutation_counters(&init_conn);
        let init_file_id = code_search_warmup::capture_db_file_identity(&db_path);
        let pool = SqlitePool::from_parts(
            target,
            Arc::new(AtomicU64::new(1)),
            true,
            Arc::new(code_search_store::PathStatsLruCache::new()),
            vec![(next_pool_conn_id(), init_tc, init_sv, init_file_id, init_conn)],
            2,
            None,
        );
        let conn = pool.acquire().expect("initial checkout");
        let epoch_before = conn.pool_write_epoch();
        // Commit a write on `conn` before the external exclusive lock starts so `total_changes()`
        // advances prior to `PooledConnection::drop` hitting `SQLITE_BUSY` on `PRAGMA schema_version`.
        conn.execute(
            "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, sensitivity)
             VALUES ('ns-pre', 'src/pre.rs', 'rust-analyzer cargo app 1.0 pre/fn_pre().', 'Function', 'fn_pre', 'shareable')",
            [],
        )
        .expect("commit pre-lock write");

        // External connection grabs an exclusive DB lock that blocks readers and schema probes.
        let locker = Connection::open(&db_path).expect("open locker conn");
        locker
            .execute_batch(
                "BEGIN EXCLUSIVE; \
                 INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, sensitivity) \
                 VALUES ('ns-lock', 'src/lock.rs', 'rust-analyzer cargo app 1.0 lock/fn_lock().', 'Function', 'fn_lock', 'shareable');",
            )
            .expect("acquire external exclusive lock");

        // 1. Query under SqliteDeadlineGuard must fail fast instead of stalling 5000ms.
        let q_started = Instant::now();
        let q_res = {
            let _guard = crate::db::code_search_store::SqliteDeadlineGuard::install(
                &conn,
                Some(Instant::now() + Duration::from_millis(30)),
            );
            conn.query_row("SELECT COUNT(*) FROM scip_symbols", [], |r| r.get::<_, i64>(0))
        };
        let q_elapsed = q_started.elapsed();
        assert!(
            matches!(q_res, Err(ref e) if crate::db::code_search_store::is_sqlite_interrupted_or_busy(e)),
            "expected busy/interrupt under exclusive lock, got {q_res:?}"
        );
        assert!(
            q_elapsed < Duration::from_millis(500),
            "deadline-guarded query must not stall 5000ms on busy_timeout (took {q_elapsed:?})"
        );

        // 2. Dropping the checked-out connection under exclusive lock must clamp busy_timeout = 0
        //    and return without stalling 5000ms on mutation counter probes.
        let drop_started = Instant::now();
        drop(conn);
        let drop_elapsed = drop_started.elapsed();
        assert!(
            drop_elapsed < Duration::from_millis(500),
            "PooledConnection::drop must not stall 5000ms under exclusive lock (took {drop_elapsed:?})"
        );

        // 3. acquire_timeout must fail fast on PRAGMA schema_version / counter probe and keep
        //    pool slots clean without stranding waiters.
        let acq_started = Instant::now();
        let acq_res = pool.acquire_timeout(Duration::from_millis(30));
        let acq_elapsed = acq_started.elapsed();
        let acq_fast_failed = match acq_res {
            Ok(None) => true,
            Err(ref e) => crate::db::code_search_store::is_sqlite_interrupted_or_busy(e),
            Ok(Some(_)) => false,
        };
        assert!(
            acq_fast_failed,
            "expected fast busy/none from acquire_timeout under exclusive lock"
        );
        assert!(
            acq_elapsed < Duration::from_millis(500),
            "acquire_timeout must not stall 5000ms under exclusive lock (took {acq_elapsed:?})"
        );

        // 4. Releasing the exclusive lock must restore clean pool operation immediately.
        locker
            .execute_batch("ROLLBACK;")
            .expect("release exclusive lock");
        drop(locker);

        let recovered = pool
            .acquire_timeout(Duration::from_millis(200))
            .expect("post-unlock acquire ok")
            .expect("post-unlock handle available");
        let epoch_after_drop = recovered.pool_write_epoch();
        assert!(epoch_after_drop > epoch_before);
        let live_tc: i64 = recovered
            .query_row("SELECT total_changes();", [], |r| r.get(0))
            .expect("read live total_changes");
        assert_eq!(
            recovered.checkout_total_changes(),
            live_tc,
            "busy drop must preserve total_changes() so the next read checkout does not bypass cache"
        );
        let cnt: i64 = recovered
            .query_row("SELECT COUNT(*) FROM scip_symbols", [], |r| r.get(0))
            .expect("post-unlock query ok");
        assert_eq!(cnt, 1);
        assert_eq!(pool.dropped_poisoned_connections(), 0);

        // Dropping this read-only checkout must NOT spuriously bump write_epoch a second time.
        drop(recovered);
        let clean_next = pool
            .acquire_timeout(Duration::from_millis(200))
            .expect("clean next acquire")
            .expect("clean next handle");
        assert_eq!(
            clean_next.pool_write_epoch(),
            epoch_after_drop,
            "read-only checkout after busy drop must not trigger a second write_epoch invalidation"
        );

        drop(clean_next);
        drop(pool);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
