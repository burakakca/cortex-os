//! SQLite WAL connection pool with mandatory per-connection PRAGMA init hook (`AC-01.2`, `AC-01.3`),
//! additive `schema_migrations`, `scip_symbols_fts`, and `events.sqlite` (`EventsStore`).

#![forbid(unsafe_code)]

pub mod code_migrations;
pub mod code_search;
pub mod edges_ops;
pub mod events_store;
pub mod maintenance;
pub mod migrations;
pub mod nodes;

pub use code_migrations::migrate_code_db_namespace_isolation;
pub use code_search::{
    CodeContextSymbolHit, CodeDbCacheStamp, SCIP_SYMBOLS_FTS_DDL, bump_code_db_write_epoch,
    ensure_scip_symbols_fts, lookup_scip_symbol_exact_or_query, query_code_db_cache_stamp,
    search_code_symbols, upsert_scip_occurrence, upsert_scip_occurrence_for_namespace,
    upsert_scip_relationship, upsert_scip_relationship_for_namespace, upsert_scip_symbol,
    upsert_scip_symbol_for_namespace,
};
pub use edges_ops::{
    clear_pending_compaction_ops, deprecate_edge, enqueue_outbox_with_inherited_sensitivity,
    get_edge_by_id, get_transcript_watermark, insert_edge, list_active_edges,
    list_edges_since_wal_seq, log_pending_compaction_op, upsert_transcript_watermark,
};
pub use events_store::{
    DEFAULT_EVENTS_RETENTION_DAYS, EventsStore, GovernanceEventRecord, QueuedEventEnvelope,
    TokenStatsSummary, TokenSurfaceBreakdown, TokenUsageEventRecord, append_event_jsonl_line,
    grant_audit_action,
};
pub use maintenance::{GcMaintenanceReport, batch_insert_nodes_immediate, run_cortex_gc};
pub use migrations::{
    HitlApprovalRecord, MIGRATION_001_HITL_APPROVALS_DDL,
    MIGRATION_002_HARDEN_NODES_HITL_TRIGGERS_DDL, PendingMigrationInfo, SCHEMA_MIGRATIONS_DDL,
    SchemaMigrationRecord, apply_pending_migrations, count_hitl_approvals_for_mutation,
    list_applied_migrations, list_hitl_approvals_for_mutation, pending_migrations,
    record_hitl_approval, run_cortex_migrations,
};
pub use nodes::{
    DEFAULT_REVOKED_DECISIONS_LIMIT, PendingHitlMutationRow, approve_hitl_mutation, deprecate_node,
    get_hitl_mutation_row, get_hitl_mutation_target_uid, get_node_by_uid,
    has_approved_hitl_for_uid, has_verified_hitl_lineage_for_uid, insert_node,
    list_active_recall_nodes, list_nodes_since_wal_seq, list_pending_hitl_mutations,
    list_revoked_decisions, promote_provisional_teach_rule, read_cortex_meta,
    reject_hitl_mutation, request_hitl_mutation, search_revoked_decisions_relevant,
    set_snapshot_epoch,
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

static MEM_DB_COUNTER: AtomicU64 = AtomicU64::new(1);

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

struct PoolInner {
    idle: Vec<Connection>,
    total_created: usize,
    max_size: usize,
}

/// Bounded SQLite connection pool guaranteeing `CONNECTION_INIT_PRAGMAS` on every connection
/// creation and checkout (`on_acquire`).
#[derive(Clone)]
pub struct SqlitePool {
    target: DbTarget,
    state: Arc<(Mutex<PoolInner>, Condvar)>,
    /// Keeps shared-memory databases alive for the lifetime of the pool even if idle connections drain.
    _anchor: Option<Arc<Mutex<Connection>>>,
}

pub struct PooledConnection {
    conn: Option<Connection>,
    state: Arc<(Mutex<PoolInner>, Condvar)>,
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
            let (lock, cvar) = &*self.state;
            if let Ok(mut guard) = lock.lock() {
                guard.idle.push(conn);
                cvar.notify_one();
            }
        }
    }
}

impl SqlitePool {
    fn open_raw_connection(target: &DbTarget) -> rusqlite::Result<Connection> {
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
        if is_file {
            let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))?;
        }
        apply_connection_init_hook(conn)?;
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
        conn.execute_batch(CORTEX_SQLITE_DDL)?;
        run_cortex_migrations(conn)?;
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
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let max_size = max_connections.max(1);
        let target = DbTarget::File(path.to_path_buf());
        let init_conn = Self::open_raw_connection(&target)?;
        Self::init_cortex_schema(&init_conn, true)?;

        Ok(Self {
            target,
            state: Arc::new((
                Mutex::new(PoolInner {
                    idle: vec![init_conn],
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
            state: Arc::new((
                Mutex::new(PoolInner {
                    idle: vec![init_conn],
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
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let max_size = max_connections.max(1);
        let target = DbTarget::File(path.to_path_buf());
        let init_conn = Self::open_raw_connection(&target)?;
        Self::init_code_schema(&init_conn, true)?;

        Ok(Self {
            target,
            state: Arc::new((
                Mutex::new(PoolInner {
                    idle: vec![init_conn],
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
    pub fn acquire(&self) -> rusqlite::Result<PooledConnection> {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(conn) = guard.idle.pop() {
                drop(guard);
                match &self.target {
                    DbTarget::ReadOnlyFile(_) => {
                        conn.execute_batch(READONLY_CONNECTION_PRAGMAS)?;
                    }
                    DbTarget::File(_) | DbTarget::SharedMemoryUri(_) => {
                        apply_connection_init_hook(&conn)?;
                    }
                }
                return Ok(PooledConnection {
                    conn: Some(conn),
                    state: Arc::clone(&self.state),
                });
            }
            if guard.total_created < guard.max_size {
                guard.total_created += 1;
                drop(guard);
                match Self::open_raw_connection(&self.target) {
                    Ok(conn) => {
                        return Ok(PooledConnection {
                            conn: Some(conn),
                            state: Arc::clone(&self.state),
                        });
                    }
                    Err(e) => {
                        let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
                        g.total_created = g.total_created.saturating_sub(1);
                        cvar.notify_one();
                        return Err(e);
                    }
                }
            }
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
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

    /// Egress-aware variant of [`Self::search_revoked_decisions_relevant`] enforcing `local_only`
    /// isolation under `"cloud_llm"`.
    pub fn search_revoked_decisions_relevant_for_egress(
        &self,
        namespace: &str,
        query: &str,
        egress_mode: &str,
        limit: usize,
    ) -> rusqlite::Result<Vec<NodeRecord>> {
        let conn = self.acquire()?;
        nodes::search_revoked_decisions_relevant(&conn, namespace, query, egress_mode, limit)
    }
}
