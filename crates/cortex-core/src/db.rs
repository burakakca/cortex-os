//! SQLite WAL connection pool with mandatory per-connection PRAGMA init hook (`AC-01.2`, `AC-01.3`),
//! plus typed operations for `cortex.sqlite` and `cortex_code.sqlite`.

use crate::ipc_auth::validate_scip_relative_path;
use crate::schema::{
    CORTEX_CODE_SQLITE_DDL, CORTEX_SCHEMA_VERSION, CORTEX_SQLITE_DDL, CONNECTION_INIT_PRAGMAS,
    CortexMeta, EdgeRecord, EdgeRelation, EpistemicStatus, HitlAction, NewEdge, NewNode,
    NodeRecord, NodeType, Reversibility, ScipOccurrence, ScipRelationship, ScipSymbol, Sensitivity,
    StageStatus,
};
use crate::tensor::active_quant_profile_id;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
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

#[derive(Debug, Clone)]
enum DbTarget {
    File(PathBuf),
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
        let conn = match target {
            DbTarget::File(path) => Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_CREATE
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?,
            DbTarget::SharedMemoryUri(uri) => Connection::open_with_flags(
                uri,
                OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_CREATE
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?,
        };
        apply_connection_init_hook(&conn)?;
        Ok(conn)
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
        Ok(())
    }

    fn init_code_schema(conn: &Connection, is_file: bool) -> rusqlite::Result<()> {
        if is_file {
            let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))?;
        }
        apply_connection_init_hook(conn)?;
        conn.execute_batch(CORTEX_CODE_SQLITE_DDL)?;
        Ok(())
    }

    /// Open a file-backed `cortex.sqlite` pool in WAL mode with frozen §4.3 DDL.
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

    /// Open a file-backed `cortex_code.sqlite` pool in WAL mode with frozen §4.4 DDL.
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
                apply_connection_init_hook(&conn)?;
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
}

fn map_node_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeRecord> {
    let node_type_raw: String = row.get(3)?;
    let rev_raw: String = row.get(6)?;
    let ep_raw: String = row.get(7)?;
    let stage_raw: String = row.get(8)?;
    let sens_raw: String = row.get(9)?;

    let parse_err = |msg: String| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
        )
    };

    Ok(NodeRecord {
        rowid_id: row.get(0)?,
        uid: row.get(1)?,
        namespace: row.get(2)?,
        node_type: node_type_raw.parse::<NodeType>().map_err(parse_err)?,
        title: row.get(4)?,
        body: row.get(5)?,
        reversibility: rev_raw.parse::<Reversibility>().map_err(parse_err)?,
        epistemic_status: ep_raw.parse::<EpistemicStatus>().map_err(parse_err)?,
        stage_status: stage_raw.parse::<StageStatus>().map_err(parse_err)?,
        sensitivity: sens_raw.parse::<Sensitivity>().map_err(parse_err)?,
        model_id: row.get(10)?,
        rev_seq: row.get(11)?,
        wal_seq: row.get(12)?,
        valid_from: row.get(13)?,
        valid_until: row.get(14)?,
        origin_trace_id: row.get(15)?,
        review_horizon_days: row.get(16)?,
        change_reason: row.get(17)?,
        created_at: row.get(18)?,
        updated_at: row.get(19)?,
    })
}

const NODE_SELECT_COLS: &str = "\
    rowid_id, uid, namespace, node_type, title, body, reversibility,
    epistemic_status, stage_status, sensitivity, model_id, rev_seq,
    wal_seq, valid_from, valid_until, origin_trace_id, review_horizon_days,
    change_reason, created_at, updated_at";

pub fn read_cortex_meta(conn: &Connection) -> rusqlite::Result<CortexMeta> {
    conn.query_row(
        "SELECT schema_version, model_id, next_wal_seq, snapshot_epoch FROM cortex_meta WHERE id = 1",
        [],
        |r| {
            let next_wal: i64 = r.get(2)?;
            let epoch: i64 = r.get(3)?;
            Ok(CortexMeta {
                schema_version: r.get(0)?,
                model_id: r.get(1)?,
                next_wal_seq: next_wal.max(0) as u64,
                snapshot_epoch: epoch.max(0) as u64,
            })
        },
    )
}

pub fn set_snapshot_epoch(conn: &Connection, epoch: u64) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE cortex_meta SET snapshot_epoch = ?1 WHERE id = 1",
        params![epoch as i64],
    )?;
    Ok(())
}

/// Insert a node into `nodes` and return the stored `NodeRecord` (with trigger-assigned `wal_seq` and `rowid_id`).
/// When `new_node.sensitivity` is `None`, omits `sensitivity` from the `INSERT` so SQLite's
/// `DEFAULT 'local_only'` is exercised directly.
/// When `new_node.origin_trace_id` is non-empty (`AC-06.1`), clamps `epistemic_status = PROVISIONAL`
/// and `sensitivity = local_only` unconditionally.
pub fn insert_node(conn: &Connection, raw_new_node: &NewNode) -> rusqlite::Result<NodeRecord> {
    let clamped = crate::orchestrate_core::enforce_origin_trace_quarantine_on_node(raw_new_node.clone());
    let new_node = &clamped;
    let model_id = new_node
        .model_id
        .as_deref()
        .unwrap_or_else(|| active_quant_profile_id());
    let horizon = new_node.review_horizon_days.unwrap_or(180);

    match new_node.sensitivity {
        None => {
            conn.execute(
                "INSERT INTO nodes (
                    uid, namespace, node_type, title, body, reversibility,
                    epistemic_status, stage_status, model_id, valid_from,
                    origin_trace_id, review_horizon_days, created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)",
                params![
                    new_node.uid,
                    new_node.namespace,
                    new_node.node_type.as_str(),
                    new_node.title,
                    new_node.body,
                    new_node.reversibility.as_str(),
                    new_node.epistemic_status.as_str(),
                    new_node.stage_status.as_str(),
                    model_id,
                    new_node.valid_from,
                    new_node.origin_trace_id,
                    horizon,
                    new_node.created_at,
                ],
            )?;
        }
        Some(sens) => {
            conn.execute(
                "INSERT INTO nodes (
                    uid, namespace, node_type, title, body, reversibility,
                    epistemic_status, stage_status, sensitivity, model_id, valid_from,
                    origin_trace_id, review_horizon_days, created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)",
                params![
                    new_node.uid,
                    new_node.namespace,
                    new_node.node_type.as_str(),
                    new_node.title,
                    new_node.body,
                    new_node.reversibility.as_str(),
                    new_node.epistemic_status.as_str(),
                    new_node.stage_status.as_str(),
                    sens.as_str(),
                    model_id,
                    new_node.valid_from,
                    new_node.origin_trace_id,
                    horizon,
                    new_node.created_at,
                ],
            )?;
        }
    }

    get_node_by_uid(conn, &new_node.uid)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
}

pub fn get_node_by_uid(conn: &Connection, uid: &str) -> rusqlite::Result<Option<NodeRecord>> {
    let sql = format!("SELECT {NODE_SELECT_COLS} FROM nodes WHERE uid = ?1");
    conn.query_row(&sql, params![uid], map_node_row).optional()
}

pub fn list_nodes_since_wal_seq(
    conn: &Connection,
    after_wal_seq: u64,
) -> rusqlite::Result<Vec<NodeRecord>> {
    let sql = format!(
        "SELECT {NODE_SELECT_COLS} FROM nodes WHERE wal_seq > ?1 ORDER BY wal_seq ASC, rowid_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![after_wal_seq as i64], map_node_row)?;
    rows.collect()
}

pub fn list_active_recall_nodes(conn: &Connection) -> rusqlite::Result<Vec<NodeRecord>> {
    let sql = format!(
        "SELECT {NODE_SELECT_COLS}
         FROM nodes
         WHERE stage_status = 'ACTIVE'
           AND epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
         ORDER BY rowid_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], map_node_row)?;
    rows.collect()
}

pub fn list_revoked_decisions(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    limit: usize,
) -> rusqlite::Result<Vec<NodeRecord>> {
    let sql = format!(
        "SELECT {NODE_SELECT_COLS}
         FROM nodes
         WHERE namespace = ?1
           AND stage_status = 'DEPRECATED'
           AND epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
           AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
         ORDER BY wal_seq DESC
         LIMIT ?3"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![namespace, egress_mode, limit as i64], map_node_row)?;
    rows.collect()
}

/// Record a `PENDING` HITL mutation request in `pending_hitl_mutations`.
pub fn request_hitl_mutation(
    conn: &Connection,
    mutation_id: &str,
    target_uid: &str,
    target_rev_seq: i64,
    action: HitlAction,
    actor: &str,
    reason: &str,
    created_at: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO pending_hitl_mutations (
            mutation_id, target_uid, target_rev_seq, requested_action,
            status, actor, reason, created_at
        ) VALUES (?1, ?2, ?3, ?4, 'PENDING', ?5, ?6, ?7)",
        params![
            mutation_id,
            target_uid,
            target_rev_seq,
            action.as_str(),
            actor,
            reason,
            created_at,
        ],
    )?;
    Ok(())
}

/// Approve an existing `PENDING` HITL mutation request.
pub fn approve_hitl_mutation(
    conn: &Connection,
    mutation_id: &str,
    resolved_at: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE pending_hitl_mutations
         SET status = 'APPROVED', resolved_at = ?2
         WHERE mutation_id = ?1 AND status = 'PENDING'",
        params![mutation_id, resolved_at],
    )
}

/// Check whether `target_uid` has at least one `APPROVED` record in local `pending_hitl_mutations`
/// (used by `md_sync` PR frontmatter quarantine in `AC-02.3`).
pub fn has_approved_hitl_for_uid(conn: &Connection, target_uid: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM pending_hitl_mutations
            WHERE target_uid = ?1 AND status = 'APPROVED'
        )",
        params![target_uid],
        |r| r.get(0),
    )
}

/// Look up the target UID for a given `mutation_id` in `pending_hitl_mutations`.
pub fn get_hitl_mutation_target_uid(
    conn: &Connection,
    mutation_id: &str,
) -> rusqlite::Result<Option<(String, String)>> {
    conn.query_row(
        "SELECT target_uid, requested_action FROM pending_hitl_mutations WHERE mutation_id = ?1",
        params![mutation_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

/// Transition a node to `DEPRECATED` (`valid_from` must be strictly monotonic `> OLD.valid_from`).
/// If the node is `HUMAN_VERIFIED` or `CONSTITUTIONAL`, SQLite trigger `trg_nodes_guard_verified_hitl`
/// enforces an `APPROVED` `'DEPRECATE'` row in `pending_hitl_mutations`.
pub fn deprecate_node(
    conn: &Connection,
    uid: &str,
    new_valid_from: &str,
    reason: &str,
) -> rusqlite::Result<NodeRecord> {
    conn.execute(
        "UPDATE nodes
         SET stage_status = 'DEPRECATED',
             valid_from = ?2,
             change_reason = ?3,
             updated_at = ?2
         WHERE uid = ?1",
        params![uid, new_valid_from, reason],
    )?;
    get_node_by_uid(conn, uid)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
}

/// Promote a `PROVISIONAL` node taught via `cortex_teach_rule` to `HUMAN_VERIFIED`,
/// requiring an `APPROVED` `'PROMOTE_TEACH_RULE'` entry in `pending_hitl_mutations`.
pub fn promote_provisional_teach_rule(
    conn: &Connection,
    uid: &str,
    new_valid_from: &str,
    reason: &str,
) -> rusqlite::Result<NodeRecord> {
    let approved_exists: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1
            FROM nodes n
            JOIN pending_hitl_mutations m
              ON m.target_uid = n.uid
             AND m.target_rev_seq = n.rev_seq
            WHERE n.uid = ?1
              AND n.epistemic_status = 'PROVISIONAL'
              AND m.status = 'APPROVED'
              AND m.requested_action = 'PROMOTE_TEACH_RULE'
        )",
        params![uid],
        |r| r.get(0),
    )?;
    if !approved_exists {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER),
            Some("HITL_APPROVAL_REQUIRED: missing APPROVED PROMOTE_TEACH_RULE".to_string()),
        ));
    }
    conn.execute(
        "UPDATE nodes
         SET epistemic_status = 'HUMAN_VERIFIED',
             valid_from = ?2,
             change_reason = ?3,
             updated_at = ?2
         WHERE uid = ?1",
        params![uid, new_valid_from, reason],
    )?;
    get_node_by_uid(conn, uid)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
}

fn map_edge_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EdgeRecord> {
    let rel_raw: String = row.get(3)?;
    let stage_raw: String = row.get(5)?;
    let parse_err = |msg: String| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
        )
    };
    Ok(EdgeRecord {
        edge_id: row.get(0)?,
        src_uid: row.get(1)?,
        dst_uid: row.get(2)?,
        relation: rel_raw.parse::<EdgeRelation>().map_err(parse_err)?,
        weight: row.get(4)?,
        stage_status: stage_raw.parse::<StageStatus>().map_err(parse_err)?,
        rev_seq: row.get(6)?,
        wal_seq: row.get(7)?,
        valid_from: row.get(8)?,
        valid_until: row.get(9)?,
        change_reason: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

const EDGE_SELECT_COLS: &str = "\
    edge_id, src_uid, dst_uid, relation, weight, stage_status,
    rev_seq, wal_seq, valid_from, valid_until, change_reason, updated_at";

pub fn insert_edge(conn: &Connection, edge: &NewEdge) -> rusqlite::Result<EdgeRecord> {
    conn.execute(
        "INSERT INTO edges (
            edge_id, src_uid, dst_uid, relation, weight, stage_status, valid_from, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            edge.edge_id,
            edge.src_uid,
            edge.dst_uid,
            edge.relation.as_str(),
            edge.weight,
            edge.stage_status.as_str(),
            edge.valid_from,
            edge.updated_at,
        ],
    )?;
    get_edge_by_id(conn, &edge.edge_id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
}

pub fn get_edge_by_id(conn: &Connection, edge_id: &str) -> rusqlite::Result<Option<EdgeRecord>> {
    let sql = format!("SELECT {EDGE_SELECT_COLS} FROM edges WHERE edge_id = ?1");
    conn.query_row(&sql, params![edge_id], map_edge_row).optional()
}

pub fn deprecate_edge(
    conn: &Connection,
    edge_id: &str,
    new_valid_from: &str,
    reason: &str,
) -> rusqlite::Result<EdgeRecord> {
    conn.execute(
        "UPDATE edges
         SET stage_status = 'DEPRECATED',
             valid_from = ?2,
             change_reason = ?3,
             updated_at = ?2
         WHERE edge_id = ?1",
        params![edge_id, new_valid_from, reason],
    )?;
    get_edge_by_id(conn, edge_id)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
}

pub fn list_edges_since_wal_seq(
    conn: &Connection,
    after_wal_seq: u64,
) -> rusqlite::Result<Vec<EdgeRecord>> {
    let sql = format!(
        "SELECT {EDGE_SELECT_COLS} FROM edges WHERE wal_seq > ?1 ORDER BY wal_seq ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![after_wal_seq as i64], map_edge_row)?;
    rows.collect()
}

pub fn list_active_edges(conn: &Connection) -> rusqlite::Result<Vec<EdgeRecord>> {
    let sql = format!(
        "SELECT {EDGE_SELECT_COLS} FROM edges WHERE stage_status = 'ACTIVE' ORDER BY wal_seq ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], map_edge_row)?;
    rows.collect()
}

/// Append a compaction journal entry to SQLite `pending_compaction_ops`.
pub fn log_pending_compaction_op(
    conn: &Connection,
    snapshot_epoch: u64,
    op_kind: &str,
    rowid_id: i64,
    node_uid: &str,
    wal_seq: u64,
    created_at: &str,
) -> rusqlite::Result<i64> {
    conn.execute(
        "INSERT INTO pending_compaction_ops (
            snapshot_epoch, op_kind, rowid_id, node_uid, wal_seq, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            snapshot_epoch as i64,
            op_kind,
            rowid_id,
            node_uid,
            wal_seq as i64,
            created_at
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn clear_pending_compaction_ops(
    conn: &Connection,
    up_to_op_seq: i64,
) -> rusqlite::Result<usize> {
    conn.execute(
        "DELETE FROM pending_compaction_ops WHERE op_seq <= ?1",
        params![up_to_op_seq],
    )
}

/// Upsert `transcript_watermarks` (`byte_offset >= 0` enforced by SQLite `CHECK`).
pub fn upsert_transcript_watermark(
    conn: &Connection,
    conversation_id: &str,
    namespace: &str,
    transcript_path: &str,
    byte_offset: i64,
    updated_at: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO transcript_watermarks (
            conversation_id, namespace, transcript_path, byte_offset, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)
        ON CONFLICT(conversation_id, namespace) DO UPDATE SET
            transcript_path = excluded.transcript_path,
            byte_offset = excluded.byte_offset,
            updated_at = excluded.updated_at",
        params![
            conversation_id,
            namespace,
            transcript_path,
            byte_offset,
            updated_at
        ],
    )?;
    Ok(())
}

pub fn get_transcript_watermark(
    conn: &Connection,
    conversation_id: &str,
    namespace: &str,
) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT byte_offset FROM transcript_watermarks WHERE conversation_id = ?1 AND namespace = ?2",
        params![conversation_id, namespace],
        |r| r.get(0),
    )
    .optional()
}

/// Enqueue an `outbox_queue` item with sensitivity inheritance (`MAX(event_sens, matched_nodes_sens)`).
pub fn enqueue_outbox_with_inherited_sensitivity(
    conn: &Connection,
    outbox_id: &str,
    namespace: &str,
    event_type: &str,
    payload_json: &str,
    event_sensitivity: Sensitivity,
    matched_sensitivities: &[Sensitivity],
    origin_trace_id: Option<&str>,
    now: &str,
) -> rusqlite::Result<Sensitivity> {
    let base_sensitivity = if origin_trace_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some()
    {
        Sensitivity::LocalOnly
    } else {
        event_sensitivity
    };
    let inherited = matched_sensitivities
        .iter()
        .copied()
        .fold(base_sensitivity, Sensitivity::inherit_max);
    conn.execute(
        "INSERT INTO outbox_queue (
            outbox_id, namespace, event_type, payload_json, sensitivity,
            origin_trace_id, status, attempts, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'PENDING', 0, ?7, ?7)",
        params![
            outbox_id,
            namespace,
            event_type,
            payload_json,
            inherited.as_str(),
            origin_trace_id,
            now
        ],
    )?;
    Ok(inherited)
}

// --- `cortex_code.sqlite` SCIP operations ---

pub fn upsert_scip_symbol(conn: &Connection, sym: &ScipSymbol) -> rusqlite::Result<()> {
    validate_scip_relative_path(&sym.file_path).map_err(|msg| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK),
            Some(msg.to_string()),
        )
    })?;
    conn.execute(
        "INSERT INTO scip_symbols (file_path, symbol, kind, display_name, doc_summary)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(file_path, symbol) DO UPDATE SET
             kind = excluded.kind,
             display_name = excluded.display_name,
             doc_summary = excluded.doc_summary",
        params![
            sym.file_path,
            sym.symbol,
            sym.kind,
            sym.display_name,
            sym.doc_summary
        ],
    )?;
    Ok(())
}

pub fn upsert_scip_relationship(conn: &Connection, rel: &ScipRelationship) -> rusqlite::Result<()> {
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
            src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind
        ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            rel.src_file_path,
            rel.src_symbol,
            rel.dst_file_path,
            rel.dst_symbol,
            rel.rel_kind
        ],
    )?;
    Ok(())
}

pub fn upsert_scip_occurrence(conn: &Connection, occ: &ScipOccurrence) -> rusqlite::Result<()> {
    validate_scip_relative_path(&occ.file_path).map_err(|msg| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK),
            Some(msg.to_string()),
        )
    })?;
    conn.execute(
        "INSERT OR REPLACE INTO scip_occurrences (
            file_path, symbol, start_line, start_col, end_line, end_col, role_flags
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            occ.file_path,
            occ.symbol,
            occ.start_line,
            occ.start_col,
            occ.end_line,
            occ.end_col,
            occ.role_flags
        ],
    )?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CodeContextSymbolHit {
    pub file_path: String,
    pub symbol: String,
    pub kind: String,
    pub display_name: String,
    pub doc_summary: Option<String>,
    pub outgoing_relations: Vec<String>,
}

/// Fast (`<= 15 ms` sub-budget) SCIP symbol + 1-hop relationship lookup on `cortex_code.sqlite`.
pub fn search_code_symbols(
    conn: &Connection,
    raw_query: &str,
    limit: usize,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    let tokens: Vec<String> = raw_query
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|s| s.len() >= 2)
        .take(6)
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if tokens.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }

    let mut seen = std::collections::HashSet::new();
    let mut hits = Vec::new();

    let mut sym_stmt = conn.prepare(
        "SELECT file_path, symbol, kind, display_name, doc_summary
         FROM scip_symbols
         WHERE lower(display_name) LIKE ?1 OR lower(file_path) LIKE ?1
         LIMIT ?2",
    )?;
    let mut rel_stmt = conn.prepare(
        "SELECT rel_kind, dst_file_path, dst_symbol
         FROM scip_relationships
         WHERE src_file_path = ?1 AND src_symbol = ?2
         LIMIT 8",
    )?;

    for tok in &tokens {
        if hits.len() >= limit {
            break;
        }
        let pattern = format!("%{tok}%");
        let rem = (limit - hits.len()) as i64;
        let rows = sym_stmt.query_map(params![pattern, rem], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        })?;
        for row in rows {
            let (file_path, symbol, kind, display_name, doc_summary) = row?;
            if !seen.insert((file_path.clone(), symbol.clone())) {
                continue;
            }
            let rels: Vec<String> = rel_stmt
                .query_map(params![&file_path, &symbol], |r| {
                    let rk: String = r.get(0)?;
                    let df: String = r.get(1)?;
                    let ds: String = r.get(2)?;
                    Ok(format!("{rk} -> {df}::{ds}"))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            hits.push(CodeContextSymbolHit {
                file_path,
                symbol,
                kind,
                display_name,
                doc_summary,
                outgoing_relations: rels,
            });
            if hits.len() >= limit {
                break;
            }
        }
    }

    Ok(hits)
}

/// Look up an exact SCIP symbol (`symbol` or `display_name`) if provided, supplemented up to `limit`
/// by token search on `concept` (`cortex_socratic_explain`, `AC-03.3`).
pub fn lookup_scip_symbol_exact_or_query(
    conn: &Connection,
    scip_symbol_opt: Option<&str>,
    concept: &str,
    limit: usize,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut hits = Vec::new();
    let mut seen = std::collections::HashSet::new();

    if let Some(exact_sym) = scip_symbol_opt.map(str::trim).filter(|s| !s.is_empty()) {
        let mut exact_stmt = conn.prepare(
            "SELECT file_path, symbol, kind, display_name, doc_summary
             FROM scip_symbols
             WHERE symbol = ?1 OR display_name = ?1
             LIMIT ?2",
        )?;
        let mut rel_stmt = conn.prepare(
            "SELECT rel_kind, dst_file_path, dst_symbol
             FROM scip_relationships
             WHERE src_file_path = ?1 AND src_symbol = ?2
             LIMIT 8",
        )?;
        let rows = exact_stmt.query_map(params![exact_sym, limit as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        })?;
        for row in rows {
            let (file_path, symbol, kind, display_name, doc_summary) = row?;
            if !seen.insert((file_path.clone(), symbol.clone())) {
                continue;
            }
            let rels: Vec<String> = rel_stmt
                .query_map(params![&file_path, &symbol], |r| {
                    let rk: String = r.get(0)?;
                    let df: String = r.get(1)?;
                    let ds: String = r.get(2)?;
                    Ok(format!("{rk} -> {df}::{ds}"))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            hits.push(CodeContextSymbolHit {
                file_path,
                symbol,
                kind,
                display_name,
                doc_summary,
                outgoing_relations: rels,
            });
        }
    }

    if hits.len() < limit {
        let extra = search_code_symbols(conn, concept, limit - hits.len())?;
        for item in extra {
            if seen.insert((item.file_path.clone(), item.symbol.clone())) {
                hits.push(item);
                if hits.len() >= limit {
                    break;
                }
            }
        }
    }

    Ok(hits)
}
