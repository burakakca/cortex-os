//! Batch transactional inserts (`BEGIN IMMEDIATE`) and offline/scheduled SQLite maintenance
//! (`nodes_fts` optimize, `wal_checkpoint(TRUNCATE)`, `incremental_vacuum`, and `events.sqlite`
//! retention GC).

#![forbid(unsafe_code)]

use crate::db::apply_connection_init_hook;
use crate::db::events_store::{DEFAULT_EVENTS_RETENTION_DAYS, EventsStore};
use crate::db::nodes::{ApprovalAttestation, insert_node_attested};
use crate::db::shadow_ops::prune_expired_shadow_candidates;
use crate::schema::{NewNode, NodeRecord};
use crate::util::format_utc_iso8601_from_unix_secs;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Summary returned by [`run_cortex_gc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcMaintenanceReport {
    pub retention_days: u32,
    pub events_pruned: usize,
    #[serde(default)]
    pub shadow_pruned: usize,
    pub events_vacuumed: bool,
    pub events_wal_checkpointed: bool,
    pub cortex_fts_optimized: bool,
    pub cortex_wal_checkpointed: bool,
    pub cortex_vacuumed: bool,
}

/// Insert a batch of `PROVISIONAL` [`NewNode`] rows inside a single `TransactionBehavior::Immediate`
/// transaction, preserving `origin_trace_id` quarantine, `DEFAULT 'local_only'`, and trigger-assigned `wal_seq`.
pub fn batch_insert_nodes_immediate(
    conn: &mut Connection,
    raw_nodes: &[NewNode],
) -> rusqlite::Result<Vec<NodeRecord>> {
    batch_insert_nodes_immediate_attested(conn, raw_nodes, &ApprovalAttestation::Provisional)
}

/// Insert a batch of [`NewNode`] rows with an explicit [`ApprovalAttestation`] inside a single
/// `TransactionBehavior::Immediate` transaction.
pub fn batch_insert_nodes_immediate_attested(
    conn: &mut Connection,
    raw_nodes: &[NewNode],
    attestation: &ApprovalAttestation,
) -> rusqlite::Result<Vec<NodeRecord>> {
    if raw_nodes.is_empty() {
        return Ok(Vec::new());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut inserted = Vec::with_capacity(raw_nodes.len());
    for node in raw_nodes {
        inserted.push(insert_node_attested(&tx, node, attestation)?);
    }
    tx.commit()?;
    Ok(inserted)
}

fn wal_checkpoint_truncate(conn: &Connection) -> rusqlite::Result<bool> {
    let (busy, _log, _checkpointed): (i64, i64, i64) =
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    Ok(busy == 0)
}

/// Execute scheduled maintenance across `cortex.sqlite` and optional `events.sqlite`:
/// - `events.sqlite`: `gc_older_than_days(retention_days)` + `PRAGMA incremental_vacuum` +
///   `PRAGMA wal_checkpoint(TRUNCATE)`.
/// - `cortex.sqlite`: `INSERT INTO nodes_fts(nodes_fts) VALUES ('optimize')` +
///   `PRAGMA wal_checkpoint(TRUNCATE)` + `PRAGMA incremental_vacuum`.
pub fn run_cortex_gc(
    cortex_db_path: &Path,
    events_db_path: Option<&Path>,
    retention_days: u32,
) -> anyhow::Result<GcMaintenanceReport> {
    let effective_days = if retention_days == 0 {
        DEFAULT_EVENTS_RETENTION_DAYS
    } else {
        retention_days
    };

    let mut events_pruned = 0usize;
    let mut events_vacuumed = false;
    let mut events_wal_checkpointed = false;

    if let Some(ep) = events_db_path
        && ep.exists()
    {
        {
            let store = EventsStore::open(ep)?;
            events_pruned = store.gc_older_than_days(effective_days)?;
        }
        let ev_conn = Connection::open_with_flags(
            ep,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        apply_connection_init_hook(&ev_conn)?;
        ev_conn.execute_batch("PRAGMA incremental_vacuum;")?;
        events_vacuumed = true;
        events_wal_checkpointed = wal_checkpoint_truncate(&ev_conn)?;
    }

    let cortex_conn = Connection::open_with_flags(
        cortex_db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    apply_connection_init_hook(&cortex_conn)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let now_iso = format_utc_iso8601_from_unix_secs(now_unix);
    let has_shadow_table: bool = cortex_conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'shadow_rule_candidates')",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        != 0;
    let shadow_pruned = if has_shadow_table {
        prune_expired_shadow_candidates(&cortex_conn, None, &now_iso)?
    } else {
        0
    };
    cortex_conn.execute("INSERT INTO nodes_fts(nodes_fts) VALUES ('optimize')", [])?;
    let cortex_fts_optimized = true;
    let cortex_wal_checkpointed = wal_checkpoint_truncate(&cortex_conn)?;
    let av_mode: i64 = cortex_conn.query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))?;
    if av_mode != 2 {
        cortex_conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")?;
    } else {
        cortex_conn.execute_batch("PRAGMA incremental_vacuum;")?;
    }
    let cortex_vacuumed = true;

    Ok(GcMaintenanceReport {
        retention_days: effective_days,
        events_pruned,
        shadow_pruned,
        events_vacuumed,
        events_wal_checkpointed,
        cortex_fts_optimized,
        cortex_wal_checkpointed,
        cortex_vacuumed,
    })
}
