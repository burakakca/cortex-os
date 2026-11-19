//! Typed `cortex_meta`, `nodes`, `pending_hitl_mutations`, and query-relevant revoked-decision
//! operations on `cortex.sqlite`.

#![forbid(unsafe_code)]

use crate::schema::{
    CortexMeta, EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility,
    Sensitivity, StageStatus,
};
use crate::tensor::active_quant_profile_id;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Default quota of revoked decisions recalled when backfilling (`D4` `<= 4` items).
pub const DEFAULT_REVOKED_DECISIONS_LIMIT: usize = 4;

pub(crate) const NODE_SELECT_COLS: &str = "\
    rowid_id, uid, namespace, node_type, title, body, reversibility,
    epistemic_status, stage_status, sensitivity, model_id, rev_seq,
    wal_seq, valid_from, valid_until, origin_trace_id, review_horizon_days,
    change_reason, created_at, updated_at";

pub(crate) fn map_node_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeRecord> {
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
    let clamped =
        crate::orchestrate_core::enforce_origin_trace_quarantine_on_node(raw_new_node.clone());
    let new_node = &clamped;
    let default_mid = active_quant_profile_id();
    let model_id: &str = new_node
        .model_id
        .as_deref()
        .unwrap_or(default_mid.as_ref());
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
    if limit == 0 {
        return Ok(Vec::new());
    }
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

/// Search `DEPRECATED` verified decisions matching `query` via `nodes_fts` BM25 first,
/// backfilling up to `limit` with the most recent `DEPRECATED` decisions (`wal_seq DESC`)
/// so older revoked decisions (`#9+`) remain recallable when relevant to the active prompt.
pub fn search_revoked_decisions_relevant(
    conn: &Connection,
    namespace: &str,
    query: &str,
    egress_mode: &str,
    limit: usize,
) -> rusqlite::Result<Vec<NodeRecord>> {
    if limit == 0 {
        return Ok(Vec::new());
    }

    let mut hits = Vec::with_capacity(limit);
    let mut seen_uids = HashSet::with_capacity(limit);

    if let Some(sanitized_match) = crate::retrieval::sanitize_fts5_query(query) {
        let sql = "SELECT
                n.rowid_id, n.uid, n.namespace, n.node_type, n.title, n.body,
                n.reversibility, n.epistemic_status, n.stage_status, n.sensitivity,
                n.model_id, n.rev_seq, n.wal_seq, n.valid_from, n.valid_until,
                n.origin_trace_id, n.review_horizon_days, n.change_reason,
                n.created_at, n.updated_at
            FROM nodes_fts f
            JOIN nodes n ON n.rowid_id = f.rowid
            WHERE f.nodes_fts MATCH ?2
              AND n.namespace = ?1
              AND n.stage_status = 'DEPRECATED'
              AND n.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
              AND (?3 = 'strictly_local' OR n.sensitivity != 'local_only')
            ORDER BY bm25(nodes_fts, 0.0, 0.0, 2.5, 1.0) ASC, n.wal_seq DESC
            LIMIT ?4";
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(
            params![namespace, sanitized_match, egress_mode, limit as i64],
            map_node_row,
        )?;
        for row in rows {
            let rec = row?;
            if seen_uids.insert(rec.uid.clone()) {
                hits.push(rec);
                if hits.len() >= limit {
                    return Ok(hits);
                }
            }
        }
    }

    if hits.len() < limit {
        let backfill_cap = limit.saturating_add(hits.len());
        let recent = list_revoked_decisions(conn, namespace, egress_mode, backfill_cap)?;
        for rec in recent {
            if seen_uids.insert(rec.uid.clone()) {
                hits.push(rec);
                if hits.len() >= limit {
                    break;
                }
            }
        }
    }

    Ok(hits)
}

/// Record a `PENDING` HITL mutation request in `pending_hitl_mutations`.
#[allow(clippy::too_many_arguments)]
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

/// Check whether `target_uid` has at least one `APPROVED` record in local `pending_hitl_mutations`.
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

/// Look up the target UID and action for a given `mutation_id` in `pending_hitl_mutations`.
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHitlMutationRow {
    pub mutation_id: String,
    pub target_uid: String,
    pub target_rev_seq: i64,
    pub requested_action: String,
    pub status: String,
    pub actor: String,
    pub reason: String,
    pub created_at: String,
    pub resolved_at: Option<String>,
}

fn map_pending_hitl_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PendingHitlMutationRow> {
    Ok(PendingHitlMutationRow {
        mutation_id: row.get(0)?,
        target_uid: row.get(1)?,
        target_rev_seq: row.get(2)?,
        requested_action: row.get(3)?,
        status: row.get(4)?,
        actor: row.get(5)?,
        reason: row.get(6)?,
        created_at: row.get(7)?,
        resolved_at: row.get(8)?,
    })
}

/// Inspect a full `pending_hitl_mutations` row by `mutation_id`.
pub fn get_hitl_mutation_row(
    conn: &Connection,
    mutation_id: &str,
) -> rusqlite::Result<Option<PendingHitlMutationRow>> {
    conn.query_row(
        "SELECT mutation_id, target_uid, target_rev_seq, requested_action,
                status, actor, reason, created_at, resolved_at
         FROM pending_hitl_mutations
         WHERE mutation_id = ?1",
        params![mutation_id],
        map_pending_hitl_row,
    )
    .optional()
}

/// List `PENDING` rows in `pending_hitl_mutations` ordered by `(created_at ASC, mutation_id ASC)`.
pub fn list_pending_hitl_mutations(
    conn: &Connection,
    limit: usize,
) -> rusqlite::Result<Vec<PendingHitlMutationRow>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT mutation_id, target_uid, target_rev_seq, requested_action,
                status, actor, reason, created_at, resolved_at
         FROM pending_hitl_mutations
         WHERE status = 'PENDING'
         ORDER BY created_at ASC, mutation_id ASC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit as i64], map_pending_hitl_row)?;
    rows.collect()
}

/// Reject an existing `PENDING` HITL mutation request (`status = 'REJECTED'`), returning `Ok(true)`
/// iff a `PENDING` row matched and transitioned to `REJECTED`.
pub fn reject_hitl_mutation(
    conn: &Connection,
    mutation_id: &str,
    resolved_at: &str,
    reason: &str,
) -> rusqlite::Result<bool> {
    let updated = conn.execute(
        "UPDATE pending_hitl_mutations
         SET status = 'REJECTED', resolved_at = ?2, reason = ?3
         WHERE mutation_id = ?1 AND status = 'PENDING'",
        params![mutation_id, resolved_at, reason],
    )?;
    Ok(updated > 0)
}

/// Transition a node to `DEPRECATED` (`valid_from` must be strictly monotonic `> OLD.valid_from`).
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SqlitePool;

    #[test]
    fn recalls_old_revoked_decision_beyond_top_eight_via_fts_and_backfills() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("open cortex pool");
        let conn = pool.acquire().expect("conn");

        // Insert 12 deprecated decisions (`REV-01` is oldest #12; `REV-12` is newest #1).
        for idx in 1..=12 {
            let (title, body) = if idx == 1 {
                (
                    "Legacy Memcached Session Cluster",
                    "Deprecated memcached session ring due to split-brain eviction bugs.",
                )
            } else {
                ("Generic Deprecated Rule", "Superseded miscellaneous config note.")
            };
            insert_node(
                &conn,
                &NewNode {
                    uid: format!("REV-{idx:02}"),
                    namespace: "ns-team".to_string(),
                    node_type: NodeType::Decision,
                    title: title.to_string(),
                    body: body.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: format!("2026-01-{idx:02}T00:00:00Z"),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: format!("2026-01-{idx:02}T00:00:00Z"),
                },
            )
            .expect("insert deprecated");
        }
        drop(conn);

        let hits = pool
            .search_revoked_decisions_relevant("ns-team", "memcached split-brain", 4)
            .expect("relevant revoked search");
        assert_eq!(hits.len(), 4);
        assert_eq!(hits[0].uid, "REV-01", "oldest relevant revoked decision (#12) must surface first");
        assert_eq!(hits[1].uid, "REV-12");
        assert_eq!(hits[2].uid, "REV-11");
        assert_eq!(hits[3].uid, "REV-10");
    }
}
