//! Atomic namespace-scoped HITL rejection with `PROVISIONAL -> ARCHIVED` archival and
//! revision-aware pre-rejection node reconstruction (`ADR-20261219-FAACBC` §1).

#![forbid(unsafe_code)]

use crate::db::migrations::msg_err_to_sqlite;
use crate::db::nodes::get_node_by_namespace_and_uid;
use crate::schema::{EpistemicStatus, NodeRecord, Reversibility, Sensitivity, StageStatus};
use crate::util::next_monotonic_iso;
use rusqlite::{Connection, OptionalExtension, params};

fn reject_hitl_mutation_core(
    conn: &Connection,
    verified_namespace: Option<&str>,
    mutation_id: &str,
    resolved_at: &str,
    reason: &str,
) -> rusqlite::Result<bool> {
    let ns_filter = match verified_namespace {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(msg_err_to_sqlite(
                    "NAMESPACE_BOLA_DENIED: reject_hitl_mutation_in_namespace requires verified non-empty namespace",
                ));
            }
            Some(trimmed)
        }
        None => None,
    };

    let use_savepoint = !conn.is_autocommit();
    conn.execute_batch(if use_savepoint {
        "SAVEPOINT cortex_reject_hitl_mutation;"
    } else {
        "BEGIN IMMEDIATE;"
    })?;

    let tx_res = (|| -> rusqlite::Result<bool> {
        let pending_meta: Option<(String, String, i64, String)> = match ns_filter {
            Some(ns) => conn
                .query_row(
                    "SELECT target_namespace, target_uid, target_rev_seq, requested_action
                     FROM pending_hitl_mutations
                     WHERE mutation_id = ?1 AND target_namespace = ?2 AND status = 'PENDING'",
                    params![mutation_id, ns],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?,
            None => conn
                .query_row(
                    "SELECT target_namespace, target_uid, target_rev_seq, requested_action
                     FROM pending_hitl_mutations
                     WHERE mutation_id = ?1 AND status = 'PENDING'",
                    params![mutation_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?,
        };
        let Some((target_ns, target_uid, target_rev_seq, requested_action)) = pending_meta else {
            return Ok(false);
        };

        let updated = conn.execute(
            "UPDATE pending_hitl_mutations
             SET status = 'REJECTED', resolved_at = ?3, reason = ?4
             WHERE mutation_id = ?1 AND target_namespace = ?2 AND status = 'PENDING'",
            params![mutation_id, &target_ns, resolved_at, reason],
        )?;
        if updated == 0 {
            return Ok(false);
        }

        if requested_action == "PROMOTE_TEACH_RULE"
            && let Some(existing) = get_node_by_namespace_and_uid(conn, &target_ns, &target_uid)?
            && existing.epistemic_status == EpistemicStatus::Provisional
            && existing.stage_status == StageStatus::Active
            && existing.rev_seq == target_rev_seq
        {
            let next_valid_from = next_monotonic_iso(&existing.valid_from, resolved_at);
            let change_reason = format!("rejected:{mutation_id}");
            conn.execute(
                "UPDATE nodes
                 SET stage_status = 'ARCHIVED',
                     valid_from = ?4,
                     updated_at = ?4,
                     change_reason = ?5
                 WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?3
                   AND epistemic_status = 'PROVISIONAL'
                   AND stage_status = 'ACTIVE'",
                params![
                    &target_ns,
                    &target_uid,
                    target_rev_seq,
                    &next_valid_from,
                    &change_reason
                ],
            )?;
        }
        Ok(true)
    })();

    let rollback_sql = if use_savepoint {
        "ROLLBACK TO SAVEPOINT cortex_reject_hitl_mutation; RELEASE SAVEPOINT cortex_reject_hitl_mutation;"
    } else {
        "ROLLBACK;"
    };
    match tx_res {
        Ok(changed) => {
            let commit_sql = if use_savepoint {
                "RELEASE SAVEPOINT cortex_reject_hitl_mutation;"
            } else {
                "COMMIT;"
            };
            if let Err(err) = conn.execute_batch(commit_sql) {
                let _ = conn.execute_batch(rollback_sql);
                return Err(err);
            }
            Ok(changed)
        }
        Err(err) => {
            let _ = conn.execute_batch(rollback_sql);
            Err(err)
        }
    }
}

/// Atomically transition a `PENDING` HITL mutation strictly scoped to verified `namespace` into
/// `REJECTED`, and — whenever `requested_action == 'PROMOTE_TEACH_RULE'` and the scoped target
/// node is still `ACTIVE` `PROVISIONAL` at `target_rev_seq` — archive it (`stage_status =
/// 'ARCHIVED'`) with monotonic `valid_from` and `change_reason = "rejected:<mutation_id>"`.
///
/// Safe both in autocommit mode (`BEGIN IMMEDIATE`) and inside an outer caller transaction
/// (`SAVEPOINT cortex_reject_hitl_mutation`), with explicit rollback on inner or commit failure.
pub fn reject_hitl_mutation_in_namespace(
    conn: &Connection,
    namespace: &str,
    mutation_id: &str,
    resolved_at: &str,
    reason: &str,
) -> rusqlite::Result<bool> {
    reject_hitl_mutation_core(conn, Some(namespace), mutation_id, resolved_at, reason)
}

/// Atomically reject a `PENDING` HITL mutation and archive its `ACTIVE` `PROVISIONAL`
/// `PROMOTE_TEACH_RULE` target within the mutation's own `target_namespace`.
///
/// Production rejection surfaces MUST prefer [`reject_hitl_mutation_in_namespace`] with a
/// caller-verified namespace.
pub fn reject_hitl_mutation(
    conn: &Connection,
    mutation_id: &str,
    resolved_at: &str,
    reason: &str,
) -> rusqlite::Result<bool> {
    reject_hitl_mutation_core(conn, None, mutation_id, resolved_at, reason)
}

/// Reconstruct the pre-rejection [`NodeRecord`] at `target_rev_seq` by overlaying archived
/// `(title, body, reversibility, epistemic_status, stage_status, sensitivity, model_id,
/// valid_from, wal_seq)` from `node_revisions` onto immutable metadata from `live_node`
/// (`node_type`, `review_horizon_days`, and pre-archival `valid_until`).
///
/// Intentionally NEVER substitutes `node_revisions.valid_until`, which `trg_nodes_archive_revision`
/// populates with archival `NEW.valid_from`, preserving exact `compute_node_content_blake3` parity
/// for idempotent pre-signed SSHSIG veto replays (`ADR-0004`, `ADR-20261219-FAACBC` §1).
pub fn reconstruct_node_at_revision_for_hitl(
    conn: &Connection,
    live_node: &NodeRecord,
    target_rev_seq: i64,
) -> rusqlite::Result<Option<NodeRecord>> {
    let map_err = |m: String| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, m)),
        )
    };
    let archived = conn
        .query_row(
            "SELECT title, body, reversibility, epistemic_status, stage_status,
                    sensitivity, model_id, valid_from, wal_seq
             FROM node_revisions
             WHERE namespace = ?1 AND node_uid = ?2 AND rev_seq = ?3
             LIMIT 1",
            params![&live_node.namespace, &live_node.uid, target_rev_seq],
            |r| {
                let title: String = r.get(0)?;
                let body: String = r.get(1)?;
                let rev_s: String = r.get(2)?;
                let ep_s: String = r.get(3)?;
                let st_s: String = r.get(4)?;
                let sens_s: String = r.get(5)?;
                let model_id: String = r.get(6)?;
                let valid_from: String = r.get(7)?;
                let wal_seq: i64 = r.get(8)?;
                Ok((
                    title,
                    body,
                    rev_s.parse::<Reversibility>().map_err(map_err)?,
                    ep_s.parse::<EpistemicStatus>().map_err(map_err)?,
                    st_s.parse::<StageStatus>().map_err(map_err)?,
                    sens_s.parse::<Sensitivity>().map_err(map_err)?,
                    model_id,
                    valid_from,
                    wal_seq,
                ))
            },
        )
        .optional()?;
    let Some((
        title,
        body,
        reversibility,
        epistemic_status,
        stage_status,
        sensitivity,
        model_id,
        valid_from,
        wal_seq,
    )) = archived
    else {
        return Ok(None);
    };

    let mut reconstructed = live_node.clone();
    reconstructed.title = title;
    reconstructed.body = body;
    reconstructed.reversibility = reversibility;
    reconstructed.epistemic_status = epistemic_status;
    reconstructed.stage_status = stage_status;
    reconstructed.sensitivity = sensitivity;
    reconstructed.model_id = model_id;
    reconstructed.rev_seq = target_rev_seq;
    reconstructed.wal_seq = wal_seq;
    reconstructed.valid_from = valid_from;
    Ok(Some(reconstructed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::nodes::{
        ApprovalAttestation, get_hitl_mutation_row, insert_node, insert_node_attested,
        request_hitl_mutation_for_namespace,
    };
    use crate::db::SqlitePool;
    use crate::relay_sync::compute_node_content_blake3;
    use crate::schema::{HitlAction, NewNode, NodeType};

    fn seed_provisional_promote(
        conn: &Connection,
        ns: &str,
        uid: &str,
        mid: &str,
        valid_from: &str,
    ) -> NodeRecord {
        let rec = insert_node(
            conn,
            &NewNode {
                uid: uid.to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Rule,
                title: "Standing rule title".to_string(),
                body: "Always require parameterized SQL queries.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: valid_from.to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: valid_from.to_string(),
            },
        )
        .expect("insert provisional");
        request_hitl_mutation_for_namespace(
            conn,
            mid,
            ns,
            &rec.uid,
            rec.rev_seq,
            HitlAction::PromoteTeachRule,
            "shadow_buffer_corroboration",
            "corroborated",
            valid_from,
        )
        .expect("request hitl");
        rec
    }

    #[test]
    fn reject_archives_provisional_same_second_and_reconstructs_exact_content_hash() {
        let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
        let conn = pool.acquire().unwrap();
        let ns = "ws:reject-tx-same-sec";
        let ts = "2026-12-20T10:00:00Z";
        let pre = seed_provisional_promote(&conn, ns, "PROV-REJ-1", "HITL-REJ-1", ts);
        let pre_hash = compute_node_content_blake3(&pre);

        // Same-second rejection must advance `valid_from` monotonically and archive `node_revisions`.
        assert!(
            reject_hitl_mutation_in_namespace(&conn, ns, "HITL-REJ-1", ts, "too noisy").unwrap()
        );
        assert!(conn.is_autocommit());

        let mut_row = get_hitl_mutation_row(&conn, "HITL-REJ-1").unwrap().unwrap();
        assert_eq!(mut_row.status, "REJECTED");
        assert_eq!(mut_row.resolved_at.as_deref(), Some(ts));
        assert_eq!(mut_row.reason, "too noisy");

        let post = get_node_by_namespace_and_uid(&conn, ns, "PROV-REJ-1")
            .unwrap()
            .unwrap();
        assert_eq!(post.stage_status, StageStatus::Archived);
        assert_eq!(post.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(post.rev_seq, pre.rev_seq + 1);
        assert!(post.valid_from.as_str() > pre.valid_from.as_str());
        assert_eq!(post.change_reason, None, "trigger resets live change_reason");

        let rev_reason: String = conn
            .query_row(
                "SELECT change_reason FROM node_revisions WHERE namespace = ?1 AND node_uid = ?2 AND rev_seq = ?3",
                params![ns, "PROV-REJ-1", pre.rev_seq],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rev_reason, "rejected:HITL-REJ-1");

        // Reconstructing at `target_rev_seq` restores exact pre-archival `compute_node_content_blake3`.
        let reconstructed =
            reconstruct_node_at_revision_for_hitl(&conn, &post, mut_row.target_rev_seq)
                .unwrap()
                .expect("archived revision exists");
        assert_eq!(compute_node_content_blake3(&reconstructed), pre_hash);
        assert_eq!(reconstructed.valid_until, pre.valid_until);
        assert_eq!(reconstructed.node_type, pre.node_type);
        assert_eq!(reconstructed.review_horizon_days, pre.review_horizon_days);
    }

    #[test]
    fn reject_uses_savepoint_inside_outer_tx_and_enforces_namespace_bola() {
        let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
        let mut conn = pool.acquire().unwrap();
        let ns_a = "ws:reject-a";
        let ns_b = "ws:reject-b";
        seed_provisional_promote(&conn, ns_a, "PROV-A", "HITL-A", "2026-12-20T10:00:00Z");

        // Empty namespace fails closed with NAMESPACE_BOLA_DENIED.
        let empty_err =
            reject_hitl_mutation_in_namespace(&conn, "  ", "HITL-A", "2026-12-20T10:01:00Z", "r")
                .unwrap_err();
        assert!(empty_err.to_string().contains("NAMESPACE_BOLA_DENIED"));

        // Foreign namespace returns Ok(false) leaving mutation PENDING and node ACTIVE.
        assert!(
            !reject_hitl_mutation_in_namespace(
                &conn,
                ns_b,
                "HITL-A",
                "2026-12-20T10:01:00Z",
                "wrong ns"
            )
            .unwrap()
        );
        assert_eq!(
            get_hitl_mutation_row(&conn, "HITL-A").unwrap().unwrap().status,
            "PENDING"
        );
        assert_eq!(
            get_node_by_namespace_and_uid(&conn, ns_a, "PROV-A")
                .unwrap()
                .unwrap()
                .stage_status,
            StageStatus::Active
        );

        // Inside an outer transaction, savepoint executes cleanly and rolls back with outer tx.
        {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .unwrap();
            assert!(
                reject_hitl_mutation_in_namespace(
                    &tx,
                    ns_a,
                    "HITL-A",
                    "2026-12-20T10:02:00Z",
                    "outer rollback test"
                )
                .unwrap()
            );
            assert_eq!(
                get_node_by_namespace_and_uid(&tx, ns_a, "PROV-A")
                    .unwrap()
                    .unwrap()
                    .stage_status,
                StageStatus::Archived
            );
            drop(tx);
        }
        assert_eq!(
            get_hitl_mutation_row(&conn, "HITL-A").unwrap().unwrap().status,
            "PENDING"
        );
        assert_eq!(
            get_node_by_namespace_and_uid(&conn, ns_a, "PROV-A")
                .unwrap()
                .unwrap()
                .stage_status,
            StageStatus::Active
        );
    }

    #[test]
    fn reject_leaves_non_promote_verified_or_stale_rev_nodes_unmodified() {
        let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
        let conn = pool.acquire().unwrap();
        let ns = "ws:reject-non-promote";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "lead".to_string(),
        };
        let hv = insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-HV-KEEP".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Rule,
                title: "Keep verified".to_string(),
                body: "Verified rule stays active when DEPRECATE is rejected.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: Some("m1".to_string()),
                valid_from: "2026-12-20T10:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-20T10:00:00Z".to_string(),
            },
            &att,
        )
        .unwrap();
        request_hitl_mutation_for_namespace(
            &conn,
            "HITL-DEP-REJ",
            ns,
            &hv.uid,
            hv.rev_seq,
            HitlAction::Deprecate,
            "consolidate",
            "stale",
            "2026-12-20T10:00:00Z",
        )
        .unwrap();
        assert!(
            reject_hitl_mutation_in_namespace(
                &conn,
                ns,
                "HITL-DEP-REJ",
                "2026-12-20T10:01:00Z",
                "still needed"
            )
            .unwrap()
        );
        let hv_after = get_node_by_namespace_and_uid(&conn, ns, &hv.uid)
            .unwrap()
            .unwrap();
        assert_eq!(hv_after.stage_status, StageStatus::Active);
        assert_eq!(hv_after.rev_seq, hv.rev_seq);

        // Stale rev_seq PROVISIONAL node is also untouched when an older PENDING mutation rejects.
        let prov = seed_provisional_promote(
            &conn,
            ns,
            "PROV-STALE-REV",
            "HITL-STALE-REV",
            "2026-12-20T10:00:00Z",
        );
        conn.execute(
            "UPDATE nodes SET body = 'Updated body', valid_from = '2026-12-20T10:01:00Z',
                              updated_at = '2026-12-20T10:01:00Z', change_reason = 'edit'
             WHERE namespace = ?1 AND uid = ?2",
            params![ns, &prov.uid],
        )
        .unwrap();
        assert!(
            reject_hitl_mutation_in_namespace(
                &conn,
                ns,
                "HITL-STALE-REV",
                "2026-12-20T10:02:00Z",
                "superseded rev"
            )
            .unwrap()
        );
        let prov_after = get_node_by_namespace_and_uid(&conn, ns, &prov.uid)
            .unwrap()
            .unwrap();
        assert_eq!(prov_after.stage_status, StageStatus::Active);
        assert_eq!(prov_after.rev_seq, prov.rev_seq + 1);
    }
}
