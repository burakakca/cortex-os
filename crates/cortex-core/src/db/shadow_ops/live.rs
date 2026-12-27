//! Shared node-verified live-promotion predicates and atomic live-`PENDING` TTL pruning for
//! `shadow_rule_candidates` (`ADR-20261219-BF757B` §3, `ADR-20261219-DF5688` §1 & §3,
//! `ADR-20261219-FAACBC` §3).

#![forbid(unsafe_code)]

use super::{canonicalize_shadow_utc_iso, compute_shadow_expires_at};
use crate::db::migrations::msg_err_to_sqlite;
use rusqlite::{Connection, OptionalExtension, params};

/// Return `true` iff `promoted_mutation_id` refers to a currently live promotion inside verified
/// `namespace`:
/// 1. A `PENDING` `pending_hitl_mutations` row in `namespace` whose target node in `nodes` still
///    matches `(namespace, uid, rev_seq)` with `stage_status = 'ACTIVE'` and
///    `epistemic_status = 'PROVISIONAL'`;
/// 2. An `APPROVED` `pending_hitl_mutations` row in `namespace` whose target node in `nodes` is
///    still `stage_status = 'ACTIVE'` and `epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')`;
/// 3. A synthetic `"VERIFIED:<node_uid>"` stamp whose `<node_uid>` in `nodes` (`namespace`) is
///    still `stage_status = 'ACTIVE'` and `epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')`.
pub fn is_shadow_promotion_live(
    conn: &Connection,
    namespace: &str,
    promoted_mutation_id: &str,
) -> rusqlite::Result<bool> {
    let ns = namespace.trim();
    let mid = promoted_mutation_id.trim();
    if ns.is_empty() || mid.is_empty() {
        return Ok(false);
    }

    if let Some(node_uid) = mid.strip_prefix("VERIFIED:") {
        let uid = node_uid.trim();
        if uid.is_empty() {
            return Ok(false);
        }
        let live: i64 = conn.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM nodes
                 WHERE namespace = ?1 AND uid = ?2
                   AND stage_status = 'ACTIVE'
                   AND epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
             )",
            params![ns, uid],
            |r| r.get(0),
        )?;
        return Ok(live != 0);
    }

    let mut_info: Option<(String, String, i64)> = conn
        .query_row(
            "SELECT status, target_uid, target_rev_seq
             FROM pending_hitl_mutations
             WHERE mutation_id = ?1 AND target_namespace = ?2",
            params![mid, ns],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    let Some((status, target_uid, target_rev_seq)) = mut_info else {
        return Ok(false);
    };

    match status.as_str() {
        "PENDING" => {
            let live: i64 = conn.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM nodes
                     WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?3
                       AND stage_status = 'ACTIVE'
                       AND epistemic_status = 'PROVISIONAL'
                 )",
                params![ns, target_uid, target_rev_seq],
                |r| r.get(0),
            )?;
            Ok(live != 0)
        }
        "APPROVED" => {
            let live: i64 = conn.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM nodes
                     WHERE namespace = ?1 AND uid = ?2
                       AND stage_status = 'ACTIVE'
                       AND epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
                 )",
                params![ns, target_uid],
                |r| r.get(0),
            )?;
            Ok(live != 0)
        }
        _ => Ok(false),
    }
}

/// Return `true` iff `promoted_mutation_id` satisfies Condition (1) of [`is_shadow_promotion_live`]:
/// a `PENDING` `pending_hitl_mutations` row in `namespace` whose target node in `nodes` still
/// matches `(namespace, uid, rev_seq)` with `stage_status = 'ACTIVE'` and
/// `epistemic_status = 'PROVISIONAL'`.
pub(super) fn is_shadow_promotion_live_pending(
    conn: &Connection,
    namespace: &str,
    promoted_mutation_id: &str,
) -> rusqlite::Result<bool> {
    let ns = namespace.trim();
    let mid = promoted_mutation_id.trim();
    if ns.is_empty() || mid.is_empty() || mid.starts_with("VERIFIED:") {
        return Ok(false);
    }
    let live: i64 = conn.query_row(
        "SELECT EXISTS(
             SELECT 1
             FROM pending_hitl_mutations m
             JOIN nodes n
               ON n.namespace = m.target_namespace
              AND n.uid = m.target_uid
              AND n.rev_seq = m.target_rev_seq
             WHERE m.target_namespace = ?1
               AND m.mutation_id = ?2
               AND m.status = 'PENDING'
               AND n.stage_status = 'ACTIVE'
               AND n.epistemic_status = 'PROVISIONAL'
         )",
        params![ns, mid],
        |r| r.get(0),
    )?;
    Ok(live != 0)
}

/// Atomically refresh `expires_at` (`now + 14 days`) for expired rows whose `promoted_mutation_id`
/// still satisfies the node-verified live-`PENDING` predicate, then delete all remaining expired
/// rows (`expires_at <= now_iso`) from `shadow_rule_candidates` (`ADR-20261219-DF5688` §3).
///
/// Terminal or non-live promoted rows (`APPROVED`, `REJECTED`, `EXPIRED`, stale-`rev_seq`
/// `PENDING` after `ARCHIVE`, synthetic `"VERIFIED:<node_uid>"`, or absent target) are never
/// refreshed and are pruned cleanly on expiry. Preserves `m.target_namespace =
/// shadow_rule_candidates.namespace` even when `namespace: None`.
pub fn prune_expired_shadow_candidates(
    conn: &Connection,
    namespace: Option<&str>,
    now_iso: &str,
) -> rusqlite::Result<usize> {
    let ns_opt = match namespace {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(msg_err_to_sqlite(
                    "NAMESPACE_BOLA_DENIED: prune_expired_shadow_candidates requires non-empty namespace when scoped",
                ));
            }
            Some(trimmed)
        }
        None => None,
    };
    let canon_now = canonicalize_shadow_utc_iso(now_iso)?;
    let refreshed_expires_at = compute_shadow_expires_at(&canon_now)?;
    let use_savepoint = !conn.is_autocommit();
    conn.execute_batch(if use_savepoint {
        "SAVEPOINT cortex_shadow_prune;"
    } else {
        "BEGIN IMMEDIATE;"
    })?;

    let tx_res = (|| -> rusqlite::Result<usize> {
        match ns_opt {
            Some(ns) => {
                conn.execute(
                    "UPDATE shadow_rule_candidates
                     SET expires_at = ?3
                     WHERE namespace = ?1
                       AND expires_at <= ?2
                       AND promoted_mutation_id IS NOT NULL
                       AND EXISTS (
                           SELECT 1
                           FROM pending_hitl_mutations m
                           JOIN nodes n
                             ON n.namespace = m.target_namespace
                            AND n.uid = m.target_uid
                            AND n.rev_seq = m.target_rev_seq
                           WHERE m.target_namespace = shadow_rule_candidates.namespace
                             AND m.mutation_id = shadow_rule_candidates.promoted_mutation_id
                             AND m.status = 'PENDING'
                             AND n.stage_status = 'ACTIVE'
                             AND n.epistemic_status = 'PROVISIONAL'
                       )",
                    params![ns, canon_now, refreshed_expires_at],
                )?;
                conn.execute(
                    "DELETE FROM shadow_rule_candidates WHERE namespace = ?1 AND expires_at <= ?2",
                    params![ns, canon_now],
                )
            }
            None => {
                conn.execute(
                    "UPDATE shadow_rule_candidates
                     SET expires_at = ?2
                     WHERE expires_at <= ?1
                       AND promoted_mutation_id IS NOT NULL
                       AND EXISTS (
                           SELECT 1
                           FROM pending_hitl_mutations m
                           JOIN nodes n
                             ON n.namespace = m.target_namespace
                            AND n.uid = m.target_uid
                            AND n.rev_seq = m.target_rev_seq
                           WHERE m.target_namespace = shadow_rule_candidates.namespace
                             AND m.mutation_id = shadow_rule_candidates.promoted_mutation_id
                             AND m.status = 'PENDING'
                             AND n.stage_status = 'ACTIVE'
                             AND n.epistemic_status = 'PROVISIONAL'
                       )",
                    params![canon_now, refreshed_expires_at],
                )?;
                conn.execute(
                    "DELETE FROM shadow_rule_candidates WHERE expires_at <= ?1",
                    params![canon_now],
                )
            }
        }
    })();

    let rollback_sql = if use_savepoint {
        "ROLLBACK TO SAVEPOINT cortex_shadow_prune; RELEASE SAVEPOINT cortex_shadow_prune;"
    } else {
        "ROLLBACK;"
    };
    match tx_res {
        Ok(pruned) => {
            let commit_sql = if use_savepoint {
                "RELEASE SAVEPOINT cortex_shadow_prune;"
            } else {
                "COMMIT;"
            };
            if let Err(err) = conn.execute_batch(commit_sql) {
                let _ = conn.execute_batch(rollback_sql);
                return Err(err);
            }
            Ok(pruned)
        }
        Err(err) => {
            let _ = conn.execute_batch(rollback_sql);
            Err(err)
        }
    }
}

/// Strictly read-only count of expired, prunable `shadow_rule_candidates` rows scoped to
/// verified `namespace` (`expires_at <= canon_now`, excluding rows backed by a live `PENDING`
/// promotion whose TTL would be refreshed rather than deleted).
pub fn count_expired_shadow_candidates(
    conn: &Connection,
    namespace: &str,
    now_iso: &str,
) -> rusqlite::Result<usize> {
    let ns = namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite(
            "NAMESPACE_BOLA_DENIED: count_expired_shadow_candidates requires verified non-empty namespace",
        ));
    }
    let canon_now = canonicalize_shadow_utc_iso(now_iso)?;
    let count: i64 = conn.query_row(
        "SELECT COUNT(*)
         FROM shadow_rule_candidates
         WHERE namespace = ?1
           AND expires_at <= ?2
           AND NOT (
               promoted_mutation_id IS NOT NULL
               AND EXISTS (
                   SELECT 1
                   FROM pending_hitl_mutations m
                   JOIN nodes n
                     ON n.namespace = m.target_namespace
                    AND n.uid = m.target_uid
                    AND n.rev_seq = m.target_rev_seq
                   WHERE m.target_namespace = shadow_rule_candidates.namespace
                     AND m.mutation_id = shadow_rule_candidates.promoted_mutation_id
                     AND m.status = 'PENDING'
                     AND n.stage_status = 'ACTIVE'
                     AND n.epistemic_status = 'PROVISIONAL'
               )
           )",
        params![ns, canon_now],
        |row| row.get(0),
    )?;
    Ok(count.max(0) as usize)
}

/// Strictly read-only count of active (`expires_at > canon_now`) `shadow_rule_candidates` rows
/// scoped to verified `namespace` (including both promoted and unpromoted rows).
pub fn count_active_shadow_candidates(
    conn: &Connection,
    namespace: &str,
    now_iso: &str,
) -> rusqlite::Result<usize> {
    let ns = namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite(
            "NAMESPACE_BOLA_DENIED: count_active_shadow_candidates requires verified non-empty namespace",
        ));
    }
    let canon_now = canonicalize_shadow_utc_iso(now_iso)?;
    let count: i64 = conn.query_row(
        "SELECT COUNT(*)
         FROM shadow_rule_candidates
         WHERE namespace = ?1
           AND expires_at > ?2",
        params![ns, canon_now],
        |row| row.get(0),
    )?;
    Ok(count.max(0) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::nodes::{
        ApprovalAttestation, deprecate_node_in_namespace, insert_node_attested,
        promote_provisional_teach_rule_in_namespace,
    };
    use crate::db::{
        SqlitePool, approve_hitl_mutation, insert_node, reject_hitl_mutation,
        request_hitl_mutation_for_namespace_v5,
    };
    use crate::schema::{
        EpistemicStatus, HitlAction, NewNode, NodeType, Reversibility, Sensitivity, StageStatus,
    };

    #[test]
    fn live_promotion_predicate_covers_verified_stamps_approved_deprecated_stale_pending_and_bola() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let ns_a = "ws:live-a";
        let ns_b = "ws:live-b";

        let test_att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "test-reviewer".to_string(),
        };

        // 1. Synthetic `VERIFIED:<node_uid>` stamps: live for active HV/CONSTITUTIONAL in same
        // namespace; non-live across namespaces, for PROVISIONAL, or after DEPRECATED.
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-HV-1".to_string(),
                namespace: ns_a.to_string(),
                node_type: NodeType::Rule,
                title: "HV Rule".to_string(),
                body: "Always bind SQL parameters.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
            &test_att,
        )
        .unwrap();
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "AX-CONST-1".to_string(),
                namespace: ns_a.to_string(),
                node_type: NodeType::Axiom,
                title: "Axiom".to_string(),
                body: "Never disable TLS.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Constitutional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Public),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
            &test_att,
        )
        .unwrap();

        assert!(is_shadow_promotion_live(&conn, ns_a, "VERIFIED:RULE-HV-1").unwrap());
        assert!(is_shadow_promotion_live(&conn, ns_a, "VERIFIED:AX-CONST-1").unwrap());
        assert!(!is_shadow_promotion_live(&conn, ns_b, "VERIFIED:RULE-HV-1").unwrap());
        assert!(!is_shadow_promotion_live(&conn, ns_a, "VERIFIED:MISSING").unwrap());
        assert!(!is_shadow_promotion_live(&conn, ns_a, "VERIFIED:").unwrap());

        // Deprecate `RULE-HV-1` via authorized `DEPRECATE` mutation -> `VERIFIED:RULE-HV-1` becomes non-live.
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "MUT-DEP-HV1",
            ns_a,
            "RULE-HV-1",
            1,
            HitlAction::Deprecate,
            "human",
            "retire",
            "2026-11-02T00:00:00Z",
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            approve_hitl_mutation(&conn, "MUT-DEP-HV1", "2026-11-02T00:00:01Z").unwrap(),
            1
        );
        deprecate_node_in_namespace(
            &conn,
            ns_a,
            "RULE-HV-1",
            "2026-11-02T00:00:02Z",
            "retired",
        )
        .unwrap();
        assert!(!is_shadow_promotion_live(&conn, ns_a, "VERIFIED:RULE-HV-1").unwrap());

        // 2. `PENDING` mutation: live when target is ACTIVE PROVISIONAL at matching rev_seq;
        // non-live across namespace, on stale rev_seq (even if still ACTIVE PROVISIONAL), or after REJECTED/EXPIRED.
        insert_node(
            &conn,
            &NewNode {
                uid: "PROV-SHADOW-P1".to_string(),
                namespace: ns_a.to_string(),
                node_type: NodeType::Rule,
                title: "Pending Rule".to_string(),
                body: "Always enforce read timeouts.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
        )
        .unwrap();
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "HITL-P1",
            ns_a,
            "PROV-SHADOW-P1",
            1,
            HitlAction::PromoteTeachRule,
            "shadow_buffer_corroboration",
            "corroborated",
            "2026-11-01T00:01:00Z",
            None,
            None,
        )
        .unwrap();
        assert!(is_shadow_promotion_live(&conn, ns_a, "HITL-P1").unwrap());
        assert!(!is_shadow_promotion_live(&conn, ns_b, "HITL-P1").unwrap());

        // Advance `rev_seq` while keeping target ACTIVE + PROVISIONAL -> stale PENDING is non-live.
        conn.execute(
            "UPDATE nodes SET body = 'Updated body.', valid_from = '2026-11-01T00:02:00Z',
                              updated_at = '2026-11-01T00:02:00Z', change_reason = 'edit'
             WHERE namespace = ?1 AND uid = 'PROV-SHADOW-P1'",
            params![ns_a],
        )
        .unwrap();
        assert!(!is_shadow_promotion_live(&conn, ns_a, "HITL-P1").unwrap());

        // Fresh mutation at rev_seq=2 becomes live, then REJECTED -> non-live.
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "HITL-P2",
            ns_a,
            "PROV-SHADOW-P1",
            2,
            HitlAction::PromoteTeachRule,
            "shadow_buffer_corroboration",
            "corroborated",
            "2026-11-01T00:03:00Z",
            None,
            None,
        )
        .unwrap();
        assert!(is_shadow_promotion_live(&conn, ns_a, "HITL-P2").unwrap());
        assert!(reject_hitl_mutation(&conn, "HITL-P2", "2026-11-01T00:04:00Z", "no").unwrap());
        assert!(!is_shadow_promotion_live(&conn, ns_a, "HITL-P2").unwrap());

        // EXPIRED status is non-live.
        conn.execute(
            "UPDATE pending_hitl_mutations SET status = 'EXPIRED' WHERE mutation_id = 'HITL-P1'",
            [],
        )
        .unwrap();
        assert!(!is_shadow_promotion_live(&conn, ns_a, "HITL-P1").unwrap());

        // 3. `APPROVED` mutation: live while target is ACTIVE HUMAN_VERIFIED, non-live once DEPRECATED.
        insert_node(
            &conn,
            &NewNode {
                uid: "PROV-SHADOW-A1".to_string(),
                namespace: ns_a.to_string(),
                node_type: NodeType::Rule,
                title: "Approved Rule".to_string(),
                body: "Always verify TLS certificates.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
        )
        .unwrap();
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "HITL-A1",
            ns_a,
            "PROV-SHADOW-A1",
            1,
            HitlAction::PromoteTeachRule,
            "shadow_buffer_corroboration",
            "corroborated",
            "2026-11-01T00:01:00Z",
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            approve_hitl_mutation(&conn, "HITL-A1", "2026-11-01T00:02:00Z").unwrap(),
            1
        );
        promote_provisional_teach_rule_in_namespace(
            &conn,
            ns_a,
            "PROV-SHADOW-A1",
            "2026-11-01T00:03:00Z",
            "approved",
        )
        .unwrap();
        assert!(is_shadow_promotion_live(&conn, ns_a, "HITL-A1").unwrap());
        assert!(!is_shadow_promotion_live(&conn, ns_b, "HITL-A1").unwrap());

        request_hitl_mutation_for_namespace_v5(
            &conn,
            "MUT-DEP-A1",
            ns_a,
            "PROV-SHADOW-A1",
            2,
            HitlAction::Deprecate,
            "human",
            "retire",
            "2026-11-03T00:00:00Z",
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            approve_hitl_mutation(&conn, "MUT-DEP-A1", "2026-11-03T00:00:01Z").unwrap(),
            1
        );
        deprecate_node_in_namespace(
            &conn,
            ns_a,
            "PROV-SHADOW-A1",
            "2026-11-03T00:00:02Z",
            "retired",
        )
        .unwrap();
        assert!(!is_shadow_promotion_live(&conn, ns_a, "HITL-A1").unwrap());
    }

    #[test]
    fn prune_refreshes_only_live_pending_and_prunes_archived_stale_and_terminal_rows() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let ns_a = "ws:prune-a";
        let ns_b = "ws:prune-b";
        let q8 = super::super::encode_embedding_q8(&[1.0f32; 32]).unwrap();
        let test_att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "test-reviewer".to_string(),
        };

        // 1. Live PENDING row in `ns_a` (ACTIVE PROVISIONAL at rev_seq=1) -> must refresh TTL.
        insert_node(
            &conn,
            &NewNode {
                uid: "PROV-LIVE-P".to_string(),
                namespace: ns_a.to_string(),
                node_type: NodeType::Rule,
                title: "Live pending".to_string(),
                body: "Always require mTLS.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
        )
        .unwrap();
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "HITL-LIVE-P",
            ns_a,
            "PROV-LIVE-P",
            1,
            HitlAction::PromoteTeachRule,
            "shadow_buffer_corroboration",
            "corroborated",
            "2026-11-01T00:01:00Z",
            None,
            None,
        )
        .unwrap();

        // 2. Stale PENDING row after consolidate ARCHIVE (nodes.stage_status='ARCHIVED', rev_seq=2,
        //    while PROMOTE_TEACH_RULE mutation still has status='PENDING', target_rev_seq=1) -> must prune.
        insert_node(
            &conn,
            &NewNode {
                uid: "PROV-ARCH-P".to_string(),
                namespace: ns_a.to_string(),
                node_type: NodeType::Rule,
                title: "Archived pending".to_string(),
                body: "Archived stale provisional.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
        )
        .unwrap();
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "HITL-ARCH-P",
            ns_a,
            "PROV-ARCH-P",
            1,
            HitlAction::PromoteTeachRule,
            "shadow_buffer_corroboration",
            "corroborated",
            "2026-11-01T00:01:00Z",
            None,
            None,
        )
        .unwrap();
        conn.execute(
            "UPDATE nodes SET stage_status = 'ARCHIVED', valid_from = '2026-11-02T00:00:00Z',
                              updated_at = '2026-11-02T00:00:00Z', change_reason = 'archived'
             WHERE namespace = ?1 AND uid = 'PROV-ARCH-P'",
            params![ns_a],
        )
        .unwrap();

        // 3. APPROVED HV rule and synthetic `VERIFIED:<uid>` rule -> terminal, never refreshed on expiry.
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "RULE-VER-PRUNE".to_string(),
                namespace: ns_a.to_string(),
                node_type: NodeType::Rule,
                title: "Verified".to_string(),
                body: "Verified rule.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
            &test_att,
        )
        .unwrap();

        // 4. Cross-namespace row in `ns_b` referencing `HITL-LIVE-P` (which belongs to `ns_a`) ->
        //    even under `namespace: None`, `m.target_namespace = shadow_rule_candidates.namespace`
        //    must prevent refresh and prune the forged cross-namespace row cleanly.
        for (cid, ns, dh, mid) in [
            ("SHAD-LIVE", ns_a, "h-live", Some("HITL-LIVE-P")),
            ("SHAD-ARCH", ns_a, "h-arch", Some("HITL-ARCH-P")),
            ("SHAD-VER", ns_a, "h-ver", Some("VERIFIED:RULE-VER-PRUNE")),
            ("SHAD-UNPROM", ns_a, "h-unprom", None),
            ("SHAD-XNS", ns_b, "h-xns", Some("HITL-LIVE-P")),
        ] {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, 'Rule.', 0.9, ?4, 's1', 's2', 2, ?5,
                           '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z')",
                params![cid, ns, dh, &q8, mid],
            )
            .unwrap();
        }

        let pruned = prune_expired_shadow_candidates(&conn, None, "2026-11-16T00:00:00Z").unwrap();
        assert_eq!(pruned, 4, "all 4 non-live-PENDING rows must be pruned");

        let refreshed_exp: Option<String> = conn
            .query_row(
                "SELECT expires_at FROM shadow_rule_candidates WHERE candidate_id = 'SHAD-LIVE'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(
            refreshed_exp.as_deref(),
            Some("2026-11-30T00:00:00Z"),
            "live-PENDING row must refresh expires_at to now + 14 days"
        );
    }
}
