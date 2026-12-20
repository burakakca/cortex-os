//! Shared node-verified live-promotion predicate for `shadow_rule_candidates`
//! (`ADR-20261219-BF757B` §3, `ADR-20261219-DF5688` §1, `ADR-20261219-FAACBC` §3).

#![forbid(unsafe_code)]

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
}
