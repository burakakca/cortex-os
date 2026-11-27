//! Unit tests for `cortex-admin` read-only queries, namespace scoping, and `local_only` redaction.

#![forbid(unsafe_code)]

use super::*;
use cortex_core::{
    CortexEngine, EpistemicStatus, EventsStore, GovernanceEventRecord, NewNode, NodeType,
    Reversibility, Sensitivity, StageStatus, TeachRuleRequest, TokenUsageEventRecord,
};

#[test]
fn readonly_store_enforces_query_only_namespace_scoping_and_local_only_redaction() {
    let dir = std::env::temp_dir().join(format!("cx_admin_ro_ns_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    let cortex_db = dir.join("cortex.sqlite");
    let events_db = dir.join("events.sqlite");

    {
        let engine = CortexEngine::open(&cortex_db, None, None, None, 2).expect("engine");
        let test_att = cortex_core::ApprovalAttestation::TestSynthetic {
            reviewer_id: "admin-test".to_string(),
        };
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "N-A-LOCAL".into(),
                    namespace: "ws:ns_a".into(),
                    node_type: NodeType::Decision,
                    title: "Secret A".into(),
                    body: "TOP_SECRET_A_BODY".into(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".into(),
                },
                &test_att,
            )
            .unwrap();
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "N-B-OTHER".into(),
                    namespace: "ws:ns_b".into(),
                    node_type: NodeType::Decision,
                    title: "Secret B".into(),
                    body: "TOP_SECRET_B_BODY".into(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".into(),
                },
                &test_att,
            )
            .unwrap();
        engine
            .teach_rule(&TeachRuleRequest {
                uid_opt: Some("R-B-1"),
                title: "B Rule",
                body: "Only in B",
                reversibility: Reversibility::OneWayDoor,
                namespace: "ws:ns_b",
                actor: "human",
                origin_trace_id: None,
                now_iso: "2026-01-02T00:00:00Z",
            })
            .unwrap();

        let ev = EventsStore::open(&events_db).unwrap();
        ev.record_governance_event(&GovernanceEventRecord {
            event_id: "EV-B".into(),
            namespace: "ws:ns_b".into(),
            harness: "claude".into(),
            event_kind: "pre_tool_use".into(),
            decision: "deny".into(),
            exit_code: 78,
            rule_or_uid: Some("rule-b".into()),
            detail_json: "{}".into(),
            created_at: "2099-01-01T00:00:00Z".into(),
        })
        .unwrap();
        ev.record_token_usage_event(&TokenUsageEventRecord {
            event_id: "TOK-B".into(),
            namespace: "ws:ns_b".into(),
            session_id: "s".into(),
            surface: "recall".into(),
            estimated_tokens: 100,
            saved_tokens_dedup: 50,
            budget_tokens: 1024,
            truncated: false,
            created_at: "2099-01-01T00:00:00Z".into(),
        })
        .unwrap();
    }

    let store = AdminReadStore::open(&cortex_db, Some(&events_db), Some(&dir)).unwrap();
    assert!(
        store
            .cortex_conn()
            .execute("UPDATE cortex_meta SET snapshot_epoch = 99 WHERE id = 1", [])
            .is_err()
    );

    let ov_a = store.overview_for_namespace(Some("ws:ns_a")).unwrap();
    assert_eq!(ov_a.active_nodes, 1);
    assert_eq!(ov_a.pending_hitl_count, 0);
    assert!(store.list_pending_hitl_for_namespace(Some("ws:ns_a"), 50).unwrap().is_empty());
    assert_eq!(store.list_pending_hitl_for_namespace(Some("ws:ns_b"), 50).unwrap().len(), 1);
    assert!(store.list_governance_events_for_namespace(Some("ws:ns_a"), 50).unwrap().is_empty());
    assert_eq!(store.list_governance_events_for_namespace(Some("ws:ns_b"), 50).unwrap().len(), 1);
    let fin_a = store.finops_report_for_namespace(Some("ws:ns_a"), 30).unwrap();
    assert_eq!(fin_a.token_stats.total_invocations, 0);
    assert_eq!(fin_a.total_budget_tokens, 0);
    assert_eq!(fin_a.budget_utilization_pct, 0.0);

    let fin_b = store.finops_report_for_namespace(Some("ws:ns_b"), 30).unwrap();
    assert_eq!(fin_b.token_stats.total_invocations, 1);
    assert_eq!(fin_b.total_budget_tokens, 1024);
    assert!((fin_b.budget_utilization_pct - (100.0 * 100.0 / 1024.0)).abs() < 1e-6);

    let redacted = store.list_nodes_scoped(Some("ws:ns_a"), None, None, true, 50).unwrap();
    assert_eq!(redacted.len(), 1);
    assert_eq!(redacted[0].uid, "N-A-LOCAL");
    assert_eq!(redacted[0].body, REDACTED_LOCAL_ONLY_BODY);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dc6_revision_history_reads_node_and_edge_revisions_with_namespace_and_redaction() {
    use cortex_core::{EdgeRelation, NewEdge};

    let dir = std::env::temp_dir().join(format!("cx_admin_dc6_revs_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    let cortex_db = dir.join("cortex.sqlite");

    {
        let engine = CortexEngine::open(&cortex_db, None, None, None, 2).expect("engine");
        let att = cortex_core::ApprovalAttestation::TestSynthetic {
            reviewer_id: "dc6-test".to_string(),
        };
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "NODE-A1".into(),
                    namespace: "ws:ns_a".into(),
                    node_type: NodeType::Decision,
                    title: "Original A1".into(),
                    body: "SECRET_LOCAL_REV1".into(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".into(),
                },
                &att,
            )
            .unwrap();
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "NODE-A2".into(),
                    namespace: "ws:ns_a".into(),
                    node_type: NodeType::Decision,
                    title: "Target A2".into(),
                    body: "PUBLIC_TARGET".into(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".into(),
                },
                &att,
            )
            .unwrap();
        // Deprecate NODE-A1 so `trg_nodes_archive_revision` writes a row to `node_revisions`.
        engine
            .deprecate_node_with_approval(
                "HITL-DC6-1",
                "NODE-A1",
                "reviewer",
                "superseded in dc6 test",
                "2026-01-02T00:00:00Z",
            )
            .unwrap();

        // Insert an edge and mutate it so `trg_edges_archive_revision` writes to `edge_revisions`.
        engine
            .insert_edge(&NewEdge {
                edge_id: "EDGE-A1".into(),
                src_uid: "NODE-A1".into(),
                dst_uid: "NODE-A2".into(),
                relation: EdgeRelation::DependsOn,
                weight: 1.0,
                stage_status: StageStatus::Active,
                valid_from: "2026-01-01T00:00:00Z".into(),
                updated_at: "2026-01-01T00:00:00Z".into(),
            })
            .unwrap();
        let conn = engine.cortex_pool().acquire().unwrap();
        conn.execute(
            "UPDATE edges
             SET weight = 0.5, valid_from = '2026-01-03T00:00:00Z',
                 change_reason = 'reweighted in dc6 test', updated_at = '2026-01-03T00:00:00Z'
             WHERE edge_id = 'EDGE-A1'",
            [],
        )
        .unwrap();
    }

    let store = AdminReadStore::open(&cortex_db, None, None).unwrap();
    let revs_a = store
        .list_entity_revisions_for_namespace(Some("ws:ns_a"), None, true, 50)
        .unwrap();
    assert_eq!(revs_a.len(), 2, "expected 1 node revision + 1 edge revision");
    assert_eq!(revs_a[0].entity_kind, "edge");
    assert_eq!(revs_a[0].entity_id, "EDGE-A1");
    assert_eq!(revs_a[0].change_reason, "reweighted in dc6 test");
    assert_eq!(revs_a[1].entity_kind, "node");
    assert_eq!(revs_a[1].entity_id, "NODE-A1");
    assert_eq!(revs_a[1].body_or_weight, REDACTED_LOCAL_ONLY_BODY);

    // Unredacted local query exposes archived node body.
    let node_only = store
        .list_entity_revisions_for_namespace(Some("ws:ns_a"), Some("NODE-A1"), false, 50)
        .unwrap();
    assert_eq!(node_only.len(), 1);
    assert_eq!(node_only[0].body_or_weight, "SECRET_LOCAL_REV1");

    // Different namespace sees 0 revisions (strict isolation).
    assert!(
        store
            .list_entity_revisions_for_namespace(Some("ws:ns_b"), None, true, 50)
            .unwrap()
            .is_empty()
    );

    let _ = fs::remove_dir_all(&dir);
}
