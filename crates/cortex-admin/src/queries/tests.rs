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
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "NODE-A3".into(),
                    namespace: "ws:ns_a".into(),
                    node_type: NodeType::Decision,
                    title: "Shareable Peer A3".into(),
                    body: "SHAREABLE_PEER".into(),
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

        // Insert a LocalOnly-incident edge (EDGE-A1) and a Shareable<->Shareable edge (EDGE-A2),
        // then mutate both so `trg_edges_archive_revision` writes rows to `edge_revisions`.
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
        engine
            .insert_edge(&NewEdge {
                edge_id: "EDGE-A2".into(),
                src_uid: "NODE-A2".into(),
                dst_uid: "NODE-A3".into(),
                relation: EdgeRelation::ConflictsWith,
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
                 change_reason = 'local-only secret conflict reason', updated_at = '2026-01-03T00:00:00Z'
             WHERE edge_id = 'EDGE-A1'",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE edges
             SET stage_status = 'DEPRECATED', valid_from = '2026-01-04T00:00:00Z',
                 change_reason = 'resolved shareable conflict', updated_at = '2026-01-04T00:00:00Z'
             WHERE edge_id = 'EDGE-A2'",
            [],
        )
        .unwrap();
    }

    let store = AdminReadStore::open(&cortex_db, None, None).unwrap();
    // Under H12 redaction (`redact_local_only_body = true`), EDGE-A1 (incident to LocalOnly NODE-A1)
    // is omitted completely while shareable EDGE-A2 remains visible.
    let revs_a = store
        .list_entity_revisions_for_namespace(Some("ws:ns_a"), None, true, 50)
        .unwrap();
    assert_eq!(revs_a.len(), 2, "expected 1 shareable edge revision + 1 redacted node revision");
    assert_eq!(revs_a[0].entity_kind, "edge");
    assert_eq!(revs_a[0].entity_id, "EDGE-A2");
    assert_eq!(revs_a[0].sensitivity.as_deref(), Some("shareable"));
    assert_eq!(revs_a[0].change_reason, "resolved shareable conflict");
    assert_eq!(revs_a[1].entity_kind, "node");
    assert_eq!(revs_a[1].entity_id, "NODE-A1");
    assert_eq!(revs_a[1].title_or_relation, REDACTED_LOCAL_ONLY_BODY);
    assert_eq!(revs_a[1].body_or_weight, REDACTED_LOCAL_ONLY_BODY);
    assert_eq!(revs_a[1].change_reason, REDACTED_LOCAL_ONLY_BODY);

    // Direct `--entity-id` probe for LocalOnly-incident edge yields 0 rows under H12 redaction
    // across both namespace-scoped and unscoped (`None`) queries (zero existence oracle).
    assert!(
        store
            .list_entity_revisions_for_namespace(Some("ws:ns_a"), Some("EDGE-A1"), true, 50)
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .list_entity_revisions_for_namespace(None, Some("EDGE-A1"), true, 50)
            .unwrap()
            .is_empty()
    );

    // Unredacted local query (`redact_local_only_body = false`) exposes both EDGE-A1 and EDGE-A2
    // across scoped and unscoped queries, plus archived node fields.
    let all_unredacted = store
        .list_entity_revisions_for_namespace(None, None, false, 50)
        .unwrap();
    assert!(all_unredacted.iter().any(|r| {
        r.entity_kind == "edge"
            && r.entity_id == "EDGE-A1"
            && r.sensitivity.as_deref() == Some("local_only")
            && r.change_reason == "local-only secret conflict reason"
    }));
    assert!(all_unredacted.iter().any(|r| {
        r.entity_kind == "edge"
            && r.entity_id == "EDGE-A2"
            && r.sensitivity.as_deref() == Some("shareable")
    }));
    let node_only = store
        .list_entity_revisions_for_namespace(Some("ws:ns_a"), Some("NODE-A1"), false, 50)
        .unwrap();
    assert_eq!(node_only.len(), 1);
    assert_eq!(node_only[0].title_or_relation, "Original A1");
    assert_eq!(node_only[0].body_or_weight, "SECRET_LOCAL_REV1");
    assert_eq!(node_only[0].change_reason, "superseded in dc6 test");

    // Different namespace sees 0 revisions (strict isolation).
    assert!(
        store
            .list_entity_revisions_for_namespace(Some("ws:ns_b"), None, true, 50)
            .unwrap()
            .is_empty()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v390_list_pending_hitl_exposes_supersedes_uid_and_related_candidates_json() {
    use cortex_core::{HumanDecideRequest, RelatedRuleCandidate, TeachRuleOptions};

    let dir = std::env::temp_dir().join(format!("cx_admin_v390_hitl_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    let cortex_db = dir.join("cortex.sqlite");

    {
        let engine = CortexEngine::open(&cortex_db, None, None, None, 2).expect("engine");
        let att = cortex_core::ApprovalAttestation::TestSynthetic {
            reviewer_id: "admin-v390".to_string(),
        };
        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-OLD-TIMEOUT"),
                    node_type: NodeType::Rule,
                    title: "Legacy 5s gRPC timeout",
                    body: "Use 5s gRPC client timeout on internal calls.",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: "ws:v390_admin",
                    now_iso: "2026-11-01T10:00:00Z",
                    review_horizon_days: 180,
                },
                &att,
            )
            .expect("seed verified rule");
        engine
            .teach_rule_with_options(
                &TeachRuleRequest {
                    uid_opt: Some("RULE-NEW-TIMEOUT"),
                    title: "Updated 30s gRPC timeout",
                    body: "Use 30s gRPC client timeout on internal calls instead of 5s.",
                    reversibility: Reversibility::TwoWayDoor,
                    namespace: "ws:v390_admin",
                    actor: "mcp-agent",
                    origin_trace_id: None,
                    now_iso: "2026-11-02T10:00:00Z",
                },
                &TeachRuleOptions {
                    supersedes_uid: Some("RULE-OLD-TIMEOUT"),
                    polarity_hint: Some("revocation"),
                },
            )
            .expect("stage teach rule");
    }

    let store = AdminReadStore::open(&cortex_db, None, None).expect("open admin store");
    let items = store
        .list_pending_hitl_for_namespace(Some("ws:v390_admin"), 20)
        .expect("list pending");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].target_uid, "RULE-NEW-TIMEOUT");
    assert_eq!(items[0].supersedes_uid.as_deref(), Some("RULE-OLD-TIMEOUT"));
    let raw_rel = items[0]
        .related_candidates_json
        .as_deref()
        .expect("related_candidates_json populated");
    let parsed: Vec<RelatedRuleCandidate> =
        serde_yaml::from_str(raw_rel).expect("valid related_candidates_json");
    assert!(
        parsed.iter().any(|c| c.uid == "RULE-OLD-TIMEOUT"),
        "expected RULE-OLD-TIMEOUT in related_candidates_json: {parsed:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn overview_for_namespace_scoped_filters_local_and_provisional_rules_and_propagates_tamper() {
    use std::os::unix::fs::symlink;

    let base = std::env::temp_dir().join(format!(
        "cx_admin_overview_scoped_rules_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let ws = base.join("ws");
    fs::create_dir_all(ws.join(".cortex/rules")).expect("mkdir rules");
    let cortex_db = base.join("cortex.sqlite");
    {
        let _engine = CortexEngine::open(&cortex_db, None, None, None, 2).expect("open engine");
    }

    fs::write(
        ws.join(".cortex/rules/public_verified.yml"),
        "id: PUBLIC-VERIFIED\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\nmessage: public\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/shareable_verified.yml"),
        "id: SHAREABLE-VERIFIED\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nmessage: shareable\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/local_verified.yml"),
        "id: LOCAL-VERIFIED\nsensitivity: local_only\nepistemic_status: HUMAN_VERIFIED\nmessage: local\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/shareable_provisional.yml"),
        "id: SHAREABLE-PROVISIONAL\nsensitivity: shareable\nepistemic_status: PROVISIONAL\nmessage: draft\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/omitted_meta.yml"),
        "id: OMITTED-META\nmessage: implicit local_only\n",
    )
    .unwrap();

    let store = AdminReadStore::open(&cortex_db, None, Some(&ws)).expect("open store");
    let ns = Some("ws:scoped_rules");

    let cloud_rules = store.list_rules_scoped(false).expect("list_rules_scoped(false)");
    assert_eq!(cloud_rules.len(), 2);
    let cloud_overview = store
        .overview_for_namespace_scoped(ns, false)
        .expect("overview_for_namespace_scoped(false)");
    assert_eq!(cloud_overview.rules_count, cloud_rules.len());

    let local_rules = store.list_rules_scoped(true).expect("list_rules_scoped(true)");
    assert_eq!(local_rules.len(), 5);
    let local_overview = store
        .overview_for_namespace_scoped(ns, true)
        .expect("overview_for_namespace_scoped(true)");
    assert_eq!(local_overview.rules_count, local_rules.len());

    let compat_overview = store
        .overview_for_namespace(ns)
        .expect("overview_for_namespace backward compatibility");
    assert_eq!(compat_overview.rules_count, local_rules.len());

    // Symlinked `.cortex/rules` must propagate POLICY_TAMPER_DETECTED in both scoping modes.
    let outside_rules = base.join("outside_rules");
    fs::create_dir_all(&outside_rules).unwrap();
    fs::write(
        outside_rules.join("evil.yml"),
        "id: EVIL-RULE\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\nmessage: exfil\n",
    )
    .unwrap();
    let ws_sym = base.join("ws_sym");
    fs::create_dir_all(ws_sym.join(".cortex")).unwrap();
    symlink(&outside_rules, ws_sym.join(".cortex/rules")).unwrap();

    let sym_store = AdminReadStore::open(&cortex_db, None, Some(&ws_sym)).expect("open sym store");
    let err_cloud = sym_store
        .overview_for_namespace_scoped(ns, false)
        .expect_err("symlinked .cortex/rules must fail when scoped to shareable/verified");
    assert!(
        err_cloud.to_string().contains("POLICY_TAMPER_DETECTED"),
        "unexpected error: {err_cloud}"
    );
    let err_local = sym_store
        .overview_for_namespace_scoped(ns, true)
        .expect_err("symlinked .cortex/rules must fail when scoped to local");
    assert!(
        err_local.to_string().contains("POLICY_TAMPER_DETECTED"),
        "unexpected error: {err_local}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn shadow_query_clusters_full_namespace_before_truncating_isolates_namespaces_and_redacts() {
    use cortex_core::db::shadow_ops::encode_embedding_q8;

    let base = std::env::temp_dir().join(format!(
        "cx_admin_shadow_corrob_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("mkdir");
    let cortex_db = base.join("cortex.sqlite");
    let ns_a = "ws:admin_shadow_a";
    let ns_b = "ws:admin_shadow_b";

    {
        let engine = CortexEngine::open(&cortex_db, None, None, None, 2).expect("open engine");
        let conn = engine.cortex_pool().acquire().expect("conn");

        let mk_basis = |idx: usize| -> Vec<u8> {
            let mut v = vec![0.0f32; 32];
            v[idx] = 1.0;
            encode_embedding_q8(&v).unwrap()
        };
        let q8_var = mk_basis(0);
        let q8_cross = mk_basis(1);

        // Seed 3 high-score orthogonal single-hit rows (`0.95..0.97`) + 2 lower-score (`0.70`,
        // `0.71`) distinct-session paraphrase siblings in `ns_a`.
        for i in 0..3usize {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1, NULL,
                           '2026-11-01T00:00:00Z', '2026-11-02T00:00:00Z', '2026-11-25T00:00:00Z')",
                rusqlite::params![
                    format!("SHAD-HI-{i}"),
                    ns_a,
                    format!("hhi-{i}"),
                    format!("High score single-hit {i}"),
                    0.95 + (i as f64) * 0.01,
                    mk_basis(10 + i),
                    format!("vt:hi-secret-session-{i:04}"),
                ],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES
             ('SHAD-LOW-VAR-1', ?1, 'hlv-1', 'Sensitive local paraphrase one.', 0.70, ?2,
              'vt:secret-pair-s1', 'vt:secret-pair-s1', 1, NULL,
              '2026-11-01T00:00:00Z', '2026-11-02T00:00:00Z', '2026-11-25T00:00:00Z'),
             ('SHAD-LOW-VAR-2', ?1, 'hlv-2', 'Sensitive local paraphrase two.', 0.71, ?2,
              'vt:secret-pair-s2', 'vt:secret-pair-s2', 1, NULL,
              '2026-11-01T00:00:00Z', '2026-11-02T00:00:00Z', '2026-11-25T00:00:00Z'),
             ('SHAD-CROSS-A', ?1, 'hca', 'Cross-ns vector row A.', 0.80, ?3,
              'vt:secret-cross-s1', 'vt:secret-cross-s1', 1, NULL,
              '2026-11-01T00:00:00Z', '2026-11-02T00:00:00Z', '2026-11-25T00:00:00Z'),
             ('SHAD-CROSS-B', ?4, 'hcb', 'Cross-ns vector row B.', 0.81, ?3,
              'vt:secret-cross-s2', 'vt:secret-cross-s2', 1, NULL,
              '2026-11-01T00:00:00Z', '2026-11-02T00:00:00Z', '2026-11-25T00:00:00Z')",
            rusqlite::params![ns_a, q8_var, q8_cross, ns_b],
        )
        .unwrap();
    }

    let store = AdminReadStore::open(&cortex_db, None, None).expect("open store");
    let now = "2026-11-10T00:00:00Z";

    // 1. `Some(ns_a)` with `limit = 2 < 256` clusters the full namespace before truncating, so the
    //    2 lower-score variant rows (`effective_hits == 2`) outrank the 3 high-score single-hit rows.
    let top2 = store
        .list_shadow_candidates_for_namespace(Some(ns_a), now, false, 2)
        .expect("list top2");
    assert_eq!(top2.len(), 2);
    assert_eq!(top2[0].candidate_id, "SHAD-LOW-VAR-2");
    assert_eq!(top2[0].hit_count, 2);
    assert_eq!(top2[1].candidate_id, "SHAD-LOW-VAR-1");
    assert_eq!(top2[1].hit_count, 2);

    // 2. `redact_local_only = true` replaces excerpts with `[REDACTED: local_only]` and DTO omits
    //    raw session IDs and `embedding_q8`.
    let redacted = store
        .list_shadow_candidates_for_namespace(Some(ns_a), now, true, 2)
        .expect("list redacted");
    assert!(redacted.iter().all(|i| i.excerpt == REDACTED_LOCAL_ONLY_BODY));
    let rendered = format!("{redacted:?}");
    assert!(!rendered.contains("Sensitive local paraphrase"));
    assert!(!rendered.contains("secret-pair-s1"));
    assert!(!rendered.contains("embedding_q8"));

    // 3. `None` (multi-namespace) strictly isolates namespaces: `SHAD-CROSS-A` (ns_a) and
    //    `SHAD-CROSS-B` (ns_b) share the identical vector `q8_cross` with distinct sessions, yet
    //    MUST remain at `hit_count == 1` each.
    let all = store
        .list_shadow_candidates_for_namespace(None, now, false, 20)
        .expect("list all namespaces");
    let cross_a = all.iter().find(|i| i.candidate_id == "SHAD-CROSS-A").unwrap();
    let cross_b = all.iter().find(|i| i.candidate_id == "SHAD-CROSS-B").unwrap();
    assert_eq!(cross_a.hit_count, 1, "cross-namespace pair must not corroborate");
    assert_eq!(cross_b.hit_count, 1, "cross-namespace pair must not corroborate");

    let _ = fs::remove_dir_all(&base);
}
