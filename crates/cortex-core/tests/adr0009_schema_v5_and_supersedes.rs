//! Integration tests for `ADR-0009` Phase 2A:
//! - SQLite Schema v5 (`3.5.0-FINAL`, `user_version = 5`, `shadow_rule_candidates`,
//!   `pending_hitl_mutations.{supersedes_uid,related_candidates_json}`, dormant tables preserved).
//! - Unified atomic `SUPERSEDES` promotion (`db/promote_tx.rs`, `trg_nodes_archive_revision`,
//!   `SUPERSEDES` edge, `pending_compaction_ops`, live `RcuIndex` upsert + tombstone,
//!   monotonic `apply_ts`, strict `CONSTITUTIONAL` immunity, cross-namespace BOLA rejection).
//! - Extended `cortex_teach_rule` (`supersedes_uid`, `polarity_hint`, top-3 `related_candidates`,
//!   ZERO `outbox_queue` dual-write).

#![forbid(unsafe_code)]

use cortex_core::db::{
    ApprovalAttestation, PromoteTeachRuleRequest, ShadowUpsertInput, ShadowUpsertOutcome,
    SqlitePool, approve_hitl_mutation, get_hitl_mutation_row, get_node_by_namespace_and_uid,
    list_active_edges, list_hitl_approvals_for_mutation, promote_provisional_teach_rule_in_namespace,
    promote_teach_rule_atomic, request_hitl_mutation_for_namespace_v5,
    upsert_or_corroborate_shadow_candidate,
};
use cortex_core::{
    CORTEX_SCHEMA_USER_VERSION, CORTEX_SCHEMA_VERSION, CortexEngine, EdgeRelation,
    EpistemicStatus, HitlAction, HumanDecideRequest, NodeType, RecallRequest, RelatedRuleCandidate,
    Reversibility, Sensitivity, StageStatus, TeachRuleError, TeachRuleOptions, TeachRuleRequest,
};
use rusqlite::params;

fn test_engine() -> CortexEngine {
    CortexEngine::open_in_memory().expect("open in-memory CortexEngine")
}

fn seed_verified_rule(
    engine: &CortexEngine,
    ns: &str,
    uid: &str,
    title: &str,
    body: &str,
    ts: &str,
) {
    engine
        .human_decide_attested(
            &HumanDecideRequest {
                uid_opt: Some(uid),
                node_type: NodeType::Rule,
                title,
                body,
                reversibility: Reversibility::TwoWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                namespace: ns,
                now_iso: ts,
                review_horizon_days: 180,
            },
            &ApprovalAttestation::TtyPin {
                reviewer_id: "lead-dev".to_string(),
                pin_nonce_hash: "11".repeat(32),
            },
        )
        .expect("seed HUMAN_VERIFIED rule");
}

#[test]
fn adr0009_teach_rule_scans_top3_related_candidates_persists_json_and_stops_outbox_dual_write() {
    let engine = test_engine();
    let ns = "ws:teach-v5";

    // Seed 4 verified rules in `ws:teach-v5`, 1 constitutional axiom, and 1 rule in another namespace.
    seed_verified_rule(
        &engine,
        ns,
        "RULE-TIMEOUT-OLD",
        "gRPC RPC timeout budget 5s",
        "Always enforce a 5s gRPC client timeout budget on internal RPC calls.",
        "2026-11-01T10:00:00Z",
    );
    seed_verified_rule(
        &engine,
        ns,
        "RULE-RETRY-1",
        "gRPC retry idempotency policy",
        "Retry transient gRPC timeouts only with explicit idempotency keys.",
        "2026-11-01T10:01:00Z",
    );
    seed_verified_rule(
        &engine,
        ns,
        "RULE-DEADLINE-2",
        "gRPC deadline propagation",
        "Propagate upstream request deadlines across gRPC service hops.",
        "2026-11-01T10:02:00Z",
    );
    seed_verified_rule(
        &engine,
        ns,
        "RULE-POOL-3",
        "SQLite connection pool sizing",
        "Bound SQLite pool size and enable WAL mode on checkout.",
        "2026-11-01T10:03:00Z",
    );
    seed_verified_rule(
        &engine,
        "ws:other-tenant",
        "RULE-OTHER-NS",
        "gRPC RPC timeout budget 5s other namespace",
        "Cross-namespace gRPC timeout rule that must never leak.",
        "2026-11-01T10:04:00Z",
    );

    // Sync default constitutional axioms into `ws:teach-v5` (`AX-001`..`AX-003`).
    engine
        .sync_constitution_axioms(ns, "2026-11-01T09:00:00Z")
        .expect("sync constitution");

    // 1. Invalid polarity_hint must fail closed.
    let bad_pol = engine
        .teach_rule_with_options(
            &TeachRuleRequest {
                uid_opt: Some("RULE-BAD-POL"),
                title: "Bad polarity",
                body: "Body",
                reversibility: Reversibility::TwoWayDoor,
                namespace: ns,
                actor: "mcp-agent",
                origin_trace_id: None,
                now_iso: "2026-11-02T10:00:00Z",
            },
            &TeachRuleOptions {
                supersedes_uid: None,
                polarity_hint: Some("maybe"),
            },
        )
        .expect_err("invalid polarity_hint must fail closed");
    assert!(matches!(bad_pol, TeachRuleError::InvalidInput(_)));

    // 2. CONSTITUTIONAL supersedes_uid must fail closed (`PermissionDenied`).
    let const_err = engine
        .teach_rule_with_options(
            &TeachRuleRequest {
                uid_opt: Some("RULE-TRY-AX"),
                title: "Override AX-001",
                body: "Trying to supersede a constitutional axiom.",
                reversibility: Reversibility::OneWayDoor,
                namespace: ns,
                actor: "mcp-agent",
                origin_trace_id: None,
                now_iso: "2026-11-02T10:00:00Z",
            },
            &TeachRuleOptions {
                supersedes_uid: Some("AX-001"),
                polarity_hint: Some("revocation"),
            },
        )
        .expect_err("superseding CONSTITUTIONAL axiom must fail closed");
    assert!(matches!(const_err, TeachRuleError::PermissionDenied(_)));

    // 3. Cross-namespace supersedes_uid must fail closed.
    let xns_err = engine
        .teach_rule_with_options(
            &TeachRuleRequest {
                uid_opt: Some("RULE-TRY-XNS"),
                title: "Cross-ns supersede",
                body: "Trying to supersede another namespace's rule.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: ns,
                actor: "mcp-agent",
                origin_trace_id: None,
                now_iso: "2026-11-02T10:00:00Z",
            },
            &TeachRuleOptions {
                supersedes_uid: Some("RULE-OTHER-NS"),
                polarity_hint: Some("negative"),
            },
        )
        .expect_err("cross-namespace supersedes_uid must fail closed");
    assert!(matches!(xns_err, TeachRuleError::InvalidInput(_)));

    // 4. Valid teach_rule with supersedes_uid + polarity_hint returns <= 3 same-namespace
    //    HUMAN_VERIFIED related_candidates, persists related_candidates_json, and writes ZERO outbox rows!
    let staged = engine
        .teach_rule_with_options(
            &TeachRuleRequest {
                uid_opt: Some("RULE-TIMEOUT-NEW"),
                title: "gRPC RPC timeout budget 30s",
                body: "Enforce a 30s gRPC client timeout budget on internal RPC calls instead of 5s.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: ns,
                actor: "mcp-agent",
                origin_trace_id: None,
                now_iso: "2026-11-02T10:00:00Z",
            },
            &TeachRuleOptions {
                supersedes_uid: Some("RULE-TIMEOUT-OLD"),
                polarity_hint: Some("revocation"),
            },
        )
        .expect("stage valid teach_rule with supersedes_uid");

    assert_eq!(staged.supersedes_uid.as_deref(), Some("RULE-TIMEOUT-OLD"));
    assert_eq!(staged.polarity_hint.as_deref(), Some("revocation"));
    assert!(staged.outbox_id.is_empty(), "outbox_id must be empty after stopping outbox dual-write");
    assert!(
        !staged.related_candidates.is_empty() && staged.related_candidates.len() <= 3,
        "expected 1..=3 related_candidates, got {:?}",
        staged.related_candidates
    );
    assert!(
        staged.related_candidates.iter().all(|c| c.uid != "RULE-OTHER-NS" && !c.uid.starts_with("AX-")),
        "related_candidates must exclude other namespaces and CONSTITUTIONAL axioms: {:?}",
        staged.related_candidates
    );
    assert!(
        staged.related_candidates.iter().any(|c| c.uid == "RULE-TIMEOUT-OLD"),
        "expected RULE-TIMEOUT-OLD in top-3 related_candidates: {:?}",
        staged.related_candidates
    );

    let conn = engine.cortex_pool().acquire().expect("conn");
    let outbox_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM outbox_queue", [], |r| r.get(0))
        .expect("count outbox");
    assert_eq!(outbox_count, 0, "execute_teach_rule MUST NOT dual-write to outbox_queue");

    let mut_row = get_hitl_mutation_row(&conn, &staged.mutation_id)
        .expect("get mut")
        .expect("mut exists");
    assert_eq!(mut_row.supersedes_uid.as_deref(), Some("RULE-TIMEOUT-OLD"));
    let parsed_related: Vec<RelatedRuleCandidate> = serde_json::from_str(
        mut_row
            .related_candidates_json
            .as_deref()
            .expect("related_candidates_json persisted"),
    )
    .expect("valid related_candidates_json");
    assert_eq!(parsed_related, staged.related_candidates);
}

#[test]
fn adr0009_atomic_supersedes_promotion_deprecates_archives_edges_compaction_and_tombstones_rcu() {
    assert_eq!(CORTEX_SCHEMA_VERSION, "3.6.0");
    assert_eq!(CORTEX_SCHEMA_USER_VERSION, 6);

    let engine = test_engine();
    let ns = "ws:supersedes-atomic";

    // Seed old rule with a NEWER valid_from than the approval `now_iso` we will pass to verify
    // monotonic `apply_ts > MAX(new.valid_from, old.valid_from)`!
    seed_verified_rule(
        &engine,
        ns,
        "RULE-V1-TIMEOUT",
        "Legacy 5s gRPC timeout",
        "Use a strict 5s timeout on internal gRPC calls.",
        "2026-11-10T12:00:00Z",
    );
    engine
        .sync_constitution_axioms(ns, "2026-11-01T00:00:00Z")
        .expect("sync axioms");

    let staged = engine
        .teach_rule_with_options(
            &TeachRuleRequest {
                uid_opt: Some("RULE-V2-TIMEOUT"),
                title: "Updated 30s gRPC timeout",
                body: "Use a 30s timeout on internal gRPC calls to tolerate batch spikes.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: ns,
                actor: "mcp-primary",
                origin_trace_id: None,
                now_iso: "2026-11-05T08:00:00Z",
            },
            &TeachRuleOptions {
                supersedes_uid: Some("RULE-V1-TIMEOUT"),
                polarity_hint: Some("revocation"),
            },
        )
        .expect("stage RULE-V2-TIMEOUT");

    // 1. Cross-namespace promotion attempt fails closed (BOLA).
    let bola_err = engine
        .approve_teach_rule_with_options(
            "ws:attacker-ns",
            &staged.mutation_id,
            None,
            None,
            Some(&ApprovalAttestation::TtyPin {
                reviewer_id: "alice".to_string(),
                pin_nonce_hash: "aa".repeat(32),
            }),
            "2026-11-05T09:00:00Z",
            "cross-ns attack",
        )
        .expect_err("cross-namespace promotion must fail closed")
        .to_string();
    assert!(bola_err.contains("NAMESPACE_BOLA_DENIED"), "{bola_err}");

    // 2. Attempting to override supersedes_uid to CONSTITUTIONAL `AX-001` fails closed and rolls back.
    let const_err = engine
        .approve_teach_rule_with_options(
            ns,
            &staged.mutation_id,
            Some("AX-001"),
            None,
            Some(&ApprovalAttestation::TtyPin {
                reviewer_id: "alice".to_string(),
                pin_nonce_hash: "aa".repeat(32),
            }),
            "2026-11-05T09:00:00Z",
            "attempt supersede axiom",
        )
        .expect_err("overriding supersedes_uid to CONSTITUTIONAL must fail closed")
        .to_string();
    assert!(const_err.contains("CONSTITUTIONAL_SUPERSEDES_FORBIDDEN"), "{const_err}");

    // 3. Passing Provisional attestation fails closed.
    let att_err = engine
        .approve_teach_rule_with_options(
            ns,
            &staged.mutation_id,
            None,
            None,
            Some(&ApprovalAttestation::Provisional),
            "2026-11-05T09:00:00Z",
            "bad attestation",
        )
        .expect_err("Provisional attestation must fail closed")
        .to_string();
    assert!(att_err.contains("APPROVAL_ATTESTATION_REQUIRED"), "{att_err}");

    // 4. Genuine atomic SUPERSEDES approval with `now_iso < old.valid_from` (`2026-11-05` < `2026-11-10`).
    let outcome = engine
        .approve_teach_rule_with_options(
            ns,
            &staged.mutation_id,
            None,
            Some(Sensitivity::Shareable),
            Some(&ApprovalAttestation::TtyPin {
                reviewer_id: "human-lead".to_string(),
                pin_nonce_hash: "cc".repeat(32),
            }),
            "2026-11-05T09:00:00Z",
            "Human approved v2 timeout superseding v1",
        )
        .expect("atomic SUPERSEDES promotion must succeed");

    assert!(!outcome.idempotent_replay);
    assert!(
        outcome.apply_ts.as_str() > "2026-11-10T12:00:00Z",
        "apply_ts ({}) must be strictly greater than MAX(new.valid_from, old.valid_from)",
        outcome.apply_ts
    );
    assert_eq!(outcome.promoted_node.uid, "RULE-V2-TIMEOUT");
    assert_eq!(outcome.promoted_node.epistemic_status, EpistemicStatus::HumanVerified);
    assert_eq!(outcome.promoted_node.stage_status, StageStatus::Active);
    assert_eq!(outcome.promoted_node.sensitivity, Sensitivity::Shareable);
    assert_eq!(outcome.promoted_node.rev_seq, 2);

    let dep = outcome.superseded_node.as_ref().expect("superseded node returned");
    assert_eq!(dep.uid, "RULE-V1-TIMEOUT");
    assert_eq!(dep.stage_status, StageStatus::Deprecated);
    assert_eq!(dep.rev_seq, 2);

    let edge = outcome.supersedes_edge.as_ref().expect("SUPERSEDES edge returned");
    assert_eq!(edge.src_uid, "RULE-V2-TIMEOUT");
    assert_eq!(edge.dst_uid, "RULE-V1-TIMEOUT");
    assert_eq!(edge.relation, EdgeRelation::Supersedes);
    assert_eq!(edge.stage_status, StageStatus::Active);

    // Verify SQLite state: `hitl_approvals`, `node_revisions`, `edges`, `pending_compaction_ops`.
    {
        let conn = engine.cortex_pool().acquire().expect("conn");
        let approvals = list_hitl_approvals_for_mutation(&conn, &staged.mutation_id).expect("approvals");
        assert_eq!(approvals.len(), 1);
        assert_eq!(approvals[0].reviewer_id, "human-lead");
        assert_eq!(approvals[0].channel, "tty_pin_verified");

        let archived_old_rev: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM node_revisions WHERE namespace = ?1 AND node_uid = 'RULE-V1-TIMEOUT' AND rev_seq = 1 AND stage_status = 'ACTIVE'",
                params![ns],
                |r| r.get(0),
            )
            .expect("archived rev");
        assert_eq!(archived_old_rev, 1, "trg_nodes_archive_revision must archive superseded rule");

        let active_edges = list_active_edges(&conn).expect("edges");
        assert!(active_edges.iter().any(|e| {
            e.src_uid == "RULE-V2-TIMEOUT"
                && e.dst_uid == "RULE-V1-TIMEOUT"
                && e.relation == EdgeRelation::Supersedes
        }));

        let upsert_ops: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pending_compaction_ops WHERE op_kind = 'UPSERT_ACTIVE' AND node_uid = 'RULE-V2-TIMEOUT'",
                [],
                |r| r.get(0),
            )
            .expect("upsert op");
        let tomb_ops: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pending_compaction_ops WHERE op_kind = 'TOMBSTONE_DEPRECATED' AND node_uid = 'RULE-V1-TIMEOUT'",
                [],
                |r| r.get(0),
            )
            .expect("tomb op");
        assert!(upsert_ops >= 1, "UPSERT_ACTIVE must be enqueued");
        assert!(tomb_ops >= 1, "TOMBSTONE_DEPRECATED must be enqueued");
    }

    // Verify live `RcuIndex` + `recall_context`: new rule is active, old rule is tombstoned (0 leakage!).
    let snap = engine.rcu().load_snapshot();
    assert!(snap.find_live_node_in_namespace(ns, "RULE-V2-TIMEOUT").is_some());
    assert!(
        snap.find_live_node_in_namespace(ns, "RULE-V1-TIMEOUT").is_none(),
        "superseded rule must be immediately tombstoned in live RcuIndex"
    );

    let recall = engine
        .recall_context(&RecallRequest {
            query: "gRPC timeout 5s 30s internal calls",
            namespace: ns,
            egress_mode: "strictly_local",
            top_k: 10,
            token_budget: 2048,
            now_iso_opt: Some("2026-11-11T00:00:00Z"),
        })
        .expect("recall");
    assert!(recall.active_hits.iter().any(|h| h.uid == "RULE-V2-TIMEOUT"));
    assert!(
        recall.active_hits.iter().all(|h| h.uid != "RULE-V1-TIMEOUT"),
        "superseded rule must NEVER appear in active recall hits"
    );
}

#[test]
fn adr0009_legacy_promote_provisional_helper_and_shadow_promotion_wire_through_promote_tx() {
    let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
    let conn = pool.acquire().expect("conn");
    let ns = "ws:legacy-wire";

    // Seed verified old rule via `insert_node_attested`.
    cortex_core::db::insert_node_attested(
        &conn,
        &cortex_core::NewNode {
            uid: "OLD-RULE-1".to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Rule,
            title: "Old rule".to_string(),
            body: "Old body".to_string(),
            reversibility: Reversibility::TwoWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Some(Sensitivity::Shareable),
            model_id: Some("m1".to_string()),
            valid_from: "2026-11-01T00:00:00Z".to_string(),
            origin_trace_id: None,
            review_horizon_days: Some(180),
            created_at: "2026-11-01T00:00:00Z".to_string(),
        },
        &ApprovalAttestation::TtyPin {
            reviewer_id: "lead".to_string(),
            pin_nonce_hash: "22".repeat(32),
        },
    )
    .expect("seed old");

    // Stage provisional candidate through shadow buffer corroboration (`hit_count == 2`).
    let mut vec = vec![0.0f32; 32];
    vec[4] = 1.0;
    let _ = upsert_or_corroborate_shadow_candidate(
        &conn,
        &ShadowUpsertInput {
            namespace: ns,
            dedup_hash: "shadow-h1",
            text: "New corroborated rule superseding OLD-RULE-1.",
            decision_score: 0.92,
            embedding_f32: &vec,
            session_id: "sess-a",
            is_subagent: false,
            origin_trace_id: None,
            model_id: "m1",
            now_iso: "2026-11-02T00:00:00Z",
            source: None,
            related_verified: &[],
            constitutional_conflict_uid: None,
        },
    )
    .expect("shadow 1");
    let corroborated_shadow = upsert_or_corroborate_shadow_candidate(
        &conn,
        &ShadowUpsertInput {
            namespace: ns,
            dedup_hash: "shadow-h1",
            text: "New corroborated rule superseding OLD-RULE-1.",
            decision_score: 0.93,
            embedding_f32: &vec,
            session_id: "sess-b",
            is_subagent: false,
            origin_trace_id: None,
            model_id: "m1",
            now_iso: "2026-11-03T00:00:00Z",
            source: None,
            related_verified: &[],
            constitutional_conflict_uid: None,
        },
    )
    .expect("shadow 2");
    assert!(
        matches!(
            corroborated_shadow,
            ShadowUpsertOutcome::Corroborated {
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            }
        ),
        "expected buffer-only Corroborated, got {corroborated_shadow:?}"
    );
    let (new_uid, mutation_id) = match cortex_core::db::stage_shadow_promotion(
        &conn,
        &cortex_core::db::ShadowPromotionRequest {
            namespace: ns,
            dedup_hash: "shadow-h1",
            text: "New corroborated rule superseding OLD-RULE-1.",
            model_id: "m1",
            actor: "cortex_consolidate_shadow",
            reason: "explicit operator stage-shadow",
            related_candidates_json: None,
            now_iso: "2026-11-03T01:00:00Z",
        },
    )
    .expect("explicit stage_shadow_promotion")
    {
        cortex_core::db::ShadowPromotionResult::Created {
            node_uid,
            mutation_id,
            ..
        } => (node_uid, mutation_id),
        other => panic!("expected Created, got {other:?}"),
    };

    // Approve via `promote_teach_rule_atomic` with `supersedes_override: Some("OLD-RULE-1")`.
    let out = promote_teach_rule_atomic(
        &conn,
        &PromoteTeachRuleRequest {
            namespace: ns,
            mutation_id: &mutation_id,
            supersedes_override: Some("OLD-RULE-1"),
            target_sensitivity: None,
            reason: "human approved corroborated shadow rule",
            now_iso: "2026-11-04T00:00:00Z",
            attestation: Some(&ApprovalAttestation::TtyPin {
                reviewer_id: "lead".to_string(),
                pin_nonce_hash: "33".repeat(32),
            }),
            allow_pre_approved: false,
        },
    )
    .expect("promote shadow rule with supersede override");
    assert_eq!(out.promoted_node.uid, new_uid);
    assert_eq!(out.promoted_node.epistemic_status, EpistemicStatus::HumanVerified);
    assert_eq!(
        out.superseded_node.as_ref().expect("old deprecated").stage_status,
        StageStatus::Deprecated
    );

    // Also prove legacy `promote_provisional_teach_rule_in_namespace` executes atomic SUPERSEDES
    // when an already-approved mutation carries `supersedes_uid`!
    let newer = cortex_core::db::insert_node(
        &conn,
        &cortex_core::NewNode {
            uid: "NEW-RULE-3".to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Rule,
            title: "Third generation rule".to_string(),
            body: "Supersedes promoted shadow rule via legacy helper".to_string(),
            reversibility: Reversibility::TwoWayDoor,
            epistemic_status: EpistemicStatus::Provisional,
            stage_status: StageStatus::Active,
            sensitivity: Some(Sensitivity::LocalOnly),
            model_id: Some("m1".to_string()),
            valid_from: "2026-11-05T00:00:00Z".to_string(),
            origin_trace_id: None,
            review_horizon_days: Some(180),
            created_at: "2026-11-05T00:00:00Z".to_string(),
        },
    )
    .expect("insert prov 3");
    request_hitl_mutation_for_namespace_v5(
        &conn,
        "MUT-LEGACY-SUP-3",
        ns,
        &newer.uid,
        newer.rev_seq,
        HitlAction::PromoteTeachRule,
        "outbox-actor",
        "legacy flow with supersedes_uid",
        "2026-11-05T00:00:00Z",
        Some(&new_uid),
        None,
    )
    .expect("request mut 3");
    approve_hitl_mutation(&conn, "MUT-LEGACY-SUP-3", "2026-11-06T00:00:00Z").expect("approve 3");
    let promoted3 = promote_provisional_teach_rule_in_namespace(
        &conn,
        ns,
        &newer.uid,
        "2026-11-06T00:00:01Z",
        "legacy helper promotion",
    )
    .expect("promote via legacy helper");
    assert_eq!(promoted3.epistemic_status, EpistemicStatus::HumanVerified);
    let prev_now = get_node_by_namespace_and_uid(&conn, ns, &new_uid)
        .expect("get prev")
        .expect("prev exists");
    assert_eq!(
        prev_now.stage_status,
        StageStatus::Deprecated,
        "legacy promote_provisional_teach_rule_in_namespace must atomically deprecate supersedes_uid"
    );
}
