//! End-to-end regression suite for Tier-2 `shadow_rule_candidates` corroboration precision,
//! verified session provenance, atomic archive-on-reject, and 30-day passive re-proposal
//! cooldown (`ADR-20261219-BF757B`, `ADR-20261219-DF5688`, `ADR-20261219-FAACBC`).

use cortex_core::db::{
    ApprovalAttestation, PromoteTeachRuleRequest, ShadowRelatedEvidence, ShadowUpsertInput,
    ShadowUpsertOutcome, SqlitePool, UGateIngestGuard, get_hitl_mutation_row,
    get_node_by_namespace_and_uid, insert_node, is_shadow_cooldown_scan_deferred_error,
    list_pending_hitl_mutations, list_shadow_candidates, promote_teach_rule_atomic,
    reject_hitl_mutation, upsert_or_corroborate_shadow_candidate,
};
use cortex_core::exocortex::HumanDecideRequest;
use cortex_core::schema::{EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity, StageStatus};
use cortex_core::tensor::{E5_HIDDEN_SIZE, Embedder, MODEL_ID_CANDLE_F16, l2_normalize_in_place};
use cortex_core::ugate::{DecisionHead, IngestOrigin, UGateV2Decision};
use cortex_core::util::normalize_unicode_lower;
use cortex_core::CortexEngine;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DIM: usize = 384;

fn one_hot(i: usize) -> Vec<f32> {
    let mut v = vec![0.0f32; DIM];
    v[i % DIM] = 1.0;
    v
}

/// Unit vector with exact cosine `cos` to `one_hot(a)` (rotated toward `one_hot(b)`).
fn rotated(a: usize, b: usize, cos: f32) -> Vec<f32> {
    let mut v = vec![0.0f32; DIM];
    v[a] = cos;
    v[b] = (1.0 - cos * cos).sqrt();
    v
}

fn input<'a>(
    ns: &'a str,
    hash: &'a str,
    text: &'a str,
    emb: &'a [f32],
    sess: &'a str,
    score: f64,
    now: &'a str,
) -> ShadowUpsertInput<'a> {
    ShadowUpsertInput {
        namespace: ns,
        dedup_hash: hash,
        text,
        decision_score: score,
        embedding_f32: emb,
        session_id: sess,
        is_subagent: false,
        origin_trace_id: None,
        model_id: MODEL_ID_CANDLE_F16,
        now_iso: now,
        source: None,
        related_verified: &[],
        constitutional_conflict_uid: None,
    }
}

/// Polarity-flipped corroboration preserves the contradicting second utterance as
/// `kind: "shadow_variant"` in `pending_hitl_mutations.related_candidates_json` with
/// `verbatim=false` so human reviewers always see both phrasings before approving (`ADR-20261219-DF5688` §1).
#[test]
fn polarity_flip_corroboration_preserves_shadow_variant_evidence() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:reg-polarity";
    let v_always = one_hot(0);
    let v_never = rotated(0, 1, 0.99);

    let a = upsert_or_corroborate_shadow_candidate(
        &conn,
        &input(ns, "h-always", "Always enable mTLS between internal services.", &v_always, "s1", 0.9, "2026-11-01T10:00:00Z"),
    )
    .unwrap();
    assert!(matches!(a, ShadowUpsertOutcome::Inserted { .. }));

    let b = upsert_or_corroborate_shadow_candidate(
        &conn,
        &input(ns, "h-never", "Never enable mTLS between internal services.", &v_never, "s2", 0.9, "2026-11-02T10:00:00Z"),
    )
    .unwrap();
    let (node_uid, mutation_id) = match b {
        ShadowUpsertOutcome::PromotedToHitl {
            node_uid,
            mutation_id,
            ..
        } => (node_uid, mutation_id),
        other => panic!("expected PromotedToHitl with shadow_variant evidence, got {other:?}"),
    };
    let node = get_node_by_namespace_and_uid(&conn, ns, &node_uid).unwrap().unwrap();
    assert_eq!(node.body, "Always enable mTLS between internal services.");
    let row = get_hitl_mutation_row(&conn, &mutation_id).unwrap().unwrap();
    assert!(row.reason.contains("verbatim=false"), "{}", row.reason);
    let rel: Vec<ShadowRelatedEvidence> = serde_json::from_str(
        row.related_candidates_json
            .as_deref()
            .expect("shadow_variant evidence must be persisted"),
    )
    .unwrap();
    assert_eq!(rel[0].kind.as_deref(), Some("shadow_variant"));
    assert_eq!(rel[0].title, "Never enable mTLS between internal services.");
}

/// `unit_params_conflict` excludes conflicting unit pairs (`30s` vs `5s`) from shadow
/// corroboration matching (`unit_change_corroboration_rate == 0.0`, `ADR-20261219-DF5688` §1).
#[test]
fn unit_conflict_excluded_from_shadow_corroboration() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:reg-units";
    let v30 = one_hot(2);
    let v5 = rotated(2, 3, 0.995);

    upsert_or_corroborate_shadow_candidate(
        &conn,
        &input(ns, "h-30s", "Use 30s timeouts for webhook workers.", &v30, "s1", 0.9, "2026-11-01T10:00:00Z"),
    )
    .unwrap();
    let out = upsert_or_corroborate_shadow_candidate(
        &conn,
        &input(ns, "h-5s", "Use 5s timeouts for webhook workers.", &v5, "s2", 0.9, "2026-11-02T10:00:00Z"),
    )
    .unwrap();
    assert!(
        matches!(out, ShadowUpsertOutcome::Inserted { .. }),
        "unit conflict must never corroborate; expected independent insertion, got {out:?}"
    );
    assert!(list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());
    assert_eq!(list_shadow_candidates(&conn, ns, None, 10).unwrap().len(), 2);
}

/// Calibrated query-to-query threshold (`SHADOW_CORROBORATION_COSINE_THRESHOLD = 0.93`) rejects
/// loose topic neighbours (`0.881 < 0.93`) so they stage independently rather than promoting
/// (`ADR-20261219-DF5688` §1).
#[test]
fn calibrated_shadow_threshold_rejects_loose_topic_neighbours() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:reg-geometry";
    let raw = 0.881f32;
    let calibrated = ((raw - 0.72) / 0.28).clamp(0.0, 1.0);
    assert!(calibrated < 0.65, "calibrated s_hat {calibrated} is below the conflict floor");

    upsert_or_corroborate_shadow_candidate(
        &conn,
        &input(ns, "h-a", "Kafka order events must partition by merchant ID.", &one_hot(4), "s1", 0.9, "2026-11-01T10:00:00Z"),
    )
    .unwrap();
    let out = upsert_or_corroborate_shadow_candidate(
        &conn,
        &input(ns, "h-b", "Kafka payment events must be compacted daily.", &rotated(4, 5, raw), "s2", 0.9, "2026-11-02T10:00:00Z"),
    )
    .unwrap();
    assert!(
        matches!(out, ShadowUpsertOutcome::Inserted { .. }),
        "loose 0.881 neighbour must not corroborate at tau=0.93, got {out:?}"
    );
    assert!(list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());
    assert_eq!(list_shadow_candidates(&conn, ns, None, 10).unwrap().len(), 2);
}

/// Live-`PENDING` rows refresh TTL without PK collision; rejecting gen 0 atomically archives the
/// `PROVISIONAL` node and enforces a 30-day passive cooldown (suppressing Day-19 repeats), after
/// which 2 fresh distinct sessions promote gen 1 carrying cap-exempt `prior_rejection` evidence
/// (`ADR-20261219-FAACBC` §1–§2).
#[test]
fn repromotion_refreshes_live_pending_archives_on_reject_and_enforces_30d_cooldown() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:reg-repromote";
    let v = one_hot(6);
    let text = "All billing endpoints must require idempotency keys.";

    upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s1", 0.9, "2026-11-01T10:00:00Z")).unwrap();
    let (uid0, mid0) = match upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s2", 0.9, "2026-11-02T10:00:00Z")).unwrap() {
        ShadowUpsertOutcome::PromotedToHitl { node_uid, mutation_id, .. } => (node_uid, mutation_id),
        other => panic!("expected PromotedToHitl, got {other:?}"),
    };

    // > 14 days after the last update while gen 0 is STILL live PENDING: pruning refreshes TTL
    // on the live-PENDING shadow row so session s3 matches it directly with zero duplicate mutations.
    let r1 = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s3", 0.9, "2026-11-20T10:00:00Z")).unwrap();
    assert!(
        matches!(
            r1,
            ShadowUpsertOutcome::Corroborated { already_promoted_mutation_id: Some(ref mid), .. }
            if mid == &mid0
        ),
        "live-PENDING shadow row must refresh TTL and stay linked to mid0, got {r1:?}"
    );
    assert_eq!(list_pending_hitl_mutations(&conn, 10).unwrap().len(), 1);

    // Reject gen 0 -> archives PROVISIONAL target atomically.
    assert!(reject_hitl_mutation(&conn, &mid0, "2026-11-22T10:00:00Z", "rejected once").unwrap());
    let n0 = get_node_by_namespace_and_uid(&conn, ns, &uid0).unwrap().unwrap();
    assert_eq!(n0.stage_status, StageStatus::Archived);

    // Day 18/19 after rejection (< 30d cooldown): 2 fresh sessions corroborate silently with ZERO new HITL item.
    upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s5", 0.9, "2026-12-10T10:00:00Z")).unwrap();
    let suppressed = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s6", 0.9, "2026-12-11T10:00:00Z")).unwrap();
    assert!(
        matches!(
            suppressed,
            ShadowUpsertOutcome::Corroborated { hit_count: 2, already_promoted_mutation_id: None, .. }
        ),
        "passive promotion within <30d cooldown must be suppressed cleanly, got {suppressed:?}"
    );
    assert!(list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());

    // Advance past 30-day cooldown + 14-day TTL (`2026-12-27` / `2026-12-28`): 2 fresh sessions
    // re-propose gen 1 with distinct PROV-SHADOW / HITL-SHADOW IDs and `prior_rejection` evidence.
    upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s7", 0.9, "2026-12-27T10:00:00Z")).unwrap();
    let r3 = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s8", 0.9, "2026-12-28T10:00:00Z")).unwrap();
    let (uid1, mid1) = match r3 {
        ShadowUpsertOutcome::PromotedToHitl { node_uid, mutation_id, .. } => (node_uid, mutation_id),
        other => panic!("expected gen-1 PromotedToHitl after 30d cooldown, got {other:?}"),
    };
    assert_ne!(uid1, uid0);
    assert_ne!(mid1, mid0);
    assert!(uid1.starts_with("PROV-SHADOW-") && uid1.len() == "PROV-SHADOW-".len() + 12, "{uid1}");
    assert!(mid1.starts_with("HITL-SHADOW-") && mid1.len() == "HITL-SHADOW-".len() + 12, "{mid1}");
    let row1 = get_hitl_mutation_row(&conn, &mid1).unwrap().unwrap();
    assert!(row1.reason.contains("generation=1"), "{}", row1.reason);
    assert!(row1.reason.contains(&mid0) && row1.reason.contains("REJECTED"), "{}", row1.reason);
    let rel1: Vec<ShadowRelatedEvidence> = serde_json::from_str(
        row1.related_candidates_json
            .as_deref()
            .expect("prior_rejection evidence must be attached after 30d cooldown"),
    )
    .unwrap();
    assert_eq!(rel1[0].kind.as_deref(), Some("prior_rejection"));
    assert_eq!(rel1[0].mutation_id.as_deref(), Some(mid0.as_str()));
    assert!(rel1[0].title.contains("rejected once"));
}

/// Two-slot distinctness (`first_session_id`, `last_session_id`) prevents two sessions alternating
/// A -> B -> A -> B -> A from inflating `hit_count` beyond `2`, while a genuinely distinct third
/// session advances `hit_count` to `3`.
#[test]
fn two_slot_distinctness_caps_alternating_sessions() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:reg-pingpong";
    let v = one_hot(7);
    let t = "Release images must be signed with hardware keys.";
    let mut last = None;
    for (i, s) in ["sA", "sB", "sA", "sB", "sA"].iter().enumerate() {
        let now = format!("2026-11-0{}T10:00:00Z", i + 1);
        last = Some(upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-sign", t, &v, s, 0.9, &now)).unwrap());
    }
    assert!(
        matches!(last, Some(ShadowUpsertOutcome::DuplicateSameSession { hit_count: 2, .. })),
        "two-slot distinctness must cap A->B->A->B->A ping-pong at hit_count=2, got {last:?}"
    );
    let third = upsert_or_corroborate_shadow_candidate(
        &conn,
        &input(ns, "h-sign", t, &v, "sC", 0.9, "2026-11-06T10:00:00Z"),
    )
    .unwrap();
    assert!(
        matches!(third, ShadowUpsertOutcome::Corroborated { hit_count: 3, .. }),
        "distinct third session must advance hit_count to 3, got {third:?}"
    );
}

/// Per-session uncorroborated quota (`32` rows) isolates a single noisy session so it can never
/// evict another session's pending candidate; genuine cross-session corroboration still promotes.
#[test]
fn per_session_quota_protects_other_session_candidates_from_flood() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:reg-flood";
    let genuine = one_hot(0);
    let text = "Critical production alerts must page the on-call engineer.";
    upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-genuine", text, &genuine, "s-user-1", 0.70, "2026-11-01T10:00:00Z")).unwrap();

    let mut skipped_count = 0usize;
    for i in 1..=256usize {
        let v = one_hot(i);
        let h = format!("h-noise-{i}");
        let t = format!("Noise candidate number {i} must be treated as policy.");
        let out = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, &h, &t, &v, "s-noisy", 0.95, "2026-11-01T11:00:00Z")).unwrap();
        if out == ShadowUpsertOutcome::SkippedCapFull {
            skipped_count += 1;
        }
    }
    assert_eq!(
        skipped_count,
        256 - cortex_core::schema_v5::SHADOW_MAX_UNCORROBORATED_PER_SESSION,
        "noisy session must cap at 32 uncorroborated rows and skip excess in same-second burst"
    );
    let rows = list_shadow_candidates(&conn, ns, None, 300).unwrap();
    assert_eq!(rows.len(), 33, "genuine candidate + 32 noisy rows expected");
    assert!(
        rows.iter().any(|r| r.dedup_hash == "h-genuine"),
        "genuine candidate must survive single-session flood"
    );

    let again = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-genuine", text, &genuine, "s-user-2", 0.70, "2026-11-02T10:00:00Z")).unwrap();
    assert!(
        matches!(again, ShadowUpsertOutcome::PromotedToHitl { hit_count: 2, .. }),
        "genuine candidate must corroborate and promote, got {again:?}"
    );
    assert_eq!(list_pending_hitl_mutations(&conn, 10).unwrap().len(), 1);
}

struct RegressionNeuralEmbedder;

impl RegressionNeuralEmbedder {
    fn subspace(start: usize, len: usize) -> Vec<f32> {
        let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
        let val = 1.0f32 / (len as f32).sqrt();
        for x in v.iter_mut().skip(start).take(len) {
            *x = val;
        }
        v
    }

    fn blend(a: &[f32], b: &[f32], cos_a: f32) -> Vec<f32> {
        let sin_a = (1.0 - cos_a * cos_a).max(0.0).sqrt();
        let mut v: Vec<f32> = a
            .iter()
            .zip(b.iter())
            .map(|(&x, &y)| x * cos_a + y * sin_a)
            .collect();
        l2_normalize_in_place(&mut v);
        v
    }

    fn encode(text: &str) -> Vec<f32> {
        let low = normalize_unicode_lower(text);
        let s_rule_a = Self::subspace(0, 24);
        let s_rule_b = Self::subspace(24, 24);
        let s_rule_c = Self::subspace(48, 24);
        let s_conf_base = Self::subspace(72, 24);
        let s_mtls_base = Self::subspace(96, 24);
        if low.contains("webhook") && low.contains("5s") {
            return Self::blend(&s_conf_base, &s_rule_a, 0.96);
        }
        if low.contains("webhook") {
            return s_conf_base;
        }
        if low.contains("mtls") && low.contains("always") {
            return Self::blend(&s_mtls_base, &s_rule_a, 0.96);
        }
        if low.contains("mtls") {
            return s_mtls_base;
        }
        if low.contains("poisoned") {
            return s_rule_b;
        }
        if low.contains("survives") {
            return s_rule_c;
        }
        s_rule_a
    }
}

impl Embedder for RegressionNeuralEmbedder {
    fn is_neural_e5(&self) -> bool {
        true
    }

    fn model_id(&self) -> &str {
        MODEL_ID_CANDLE_F16
    }

    fn embed_query(&self, query: &str) -> Vec<f32> {
        Self::encode(query)
    }

    fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
        Self::encode(&format!("{title} {body}"))
    }
}

#[test]
fn ingest_deprecated_rule_reutterance_repromotes_without_cooldown_and_attaches_prior_deprecation() {
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(RegressionNeuralEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:repromote-dep";
    let rule = "Always require idempotency keys on billing endpoints.";

    eng.ingest_ugate_sentence(ns, rule, "s1", IngestOrigin::Eval, None, "2026-11-01T10:00:00Z")
        .unwrap();
    let p0 = eng
        .ingest_ugate_sentence(ns, rule, "s2", IngestOrigin::Eval, None, "2026-11-02T10:00:00Z")
        .unwrap();
    let uid0 = p0.staged_node_uid.clone().expect("gen-0 uid");
    let mid0 = p0.hitl_mutation_id.clone().expect("gen-0 mid");

    // Approve gen 0, then deprecate it so RCU live dedup no longer drops re-utterances.
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "lead".to_string(),
        };
        let po = promote_teach_rule_atomic(
            &conn,
            &PromoteTeachRuleRequest {
                namespace: ns,
                mutation_id: &mid0,
                supersedes_override: None,
                target_sensitivity: Some(Sensitivity::LocalOnly),
                reason: "approved",
                now_iso: "2026-11-02T11:00:00Z",
                attestation: Some(&att),
                allow_pre_approved: false,
            },
        )
        .unwrap();
        cortex_core::db::request_hitl_mutation_for_namespace(
            &conn,
            "HITL-DEP-0",
            ns,
            &po.promoted_node.uid,
            po.promoted_node.rev_seq,
            cortex_core::schema::HitlAction::Deprecate,
            "lead",
            "deprecated",
            "2026-11-02T12:00:00Z",
        )
        .unwrap();
        cortex_core::db::approve_hitl_mutation(&conn, "HITL-DEP-0", "2026-11-02T12:01:00Z").unwrap();
        cortex_core::db::nodes::deprecate_node_in_namespace(
            &conn,
            ns,
            &po.promoted_node.uid,
            "2026-11-02T12:02:00Z",
            "deprecated",
        )
        .unwrap();
    }

    // Only 18 days after approval/deprecation (< 30d): deprecated-after-approval carries ZERO
    // rejection cooldown, re-promotes gen 1 cleanly, and attaches `kind: "prior_deprecation"`.
    eng.ingest_ugate_sentence(ns, rule, "s3", IngestOrigin::Eval, None, "2026-11-20T10:00:00Z")
        .unwrap();
    let p1 = eng
        .ingest_ugate_sentence(ns, rule, "s4", IngestOrigin::Eval, None, "2026-11-21T10:00:00Z")
        .unwrap();
    assert!(p1.stage_error.is_none());
    let uid1 = p1.staged_node_uid.expect("gen-1 uid");
    let mid1 = p1.hitl_mutation_id.expect("gen-1 mid");
    assert_ne!(uid1, uid0);
    assert_ne!(mid1, mid0);
    let conn = eng.cortex_pool().acquire().unwrap();
    let row = get_hitl_mutation_row(&conn, &mid1).unwrap().unwrap();
    assert!(row.reason.contains("generation=1"), "{}", row.reason);
    assert!(row.reason.contains("DEPRECATED"), "{}", row.reason);
    let rel: Vec<ShadowRelatedEvidence> = serde_json::from_str(
        row.related_candidates_json
            .as_deref()
            .expect("prior_deprecation evidence must be attached"),
    )
    .unwrap();
    assert!(
        rel.iter()
            .any(|e| e.kind.as_deref() == Some("prior_deprecation") && e.uid == uid0),
        "expected prior_deprecation referencing {uid0}, got {rel:?}"
    );
}

#[test]
fn ingest_gt256_provisional_reutterance_does_not_wedge() {
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(RegressionNeuralEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:gt256-prov";
    let rule = "Always validate webhook signatures before parsing JSON.";

    eng.ingest_ugate_sentence(ns, rule, "s1", IngestOrigin::Eval, None, "2026-11-01T10:00:00Z")
        .unwrap();
    let p0 = eng
        .ingest_ugate_sentence(ns, rule, "s2", IngestOrigin::Eval, None, "2026-11-02T10:00:00Z")
        .unwrap();
    let mid0 = p0.hitl_mutation_id.expect("gen-0 mid");

    {
        let conn = eng.cortex_pool().acquire().unwrap();
        for i in 0..300usize {
            insert_node(
                &conn,
                &NewNode {
                    uid: format!("PROV-FILLER-{i:03}"),
                    namespace: ns.to_string(),
                    node_type: NodeType::Rule,
                    title: format!("Filler {i}"),
                    body: format!("Filler body number {i}."),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                    valid_from: "2026-11-03T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-03T00:00:00Z".to_string(),
                },
            )
            .unwrap();
        }
    }

    eng.ingest_ugate_sentence(ns, rule, "s3", IngestOrigin::Eval, None, "2026-11-20T10:00:00Z")
        .unwrap();
    let out = eng
        .ingest_ugate_sentence(ns, rule, "s4", IngestOrigin::Eval, None, "2026-11-21T10:00:00Z")
        .unwrap();
    assert!(out.stage_error.is_none(), "must not wedge: {out:?}");
    let conn = eng.cortex_pool().acquire().unwrap();
    let pending: Vec<_> = list_pending_hitl_mutations(&conn, 20)
        .unwrap()
        .into_iter()
        .filter(|m| m.target_namespace == ns)
        .collect();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].mutation_id, mid0);
}

#[test]
fn conflict_path_archived_prov_conf_re_escalates() {
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(RegressionNeuralEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:conf-re-escalate";

    eng.human_decide_attested(
        &HumanDecideRequest {
            uid_opt: Some("RULE-WEBHOOK-30S"),
            node_type: NodeType::Rule,
            title: "Webhook worker timeouts",
            body: "Use 30s timeouts for webhook workers.",
            reversibility: Reversibility::TwoWayDoor,
            sensitivity: Some(Sensitivity::Shareable),
            namespace: ns,
            now_iso: "2026-11-01T00:00:00Z",
            review_horizon_days: 180,
        },
        &ApprovalAttestation::TestSynthetic {
            reviewer_id: "lead".to_string(),
        },
    )
    .unwrap();

    let conflict_rule = "Use 5s timeouts for webhook workers.";
    let c0 = eng
        .ingest_ugate_sentence(ns, conflict_rule, "s1", IngestOrigin::Eval, None, "2026-11-02T10:00:00Z")
        .unwrap();
    assert!(matches!(c0.decision, UGateV2Decision::EscalateConflict { .. }), "{c0:?}");
    let uid0 = c0.staged_node_uid.expect("conf uid0");
    let mid0 = c0.hitl_mutation_id.expect("conf mid0");

    {
        let conn = eng.cortex_pool().acquire().unwrap();
        conn.execute(
            "UPDATE nodes SET stage_status = 'ARCHIVED', valid_from = '2026-11-03T00:00:00Z', updated_at = '2026-11-03T00:00:00Z'
             WHERE namespace = ?1 AND uid = ?2",
            rusqlite::params![ns, &uid0],
        )
        .unwrap();
    }

    let c1 = eng
        .ingest_ugate_sentence(ns, conflict_rule, "s2", IngestOrigin::Eval, None, "2026-11-04T10:00:00Z")
        .unwrap();
    assert!(c1.stage_error.is_none());
    let uid1 = c1.staged_node_uid.expect("conf uid1");
    let mid1 = c1.hitl_mutation_id.expect("conf mid1");
    assert_ne!(uid1, uid0);
    assert_ne!(mid1, mid0);
    assert!(uid1.starts_with("PROV-CONF-") && uid1.len() == "PROV-CONF-".len() + 12, "{uid1}");
    assert!(mid1.starts_with("HITL-CONF-") && mid1.len() == "HITL-CONF-".len() + 12, "{mid1}");
    let conn = eng.cortex_pool().acquire().unwrap();
    let row = get_hitl_mutation_row(&conn, &mid1).unwrap().unwrap();
    assert_eq!(row.status, "PENDING");
    assert!(row.reason.contains("generation=1"), "{}", row.reason);
    assert!(row.reason.contains("ARCHIVED"), "{}", row.reason);
}

#[test]
fn ingest_constraint_fault_isolated_per_sentence() {
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(RegressionNeuralEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:fault-iso";

    {
        let conn = eng.cortex_pool().acquire().unwrap();
        conn.execute_batch(
            "CREATE TRIGGER trg_test_poison_shadow
             BEFORE INSERT ON shadow_rule_candidates
             WHEN NEW.text LIKE '%poisoned%'
             BEGIN
                 SELECT RAISE(ABORT, 'simulated constraint failure');
             END;",
        )
        .unwrap();
    }

    let block = "Always reject poisoned payloads in ingress middleware. Always ensure the next rule survives staging cleanly.";
    let outcomes = eng
        .ingest_ugate_text_block(ns, block, "s1", IngestOrigin::Eval, None, "2026-11-01T10:00:00Z")
        .expect("constraint failure on one sentence must not abort the block");
    assert_eq!(outcomes.len(), 2, "{outcomes:?}");
    assert!(
        outcomes[0]
            .stage_error
            .as_deref()
            .is_some_and(|m| m.contains("simulated constraint failure")),
        "first sentence must report isolated stage_error: {:?}",
        outcomes[0]
    );
    assert!(outcomes[0].shadow_outcome.is_none());
    assert!(outcomes[1].stage_error.is_none(), "{:?}", outcomes[1]);
    assert!(
        matches!(outcomes[1].shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })),
        "subsequent sentence must still stage normally: {:?}",
        outcomes[1]
    );
}

#[test]
fn ingest_rejected_conflict_archives_and_shadow_enforces_30d_cooldown() {
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(RegressionNeuralEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:rejected-e2e";

    // A. Conflict path via real reject_hitl_mutation (atomically archiving PROVISIONAL node):
    eng.human_decide_attested(
        &HumanDecideRequest {
            uid_opt: Some("RULE-PAY-WEBHOOK-30S"),
            node_type: NodeType::Rule,
            title: "Payment webhook timeouts",
            body: "Use 30s timeouts for webhook workers.",
            reversibility: Reversibility::TwoWayDoor,
            sensitivity: Some(Sensitivity::Shareable),
            namespace: ns,
            now_iso: "2026-11-01T00:00:00Z",
            review_horizon_days: 180,
        },
        &ApprovalAttestation::TestSynthetic {
            reviewer_id: "lead".to_string(),
        },
    )
    .unwrap();

    let conflict_rule = "Use 5s timeouts for webhook workers.";
    let c0 = eng
        .ingest_ugate_sentence(
            ns,
            conflict_rule,
            "s1",
            IngestOrigin::Eval,
            None,
            "2026-11-02T10:00:00Z",
        )
        .unwrap();
    let uid0 = c0.staged_node_uid.expect("conf gen-0 uid");
    let mid0 = c0.hitl_mutation_id.expect("conf gen-0 mid");

    let while_pending = eng
        .ingest_ugate_sentence(
            ns,
            conflict_rule,
            "s1b",
            IngestOrigin::Eval,
            None,
            "2026-11-02T11:00:00Z",
        )
        .unwrap();
    assert!(matches!(
        while_pending.decision,
        UGateV2Decision::DropDuplicate { .. }
    ));

    // Real reject atomically transitions the PROVISIONAL node to ARCHIVED.
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(reject_hitl_mutation(&conn, &mid0, "2026-11-03T00:00:00Z", "rejected").unwrap());
        let n0 = get_node_by_namespace_and_uid(&conn, ns, &uid0).unwrap().unwrap();
        assert_eq!(n0.stage_status, StageStatus::Archived);
    }

    let c1 = eng
        .ingest_ugate_sentence(
            ns,
            conflict_rule,
            "s2",
            IngestOrigin::Eval,
            None,
            " 2026-11-04 10:00:00 ",
        )
        .unwrap();
    assert!(c1.stage_error.is_none(), "{c1:?}");
    let uid1 = c1.staged_node_uid.expect("conf gen-1 uid");
    let mid1 = c1.hitl_mutation_id.expect("conf gen-1 mid");
    assert_ne!(uid1, uid0);
    assert_ne!(mid1, mid0);
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        let row1 = get_hitl_mutation_row(&conn, &mid1).unwrap().unwrap();
        assert_eq!(row1.status, "PENDING");
        assert_eq!(row1.created_at, "2026-11-04T10:00:00Z");
        assert!(row1.reason.contains("generation=1"), "{}", row1.reason);
        assert!(row1.reason.contains("REJECTED"), "{}", row1.reason);
        let node1 = get_node_by_namespace_and_uid(&conn, ns, &uid1).unwrap().unwrap();
        assert_eq!(node1.valid_from, "2026-11-04T10:00:00Z");
        assert_eq!(node1.created_at, "2026-11-04T10:00:00Z");
        assert!(reject_hitl_mutation(&conn, &mid1, "2026-11-04T11:00:00Z", "rej").unwrap());
    }
    for generation in 2..=cortex_core::db::MAX_SHADOW_GENERATIONS {
        let ck = eng
            .ingest_ugate_sentence(
                ns,
                conflict_rule,
                &format!("s-ex-{generation}"),
                IngestOrigin::Eval,
                None,
                &format!("2026-11-{:02}T10:00:00Z", 4 + generation),
            )
            .unwrap();
        assert!(ck.stage_error.is_none(), "gen {generation}: {ck:?}");
        let mid_k = ck.hitl_mutation_id.expect("gen-k mid");
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(reject_hitl_mutation(&conn, &mid_k, "2026-11-18T00:00:00Z", "rej").unwrap());
    }
    let exhausted = eng
        .ingest_ugate_sentence(
            ns,
            conflict_rule,
            "s-ex-over",
            IngestOrigin::Eval,
            None,
            "2026-11-19T10:00:00Z",
        )
        .unwrap();
    assert!(exhausted.staged_node_uid.is_none());
    assert!(exhausted.hitl_mutation_id.is_none());
    assert_eq!(
        exhausted.stage_error.as_deref(),
        Some("conflict_escalation_generations_exhausted")
    );

    // B. Shadow path via real reject_hitl_mutation: archives node, suppresses <30d re-proposal,
    //    and re-promotes gen 1 cleanly after >=30d with cap-exempt `prior_rejection` evidence.
    let shadow_rule = "Always verify HMAC signatures before JSON decoding.";
    eng.ingest_ugate_sentence(
        ns,
        shadow_rule,
        "sh-1",
        IngestOrigin::Eval,
        None,
        "2026-11-01T10:00:00Z",
    )
    .unwrap();
    let sp0 = eng
        .ingest_ugate_sentence(
            ns,
            shadow_rule,
            "sh-2",
            IngestOrigin::Eval,
            None,
            "2026-11-02T10:00:00Z",
        )
        .unwrap();
    let suid0 = sp0.staged_node_uid.expect("shadow gen-0 uid");
    let smid0 = sp0.hitl_mutation_id.expect("shadow gen-0 mid");
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(reject_hitl_mutation(&conn, &smid0, "2026-11-03T00:00:00Z", "rejected once").unwrap());
        let snode0 = get_node_by_namespace_and_uid(&conn, ns, &suid0).unwrap().unwrap();
        assert_eq!(snode0.stage_status, StageStatus::Archived);
    }

    // Day 17/18 (< 30d cooldown): recycles into fresh row and suppresses promotion (`Corroborated`).
    let sp1_first = eng
        .ingest_ugate_sentence(
            ns,
            shadow_rule,
            "sh-3",
            IngestOrigin::Eval,
            None,
            "2026-11-20T10:00:00Z",
        )
        .unwrap();
    assert!(matches!(
        sp1_first.shadow_outcome,
        Some(ShadowUpsertOutcome::Inserted { .. })
    ));
    let sp1_blocked = eng
        .ingest_ugate_sentence(
            ns,
            shadow_rule,
            "sh-4",
            IngestOrigin::Eval,
            None,
            "2026-11-21T10:00:00Z",
        )
        .unwrap();
    assert!(sp1_blocked.staged_node_uid.is_none());
    assert!(sp1_blocked.hitl_mutation_id.is_none());
    assert!(matches!(
        sp1_blocked.shadow_outcome,
        Some(ShadowUpsertOutcome::Corroborated { hit_count: 2, already_promoted_mutation_id: None, .. })
    ));

    // Past 30-day cooldown + 14-day TTL (`2026-12-06` / `2026-12-07`): 2 fresh sessions promote gen 1.
    eng.ingest_ugate_sentence(
        ns,
        shadow_rule,
        "sh-5",
        IngestOrigin::Eval,
        None,
        "2026-12-06T10:00:00Z",
    )
    .unwrap();
    let sp1 = eng
        .ingest_ugate_sentence(
            ns,
            shadow_rule,
            "sh-6",
            IngestOrigin::Eval,
            None,
            "2026-12-07T10:00:00Z",
        )
        .unwrap();
    assert!(sp1.stage_error.is_none(), "{sp1:?}");
    let suid1 = sp1.staged_node_uid.expect("shadow gen-1 uid");
    let smid1 = sp1.hitl_mutation_id.expect("shadow gen-1 mid");
    assert_ne!(suid1, suid0);
    assert_ne!(smid1, smid0);
    let conn = eng.cortex_pool().acquire().unwrap();
    let srow1 = get_hitl_mutation_row(&conn, &smid1).unwrap().unwrap();
    assert_eq!(srow1.status, "PENDING");
    assert!(srow1.reason.contains("generation=1"), "{}", srow1.reason);
    assert!(srow1.reason.contains("REJECTED"), "{}", srow1.reason);
    let srel1: Vec<ShadowRelatedEvidence> = serde_json::from_str(
        srow1
            .related_candidates_json
            .as_deref()
            .expect("prior_rejection evidence must be persisted"),
    )
    .unwrap();
    assert_eq!(srel1[0].kind.as_deref(), Some("prior_rejection"));
    assert_eq!(srel1[0].mutation_id.as_deref(), Some(smid0.as_str()));
}

/// End-to-end semantic paraphrase & polarity-flip 30-day cooldown (`ADR-20261219-FAACBC` §2):
/// rejecting `"Never enable mTLS..."` suppresses `"Always enable mTLS..."` (cos=0.96 >= 0.93,
/// `!unit_params_conflict`) within 30 days, re-proposes cleanly after 30 days with
/// `prior_rejection`, never blocks a unit-conflicting rule (`5s` vs `30s`), and fails closed on an
/// expired synchronous latency deadline.
#[test]
fn ingest_semantic_paraphrase_cooldown_polarity_flip_unit_exclusion_and_deadline_fail_closed() {
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(RegressionNeuralEmbedder)).unwrap();
    // Always-StandingRule linear head so all test sentences enter ShadowStage cleanly.
    let mut w = [[0.0f32; E5_HIDDEN_SIZE]; 4];
    w[0] = [4.0; E5_HIDDEN_SIZE];
    eng.set_decision_head(DecisionHead::from_linear(
        "test-linear",
        w,
        [2.0, -4.0, -4.0, -4.0],
        0.5,
        0.1,
    ));
    let ns = "ws:semantic-cooldown-e2e";

    let orig = "Never enable mTLS between internal RPC services.";
    eng.ingest_ugate_sentence(ns, orig, "m1", IngestOrigin::Eval, None, "2026-11-01T10:00:00Z")
        .unwrap();
    let p0 = eng
        .ingest_ugate_sentence(ns, orig, "m2", IngestOrigin::Eval, None, "2026-11-02T10:00:00Z")
        .unwrap();
    let mid0 = p0.hitl_mutation_id.expect("mtls gen-0 mid");
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(reject_hitl_mutation(&conn, &mid0, "2026-11-03T10:00:00Z", "not wanted").unwrap());
    }

    // Day 10 (< 30d): opposite polarity / paraphrase (`cos=0.96 >= 0.93`) is suppressed!
    let flip = "Always enable mTLS between internal RPC services.";
    eng.ingest_ugate_sentence(ns, flip, "m3", IngestOrigin::Eval, None, "2026-11-12T10:00:00Z")
        .unwrap();
    let flip_suppressed = eng
        .ingest_ugate_sentence(ns, flip, "m4", IngestOrigin::Eval, None, "2026-11-13T10:00:00Z")
        .unwrap();
    assert!(flip_suppressed.hitl_mutation_id.is_none());
    assert!(matches!(
        flip_suppressed.shadow_outcome,
        Some(ShadowUpsertOutcome::Corroborated { hit_count: 2, already_promoted_mutation_id: None, .. })
    ));

    // Expired deadline on a promotion-eligible candidate MUST fail closed (`SHADOW_COOLDOWN_SCAN_DEFERRED`).
    eng.ingest_ugate_sentence(ns, flip, "m5", IngestOrigin::Eval, None, "2026-12-05T10:00:00Z")
        .unwrap();
    let deferred = eng
        .ingest_ugate_sentence_with_guard(
            ns,
            flip,
            "m6",
            IngestOrigin::Eval,
            None,
            "2026-12-06T10:00:00Z",
            &UGateIngestGuard {
                abort_flag: None,
                deadline: Some(Instant::now() - Duration::from_millis(1)),
                yield_for_foreground: None,
            },
        )
        .expect_err("expired deadline must fail closed");
    assert!(is_shadow_cooldown_scan_deferred_error(&deferred), "{deferred}");

    // Day 33 (>= 30d): normal deadline lets the 2-session paraphrase/polarity-flip promote cleanly
    // carrying `prior_rejection` referencing the rejected original!
    let flip_promoted = eng
        .ingest_ugate_sentence(ns, flip, "m6", IngestOrigin::Eval, None, "2026-12-06T10:00:00Z")
        .unwrap();
    let mid1 = flip_promoted
        .hitl_mutation_id
        .expect("post-30d polarity-flip must re-propose cleanly");
    let conn = eng.cortex_pool().acquire().unwrap();
    let row1 = get_hitl_mutation_row(&conn, &mid1).unwrap().unwrap();
    let rel1: Vec<ShadowRelatedEvidence> = serde_json::from_str(
        row1.related_candidates_json
            .as_deref()
            .expect("semantic prior_rejection must be attached"),
    )
    .unwrap();
    assert_eq!(rel1[0].kind.as_deref(), Some("prior_rejection"));
    assert_eq!(rel1[0].mutation_id.as_deref(), Some(mid0.as_str()));
    assert!(rel1[0].title.contains("not wanted"));

    // Unit-conflicting rejected rule (`5s` webhook timeout) NEVER suppresses corrected `30s` rule
    // even 1 day after rejection!
    let wh_5s = "Use 5s timeouts for outbound webhooks.";
    eng.ingest_ugate_sentence(ns, wh_5s, "w1", IngestOrigin::Eval, None, "2026-11-01T10:00:00Z")
        .unwrap();
    let w0 = eng
        .ingest_ugate_sentence(ns, wh_5s, "w2", IngestOrigin::Eval, None, "2026-11-02T10:00:00Z")
        .unwrap();
    let wmid0 = w0.hitl_mutation_id.expect("wh 5s mid");
    assert!(reject_hitl_mutation(&conn, &wmid0, "2026-11-03T10:00:00Z", "5s too short").unwrap());

    let wh_30s = "Use 30s timeouts for outbound webhooks.";
    eng.ingest_ugate_sentence(ns, wh_30s, "w3", IngestOrigin::Eval, None, "2026-11-04T10:00:00Z")
        .unwrap();
    let w1 = eng
        .ingest_ugate_sentence(ns, wh_30s, "w4", IngestOrigin::Eval, None, "2026-11-05T10:00:00Z")
        .unwrap();
    assert!(
        w1.hitl_mutation_id.is_some(),
        "rejecting 5s webhook timeout must NEVER cooldown-suppress 30s webhook timeout: {w1:?}"
    );
}

#[test]
fn prefixed_constitutional_and_verified_rules_drop_duplicate_without_negation_bypass() {
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(RegressionNeuralEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:uid-prefix-dedup";
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "lead".to_string(),
    };

    let ax_body = "Enforce #![forbid(unsafe_code)] outside crates/cortex-sys and never weaken CI checks.";
    let hv_body = "Outbound webhook workers must enforce a 30s timeout across every client.";
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        let ax_node = cortex_core::db::insert_node_attested(
            &conn,
            &NewNode {
                uid: "AX-004".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Axiom,
                title: "Zero Unsafe Boundary".to_string(),
                body: ax_body.to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Constitutional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Public),
                model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
            &ApprovalAttestation::ConstitutionGenesis {
                constitution_blake3: "aa".repeat(32),
            },
        )
        .unwrap();
        let vec = eng.embedder().embed_passage(&ax_node.title, &ax_node.body);
        eng.rcu()
            .upsert_node(
                Some(&conn),
                cortex_core::rcu::IndexedNode::from_record(&ax_node),
                vec,
                "2026-11-01T00:00:00Z",
            )
            .unwrap();
        assert_eq!(ax_node.uid, "AX-004");
    }
    eng.human_decide_attested(
        &HumanDecideRequest {
            uid_opt: Some("RULE-C77718D8B48C"),
            node_type: NodeType::Rule,
            title: "Webhook Timeouts",
            body: hv_body,
            reversibility: Reversibility::TwoWayDoor,
            sensitivity: Some(Sensitivity::Shareable),
            namespace: ns,
            now_iso: "2026-11-01T00:00:00Z",
            review_horizon_days: 180,
        },
        &att,
    )
    .unwrap();

    // Pasted bulleted axiom (including `#![forbid(unsafe_code)]`), exact hex-UID verified rule,
    // and unit-equivalent (`30000 ms` vs `30s`) hex-UID rule all drop cleanly as DropDuplicate.
    let pasted = format!(
        "- [AX-004]: {ax_body}\n\
         - [RULE-C77718D8B48C]: {hv_body}\n\
         - **[RULE-C77718D8B48C]:** Outbound webhook workers must enforce a 30000 ms timeout across every client\n"
    );
    let outcomes = eng
        .ingest_ugate_text_block(ns, &pasted, "s1", IngestOrigin::Eval, None, "2026-11-02T10:00:00Z")
        .unwrap();
    assert_eq!(outcomes.len(), 3, "{outcomes:?}");
    assert!(matches!(
        outcomes[0].decision,
        UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "AX-004"
    ));
    assert!(matches!(
        outcomes[1].decision,
        UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "RULE-C77718D8B48C"
    ));
    assert!(matches!(
        outcomes[2].decision,
        UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "RULE-C77718D8B48C"
    ));

    // Non-matching semantic/scope/unit tags (including digit-bearing tags) MUST NEVER drop in
    // Stage 5 or post-embed verbatim matching (`ADR-0015` §1).
    for tag in ["[anti-pattern]:", "[anti-pattern-1]:", "[timeout-5s]:", "[not-v2]:"] {
        let tagged_neg = format!("{tag} {hv_body}");
        let neg_out = eng
            .ingest_ugate_sentence(
                ns,
                &tagged_neg,
                "s1",
                IngestOrigin::Eval,
                None,
                "2026-11-02T10:01:00Z",
            )
            .unwrap();
        assert!(
            matches!(neg_out.decision, UGateV2Decision::EscalateConflict { .. }),
            "non-matching tag {tag} must escalate conflict instead of DropDuplicate: {neg_out:?}"
        );
    }

    let conn = eng.cortex_pool().acquire().unwrap();
    assert!(
        list_shadow_candidates(&conn, ns, None, 20).unwrap().is_empty(),
        "pasted axioms and verified rules must leave zero shadow candidates"
    );
}

#[test]
fn text_block_caps_novel_shadow_inserts_by_score_while_preserving_cross_session_corroboration() {
    struct RankedBurstEmbedder;

    impl RankedBurstEmbedder {
        fn unit_slot(slot: usize) -> Vec<f32> {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            v[slot % E5_HIDDEN_SIZE] = 1.0;
            v
        }

        fn standing_with_strength(slot: usize, standing_weight: f32) -> Vec<f32> {
            // `v2_alpha_bootstrap` uses quadrant 0 (`0..96`) as the StandingRule anchor and
            // quadrant 2 (`192..288`) as EphemeralTaskDebug. Keep distinct directions orthogonal
            // in quadrant 1 (`96..192`) so distinct sentences stay below the 0.93 Q8 threshold
            // while preserving clean `DecisionHead` score separation.
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            for item in v.iter_mut().take(96) {
                *item = standing_weight / (96.0f32).sqrt();
            }
            let orth_weight = (1.0 - standing_weight * standing_weight).max(0.0).sqrt();
            v[96 + (slot % 96)] = orth_weight;
            l2_normalize_in_place(&mut v);
            v
        }
    }

    impl Embedder for RankedBurstEmbedder {
        fn is_neural_e5(&self) -> bool {
            true
        }

        fn model_id(&self) -> &str {
            MODEL_ID_CANDLE_F16
        }

        fn embed_query(&self, query: &str) -> Vec<f32> {
            let low = query.to_ascii_lowercase();
            if low.contains("corroborate-target") {
                return Self::standing_with_strength(90, 0.56);
            }
            if low.contains("adopt-unverified-target") {
                return Self::standing_with_strength(91, 0.55);
            }
            if low.contains("variant-fallback-base") || low.contains("variant-fallback-alt") {
                return Self::standing_with_strength(92, 0.54);
            }
            if low.contains("high-priority-a") {
                return Self::standing_with_strength(80, 0.92);
            }
            if low.contains("high-priority-b") {
                return Self::standing_with_strength(81, 0.90);
            }
            if let Some(rest) = low.split("plan-bullet-").nth(1)
                && let Ok(n) = rest.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse::<usize>()
            {
                let strength = 0.62 + (n as f32) * 0.015;
                return Self::standing_with_strength(n, strength);
            }
            Self::unit_slot(0)
        }

        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            self.embed_query(&format!("{title} {body}"))
        }
    }

    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(RankedBurstEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:burst-cap";

    // Session 1 seeds an existing shadow candidate that Session 2 will repeat at lower score inside
    // a large pasted plan block.
    let existing_rule = "Always verify corroborate-target signatures across every gateway boundary.";
    let s1 = eng
        .ingest_ugate_sentence(ns, existing_rule, "sess-1", IngestOrigin::Eval, None, "2026-11-01T10:00:00Z")
        .unwrap();
    assert!(matches!(s1.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })));

    // Seed an unverified CliText candidate and a same-session candidate (for Variant fallback)
    // before running the burst block.
    let unverified_rule =
        "Always validate adopt-unverified-target tokens before dispatching RPC calls.";
    let u_seed = eng
        .ingest_ugate_sentence(
            ns,
            unverified_rule,
            "cli-ignored",
            IngestOrigin::CliText,
            None,
            "2026-11-01T10:01:00Z",
        )
        .unwrap();
    assert!(matches!(u_seed.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })));

    let variant_base =
        "Always sanitize variant-fallback-base headers before forwarding upstream requests.";
    let v_seed = eng
        .ingest_ugate_sentence(
            ns,
            variant_base,
            "sess-2",
            IngestOrigin::Eval,
            None,
            "2026-11-02T09:00:00Z",
        )
        .unwrap();
    assert!(matches!(v_seed.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })));

    // Session 2 pastes 16 sentences: 10 lower-score plan bullets first, then a lower-score repeat
    // of Session 1's rule, an exact match to the unverified seed (adoption), a same-session Variant
    // of `variant_base`, and 2 highest-score standing rules plus a duplicate of the first high rule.
    let mut lines = Vec::new();
    for i in 0..10 {
        lines.push(format!(
            "- Always complete plan-bullet-{i:02} checklist verification in the current branch."
        ));
    }
    lines.push(existing_rule.to_string());
    lines.push(unverified_rule.to_string());
    lines.push(
        "Never sanitize variant-fallback-alt headers before forwarding upstream requests."
            .to_string(),
    );
    lines.push("- Always enforce high-priority-a strict parameter binding across services.".to_string());
    lines.push("- Always enforce high-priority-a strict parameter binding across services.".to_string());
    lines.push("- Always enforce high-priority-b mutual TLS authentication across services.".to_string());
    let block = lines.join("\n");

    let outcomes = eng
        .ingest_ugate_text_block(ns, &block, "sess-2", IngestOrigin::Eval, None, "2026-11-02T10:00:00Z")
        .unwrap();
    assert_eq!(outcomes.len(), 16, "{outcomes:?}");

    let inserted_count = outcomes
        .iter()
        .filter(|o| matches!(o.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })))
        .count();
    assert_eq!(
        inserted_count,
        cortex_core::UGATE_MAX_SHADOW_INSERTS_PER_BLOCK,
        "one text block must insert at most UGATE_MAX_SHADOW_INSERTS_PER_BLOCK novel rows"
    );

    // Original sentence order preserved:
    // - index 10 (lower-score Session-1 rule): corroborated & promoted to HITL past burst cap;
    // - index 11 (exact match to CliText seed): adopted in place (`Corroborated { hit_count: 1 }`);
    // - index 12 (same-session Variant fallback): SkippedCapFull under CorroborateExistingOnly;
    // - indices 13 & 15 (highest-score rules at bottom): inserted;
    // - index 14 (duplicate of high-priority-a): DuplicateSameSession without burning budget.
    assert!(
        matches!(outcomes[10].shadow_outcome, Some(ShadowUpsertOutcome::PromotedToHitl { .. })),
        "existing Session-1 candidate must still corroborate even past burst cap: {:?}",
        outcomes[10]
    );
    assert!(
        matches!(
            outcomes[11].shadow_outcome,
            Some(ShadowUpsertOutcome::Corroborated { hit_count: 1, already_promoted_mutation_id: None, .. })
        ),
        "existing unverified seed must adopt in place under CorroborateExistingOnly: {:?}",
        outcomes[11]
    );
    assert!(
        matches!(outcomes[12].shadow_outcome, Some(ShadowUpsertOutcome::SkippedCapFull)),
        "same-session Variant fallback must return SkippedCapFull under CorroborateExistingOnly: {:?}",
        outcomes[12]
    );
    assert!(
        matches!(outcomes[13].shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })),
        "highest-score rule at bottom of prompt must be retained: {:?}",
        outcomes[13]
    );
    assert!(
        matches!(outcomes[14].shadow_outcome, Some(ShadowUpsertOutcome::DuplicateSameSession { .. })),
        "intra-block duplicate must report DuplicateSameSession: {:?}",
        outcomes[14]
    );
    assert!(
        matches!(outcomes[15].shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })),
        "second highest-score rule at bottom of prompt must be retained: {:?}",
        outcomes[15]
    );
    let skipped_low = outcomes[..10]
        .iter()
        .filter(|o| matches!(o.shadow_outcome, Some(ShadowUpsertOutcome::SkippedCapFull)))
        .count();
    assert_eq!(skipped_low, 4, "4 lowest-score plan bullets must be SkippedCapFull");

    // Subagent quarantine in >8 burst path: 0 shadow rows inserted in a fresh namespace.
    let ns_sub = "ws:burst-subagent";
    let sub_outcomes = eng
        .ingest_ugate_text_block(
            ns_sub,
            &block,
            "sess-sub",
            IngestOrigin::Eval,
            Some("subagent-burst-trace"),
            "2026-11-02T10:05:00Z",
        )
        .unwrap();
    assert!(sub_outcomes.iter().all(|o| matches!(
        o.shadow_outcome,
        Some(ShadowUpsertOutcome::SubagentQuarantined)
    )));
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(list_shadow_candidates(&conn, ns_sub, None, 20).unwrap().is_empty());
    }

    // Cooperative `abort_flag` + `yield_for_foreground` in >8 burst path fail closed cleanly.
    let abort = std::sync::atomic::AtomicBool::new(false);
    let yields = std::sync::atomic::AtomicUsize::new(0);
    let yield_cb = || {
        if yields.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 1 {
            abort.store(true, std::sync::atomic::Ordering::Release);
        }
    };
    let aborted = eng
        .ingest_ugate_text_block_with_guard(
            "ws:burst-abort",
            &block,
            "sess-abort",
            IngestOrigin::Eval,
            None,
            "2026-11-02T10:06:00Z",
            &UGateIngestGuard {
                abort_flag: Some(&abort),
                deadline: None,
                yield_for_foreground: Some(&yield_cb),
            },
        )
        .expect_err("cooperative abort in burst path must fail closed");
    assert!(is_shadow_cooldown_scan_deferred_error(&aborted), "{aborted}");
    assert!(yields.load(std::sync::atomic::Ordering::SeqCst) >= 2);
}
