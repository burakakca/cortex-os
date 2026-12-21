//! Adversarial probes for the Tier-2 `shadow_rule_candidates` corroboration buffer.
//!
//! Each probe asserts the CURRENT behavior of `upsert_or_corroborate_shadow_candidate`; a passing
//! probe therefore confirms the weakness it describes. Flip the assertions once the weakness is
//! fixed so the probe becomes a regression test.

use cortex_core::db::{
    ApprovalAttestation, PromoteTeachRuleRequest, ShadowUpsertInput, ShadowUpsertOutcome,
    SqlitePool, get_hitl_mutation_row, get_node_by_namespace_and_uid, insert_node,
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
        model_id: "multilingual-e5-small-probe",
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
fn probe_polarity_flip_corroborates_and_promotes_original_text() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:probe-polarity";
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
    let rel: Vec<cortex_core::db::ShadowRelatedEvidence> = serde_json::from_str(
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
fn probe_unit_conflict_corroborates() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:probe-units";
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
fn probe_shadow_threshold_looser_than_router_geometry() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:probe-geometry";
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

/// Re-promotion after the shadow row expires is idempotent: while gen 0 is still live `PENDING`,
/// pruning refreshes the shadow row's TTL so re-utterances stay linked to `mid0` with zero PK
/// collision; once gen 0 is resolved (`REJECTED`/`DEPRECATED`/`ARCHIVED`), corroboration allocates
/// a fresh hashed generation UID and mutation ID carrying prior lifecycle metadata in the reason.
#[test]
fn probe_repromotion_after_ttl_collides_on_mutation_primary_key() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:probe-repromote";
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

    // Reject gen 0, advance past TTL again, and corroborate in 2 fresh sessions -> allocates gen 1
    // with distinct PROV-SHADOW-<12HEX> / HITL-SHADOW-<12hex> and prior metadata in reason.
    assert!(reject_hitl_mutation(&conn, &mid0, "2026-11-22T10:00:00Z", "rejected once").unwrap());
    upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s5", 0.9, "2026-12-10T10:00:00Z")).unwrap();
    let r3 = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s6", 0.9, "2026-12-11T10:00:00Z")).unwrap();
    let (uid1, mid1) = match r3 {
        ShadowUpsertOutcome::PromotedToHitl { node_uid, mutation_id, .. } => (node_uid, mutation_id),
        other => panic!("expected gen-1 PromotedToHitl after rejection + TTL, got {other:?}"),
    };
    assert_ne!(uid1, uid0);
    assert_ne!(mid1, mid0);
    assert!(uid1.starts_with("PROV-SHADOW-") && uid1.len() == "PROV-SHADOW-".len() + 12, "{uid1}");
    assert!(mid1.starts_with("HITL-SHADOW-") && mid1.len() == "HITL-SHADOW-".len() + 12, "{mid1}");
    let row1 = get_hitl_mutation_row(&conn, &mid1).unwrap().unwrap();
    assert!(row1.reason.contains("generation=1"), "{}", row1.reason);
    assert!(row1.reason.contains(&mid0) && row1.reason.contains("REJECTED"), "{}", row1.reason);
}

/// Two-slot distinctness (`first_session_id`, `last_session_id`) prevents two sessions alternating
/// A -> B -> A -> B -> A from inflating `hit_count` beyond `2`, while a genuinely distinct third
/// session advances `hit_count` to `3`.
#[test]
fn probe_hit_count_is_not_distinct_sessions() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:probe-pingpong";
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
    // A genuinely distinct third session `sC` advances `hit_count` to 3.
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
fn probe_single_session_flood_evicts_pending_candidate() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:probe-flood";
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

struct ProbeNeuralEmbedder;

impl ProbeNeuralEmbedder {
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
        if low.contains("webhook") && low.contains("5s") {
            return Self::blend(&s_conf_base, &s_rule_a, 0.96);
        }
        if low.contains("webhook") {
            return s_conf_base;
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

impl Embedder for ProbeNeuralEmbedder {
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
fn ingest_deprecated_rule_reutterance_repromotes_cleanly() {
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(ProbeNeuralEmbedder)).unwrap();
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

    // Past 14d TTL: re-utter across 2 sessions -> allocates gen 1 cleanly, zero wedge!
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
}

#[test]
fn ingest_gt256_provisional_reutterance_does_not_wedge() {
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(ProbeNeuralEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:gt256-prov";
    let rule = "Always validate webhook signatures before parsing JSON.";

    // Promote gen 0 first, then flood >256 ACTIVE PROVISIONAL nodes so ingest's 256-row scan misses it.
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

    // Past 14d TTL: re-utter in 2 sessions -> never crashes even if scan misses, reuses PENDING mid0.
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
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(ProbeNeuralEmbedder)).unwrap();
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

    // Archive gen-0 PROVISIONAL conflict node (trigger permits PROVISIONAL -> ARCHIVED).
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        conn.execute(
            "UPDATE nodes SET stage_status = 'ARCHIVED', valid_from = '2026-11-03T00:00:00Z', updated_at = '2026-11-03T00:00:00Z'
             WHERE namespace = ?1 AND uid = ?2",
            rusqlite::params![ns, &uid0],
        )
        .unwrap();
    }

    // Re-ingesting the same conflict must NOT be swallowed; it mints gen 1 with a new PENDING mutation.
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
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(ProbeNeuralEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:fault-iso";

    // Simulate a deterministic SQLite ConstraintViolation triggered by one sentence only.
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
fn ingest_rejected_conflict_and_shadow_reutterance_re_escalates_and_repromotes() {
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(ProbeNeuralEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:rejected-e2e";

    // A. Conflict path via real reject_hitl_mutation (leaving PROVISIONAL node ACTIVE):
    //    re-utterance must re-escalate to gen 1, canonicalize timestamps, and surface Exhausted as stage_error.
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

    // While gen-0 mutation is still PENDING, re-ingesting returns DropDuplicate without duplicating.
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

    // Real reject leaves PROVISIONAL node ACTIVE with status = REJECTED mutation.
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(reject_hitl_mutation(&conn, &mid0, "2026-11-03T00:00:00Z", "rejected").unwrap());
    }

    // Re-ingest with space-separated untrimmed UTC timestamp: must escalate to gen 1 and store canonical ISO.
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
        let node1 = cortex_core::db::get_node_by_namespace_and_uid(&conn, ns, &uid1)
            .unwrap()
            .unwrap();
        assert_eq!(node1.valid_from, "2026-11-04T10:00:00Z");
        assert_eq!(node1.created_at, "2026-11-04T10:00:00Z");

        // Reject gen 1 and exhaust remaining generations 2..=MAX_SHADOW_GENERATIONS.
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

    // B. Shadow path via real reject_hitl_mutation + 14-day TTL expiry:
    //    must NOT be swallowed by the ACTIVE PROVISIONAL scan; must re-promote cleanly to gen 1.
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
        assert!(reject_hitl_mutation(&conn, &smid0, "2026-11-03T00:00:00Z", "rejected").unwrap());
    }

    // Past 14-day shadow TTL: two fresh sessions insert and promote gen 1 via ingest_ugate_sentence.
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
    assert!(
        matches!(sp1_first.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })),
        "rejected gen-0 PROVISIONAL node must not swallow post-TTL shadow insert: {sp1_first:?}"
    );
    let sp1 = eng
        .ingest_ugate_sentence(
            ns,
            shadow_rule,
            "sh-4",
            IngestOrigin::Eval,
            None,
            "2026-11-21T10:00:00Z",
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
}
