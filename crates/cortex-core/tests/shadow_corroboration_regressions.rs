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
use cortex_core::ugate::{
    ConflictSuppressionReason, DecisionHead, IngestOrigin,
    UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK, UGateV2Decision,
};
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

/// Polarity-flipped corroboration stays buffer-only in Tier-2 (`CorroboratedVariant`, zero
/// passive Tier-1 writes, primary `hit_count == 1`), and explicit staging preserves the
/// contradicting second utterance verbatim as `kind: "shadow_variant"` (`ADR-20261219-DF5688` §1,
/// `ADR-20261227-E037AA`).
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
    let cid_a = match a {
        ShadowUpsertOutcome::Inserted { candidate_id } => candidate_id,
        other => panic!("expected Inserted, got {other:?}"),
    };

    let b = upsert_or_corroborate_shadow_candidate(
        &conn,
        &input(ns, "h-never", "Never enable mTLS between internal services.", &v_never, "s2", 0.9, "2026-11-02T10:00:00Z"),
    )
    .unwrap();
    let cid_b = match b {
        ShadowUpsertOutcome::CorroboratedVariant {
            primary_candidate_id,
            variant_candidate_id,
            ..
        } => {
            assert_eq!(primary_candidate_id, cid_a);
            variant_candidate_id
        }
        other => panic!("expected CorroboratedVariant, got {other:?}"),
    };
    assert!(list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());

    let unpromoted =
        cortex_core::db::list_unpromoted_shadow_candidates(&conn, ns, "2026-11-02T11:00:00Z", 16)
            .unwrap();
    assert_eq!(unpromoted.len(), 2);
    let corrob_map = cortex_core::db::compute_shadow_corroboration_map(&unpromoted);
    let target = unpromoted.iter().find(|r| r.candidate_id == cid_a).unwrap();
    assert_eq!(target.hit_count, 1, "primary hit_count must not silently fold variant");
    assert_eq!(corrob_map[&cid_a].effective_hits, 2);
    assert_eq!(corrob_map[&cid_a].variant_siblings.len(), 1);
    assert_eq!(corrob_map[&cid_a].variant_siblings[0].candidate_id, cid_b);

    let rel_json = cortex_core::db::build_staged_shadow_evidence_json(
        &conn,
        &cortex_core::db::StagedShadowEvidenceInput {
            namespace: ns,
            target,
            variant_siblings: &corrob_map[&cid_a].variant_siblings,
            prior_lifecycle: None,
            adr_unit_conflicts: &[],
            related_verified: &[],
            canon_now: "2026-11-02T11:00:00Z",
        },
    )
    .unwrap();
    let (node_uid, mutation_id) = match cortex_core::db::stage_shadow_promotion(
        &conn,
        &cortex_core::db::ShadowPromotionRequest {
            namespace: ns,
            dedup_hash: &target.dedup_hash,
            text: &target.text,
            model_id: "m1",
            actor: "cortex_consolidate_shadow",
            reason: "explicit stage-shadow",
            related_candidates_json: rel_json.as_deref(),
            now_iso: "2026-11-02T11:00:00Z",
        },
    )
    .unwrap()
    {
        cortex_core::db::ShadowPromotionResult::Created {
            node_uid,
            mutation_id,
            ..
        } => (node_uid, mutation_id),
        other => panic!("expected Created, got {other:?}"),
    };
    let node = get_node_by_namespace_and_uid(&conn, ns, &node_uid).unwrap().unwrap();
    assert_eq!(node.body, "Always enable mTLS between internal services.");
    let row = get_hitl_mutation_row(&conn, &mutation_id).unwrap().unwrap();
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

/// Explicit `stage_shadow_promotion` + live-`PENDING` TTL refresh; rejecting gen 0 atomically
/// archives the `PROVISIONAL` node and `resolve_prior_lifecycle_in_tx` surfaces `CooldownBlocked`
/// (<30d) vs `PriorRejectionElapsed` (>=30d) with cap-exempt `prior_rejection` evidence
/// (`ADR-20261219-FAACBC` §1–§3, `ADR-20261227-E037AA`).
#[test]
fn repromotion_refreshes_live_pending_archives_on_reject_and_enforces_30d_cooldown() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:reg-repromote";
    let v = one_hot(6);
    let text = "All billing endpoints must require idempotency keys.";

    let cid = match upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s1", 0.9, "2026-11-01T10:00:00Z")).unwrap() {
        ShadowUpsertOutcome::Inserted { candidate_id } => candidate_id,
        other => panic!("expected Inserted, got {other:?}"),
    };
    let c2 = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s2", 0.9, "2026-11-02T10:00:00Z")).unwrap();
    assert!(matches!(
        c2,
        ShadowUpsertOutcome::Corroborated { hit_count: 2, already_promoted_mutation_id: None, .. }
    ));
    assert!(list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());

    // Explicitly stage gen 0 and stamp `promoted_mutation_id` as `cortex consolidate --stage-shadow` does.
    let (uid0, mid0) = match cortex_core::db::stage_shadow_promotion(
        &conn,
        &cortex_core::db::ShadowPromotionRequest {
            namespace: ns,
            dedup_hash: "h-bill",
            text,
            model_id: "m1",
            actor: "cortex_consolidate_shadow",
            reason: "explicit stage gen-0",
            related_candidates_json: None,
            now_iso: "2026-11-02T10:05:00Z",
        },
    )
    .unwrap()
    {
        cortex_core::db::ShadowPromotionResult::Created { node_uid, mutation_id, .. } => (node_uid, mutation_id),
        other => panic!("expected Created gen-0, got {other:?}"),
    };
    conn.execute(
        "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3 WHERE candidate_id = ?1 AND namespace = ?2",
        rusqlite::params![&cid, ns, &mid0],
    )
    .unwrap();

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

    // Day 18/19 after rejection: passive corroboration stays buffer-only (`0` HITL items) and
    // `resolve_prior_lifecycle_in_tx` reports `CooldownBlocked` with `prior_rejection` evidence.
    upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s5", 0.9, "2026-12-10T10:00:00Z")).unwrap();
    let suppressed = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s6", 0.9, "2026-12-11T10:00:00Z")).unwrap();
    assert!(
        matches!(
            suppressed,
            ShadowUpsertOutcome::Corroborated { hit_count: 2, already_promoted_mutation_id: None, .. }
        ),
        "passive corroboration must stay buffer-only, got {suppressed:?}"
    );
    assert!(list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());
    let verdict_early = cortex_core::db::resolve_prior_lifecycle_in_tx(
        &conn,
        ns,
        "h-bill",
        None,
        None,
        "2026-12-11T10:00:00Z",
    )
    .unwrap();
    assert!(matches!(
        verdict_early,
        cortex_core::db::PriorLifecycleVerdict::CooldownBlocked { .. }
    ));

    // Advance past 30-day cooldown (`2026-12-28`): `resolve_prior_lifecycle_in_tx` reports
    // `PriorRejectionElapsed` and explicit `stage_shadow_promotion` advances to gen 1 cleanly.
    let verdict_late = cortex_core::db::resolve_prior_lifecycle_in_tx(
        &conn,
        ns,
        "h-bill",
        None,
        None,
        "2026-12-28T10:00:00Z",
    )
    .unwrap();
    let prior_ev = match verdict_late {
        cortex_core::db::PriorLifecycleVerdict::PriorRejectionElapsed { evidence } => evidence,
        other => panic!("expected PriorRejectionElapsed after 30d, got {other:?}"),
    };
    let rel_json = serde_json::to_string(&vec![prior_ev]).unwrap();
    let (uid1, mid1) = match cortex_core::db::stage_shadow_promotion(
        &conn,
        &cortex_core::db::ShadowPromotionRequest {
            namespace: ns,
            dedup_hash: "h-bill",
            text,
            model_id: "m1",
            actor: "cortex_consolidate_shadow",
            reason: "explicit stage gen-1",
            related_candidates_json: Some(&rel_json),
            now_iso: "2026-12-28T10:00:00Z",
        },
    )
    .unwrap()
    {
        cortex_core::db::ShadowPromotionResult::Created { node_uid, mutation_id, .. } => (node_uid, mutation_id),
        other => panic!("expected gen-1 Created, got {other:?}"),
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
            .expect("prior_rejection evidence must be attached"),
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
        matches!(
            again,
            ShadowUpsertOutcome::Corroborated {
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            }
        ),
        "genuine candidate must corroborate in Tier-2 buffer, got {again:?}"
    );
    assert!(list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());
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
    let cid0 = match p0.shadow_outcome {
        Some(ShadowUpsertOutcome::Corroborated {
            ref candidate_id,
            hit_count: 2,
            already_promoted_mutation_id: None,
            ..
        }) => candidate_id.clone(),
        other => panic!("expected buffer-only Corroborated, got {other:?}"),
    };
    assert!(p0.staged_node_uid.is_none());

    // Explicitly stage gen 0, approve it, then deprecate it so RCU live dedup no longer drops re-utterances.
    let (uid0, mid0, dedup0) = {
        let conn = eng.cortex_pool().acquire().unwrap();
        let row0 = cortex_core::db::get_shadow_candidate_by_namespace_and_id(&conn, ns, &cid0)
            .unwrap()
            .unwrap();
        let (uid0, mid0) = match cortex_core::db::stage_shadow_promotion(
            &conn,
            &cortex_core::db::ShadowPromotionRequest {
                namespace: ns,
                dedup_hash: &row0.dedup_hash,
                text: &row0.text,
                model_id: MODEL_ID_CANDLE_F16,
                actor: "cortex_consolidate_shadow",
                reason: "explicit stage gen-0",
                related_candidates_json: None,
                now_iso: "2026-11-02T10:05:00Z",
            },
        )
        .unwrap()
        {
            cortex_core::db::ShadowPromotionResult::Created { node_uid, mutation_id, .. } => (node_uid, mutation_id),
            other => panic!("expected Created gen-0, got {other:?}"),
        };
        conn.execute(
            "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3 WHERE candidate_id = ?1 AND namespace = ?2",
            rusqlite::params![&cid0, ns, &mid0],
        )
        .unwrap();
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
        (uid0, mid0, row0.dedup_hash)
    };

    // Only 18 days after approval/deprecation: re-utterance recycles cleanly into Tier-2 buffer,
    // `resolve_prior_lifecycle_in_tx` emits `PriorDeprecation` (zero cooldown), and explicit
    // staging promotes gen 1 carrying `kind: "prior_deprecation"`.
    eng.ingest_ugate_sentence(ns, rule, "s3", IngestOrigin::Eval, None, "2026-11-20T10:00:00Z")
        .unwrap();
    let p1 = eng
        .ingest_ugate_sentence(ns, rule, "s4", IngestOrigin::Eval, None, "2026-11-21T10:00:00Z")
        .unwrap();
    assert!(p1.stage_error.is_none());
    assert!(matches!(
        p1.shadow_outcome,
        Some(ShadowUpsertOutcome::Corroborated { hit_count: 2, already_promoted_mutation_id: None, .. })
    ));
    let conn = eng.cortex_pool().acquire().unwrap();
    let dep_ev = match cortex_core::db::resolve_prior_lifecycle_in_tx(
        &conn,
        ns,
        &dedup0,
        None,
        None,
        "2026-11-21T10:00:00Z",
    )
    .unwrap()
    {
        cortex_core::db::PriorLifecycleVerdict::PriorDeprecation { evidence } => evidence,
        other => panic!("expected PriorDeprecation, got {other:?}"),
    };
    let rel_json = serde_json::to_string(&vec![dep_ev]).unwrap();
    let (uid1, mid1) = match cortex_core::db::stage_shadow_promotion(
        &conn,
        &cortex_core::db::ShadowPromotionRequest {
            namespace: ns,
            dedup_hash: &dedup0,
            text: rule,
            model_id: MODEL_ID_CANDLE_F16,
            actor: "cortex_consolidate_shadow",
            reason: "explicit stage gen-1",
            related_candidates_json: Some(&rel_json),
            now_iso: "2026-11-21T10:05:00Z",
        },
    )
    .unwrap()
    {
        cortex_core::db::ShadowPromotionResult::Created { node_uid, mutation_id, .. } => (node_uid, mutation_id),
        other => panic!("expected Created gen-1, got {other:?}"),
    };
    assert_ne!(uid1, uid0);
    assert_ne!(mid1, mid0);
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
    let cid0 = match p0.shadow_outcome {
        Some(ShadowUpsertOutcome::Corroborated { ref candidate_id, .. }) => candidate_id.clone(),
        other => panic!("expected Corroborated, got {other:?}"),
    };

    let mid0 = {
        let conn = eng.cortex_pool().acquire().unwrap();
        let row0 = cortex_core::db::get_shadow_candidate_by_namespace_and_id(&conn, ns, &cid0)
            .unwrap()
            .unwrap();
        let mid0 = match cortex_core::db::stage_shadow_promotion(
            &conn,
            &cortex_core::db::ShadowPromotionRequest {
                namespace: ns,
                dedup_hash: &row0.dedup_hash,
                text: &row0.text,
                model_id: MODEL_ID_CANDLE_F16,
                actor: "cortex_consolidate_shadow",
                reason: "explicit stage gen-0",
                related_candidates_json: None,
                now_iso: "2026-11-02T10:05:00Z",
            },
        )
        .unwrap()
        {
            cortex_core::db::ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
            other => panic!("expected Created gen-0, got {other:?}"),
        };
        conn.execute(
            "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3 WHERE candidate_id = ?1 AND namespace = ?2",
            rusqlite::params![&cid0, ns, &mid0],
        )
        .unwrap();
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
        mid0
    };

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
#[allow(clippy::cognitive_complexity)]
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

    // Day 1 after rejection (< 30d cooldown): passive EscalateConflict is suppressed with zero
    // Tier-1 writes, zero HITL rows, and `(None, None)` creation-only fields (`ADR-20261225-461687`).
    let suppressed_day1 = eng
        .ingest_ugate_sentence(
            ns,
            conflict_rule,
            "s2-early",
            IngestOrigin::Eval,
            None,
            "2026-11-04T10:00:00Z",
        )
        .unwrap();
    assert!(matches!(
        suppressed_day1.decision,
        UGateV2Decision::EscalateConflict { .. }
    ));
    assert_eq!(
        suppressed_day1.conflict_suppression,
        Some(ConflictSuppressionReason::CooldownSuppressed)
    );
    assert!(suppressed_day1.staged_node_uid.is_none());
    assert!(suppressed_day1.hitl_mutation_id.is_none());
    assert!(suppressed_day1.stage_error.is_none());
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());
    }

    // Past 30-day cooldown (`2026-12-05`, 32 days after rejection): gen 1 stages cleanly with
    // canonicalized UTC timestamp and cap-exempt `prior_rejection` review evidence.
    let c1 = eng
        .ingest_ugate_sentence(
            ns,
            conflict_rule,
            "s2",
            IngestOrigin::Eval,
            None,
            " 2026-12-05 10:00:00 ",
        )
        .unwrap();
    assert!(c1.stage_error.is_none(), "{c1:?}");
    assert!(c1.conflict_suppression.is_none(), "{c1:?}");
    let uid1 = c1.staged_node_uid.expect("conf gen-1 uid");
    let mid1 = c1.hitl_mutation_id.expect("conf gen-1 mid");
    assert_ne!(uid1, uid0);
    assert_ne!(mid1, mid0);
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        let row1 = get_hitl_mutation_row(&conn, &mid1).unwrap().unwrap();
        assert_eq!(row1.status, "PENDING");
        assert_eq!(row1.created_at, "2026-12-05T10:00:00Z");
        assert!(row1.reason.contains("generation=1"), "{}", row1.reason);
        assert!(row1.reason.contains("REJECTED"), "{}", row1.reason);
        let rel1: Vec<ShadowRelatedEvidence> = serde_json::from_str(
            row1.related_candidates_json
                .as_deref()
                .expect("prior_rejection evidence must be persisted on post-30d conflict re-escalation"),
        )
        .unwrap();
        assert_eq!(rel1[0].kind.as_deref(), Some("prior_rejection"));
        assert_eq!(rel1[0].mutation_id.as_deref(), Some(mid0.as_str()));
        let node1 = get_node_by_namespace_and_uid(&conn, ns, &uid1).unwrap().unwrap();
        assert_eq!(node1.valid_from, "2026-12-05T10:00:00Z");
        assert_eq!(node1.created_at, "2026-12-05T10:00:00Z");
        assert!(reject_hitl_mutation(&conn, &mid1, "2026-12-05T11:00:00Z", "rej").unwrap());
    }

    // Advance >= 35 days after each rejection across generations 2..=8 to exhaust all slots.
    let gen_dates = [
        ("2027-01-10T10:00:00Z", "2027-01-10T11:00:00Z"),
        ("2027-02-15T10:00:00Z", "2027-02-15T11:00:00Z"),
        ("2027-03-25T10:00:00Z", "2027-03-25T11:00:00Z"),
        ("2027-05-01T10:00:00Z", "2027-05-01T11:00:00Z"),
        ("2027-06-08T10:00:00Z", "2027-06-08T11:00:00Z"),
        ("2027-07-15T10:00:00Z", "2027-07-15T11:00:00Z"),
        ("2027-08-22T10:00:00Z", "2027-08-22T11:00:00Z"),
    ];
    assert_eq!(gen_dates.len(), cortex_core::db::MAX_SHADOW_GENERATIONS as usize - 1);
    for (idx, (stage_ts, rej_ts)) in gen_dates.iter().enumerate() {
        let generation = idx + 2;
        let ck = eng
            .ingest_ugate_sentence(
                ns,
                conflict_rule,
                &format!("s-ex-{generation}"),
                IngestOrigin::Eval,
                None,
                stage_ts,
            )
            .unwrap();
        assert!(ck.stage_error.is_none(), "gen {generation}: {ck:?}");
        assert!(ck.conflict_suppression.is_none(), "gen {generation}: {ck:?}");
        let mid_k = ck.hitl_mutation_id.expect("gen-k mid");
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(reject_hitl_mutation(&conn, &mid_k, rej_ts, "rej").unwrap());
    }

    // Within < 30 days after gen-8 rejection: reports CooldownSuppressed (parity with ShadowStage).
    let exhausted_in_cooldown = eng
        .ingest_ugate_sentence(
            ns,
            conflict_rule,
            "s-ex-cool",
            IngestOrigin::Eval,
            None,
            "2027-08-25T10:00:00Z",
        )
        .unwrap();
    assert_eq!(
        exhausted_in_cooldown.conflict_suppression,
        Some(ConflictSuppressionReason::CooldownSuppressed)
    );
    assert!(exhausted_in_cooldown.stage_error.is_none());

    // After >= 30 days past gen-8 rejection: all 9 slots occupied -> exhausted stage_error.
    let exhausted = eng
        .ingest_ugate_sentence(
            ns,
            conflict_rule,
            "s-ex-over",
            IngestOrigin::Eval,
            None,
            "2027-10-01T10:00:00Z",
        )
        .unwrap();
    assert!(exhausted.staged_node_uid.is_none());
    assert!(exhausted.hitl_mutation_id.is_none());
    assert!(exhausted.conflict_suppression.is_none());
    assert_eq!(
        exhausted.stage_error.as_deref(),
        Some("conflict_escalation_generations_exhausted")
    );

    // B. Shadow path stays strictly buffer-only; explicit staging + real `reject_hitl_mutation`
    //    archives the target node, recycles the shadow row on re-utterance, and advances cleanly
    //    to gen 1 on later explicit staging with `prior_rejection` evidence.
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
    let scid0 = match sp0.shadow_outcome {
        Some(ShadowUpsertOutcome::Corroborated {
            ref candidate_id,
            hit_count: 2,
            already_promoted_mutation_id: None,
            ..
        }) => candidate_id.clone(),
        other => panic!("expected buffer-only Corroborated, got {other:?}"),
    };
    assert!(sp0.staged_node_uid.is_none());
    let (suid0, smid0, sdedup0) = {
        let conn = eng.cortex_pool().acquire().unwrap();
        let row0 = cortex_core::db::get_shadow_candidate_by_namespace_and_id(&conn, ns, &scid0)
            .unwrap()
            .unwrap();
        let (suid0, smid0) = match cortex_core::db::stage_shadow_promotion(
            &conn,
            &cortex_core::db::ShadowPromotionRequest {
                namespace: ns,
                dedup_hash: &row0.dedup_hash,
                text: &row0.text,
                model_id: MODEL_ID_CANDLE_F16,
                actor: "cortex_consolidate_shadow",
                reason: "explicit stage gen-0",
                related_candidates_json: None,
                now_iso: "2026-11-02T10:05:00Z",
            },
        )
        .unwrap()
        {
            cortex_core::db::ShadowPromotionResult::Created { node_uid, mutation_id, .. } => (node_uid, mutation_id),
            other => panic!("expected Created gen-0, got {other:?}"),
        };
        conn.execute(
            "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3 WHERE candidate_id = ?1 AND namespace = ?2",
            rusqlite::params![&scid0, ns, &smid0],
        )
        .unwrap();
        assert!(reject_hitl_mutation(&conn, &smid0, "2026-11-03T00:00:00Z", "rejected once").unwrap());
        let snode0 = get_node_by_namespace_and_uid(&conn, ns, &suid0).unwrap().unwrap();
        assert_eq!(snode0.stage_status, StageStatus::Archived);
        (suid0, smid0, row0.dedup_hash)
    };

    // Day 17/18: recycles non-live shadow row and corroborates in Tier-2 (`0` passive HITL).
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

    // Past 30-day window: lifecycle resolution reports `PriorRejectionElapsed` and explicit
    // `stage_shadow_promotion` advances to gen 1 carrying `prior_rejection` evidence.
    let conn = eng.cortex_pool().acquire().unwrap();
    let prior_ev = match cortex_core::db::resolve_prior_lifecycle_in_tx(
        &conn,
        ns,
        &sdedup0,
        None,
        None,
        "2026-12-07T10:00:00Z",
    )
    .unwrap()
    {
        cortex_core::db::PriorLifecycleVerdict::PriorRejectionElapsed { evidence } => evidence,
        other => panic!("expected PriorRejectionElapsed, got {other:?}"),
    };
    let rel_json = serde_json::to_string(&vec![prior_ev]).unwrap();
    let (suid1, smid1) = match cortex_core::db::stage_shadow_promotion(
        &conn,
        &cortex_core::db::ShadowPromotionRequest {
            namespace: ns,
            dedup_hash: &sdedup0,
            text: shadow_rule,
            model_id: MODEL_ID_CANDLE_F16,
            actor: "cortex_consolidate_shadow",
            reason: "explicit stage gen-1",
            related_candidates_json: Some(&rel_json),
            now_iso: "2026-12-07T10:00:00Z",
        },
    )
    .unwrap()
    {
        cortex_core::db::ShadowPromotionResult::Created { node_uid, mutation_id, .. } => (node_uid, mutation_id),
        other => panic!("expected Created gen-1, got {other:?}"),
    };
    assert_ne!(suid1, suid0);
    assert_ne!(smid1, smid0);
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

/// Out-of-lock semantic paraphrase & polarity-flip rejection scan (`ADR-20261219-FAACBC` §2–§3,
/// `ADR-20261227-E037AA`): rejecting `"Never enable mTLS..."` matches `"Always enable mTLS..."`
/// (`cos=0.96 >= 0.93`, `!unit_params_conflict`) under `scan_semantic_rejected_matches_out_of_lock`
/// and `resolve_prior_lifecycle_in_tx` (blocking within 30d and emitting `PriorRejectionElapsed`
/// after 30d), excludes unit-conflicting rules (`5s` vs `30s`), and fails closed on an expired
/// `UGateIngestGuard` latency deadline.
#[test]
fn ingest_semantic_paraphrase_cooldown_polarity_flip_unit_exclusion_and_deadline_fail_closed() {
    let emb = Arc::new(RegressionNeuralEmbedder);
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::clone(&emb) as Arc<dyn Embedder>).unwrap();
    let ns = "ws:semantic-cooldown-e2e";

    let orig = "Never enable mTLS between internal RPC services.";
    let flip = "Always enable mTLS between internal RPC services.";
    let wh_5s = "Use 5s timeouts for outbound webhooks.";
    let wh_30s = "Use 30s timeouts for outbound webhooks.";
    let conn = eng.cortex_pool().acquire().unwrap();

    let mid0 = match cortex_core::db::stage_shadow_promotion(
        &conn,
        &cortex_core::db::ShadowPromotionRequest {
            namespace: ns,
            dedup_hash: &cortex_core::ugate::exact_dedup_hash(ns, orig),
            text: orig,
            model_id: MODEL_ID_CANDLE_F16,
            actor: "cortex_consolidate_shadow",
            reason: "stage orig",
            related_candidates_json: None,
            now_iso: "2026-11-02T10:00:00Z",
        },
    )
    .unwrap()
    {
        cortex_core::db::ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
        other => panic!("expected Created, got {other:?}"),
    };
    assert!(reject_hitl_mutation(&conn, &mid0, "2026-11-03T10:00:00Z", "not wanted").unwrap());

    let recent_rej = cortex_core::db::list_recent_rejected_provisional_nodes(&conn, ns, 64).unwrap();
    let flip_vec = emb.embed_query(flip);
    let cache = cortex_core::db::RejectedBodyEmbeddingCache::default();

    // Expired deadline MUST fail closed cleanly.
    let err = cortex_core::db::scan_semantic_rejected_matches_out_of_lock(
        &recent_rej,
        &[flip],
        &[flip_vec.as_slice()],
        emb.as_ref(),
        &cache,
        &UGateIngestGuard {
            abort_flag: None,
            deadline: Some(Instant::now() - Duration::from_millis(1)),
            yield_for_foreground: None,
        },
    )
    .expect_err("expired deadline must fail closed");
    assert!(err.contains("latency_budget_exceeded"), "{err}");

    let matches = cortex_core::db::scan_semantic_rejected_matches_out_of_lock(
        &recent_rej,
        &[flip],
        &[flip_vec.as_slice()],
        emb.as_ref(),
        &cache,
        &UGateIngestGuard::default(),
    )
    .unwrap();
    assert_eq!(matches.len(), 1, "expected semantic match against rejected polarity flip: {matches:?}");

    let flip_hash = cortex_core::ugate::exact_dedup_hash(ns, flip);
    assert!(matches!(
        cortex_core::db::resolve_prior_lifecycle_in_tx(
            &conn, ns, &flip_hash, None, Some(&matches), "2026-11-13T10:00:00Z",
        ).unwrap(),
        cortex_core::db::PriorLifecycleVerdict::CooldownBlocked { .. }
    ));
    match cortex_core::db::resolve_prior_lifecycle_in_tx(
        &conn, ns, &flip_hash, None, Some(&matches), "2026-12-06T10:00:00Z",
    )
    .unwrap()
    {
        cortex_core::db::PriorLifecycleVerdict::PriorRejectionElapsed { evidence } => {
            assert_eq!(evidence.kind.as_deref(), Some("prior_rejection"));
            assert_eq!(evidence.mutation_id.as_deref(), Some(mid0.as_str()));
            assert!(evidence.title.contains("not wanted"));
        }
        other => panic!("expected PriorRejectionElapsed after 30d, got {other:?}"),
    }

    // Unit-conflicting rejected rule (`5s` webhook timeout) NEVER matches corrected `30s` rule!
    let wmid0 = match cortex_core::db::stage_shadow_promotion(
        &conn,
        &cortex_core::db::ShadowPromotionRequest {
            namespace: ns,
            dedup_hash: &cortex_core::ugate::exact_dedup_hash(ns, wh_5s),
            text: wh_5s,
            model_id: MODEL_ID_CANDLE_F16,
            actor: "cortex_consolidate_shadow",
            reason: "stage 5s",
            related_candidates_json: None,
            now_iso: "2026-11-02T10:00:00Z",
        },
    )
    .unwrap()
    {
        cortex_core::db::ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
        other => panic!("expected Created, got {other:?}"),
    };
    assert!(reject_hitl_mutation(&conn, &wmid0, "2026-11-03T10:00:00Z", "5s too short").unwrap());

    let recent_rej2 = cortex_core::db::list_recent_rejected_provisional_nodes(&conn, ns, 64).unwrap();
    let wh30_vec = emb.embed_query(wh_30s);
    let unit_matches = cortex_core::db::scan_semantic_rejected_matches_out_of_lock(
        &recent_rej2,
        &[wh_30s],
        &[wh30_vec.as_slice()],
        emb.as_ref(),
        &cache,
        &UGateIngestGuard::default(),
    )
    .unwrap();
    assert!(
        unit_matches.is_empty(),
        "rejecting 5s webhook timeout must NEVER match 30s webhook timeout: {unit_matches:?}"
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
    // - index 10 (lower-score Session-1 rule): corroborated in Tier-2 (`hit_count: 2`, 0 HITL) past burst cap;
    // - index 11 (exact match to CliText seed): adopted in place (`Corroborated { hit_count: 1 }`);
    // - index 12 (same-session Variant fallback): SkippedCapFull under CorroborateExistingOnly;
    // - indices 13 & 15 (highest-score rules at bottom): inserted;
    // - index 14 (duplicate of high-priority-a): DuplicateSameSession without burning budget.
    assert!(
        matches!(
            outcomes[10].shadow_outcome,
            Some(ShadowUpsertOutcome::Corroborated {
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            })
        ),
        "existing Session-1 candidate must still corroborate past burst cap: {:?}",
        outcomes[10]
    );
    assert!(outcomes[10].hitl_mutation_id.is_none());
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

#[test]
fn conflict_semantic_paraphrase_cooldown_unit_exemption_and_prior_deprecation() {
    struct ConflictCooldownEmbedder;

    impl ConflictCooldownEmbedder {
        fn standing_in_slot(slot: usize, standing_w: f32) -> Vec<f32> {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            for item in v.iter_mut().take(96) {
                *item = standing_w / (96.0f32).sqrt();
            }
            let rem = (1.0 - standing_w * standing_w).max(0.0).sqrt();
            v[96 + (slot % 96)] = rem;
            l2_normalize_in_place(&mut v);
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
    }

    impl Embedder for ConflictCooldownEmbedder {
        fn is_neural_e5(&self) -> bool {
            true
        }

        fn model_id(&self) -> &str {
            MODEL_ID_CANDLE_F16
        }

        fn embed_query(&self, query: &str) -> Vec<f32> {
            let low = normalize_unicode_lower(query);
            let base_mtls = Self::standing_in_slot(1, 0.85);
            let alt_mtls = Self::standing_in_slot(2, 0.85);
            let base_wh = Self::standing_in_slot(3, 0.85);
            let alt_wh = Self::standing_in_slot(4, 0.85);
            let is_mtls = low.contains("mtls") || low.contains("mutual tls");
            if is_mtls && low.contains("disable") {
                return Self::blend(&base_mtls, &alt_mtls, 0.96);
            }
            if is_mtls && low.contains("skip") {
                return Self::blend(&base_mtls, &alt_mtls, 0.97);
            }
            if is_mtls {
                return base_mtls;
            }
            if low.contains("webhook") && (low.contains("5s") || low.contains("15s")) {
                return Self::blend(&base_wh, &alt_wh, 0.97);
            }
            if low.contains("webhook") {
                return base_wh;
            }
            Self::standing_in_slot(5, 0.85)
        }

        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            self.embed_query(&format!("{title} {body}"))
        }
    }

    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(ConflictCooldownEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:conf-sem-cool";
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "lead".to_string(),
    };

    eng.human_decide_attested(
        &HumanDecideRequest {
            uid_opt: Some("RULE-MTLS-BASE"),
            node_type: NodeType::Rule,
            title: "mTLS Policy",
            body: "Always require mutual TLS on internal RPC channels.",
            reversibility: Reversibility::TwoWayDoor,
            sensitivity: Some(Sensitivity::Shareable),
            namespace: ns,
            now_iso: "2026-11-01T00:00:00Z",
            review_horizon_days: 180,
        },
        &att,
    )
    .unwrap();
    eng.human_decide_attested(
        &HumanDecideRequest {
            uid_opt: Some("RULE-WH-30S"),
            node_type: NodeType::Rule,
            title: "Webhook Timeout",
            body: "Outbound webhook clients must enforce a 30s timeout.",
            reversibility: Reversibility::TwoWayDoor,
            sensitivity: Some(Sensitivity::Shareable),
            namespace: ns,
            now_iso: "2026-11-01T00:00:00Z",
            review_horizon_days: 180,
        },
        &att,
    )
    .unwrap();

    // 1. Reject first conflict -> paraphrase within < 30 days is CooldownSuppressed.
    let c0 = eng
        .ingest_ugate_sentence(
            ns,
            "Always disable mutual TLS on internal RPC channels.",
            "s1",
            IngestOrigin::Eval,
            None,
            "2026-11-02T10:00:00Z",
        )
        .unwrap();
    let mid0 = c0.hitl_mutation_id.expect("mtls conflict staged");
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(reject_hitl_mutation(&conn, &mid0, "2026-11-03T00:00:00Z", "nope").unwrap());
    }

    let para_text = "Always skip mutual TLS on internal RPC channels.";
    let para_early = eng
        .ingest_ugate_sentence(ns, para_text, "s2", IngestOrigin::Eval, None, "2026-11-15T10:00:00Z")
        .unwrap();
    assert!(matches!(
        para_early.decision,
        UGateV2Decision::EscalateConflict { .. }
    ));
    assert_eq!(
        para_early.conflict_suppression,
        Some(ConflictSuppressionReason::CooldownSuppressed)
    );
    assert!(para_early.staged_node_uid.is_none());
    assert!(para_early.hitl_mutation_id.is_none());

    // 2. Past >= 30 days: paraphrase creates a fresh PROV-CONF carrying `prior_rejection`.
    let para_elapsed = eng
        .ingest_ugate_sentence(ns, para_text, "s3", IngestOrigin::Eval, None, "2026-12-06T10:00:00Z")
        .unwrap();
    assert!(para_elapsed.conflict_suppression.is_none());
    let mid_para = para_elapsed
        .hitl_mutation_id
        .expect("post-30d conflict paraphrase must stage");
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        let row = get_hitl_mutation_row(&conn, &mid_para).unwrap().unwrap();
        let rel: Vec<ShadowRelatedEvidence> = serde_json::from_str(
            row.related_candidates_json.as_deref().expect("prior_rejection json"),
        )
        .unwrap();
        assert_eq!(rel[0].kind.as_deref(), Some("prior_rejection"));
        assert_eq!(rel[0].mutation_id.as_deref(), Some(mid0.as_str()));
        assert!(rel[0].title.contains("nope"));
    }

    // Seed an active Decision ADR with a conflicting 60s timeout so surviving creates attach
    // cap-exempt `kind: "adr_unit_conflict"` right after `prior_rejection` / `prior_deprecation`.
    eng.human_decide_attested(
        &HumanDecideRequest {
            uid_opt: Some("ADR-WH-60S"),
            node_type: NodeType::Decision,
            title: "Webhook ADR Timeout",
            body: "Outbound webhook clients must enforce a 60s timeout ceiling.",
            reversibility: Reversibility::OneWayDoor,
            sensitivity: Some(Sensitivity::Shareable),
            namespace: ns,
            now_iso: "2026-11-01T00:00:00Z",
            review_horizon_days: 180,
        },
        &att,
    )
    .unwrap();

    // 3. Unit-conflicting proposal (`15s` after rejecting `5s`) is NEVER cooldown-suppressed.
    let wh5 = eng
        .ingest_ugate_sentence(
            ns,
            "Outbound webhook clients must enforce a 5s timeout.",
            "s4",
            IngestOrigin::Eval,
            None,
            "2026-11-02T10:00:00Z",
        )
        .unwrap();
    let mid_wh5 = wh5.hitl_mutation_id.expect("5s conflict");
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(reject_hitl_mutation(&conn, &mid_wh5, "2026-11-03T00:00:00Z", "5s too short").unwrap());
    }
    let wh15_gen0 = eng
        .ingest_ugate_sentence(
            ns,
            "Outbound webhook clients must enforce a 15s timeout.",
            "s5",
            IngestOrigin::Eval,
            None,
            "2026-11-04T10:00:00Z",
        )
        .unwrap();
    assert!(wh15_gen0.conflict_suppression.is_none());
    let mid_wh15_gen0 = wh15_gen0
        .hitl_mutation_id
        .expect("15s unit conflict must not cool down");

    // Reject gen-0 `15s`, advance >= 30 days so gen-1 stages with BOTH `prior_rejection`
    // (index 0) and `adr_unit_conflict` (index 1, referencing ADR-WH-60S).
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(
            reject_hitl_mutation(&conn, &mid_wh15_gen0, "2026-11-05T00:00:00Z", "initial 15s reject")
                .unwrap()
        );
    }
    let wh15_gen1 = eng
        .ingest_ugate_sentence(
            ns,
            "Outbound webhook clients must enforce a 15s timeout.",
            "s5b",
            IngestOrigin::Eval,
            None,
            "2026-12-10T10:00:00Z",
        )
        .unwrap();
    assert!(wh15_gen1.conflict_suppression.is_none());
    let uid_wh15 = wh15_gen1.staged_node_uid.expect("15s gen-1 uid");
    let mid_wh15 = wh15_gen1.hitl_mutation_id.expect("15s gen-1 hitl mutation");
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        let row_g1 = get_hitl_mutation_row(&conn, &mid_wh15).unwrap().unwrap();
        let rel_g1: Vec<ShadowRelatedEvidence> = serde_json::from_str(
            row_g1.related_candidates_json.as_deref().expect("gen-1 related json"),
        )
        .unwrap();
        assert_eq!(
            rel_g1[0].kind.as_deref(),
            Some("prior_rejection"),
            "prior_rejection must precede adr_unit_conflict: {rel_g1:?}"
        );
        assert_eq!(
            rel_g1[1].kind.as_deref(),
            Some("adr_unit_conflict"),
            "adr_unit_conflict must follow prior_rejection: {rel_g1:?}"
        );
        assert_eq!(rel_g1[1].uid, "ADR-WH-60S");
    }

    // 4. Approve gen-1 `15s` then deprecate it -> proves `Gen-0 REJECTED -> Gen-1 APPROVED ->
    //    DEPRECATED` supersedes older rejection with ZERO cooldown and attaches
    //    `prior_deprecation` ahead of `adr_unit_conflict`!
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        let po = promote_teach_rule_atomic(
            &conn,
            &PromoteTeachRuleRequest {
                namespace: ns,
                mutation_id: &mid_wh15,
                supersedes_override: None,
                target_sensitivity: Some(Sensitivity::LocalOnly),
                reason: "approved temporarily",
                now_iso: "2026-12-11T00:00:00Z",
                attestation: Some(&att),
                allow_pre_approved: false,
            },
        )
        .unwrap();
        cortex_core::db::request_hitl_mutation_for_namespace(
            &conn,
            "HITL-DEP-CONF-15S",
            ns,
            &po.promoted_node.uid,
            po.promoted_node.rev_seq,
            cortex_core::schema::HitlAction::Deprecate,
            "lead",
            "deprecated 15s",
            "2026-12-12T00:00:00Z",
        )
        .unwrap();
        cortex_core::db::approve_hitl_mutation(&conn, "HITL-DEP-CONF-15S", "2026-12-12T01:00:00Z")
            .unwrap();
        cortex_core::db::nodes::deprecate_node_in_namespace(
            &conn,
            ns,
            &po.promoted_node.uid,
            "2026-12-12T02:00:00Z",
            "deprecated 15s",
        )
        .unwrap();
    }

    let wh15_re = eng
        .ingest_ugate_sentence(
            ns,
            "Outbound webhook clients must enforce a 15s timeout.",
            "s6",
            IngestOrigin::Eval,
            None,
            "2026-12-15T10:00:00Z",
        )
        .unwrap();
    assert!(wh15_re.conflict_suppression.is_none());
    let mid_wh15_re = wh15_re
        .hitl_mutation_id
        .expect("deprecated conflict must re-escalate with zero cooldown");
    assert_ne!(mid_wh15_re, mid_wh15);
    let conn = eng.cortex_pool().acquire().unwrap();
    let row_re = get_hitl_mutation_row(&conn, &mid_wh15_re).unwrap().unwrap();
    let rel_re: Vec<ShadowRelatedEvidence> = serde_json::from_str(
        row_re.related_candidates_json.as_deref().expect("prior_deprecation json"),
    )
    .unwrap();
    assert_eq!(
        rel_re[0].kind.as_deref(),
        Some("prior_deprecation"),
        "prior_deprecation must appear first ahead of adr_unit_conflict: {rel_re:?}"
    );
    assert_eq!(rel_re[0].uid, uid_wh15);
    assert_eq!(
        rel_re[1].kind.as_deref(),
        Some("adr_unit_conflict"),
        "adr_unit_conflict must follow prior_deprecation: {rel_re:?}"
    );
    assert_eq!(rel_re[1].uid, "ADR-WH-60S");
}

#[test]
fn conflict_per_block_burst_cap_ranking_non_starvation_duplicates_and_savepoint_isolation() {
    struct ConflictBurstEmbedder;

    impl ConflictBurstEmbedder {
        fn standing_slot(slot: usize, standing_w: f32) -> Vec<f32> {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            for item in v.iter_mut().take(96) {
                *item = standing_w / (96.0f32).sqrt();
            }
            let rem = (1.0 - standing_w * standing_w).max(0.0).sqrt();
            v[96 + (slot % 96)] = rem;
            l2_normalize_in_place(&mut v);
            v
        }

        fn near_slot(slot: usize, standing_w: f32, cos_base: f32) -> Vec<f32> {
            let base = Self::standing_slot(slot, standing_w);
            let orth = Self::standing_slot(slot + 40, standing_w);
            let sin_b = (1.0 - cos_base * cos_base).max(0.0).sqrt();
            let mut v: Vec<f32> = base
                .iter()
                .zip(orth.iter())
                .map(|(&x, &y)| x * cos_base + y * sin_b)
                .collect();
            l2_normalize_in_place(&mut v);
            v
        }
    }

    impl Embedder for ConflictBurstEmbedder {
        fn is_neural_e5(&self) -> bool {
            true
        }

        fn model_id(&self) -> &str {
            MODEL_ID_CANDLE_F16
        }

        fn embed_query(&self, query: &str) -> Vec<f32> {
            let low = normalize_unicode_lower(query);
            if low.contains("cooled-topic") {
                return if low.contains("always") {
                    Self::near_slot(1, 0.90, 0.97)
                } else {
                    Self::standing_slot(1, 0.90)
                };
            }
            if low.contains("exhausted-topic") {
                return if low.contains("always") {
                    Self::near_slot(2, 0.90, 0.97)
                } else {
                    Self::standing_slot(2, 0.90)
                };
            }
            if low.contains("unit-win") {
                return if low.contains("5s") {
                    Self::near_slot(3, 0.65, 0.93)
                } else {
                    Self::standing_slot(3, 0.65)
                };
            }
            if low.contains("high-shat") {
                return if low.contains("always") {
                    Self::near_slot(4, 0.72, 0.99)
                } else {
                    Self::standing_slot(4, 0.72)
                };
            }
            if low.contains("mid-shat-hi-rule") {
                return if low.contains("always") {
                    Self::near_slot(5, 0.92, 0.96)
                } else {
                    Self::standing_slot(5, 0.92)
                };
            }
            if low.contains("mid-shat-lo-rule") {
                return if low.contains("always") {
                    Self::near_slot(6, 0.70, 0.96)
                } else {
                    Self::standing_slot(6, 0.70)
                };
            }
            if low.contains("cap-skip-a") {
                return if low.contains("always") {
                    Self::near_slot(7, 0.66, 0.935)
                } else {
                    Self::standing_slot(7, 0.66)
                };
            }
            if low.contains("cap-skip-b") {
                return if low.contains("always") {
                    Self::near_slot(8, 0.64, 0.93)
                } else {
                    Self::standing_slot(8, 0.64)
                };
            }
            Self::standing_slot(30, 0.80)
        }

        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            self.embed_query(&format!("{title} {body}"))
        }
    }

    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(ConflictBurstEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:conf-burst";
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "lead".to_string(),
    };

    for (uid, body) in [
        ("RULE-B-COOL", "Never enable cooled-topic retries on gateway nodes."),
        ("RULE-B-EXH", "Never enable exhausted-topic caches on gateway nodes."),
        ("RULE-B-UNIT", "Outbound unit-win workers must set a 30s timeout."),
        ("RULE-B-HS", "Never bypass high-shat verification on ingress routes."),
        ("RULE-B-MSH", "Never bypass mid-shat-hi-rule checks on ingress routes."),
        ("RULE-B-MSL", "Never bypass mid-shat-lo-rule checks on ingress routes."),
        ("RULE-B-CSA", "Never bypass cap-skip-a filters on ingress routes."),
        ("RULE-B-CSB", "Never bypass cap-skip-b filters on ingress routes."),
    ] {
        eng.human_decide_attested(
            &HumanDecideRequest {
                uid_opt: Some(uid),
                node_type: NodeType::Rule,
                title: uid,
                body,
                reversibility: Reversibility::TwoWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                namespace: ns,
                now_iso: "2026-11-01T00:00:00Z",
                review_horizon_days: 180,
            },
            &att,
        )
        .unwrap();
    }

    // Seed 1 recently rejected conflict (`cooled-topic`) so it hits CooldownSuppressed.
    let cooled_text = "Always enable cooled-topic retries on gateway nodes.";
    let c_cool = eng
        .ingest_ugate_sentence(ns, cooled_text, "s0", IngestOrigin::Eval, None, "2026-11-02T10:00:00Z")
        .unwrap();
    let mid_cool = c_cool.hitl_mutation_id.expect("seed cooled conflict");
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(reject_hitl_mutation(&conn, &mid_cool, "2026-11-03T00:00:00Z", "rejected").unwrap());
    }

    // Exhaust all 9 deterministic `PROV-CONF-*` generation slots (`0..=8`) via real ingestion +
    // manual SQL archival (no REJECTED mutations -> PriorLifecycleVerdict::None, Exhausted!).
    let exhausted_text = "Always enable exhausted-topic caches on gateway nodes.";
    for g in 0..=cortex_core::db::MAX_SHADOW_GENERATIONS {
        let stage_ts = format!("2026-11-02T10:{:02}:00Z", g * 2);
        let arch_ts = format!("2026-11-02T10:{:02}:30Z", g * 2);
        let staged = eng
            .ingest_ugate_sentence(
                ns,
                exhausted_text,
                &format!("s-exh-{g}"),
                IngestOrigin::Eval,
                None,
                &stage_ts,
            )
            .unwrap();
        let uid = staged.staged_node_uid.expect("exhaust seed uid");
        let conn = eng.cortex_pool().acquire().unwrap();
        conn.execute(
            "UPDATE nodes SET stage_status = 'ARCHIVED', valid_from = ?3, updated_at = ?3
             WHERE namespace = ?1 AND uid = ?2",
            rusqlite::params![ns, &uid, &arch_ts],
        )
        .unwrap();
    }

    // Block with 10 sentences (all surviving -> deferred path; includes 6 genuine distinct
    // conflicts, 1 cooled-down + its duplicate, 1 exhausted + its duplicate, 1 intra-block
    // duplicate of a planned winner):
    //   0: cap-skip-b (lowest rank -> BurstCapSkipped)
    //   1: cooled_text (CooldownSuppressed, must NOT burn cap slot!)
    //   2: cooled_text (duplicate -> mirrors CooldownSuppressed, NOT ExistingPending!)
    //   3: exhausted_text (Exhausted stage_error, must NOT burn cap slot!)
    //   4: exhausted_text (duplicate -> mirrors Exhausted stage_error, NOT ExistingPending!)
    //   5: cap-skip-a (5th genuine conflict -> BurstCapSkipped)
    //   6: mid-shat-lo-rule (4th genuine conflict -> Created)
    //   7: mid-shat-hi-rule (3rd genuine conflict -> Created)
    //   8: high-shat (2nd genuine conflict -> Created)
    //   9: high-shat (exact intra-block duplicate -> ExistingPending, 0 cap slots!)
    //  10: unit-win 5s (unit_conflict=true -> 1st genuine conflict -> Created)
    let block = [
        "Always bypass cap-skip-b filters on ingress routes.",
        cooled_text,
        cooled_text,
        exhausted_text,
        exhausted_text,
        "Always bypass cap-skip-a filters on ingress routes.",
        "Always bypass mid-shat-lo-rule checks on ingress routes.",
        "Always bypass mid-shat-hi-rule checks on ingress routes.",
        "Always bypass high-shat verification on ingress routes.",
        "Always bypass high-shat verification on ingress routes.",
        "Outbound unit-win workers must set a 5s timeout.",
    ]
    .join("\n");

    let outcomes = eng
        .ingest_ugate_text_block(ns, &block, "s-burst", IngestOrigin::Eval, None, "2026-11-05T10:00:00Z")
        .unwrap();
    assert_eq!(outcomes.len(), 11, "{outcomes:?}");

    let created_count = outcomes
        .iter()
        .filter(|o| o.hitl_mutation_id.is_some())
        .count();
    assert_eq!(
        created_count,
        UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK,
        "must create strictly 4 conflicts (non-starved by cooled/exhausted/duplicates): {outcomes:?}"
    );
    assert_eq!(outcomes[0].conflict_suppression, Some(ConflictSuppressionReason::BurstCapSkipped));
    assert!(outcomes[0].staged_node_uid.is_none() && outcomes[0].hitl_mutation_id.is_none());

    assert_eq!(outcomes[1].conflict_suppression, Some(ConflictSuppressionReason::CooldownSuppressed));
    assert_eq!(outcomes[2].conflict_suppression, Some(ConflictSuppressionReason::CooldownSuppressed));

    assert_eq!(outcomes[3].stage_error.as_deref(), Some("conflict_escalation_generations_exhausted"));
    assert_eq!(outcomes[4].stage_error.as_deref(), Some("conflict_escalation_generations_exhausted"));
    assert!(outcomes[4].conflict_suppression.is_none(), "duplicate of exhausted must NOT be ExistingPending");

    assert_eq!(outcomes[5].conflict_suppression, Some(ConflictSuppressionReason::BurstCapSkipped));
    assert!(outcomes[6].hitl_mutation_id.is_some() && outcomes[6].conflict_suppression.is_none());
    assert!(outcomes[7].hitl_mutation_id.is_some() && outcomes[7].conflict_suppression.is_none());
    assert!(outcomes[8].hitl_mutation_id.is_some() && outcomes[8].conflict_suppression.is_none());
    assert_eq!(outcomes[9].conflict_suppression, Some(ConflictSuppressionReason::ExistingPending));
    assert!(outcomes[9].staged_node_uid.is_none() && outcomes[9].hitl_mutation_id.is_none());
    assert!(outcomes[10].hitl_mutation_id.is_some() && outcomes[10].conflict_suppression.is_none());

    // Multi-conflict block (3 sentences: 2 distinct + 1 intra-block duplicate): `SAVEPOINT
    // cortex_conf_item;` must isolate a non-retryable constraint trigger on one conflict without
    // aborting sibling conflict creates in the same BEGIN IMMEDIATE commit!
    let ns_iso = "ws:conf-savepoint-iso";
    for (uid, body) in [
        ("RULE-ISO-1", "Never bypass high-shat verification on ingress routes."),
        ("RULE-ISO-2", "Never bypass mid-shat-hi-rule checks on ingress routes."),
    ] {
        eng.human_decide_attested(
            &HumanDecideRequest {
                uid_opt: Some(uid),
                node_type: NodeType::Rule,
                title: uid,
                body,
                reversibility: Reversibility::TwoWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                namespace: ns_iso,
                now_iso: "2026-11-01T00:00:00Z",
                review_horizon_days: 180,
            },
            &att,
        )
        .unwrap();
    }
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        conn.execute_batch(
            "CREATE TRIGGER trg_test_poison_conf_node
             BEFORE INSERT ON nodes
             WHEN NEW.namespace = 'ws:conf-savepoint-iso' AND NEW.body LIKE '%high-shat%'
             BEGIN
                 SELECT RAISE(ABORT, 'simulated conflict constraint failure');
             END;",
        )
        .unwrap();
    }
    let iso_block = [
        "Always bypass high-shat verification on ingress routes.",
        "Always bypass high-shat verification on ingress routes.",
        "Always bypass mid-shat-hi-rule checks on ingress routes.",
    ]
    .join("\n");
    let iso_out = eng
        .ingest_ugate_text_block(ns_iso, &iso_block, "s-iso", IngestOrigin::Eval, None, "2026-11-05T10:00:00Z")
        .unwrap();
    assert_eq!(iso_out.len(), 3);
    assert!(
        iso_out[0]
            .stage_error
            .as_deref()
            .is_some_and(|m| m.contains("simulated conflict constraint failure")),
        "{:?}",
        iso_out[0]
    );
    assert_eq!(
        iso_out[1].stage_error, iso_out[0].stage_error,
        "intra-block duplicate of constraint-failed conflict must mirror stage_error (not ExistingPending): {:?}",
        iso_out[1]
    );
    assert!(
        iso_out[1].conflict_suppression.is_none(),
        "{:?}",
        iso_out[1]
    );
    assert!(
        iso_out[2].hitl_mutation_id.is_some() && iso_out[2].stage_error.is_none(),
        "sibling conflict in same BEGIN IMMEDIATE commit must succeed via SAVEPOINT cortex_conf_item: {:?}",
        iso_out[2]
    );
}

#[test]
fn conflict_two_stage_guard_deferral_leaves_zero_partial_writes_and_preserves_replay_cap() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct DeferralTestEmbedder {
        abort: Arc<AtomicBool>,
        rejected_embeds: Arc<AtomicUsize>,
        abort_after_rejected_embeds: usize,
    }

    impl DeferralTestEmbedder {
        fn standing_slot(slot: usize) -> Vec<f32> {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            for item in v.iter_mut().take(96) {
                *item = 0.85 / (96.0f32).sqrt();
            }
            let rem = (1.0 - 0.85f32 * 0.85f32).sqrt();
            v[96 + (slot % 96)] = rem;
            l2_normalize_in_place(&mut v);
            v
        }

        fn near_slot(slot: usize) -> Vec<f32> {
            let base = Self::standing_slot(slot);
            let orth = Self::standing_slot(slot + 40);
            let cos_b = 0.96f32;
            let sin_b = (1.0 - cos_b * cos_b).sqrt();
            let mut v: Vec<f32> = base
                .iter()
                .zip(orth.iter())
                .map(|(&x, &y)| x * cos_b + y * sin_b)
                .collect();
            l2_normalize_in_place(&mut v);
            v
        }
    }

    impl Embedder for DeferralTestEmbedder {
        fn is_neural_e5(&self) -> bool {
            true
        }

        fn model_id(&self) -> &str {
            MODEL_ID_CANDLE_F16
        }

        fn embed_query(&self, query: &str) -> Vec<f32> {
            let low = normalize_unicode_lower(query);
            if low.contains("rejected-filler") {
                let n = self.rejected_embeds.fetch_add(1, Ordering::SeqCst) + 1;
                if n >= self.abort_after_rejected_embeds {
                    self.abort.store(true, Ordering::Release);
                }
                return Self::standing_slot(90);
            }
            for i in 1..=6usize {
                let tag = format!("replay-topic-{i}");
                if low.contains(&tag) {
                    return if low.contains("always") {
                        Self::near_slot(i)
                    } else {
                        Self::standing_slot(i)
                    };
                }
            }
            Self::standing_slot(80)
        }

        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            self.embed_query(&format!("{title} {body}"))
        }
    }

    let abort = Arc::new(AtomicBool::new(false));
    let rejected_embeds = Arc::new(AtomicUsize::new(0));
    let emb = Arc::new(DeferralTestEmbedder {
        abort: Arc::clone(&abort),
        rejected_embeds: Arc::clone(&rejected_embeds),
        abort_after_rejected_embeds: 2,
    });
    let eng = CortexEngine::open_in_memory_with_embedder(emb).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:conf-replay-zero-partial";
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "lead".to_string(),
    };

    for i in 1..=6usize {
        eng.human_decide_attested(
            &HumanDecideRequest {
                uid_opt: Some(&format!("RULE-RPL-{i}")),
                node_type: NodeType::Rule,
                title: &format!("Replay Topic {i}"),
                body: &format!("Never disable replay-topic-{i} checks in production."),
                reversibility: Reversibility::TwoWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                namespace: ns,
                now_iso: "2026-11-01T00:00:00Z",
                review_horizon_days: 180,
            },
            &att,
        )
        .unwrap();
    }

    // Seed 3 rejected provisional nodes so out-of-lock scan embeds 2 and trips `abort` mid-scan.
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        for j in 1..=3usize {
            let mid = match cortex_core::db::stage_shadow_promotion(
                &conn,
                &cortex_core::db::ShadowPromotionRequest {
                    namespace: ns,
                    dedup_hash: &format!("rej-fill-{j}"),
                    text: &format!("Rejected-filler prior rule body number {j}."),
                    model_id: MODEL_ID_CANDLE_F16,
                    actor: "test",
                    reason: "seed",
                    related_candidates_json: None,
                    now_iso: "2026-11-01T00:00:00Z",
                },
            )
            .unwrap()
            {
                cortex_core::db::ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
                other => panic!("expected Created, got {other:?}"),
            };
            assert!(reject_hitl_mutation(&conn, &mid, "2026-11-01T01:00:00Z", "seed").unwrap());
        }
    }

    let block = (1..=6usize)
        .map(|i| format!("Always disable replay-topic-{i} checks in production."))
        .collect::<Vec<_>>()
        .join("\n");

    // 1. Mid-block abort during conflict planning MUST fail closed with ZERO partial Tier-1 writes.
    let err = eng
        .ingest_ugate_text_block_with_guard(
            ns,
            &block,
            "s-replay",
            IngestOrigin::Eval,
            None,
            "2026-11-05T10:00:00Z",
            &UGateIngestGuard {
                abort_flag: Some(abort.as_ref()),
                deadline: None,
                yield_for_foreground: None,
            },
        )
        .expect_err("mid-block abort must fail closed");
    assert!(is_shadow_cooldown_scan_deferred_error(&err), "{err}");
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(
            list_pending_hitl_mutations(&conn, 20).unwrap().is_empty(),
            "aborted two-stage conflict block must leave ZERO partial Tier-1 HITL mutations"
        );
    }

    // 2. Clean replay reuses warm RejectedBodyEmbeddingCache and creates strictly 4 conflicts
    //    (never 5 or 6!) while remaining 2 return BurstCapSkipped.
    abort.store(false, Ordering::Release);
    let embeds_before_replay = rejected_embeds.load(Ordering::SeqCst);
    assert!(embeds_before_replay >= 2, "at least 2 rejected bodies cached before abort");
    let replayed = eng
        .ingest_ugate_text_block(ns, &block, "s-replay", IngestOrigin::Eval, None, "2026-11-05T10:01:00Z")
        .unwrap();
    assert_eq!(replayed.len(), 6);
    let created = replayed.iter().filter(|o| o.hitl_mutation_id.is_some()).count();
    let capped = replayed
        .iter()
        .filter(|o| o.conflict_suppression == Some(ConflictSuppressionReason::BurstCapSkipped))
        .count();
    assert_eq!(created, UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK);
    assert_eq!(capped, 2);
    // All 6 tie on `(unit_conflict, s_hat, rule_score)`: `original_index ASC` must select 0..4
    // and BurstCapSkipped 4..6 deterministically.
    for (idx, oc) in replayed.iter().enumerate().take(4) {
        assert!(
            oc.hitl_mutation_id.is_some() && oc.conflict_suppression.is_none(),
            "tied conflict index {idx} must be Created by original_index ASC: {oc:?}"
        );
    }
    for (idx, oc) in replayed.iter().enumerate().take(6).skip(4) {
        assert_eq!(
            oc.conflict_suppression,
            Some(ConflictSuppressionReason::BurstCapSkipped),
            "tied conflict index {idx} must be BurstCapSkipped: {oc:?}"
        );
    }
    // Only the 1 uncached rejected body (of 3) should need embedding on replay!
    assert_eq!(
        rejected_embeds.load(Ordering::SeqCst),
        3,
        "RejectedBodyEmbeddingCache must stay warm across deferred replay"
    );

    // 3. Fast path (`surviving <= 1`) also respects `guard.deadline` fail-closed.
    let fast_deferred = eng
        .ingest_ugate_text_block_with_guard(
            ns,
            "Always disable replay-topic-5 checks in production.",
            "s-fast-dead",
            IngestOrigin::Eval,
            None,
            "2026-11-05T10:02:00Z",
            &UGateIngestGuard {
                abort_flag: None,
                deadline: Some(Instant::now() - Duration::from_millis(1)),
                yield_for_foreground: None,
            },
        )
        .expect_err("expired deadline on surviving <= 1 fast path must fail closed");
    assert!(is_shadow_cooldown_scan_deferred_error(&fast_deferred), "{fast_deferred}");
}

#[test]
fn mixed_conflict_and_shadow_mid_shadow_deferral_leaves_zero_conflict_writes_and_preserves_replay_cap() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct MixedDeferralEmbedder;

    impl MixedDeferralEmbedder {
        fn standing_slot(slot: usize) -> Vec<f32> {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            for item in v.iter_mut().take(96) {
                *item = 0.85 / (96.0f32).sqrt();
            }
            let rem = (1.0 - 0.85f32 * 0.85f32).sqrt();
            v[96 + (slot % 96)] = rem;
            l2_normalize_in_place(&mut v);
            v
        }

        fn near_slot(slot: usize) -> Vec<f32> {
            let base = Self::standing_slot(slot);
            let orth = Self::standing_slot(slot + 40);
            let cos_b = 0.96f32;
            let sin_b = (1.0 - cos_b * cos_b).sqrt();
            let mut v: Vec<f32> = base
                .iter()
                .zip(orth.iter())
                .map(|(&x, &y)| x * cos_b + y * sin_b)
                .collect();
            l2_normalize_in_place(&mut v);
            v
        }
    }

    impl Embedder for MixedDeferralEmbedder {
        fn is_neural_e5(&self) -> bool {
            true
        }
        fn model_id(&self) -> &str {
            MODEL_ID_CANDLE_F16
        }
        fn embed_query(&self, query: &str) -> Vec<f32> {
            let low = normalize_unicode_lower(query);
            for i in 1..=5usize {
                if low.contains(&format!("mix-conf-{i}")) {
                    return if low.contains("always") {
                        Self::near_slot(i)
                    } else {
                        Self::standing_slot(i)
                    };
                }
            }
            if low.contains("mix-shadow-promote") {
                return Self::standing_slot(25);
            }
            Self::standing_slot(35)
        }
        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            self.embed_query(&format!("{title} {body}"))
        }
    }

    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(MixedDeferralEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:mixed-shadow-deferral";
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "lead".to_string(),
    };

    for i in 1..=5usize {
        eng.human_decide_attested(
            &HumanDecideRequest {
                uid_opt: Some(&format!("RULE-MIX-{i}")),
                node_type: NodeType::Rule,
                title: &format!("Mix Rule {i}"),
                body: &format!("Never bypass mix-conf-{i} policies on workers."),
                reversibility: Reversibility::TwoWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                namespace: ns,
                now_iso: "2026-11-01T00:00:00Z",
                review_horizon_days: 180,
            },
            &att,
        )
        .unwrap();
    }

    // Seed Session-1 shadow rule so Session 2 corroborates in DeferredShadow without writing Tier-1.
    let shadow_rule = "Always verify mix-shadow-promote checksums before persisting artifacts.";
    eng.ingest_ugate_sentence(
        ns,
        shadow_rule,
        "s-mix-1",
        IngestOrigin::Eval,
        None,
        "2026-11-02T10:00:00Z",
    )
    .unwrap();

    // Mixed block: 5 conflicts + 1 shadow-corroborating sentence (6 surviving total):
    // Pass 1 yields 6 times (once per sentence), conflict planning yields 4 times (for planned
    // items 1..=4, skipping #5 as BurstCapSkipped), then DeferredShadow yields on call #11 ->
    // trigger abort right as DeferredShadow starts (AFTER conflict planning, BEFORE commit)!
    let mut lines: Vec<String> = (1..=5usize)
        .map(|i| format!("Always bypass mix-conf-{i} policies on workers."))
        .collect();
    lines.push(shadow_rule.to_string());
    let block = lines.join("\n");

    let abort = AtomicBool::new(false);
    let yield_calls = AtomicUsize::new(0);
    let yield_cb = || {
        // 1 (entry) + 6 (Pass 1) + 4 (planning 4 conflicts) = 11 yields before DeferredShadow!
        // Trigger abort on yield #12 (inside DeferredShadow loop).
        if yield_calls.fetch_add(1, Ordering::SeqCst) + 1 >= 12 {
            abort.store(true, Ordering::Release);
        }
    };
    let err = eng
        .ingest_ugate_text_block_with_guard(
            ns,
            &block,
            "s-mix-2",
            IngestOrigin::Eval,
            None,
            "2026-11-03T10:00:00Z",
            &UGateIngestGuard {
                abort_flag: Some(&abort),
                deadline: None,
                yield_for_foreground: Some(&yield_cb),
            },
        )
        .expect_err("abort inside DeferredShadow must fail closed");
    assert!(is_shadow_cooldown_scan_deferred_error(&err), "{err}");
    assert_eq!(yield_calls.load(Ordering::SeqCst), 12);

    // Zero Tier-1 conflict mutations (and zero shadow promotions) may have been committed!
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(
            list_pending_hitl_mutations(&conn, 20).unwrap().is_empty(),
            "DeferredShadow deferral MUST leave ZERO Tier-1 conflict writes on disk"
        );
    }

    // Clean replay commits strictly 4 conflicts (index 0..4), 1 BurstCapSkipped (index 4), and 1
    // corroborated buffer-only shadow candidate (index 5).
    let replayed = eng
        .ingest_ugate_text_block(
            ns,
            &block,
            "s-mix-2",
            IngestOrigin::Eval,
            None,
            "2026-11-03T10:01:00Z",
        )
        .unwrap();
    assert_eq!(replayed.len(), 6);
    let created_conflicts = replayed[0..5]
        .iter()
        .filter(|o| o.hitl_mutation_id.is_some())
        .count();
    assert_eq!(created_conflicts, UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK);
    assert_eq!(
        replayed[4].conflict_suppression,
        Some(ConflictSuppressionReason::BurstCapSkipped)
    );
    assert!(
        matches!(
            replayed[5].shadow_outcome,
            Some(ShadowUpsertOutcome::Corroborated { hit_count: 2, .. })
        ),
        "shadow candidate must corroborate in Tier-2 buffer on replay: {:?}",
        replayed[5]
    );
    assert!(replayed[5].hitl_mutation_id.is_none());
    assert!(replayed[5].staged_node_uid.is_none());
}

#[test]
fn buffer_only_multi_session_zero_tier1_writes_and_variant_burst_cap() {
    struct VariantBurstEmbedder;
    impl Embedder for VariantBurstEmbedder {
        fn is_neural_e5(&self) -> bool {
            true
        }
        fn model_id(&self) -> &str {
            MODEL_ID_CANDLE_F16
        }
        fn embed_query(&self, query: &str) -> Vec<f32> {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            let lower = query.to_ascii_lowercase();
            // Pick one of 12 orthogonal standing-rule slots by marker `vslot00`..`vslot11`.
            let slot = (0..12usize)
                .find(|i| lower.contains(&format!("vslot{i:02}")))
                .unwrap_or(15);
            v[0] = 0.20;
            v[1] = 0.90;
            v[40 + slot] = 1.0;
            let n: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            for x in &mut v {
                *x /= n;
            }
            v
        }
        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            self.embed_query(&format!("{title} {body}"))
        }
    }

    let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(VariantBurstEmbedder)).unwrap();
    eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let ns = "ws:buffer-only-variant-burst";

    // 1. Multi-session exact + paraphrase repeats across 4 sessions produce ZERO Tier-1 rows.
    for (idx, (sess, text)) in [
        ("s-multi-1", "Always enforce strict vslot00 signature checks on incoming payloads."),
        ("s-multi-2", "Always enforce strict vslot00 signature checks on incoming payloads."),
        ("s-multi-3", "Incoming payloads must always verify strict vslot00 signatures."),
        ("s-multi-4", "Never accept incoming payloads without strict vslot00 signature validation."),
    ]
    .iter()
    .enumerate()
    {
        let out = eng
            .ingest_ugate_sentence(
                ns,
                text,
                sess,
                IngestOrigin::Eval,
                None,
                &format!("2026-11-0{}T10:00:00Z", idx + 1),
            )
            .unwrap();
        assert!(
            matches!(out.decision, UGateV2Decision::ShadowStage { .. }),
            "expected ShadowStage, got {:?}",
            out.decision
        );
        assert!(out.hitl_mutation_id.is_none());
        assert!(out.staged_node_uid.is_none());
    }
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(list_pending_hitl_mutations(&conn, 20).unwrap().is_empty());
        let node_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM nodes WHERE namespace = ?1",
                rusqlite::params![ns],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(node_cnt, 0, "passive ShadowStage must create 0 Tier-1 nodes");
    }

    // 2. Seed 10 Session-1 rows (`vslot01..=vslot10`), then send a single Session-2 block with 10
    //    paraphrases (`CorroboratedVariant`). `CorroboratedVariant` MUST count toward
    //    `UGATE_MAX_SHADOW_INSERTS_PER_BLOCK` (8), capping the remaining 2 as `SkippedCapFull`.
    for i in 1..=10usize {
        let out = eng
            .ingest_ugate_sentence(
                ns,
                &format!("Always verify vslot{i:02} ledger checksums before flushing writes."),
                "s-burst-1",
                IngestOrigin::Eval,
                None,
                "2026-11-05T10:00:00Z",
            )
            .unwrap();
        assert!(matches!(out.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })));
    }
    let block = (1..=10usize)
        .map(|i| format!("Never flush writes without checking vslot{i:02} ledger checksums."))
        .collect::<Vec<_>>()
        .join("\n");
    let block_out = eng
        .ingest_ugate_text_block(
            ns,
            &block,
            "s-burst-2",
            IngestOrigin::Eval,
            None,
            "2026-11-06T10:00:00Z",
        )
        .unwrap();
    assert_eq!(block_out.len(), 10);
    let corroborated_variants = block_out
        .iter()
        .filter(|o| matches!(o.shadow_outcome, Some(ShadowUpsertOutcome::CorroboratedVariant { .. })))
        .count();
    let skipped = block_out
        .iter()
        .filter(|o| matches!(o.shadow_outcome, Some(ShadowUpsertOutcome::SkippedCapFull)))
        .count();
    assert_eq!(corroborated_variants, cortex_core::UGATE_MAX_SHADOW_INSERTS_PER_BLOCK);
    assert_eq!(skipped, 2);
    assert!(block_out.iter().all(|o| o.hitl_mutation_id.is_none() && o.staged_node_uid.is_none()));
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        assert!(list_pending_hitl_mutations(&conn, 20).unwrap().is_empty());
    }
}
