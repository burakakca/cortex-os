//! Adversarial probes for the Tier-2 `shadow_rule_candidates` corroboration buffer.
//!
//! Each probe asserts the CURRENT behavior of `upsert_or_corroborate_shadow_candidate`; a passing
//! probe therefore confirms the weakness it describes. Flip the assertions once the weakness is
//! fixed so the probe becomes a regression test.

use cortex_core::db::{
    SqlitePool, ShadowUpsertInput, ShadowUpsertOutcome, get_node_by_namespace_and_uid,
    list_pending_hitl_mutations, list_shadow_candidates, upsert_or_corroborate_shadow_candidate,
};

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
    }
}

/// ADR-0015 documents that E5 maps single-word polarity flips to calibrated `s_hat >= 0.96`
/// (raw cosine ~0.99). The shadow buffer uses raw cosine `>= 0.88` with no polarity or verbatim
/// check, so the OPPOSITE instruction counts as corroboration and the FIRST phrasing is promoted.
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
    let node_uid = match b {
        ShadowUpsertOutcome::PromotedToHitl { node_uid, .. } => node_uid,
        other => panic!("expected the contradiction to promote (weakness), got {other:?}"),
    };
    let node = get_node_by_namespace_and_uid(&conn, ns, &node_uid).unwrap().unwrap();
    assert_eq!(node.body, "Always enable mTLS between internal services.");
}

/// `route_ugate_v2` applies `unit_params_conflict` against verified rules, but the shadow buffer
/// never does: `30s` vs `5s` corroborates and promotes the first value.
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
        matches!(out, ShadowUpsertOutcome::PromotedToHitl { .. }),
        "unit conflict promoted as corroboration (weakness): {out:?}"
    );
}

/// The raw-cosine floor `0.88` sits BELOW the routing conflict floor (`s_hat 0.65` == raw ~0.902
/// with the `0.72` E5 anisotropy baseline): two statements the router treats as unrelated
/// (calibrated `s_hat ~0.57`) are merged as "the same rule" in the shadow buffer.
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
    assert!(matches!(out, ShadowUpsertOutcome::PromotedToHitl { .. }), "got {out:?}");
}

/// After the shadow row expires (or is evicted), the same `dedup_hash` re-promotes with the SAME
/// deterministic `HITL-SHADOW-<hex>` mutation id. `request_hitl_mutation_for_namespace` is a plain
/// INSERT, so the PRIMARY KEY collision aborts ingestion; the transcript watermark is never
/// committed and every later Stop hook for that conversation re-fails on the same sentence.
#[test]
fn probe_repromotion_after_ttl_collides_on_mutation_primary_key() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:probe-repromote";
    let v = one_hot(6);
    let text = "All billing endpoints must require idempotency keys.";

    upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s1", 0.9, "2026-11-01T10:00:00Z")).unwrap();
    let p = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s2", 0.9, "2026-11-02T10:00:00Z")).unwrap();
    assert!(matches!(p, ShadowUpsertOutcome::PromotedToHitl { .. }));

    // > 14 days after the last update: row pruned, then re-staged and re-corroborated.
    let r1 = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s3", 0.9, "2026-11-20T10:00:00Z")).unwrap();
    assert!(matches!(r1, ShadowUpsertOutcome::Inserted { .. }), "got {r1:?}");
    let r2 = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-bill", text, &v, "s4", 0.9, "2026-11-21T10:00:00Z"));
    let err = r2.expect_err("re-promotion should currently fail (weakness)");
    let msg = err.to_string();
    assert!(msg.contains("UNIQUE") || msg.contains("PRIMARY"), "unexpected error: {msg}");
}

/// Same-session suppression compares only `last_session_id`, so A -> B -> A -> B ping-pong keeps
/// incrementing `hit_count` although only two distinct sessions ever spoke.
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
    assert!(matches!(last, Some(ShadowUpsertOutcome::Corroborated { hit_count: 5, .. })), "got {last:?}");
}

/// The 256-row cap evicts by `decision_score ASC` only. One noisy session that stages 256 novel
/// high-score sentences evicts a genuine pending candidate, so its real cross-session repeat
/// re-inserts at `hit_count = 1` instead of promoting.
#[test]
fn probe_single_session_flood_evicts_pending_candidate() {
    let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
    let conn = pool.acquire().unwrap();
    let ns = "ws:probe-flood";
    let genuine = one_hot(0);
    let text = "Critical production alerts must page the on-call engineer.";
    upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-genuine", text, &genuine, "s-user-1", 0.70, "2026-11-01T10:00:00Z")).unwrap();

    for i in 1..=256usize {
        let v = one_hot(i);
        let h = format!("h-noise-{i}");
        let t = format!("Noise candidate number {i} must be treated as policy.");
        upsert_or_corroborate_shadow_candidate(&conn, &input(ns, &h, &t, &v, "s-noisy", 0.95, "2026-11-01T11:00:00Z")).unwrap();
    }
    let rows = list_shadow_candidates(&conn, ns, None, 300).unwrap();
    assert!(rows.iter().all(|r| r.dedup_hash != "h-genuine"), "genuine candidate evicted (weakness)");

    let again = upsert_or_corroborate_shadow_candidate(&conn, &input(ns, "h-genuine", text, &genuine, "s-user-2", 0.70, "2026-11-02T10:00:00Z")).unwrap();
    assert!(matches!(again, ShadowUpsertOutcome::Inserted { .. }), "got {again:?}");
    assert!(list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());
}
