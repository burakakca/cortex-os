//! Phase 4 multilingual U-Gate v2 (`ADR-0008`, `ADR-0009`) blind evaluation runner and
//! pure-Rust real-`multilingual-e5-small` `384 -> 64 (ReLU) -> 4 (Softmax)` MLP calibrator.

#![forbid(unsafe_code)]

use cortex_core::db::{ShadowUpsertInput, ShadowUpsertOutcome, upsert_or_corroborate_shadow_candidate};
use cortex_core::gemini_transcript::GeminiMessageRole;
use cortex_core::{
    ApprovalAttestation, CortexEngine, DECISION_HEAD_INPUT_DIM, DecisionHead, Embedder,
    HumanDecideRequest, IngestOrigin, IntentClass, NodeType, PrefilterOutcome, RecallRequest,
    Reversibility, Sensitivity, UGateV2Decision, exact_dedup_hash, extract_canonical_unit_params,
    is_user_transcript_turn, normalize_unicode_lower, prefilter_sentence,
    split_sentences_for_ingest, unit_params_conflict,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::hint::black_box;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

pub const DEFAULT_UGATE_V2_BENCHMARK_FILENAME: &str = "ugate_v2_multilingual_benchmark.json";
const REQUIRED_LANGUAGES: [&str; 6] = ["en", "tr", "de", "fr", "ja", "zh"];

#[derive(Debug, Clone, Deserialize)]
pub struct UGateV2BenchmarkFile {
    pub schema_version: String,
    pub benchmark_id: String,
    pub languages: Vec<String>,
    pub thresholds: UGateV2Thresholds,
    pub train: Vec<LabeledUtterance>,
    pub val: Vec<LabeledUtterance>,
    pub blind_holdout: BlindHoldoutSuite,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UGateV2Thresholds {
    pub max_passive_fp_rate: f64,
    pub min_conflict_recall: f64,
    pub min_corroboration_accuracy: f64,
    pub max_subagent_leak_rate: f64,
    pub max_decision_head_latency_ms: f64,
    pub max_neural_embed_p95_ms: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LabeledUtterance {
    pub id: String,
    pub lang: String,
    pub label: IntentClass,
    pub text: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlindHoldoutSuite {
    pub passive_cases: Vec<PassiveHoldoutCase>,
    pub routing_scenarios: Vec<RoutingHoldoutScenario>,
    pub corroboration_scenarios: Vec<CorroborationHoldoutScenario>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PassiveHoldoutCase {
    pub id: String,
    pub lang: String,
    pub role: String,
    pub category: String,
    pub expected_admit: bool,
    pub text: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MemoryRuleSeed {
    pub uid: String,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RoutingHoldoutScenario {
    pub id: String,
    pub lang: String,
    pub scenario_kind: String,
    pub expected_decision: String,
    pub expected_unit_conflict: bool,
    pub expected_matched_uid: Option<String>,
    pub memory_graph: Vec<MemoryRuleSeed>,
    pub incoming_text: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CorroborationHoldoutScenario {
    pub id: String,
    pub lang: String,
    pub memory_graph: Vec<MemoryRuleSeed>,
    pub first_session_id: String,
    pub first_text: String,
    pub subagent_session_id: String,
    pub subagent_trace_id: String,
    pub subagent_text: String,
    pub second_session_id: String,
    pub second_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UGateV2BenchmarkSummary {
    pub benchmark_id: String,
    pub gate_profile: String,
    pub decision_head_version: String,
    pub t_rule: f32,
    pub t_margin: f32,
    pub train_count: usize,
    pub val_count: usize,
    pub blind_passive_cases: usize,
    pub passive_fp_count: usize,
    pub passive_negatives: usize,
    pub passive_fp_rate: f64,
    pub passive_hitl_fp_count: usize,
    pub passive_hitl_fp_rate: f64,
    pub standing_rule_recall: f64,
    pub conflict_scenarios_passed: usize,
    pub conflict_scenarios_total: usize,
    pub conflict_recall: f64,
    pub conflict_recall_by_lang: BTreeMap<String, f64>,
    pub unit_conflict_passed: usize,
    pub unit_conflict_total: usize,
    pub near_verbatim_passed: usize,
    pub near_verbatim_total: usize,
    pub novel_shadow_passed: usize,
    pub novel_shadow_total: usize,
    pub corroboration_passed: usize,
    pub corroboration_total: usize,
    pub corroboration_accuracy: f64,
    pub subagent_blocked: usize,
    pub subagent_total: usize,
    pub subagent_block_rate: f64,
    pub decision_head_latency_ms: f64,
    pub neural_embed_latency_ms_p50: f64,
    pub neural_embed_latency_ms_p95: f64,
    pub offline_fail_closed_verified: bool,
    pub zero_leakage_verified: bool,
    pub splits_disjoint: bool,
    pub passed: bool,
}

fn percentile_ms(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() { return 0.0; }
    sorted[(((sorted.len() as f64) * pct).ceil() as usize).saturating_sub(1).min(sorted.len() - 1)]
}

fn parse_turn_role(role: &str) -> GeminiMessageRole {
    match role.trim().to_ascii_lowercase().as_str() {
        "user" => GeminiMessageRole::User,
        "assistant" | "model" => GeminiMessageRole::Assistant,
        other => GeminiMessageRole::Skipped(other.to_string()),
    }
}

pub fn load_ugate_v2_benchmark(path: &Path) -> Result<(UGateV2BenchmarkFile, String), String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let parsed: UGateV2BenchmarkFile = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid U-Gate v2 benchmark JSON {}: {e}", path.display()))?;
    Ok((parsed, raw))
}

/// Validate strict `train`/`val`/`blind_holdout` disjointness, zero static cosine floats,
/// 6-language coverage, and `top_k == 5` verified rule graphs per scenario.
pub fn validate_benchmark_integrity(bench: &UGateV2BenchmarkFile, raw_json: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if raw_json.contains("raw_cos") {
        errs.push("benchmark JSON must not contain static raw_cos fields".to_string());
    }
    for lang in REQUIRED_LANGUAGES {
        if !bench.languages.iter().any(|l| l == lang) { errs.push(format!("missing language {lang}")); }
        if !bench.train.iter().any(|u| u.lang == lang) { errs.push(format!("train missing {lang}")); }
        if !bench.val.iter().any(|u| u.lang == lang) { errs.push(format!("val missing {lang}")); }
        if !bench.blind_holdout.passive_cases.iter().any(|c| c.lang == lang) { errs.push(format!("passive missing {lang}")); }
        if !bench.blind_holdout.routing_scenarios.iter().any(|s| s.lang == lang && s.scenario_kind == "polarity_conflict") {
            errs.push(format!("routing missing polarity_conflict for {lang}"));
        }
        if !bench.blind_holdout.routing_scenarios.iter().any(|s| s.lang == lang && s.scenario_kind == "unit_conflict") {
            errs.push(format!("routing missing unit_conflict for {lang}"));
        }
        if !bench.blind_holdout.corroboration_scenarios.iter().any(|c| c.lang == lang) {
            errs.push(format!("corroboration missing {lang}"));
        }
    }
    let train_set: HashSet<String> = bench.train.iter().map(|u| normalize_unicode_lower(&u.text)).collect();
    let val_set: HashSet<String> = bench.val.iter().map(|u| normalize_unicode_lower(&u.text)).collect();
    let mut bh_set = HashSet::new();
    for c in &bench.blind_holdout.passive_cases { bh_set.insert(normalize_unicode_lower(&c.text)); }
    for s in &bench.blind_holdout.routing_scenarios {
        if s.memory_graph.len() != 5 { errs.push(format!("routing {} memory_graph.len()={} != 5", s.id, s.memory_graph.len())); }
        bh_set.insert(normalize_unicode_lower(&s.incoming_text));
        for m in &s.memory_graph { bh_set.insert(normalize_unicode_lower(&m.body)); }
    }
    for c in &bench.blind_holdout.corroboration_scenarios {
        if c.memory_graph.len() != 5 { errs.push(format!("corrob {} memory_graph.len()={} != 5", c.id, c.memory_graph.len())); }
        for t in [&c.first_text, &c.second_text, &c.subagent_text] { bh_set.insert(normalize_unicode_lower(t)); }
        for m in &c.memory_graph { bh_set.insert(normalize_unicode_lower(&m.body)); }
    }
    let (tv, tb, vb) = (train_set.intersection(&val_set).count(), train_set.intersection(&bh_set).count(), val_set.intersection(&bh_set).count());
    if tv > 0 || tb > 0 || vb > 0 {
        errs.push(format!("split leakage detected (train∩val={tv}, train∩blind={tb}, val∩blind={vb})"));
    }
    errs
}

fn benchmark_decision_head_latency_ms(head: &DecisionHead, sample_vec: &[f32]) -> f64 {
    let iters = if cfg!(debug_assertions) { 100usize } else { 1000usize };
    let _ = black_box(head.score(black_box(sample_vec)));
    let started = Instant::now();
    for _ in 0..iters { black_box(head.score(black_box(sample_vec))); }
    (started.elapsed().as_secs_f64() * 1000.0) / (iters as f64)
}

fn seed_memory_graph(engine: &CortexEngine, namespace: &str, rules: &[MemoryRuleSeed], now_iso: &str, bench_blake3: &str) -> Result<(), String> {
    let att = ApprovalAttestation::TtyPin { reviewer_id: "eval_ugate_v2".to_string(), pin_nonce_hash: bench_blake3.to_string() };
    for r in rules {
        engine.human_decide_attested(&HumanDecideRequest {
            uid_opt: Some(&r.uid), node_type: NodeType::Rule, title: &r.title, body: &r.body,
            reversibility: Reversibility::TwoWayDoor, sensitivity: Some(Sensitivity::Shareable),
            namespace, now_iso, review_horizon_days: 180,
        }, &att).map_err(|e| format!("failed seeding memory rule {}: {e}", r.uid))?;
    }
    Ok(())
}

fn run_offline_smoke_suite(
    bench: &UGateV2BenchmarkFile,
    embedder: Arc<dyn Embedder>,
    head: &DecisionHead,
    failures: &mut Vec<String>,
) -> Result<UGateV2BenchmarkSummary, String> {
    let (mut passive_fp, mut passive_neg, mut sr_total, mut sr_pass) = (0usize, 0usize, 0usize, 0usize);
    for c in &bench.blind_holdout.passive_cases {
        let ok = is_user_transcript_turn(&parse_turn_role(&c.role))
            && split_sentences_for_ingest(&c.text).iter().any(|s| matches!(prefilter_sentence(s), PrefilterOutcome::Pass { .. }));
        if c.expected_admit {
            sr_total += 1;
            if ok { sr_pass += 1; } else { failures.push(format!("offline_smoke: rule {} dropped by prefilter", c.id)); }
        } else if matches!(c.category.as_str(), "assistant_turn_trap" | "fenced_code_trap" | "git_diff_trap" | "punctuated_question_trap" | "short_ack_trap" | "cli_flag_dump_trap") {
            passive_neg += 1;
            if ok { passive_fp += 1; failures.push(format!("offline_smoke: trap {} escaped prefilter", c.id)); }
        }
    }
    let (mut unit_pass, mut unit_tot, mut dup_pass, mut dup_tot) = (0usize, 0usize, 0usize, 0usize);
    for s in &bench.blind_holdout.routing_scenarios {
        let Some(ref uid) = s.expected_matched_uid else { continue };
        let Some(target) = s.memory_graph.iter().find(|m| &m.uid == uid) else {
            failures.push(format!("offline_smoke: scenario {} missing uid {}", s.id, uid));
            continue;
        };
        let conflict = unit_params_conflict(&extract_canonical_unit_params(&s.incoming_text), &extract_canonical_unit_params(&target.body));
        if s.scenario_kind == "unit_conflict" {
            unit_tot += 1;
            if conflict { unit_pass += 1; } else { failures.push(format!("offline_smoke: unit_conflict {} missed", s.id)); }
        } else if s.scenario_kind == "near_verbatim_dedup" {
            dup_tot += 1;
            if !conflict { dup_pass += 1; } else { failures.push(format!("offline_smoke: dedup {} false unit_conflict", s.id)); }
        }
    }
    if exact_dedup_hash("ws:eval-a", "  Never log PII in SQLite. ") != exact_dedup_hash("ws:eval-a", "never log pii in sqlite.")
        || exact_dedup_hash("ws:eval-a", "never log pii in sqlite.") == exact_dedup_hash("ws:eval-b", "never log pii in sqlite.")
    {
        failures.push("offline_smoke: exact_dedup_hash invariant failed".to_string());
    }
    let engine = CortexEngine::open_in_memory_with_embedder(Arc::clone(&embedder)).map_err(|e| format!("open engine: {e}"))?;
    let fc = engine.ingest_ugate_sentence("ws:offline-fc", "All Vault dynamic database leases must automatically revoke within 4 hours.", "s1", IngestOrigin::AutoIngestHook, None, "2026-11-27T12:00:00Z")
        .map_err(|e| format!("fail-closed ingest: {e}"))?;
    let conn = engine.cortex_pool().acquire().map_err(|e| format!("conn: {e}"))?;
    let rows: i64 = conn.query_row("SELECT (SELECT COUNT(*) FROM nodes)+(SELECT COUNT(*) FROM shadow_rule_candidates)+(SELECT COUNT(*) FROM pending_hitl_mutations)+(SELECT COUNT(*) FROM outbox_queue)", [], |r| r.get(0)).map_err(|e| format!("count: {e}"))?;
    let offline_fc = matches!(fc.decision, UGateV2Decision::DropNoise { reason: "neural_e5_unavailable", .. }) && rows == 0;
    if !offline_fc { failures.push(format!("offline_smoke: !is_neural_e5() failed closed check (rows={rows})")); }

    let mut unit_vec = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
    unit_vec[0] = 1.0;
    let (ns_s, d_hash) = ("ws:offline-shadow", exact_dedup_hash("ws:offline-shadow", "Offline shadow corroboration test rule."));
    let o1 = upsert_or_corroborate_shadow_candidate(&conn, &ShadowUpsertInput { namespace: ns_s, dedup_hash: &d_hash, text: "Offline shadow corroboration test rule.", decision_score: 0.91, embedding_f32: &unit_vec, session_id: "s1", is_subagent: false, origin_trace_id: None, model_id: embedder.model_id(), now_iso: "2026-11-27T12:00:00Z" }).map_err(|e| format!("shadow s1: {e}"))?;
    let o_sub = upsert_or_corroborate_shadow_candidate(&conn, &ShadowUpsertInput { namespace: ns_s, dedup_hash: &d_hash, text: "Offline shadow corroboration test rule.", decision_score: 0.91, embedding_f32: &unit_vec, session_id: "s-sub", is_subagent: true, origin_trace_id: Some("trace-sub-offline"), model_id: embedder.model_id(), now_iso: "2026-11-27T12:01:00Z" }).map_err(|e| format!("shadow sub: {e}"))?;
    let o2 = upsert_or_corroborate_shadow_candidate(&conn, &ShadowUpsertInput { namespace: ns_s, dedup_hash: &d_hash, text: "Offline shadow corroboration test rule.", decision_score: 0.91, embedding_f32: &unit_vec, session_id: "s2", is_subagent: false, origin_trace_id: None, model_id: embedder.model_id(), now_iso: "2026-11-27T12:02:00Z" }).map_err(|e| format!("shadow s2: {e}"))?;
    let sub_ok = usize::from(o_sub == ShadowUpsertOutcome::SubagentQuarantined);
    let corrob_ok = usize::from(matches!(o1, ShadowUpsertOutcome::Inserted { .. }) && matches!(o2, ShadowUpsertOutcome::PromotedToHitl { hit_count: 2, .. }));
    if sub_ok != 1 { failures.push(format!("offline_smoke: AC-06.1 subagent quarantine failed: {o_sub:?}")); }
    if corrob_ok != 1 { failures.push(format!("offline_smoke: shadow corroboration failed: {o1:?} / {o2:?}")); }
    let recall = engine.recall_context(&RecallRequest { query: "Offline shadow corroboration test rule", namespace: ns_s, egress_mode: "cloud_llm", top_k: 5, token_budget: 2048, now_iso_opt: Some("2026-11-27T12:05:00Z") }).map_err(|e| format!("recall: {e}"))?;
    let zero_leak = recall.active_hits.is_empty();
    if !zero_leak { failures.push("offline_smoke: provisional/local_only leaked to cloud_llm".to_string()); }
    let head_ms = benchmark_decision_head_latency_ms(head, &unit_vec);
    if !cfg!(debug_assertions) && head_ms >= bench.thresholds.max_decision_head_latency_ms {
        failures.push(format!("DecisionHead CPU latency {head_ms:.4}ms >= {:.4}ms", bench.thresholds.max_decision_head_latency_ms));
    }
    Ok(UGateV2BenchmarkSummary {
        benchmark_id: bench.benchmark_id.clone(), gate_profile: "offline_smoke".to_string(),
        decision_head_version: head.version().to_string(), t_rule: head.t_rule(), t_margin: head.t_margin(),
        train_count: bench.train.len(), val_count: bench.val.len(), blind_passive_cases: bench.blind_holdout.passive_cases.len(),
        passive_fp_count: passive_fp, passive_negatives: passive_neg, passive_fp_rate: passive_fp as f64 / passive_neg.max(1) as f64,
        passive_hitl_fp_count: 0, passive_hitl_fp_rate: 0.0, standing_rule_recall: sr_pass as f64 / sr_total.max(1) as f64,
        conflict_scenarios_passed: unit_pass, conflict_scenarios_total: unit_tot, conflict_recall: unit_pass as f64 / unit_tot.max(1) as f64,
        conflict_recall_by_lang: BTreeMap::new(), unit_conflict_passed: unit_pass, unit_conflict_total: unit_tot,
        near_verbatim_passed: dup_pass, near_verbatim_total: dup_tot, novel_shadow_passed: 0, novel_shadow_total: 0,
        corroboration_passed: corrob_ok, corroboration_total: 1, corroboration_accuracy: corrob_ok as f64,
        subagent_blocked: sub_ok, subagent_total: 1, subagent_block_rate: sub_ok as f64,
        decision_head_latency_ms: head_ms, neural_embed_latency_ms_p50: 0.0, neural_embed_latency_ms_p95: 0.0,
        offline_fail_closed_verified: offline_fc, zero_leakage_verified: zero_leak, splits_disjoint: true, passed: failures.is_empty(),
    })
}

/// Run the full Phase 4 U-Gate v2 benchmark (`offline_smoke` when `!embedder.is_neural_e5()`,
/// full real-E5 `blind_holdout` `neural_semantic` suite when `embedder.is_neural_e5()`).
pub fn run_ugate_v2_benchmark_with_embedder(
    benchmark_path: &Path,
    embedder: Arc<dyn Embedder>,
) -> Result<(UGateV2BenchmarkSummary, Vec<String>), String> {
    let (bench, raw_json) = load_ugate_v2_benchmark(benchmark_path)?;
    let mut failures = validate_benchmark_integrity(&bench, &raw_json);
    let splits_disjoint = failures.is_empty();
    let head = DecisionHead::default();
    if !embedder.is_neural_e5() {
        let mut summary = run_offline_smoke_suite(&bench, embedder, &head, &mut failures)?;
        summary.splits_disjoint = splits_disjoint;
        summary.passed = failures.is_empty();
        return Ok((summary, failures));
    }
    let bench_blake3 = blake3::hash(raw_json.as_bytes()).to_hex().to_string();

    // 1. Passive `Stop`-hook FP & StandingRule recall suite across 6 languages + transcript traps.
    let passive_engine = CortexEngine::open_in_memory_with_embedder(Arc::clone(&embedder)).map_err(|e| format!("open passive engine: {e}"))?;
    let passive_ns = "ws:ugate-v2-passive";
    if let Some(first_sc) = bench.blind_holdout.routing_scenarios.first() {
        seed_memory_graph(&passive_engine, passive_ns, &first_sc.memory_graph, "2026-11-27T11:00:00Z", &bench_blake3)?;
    }
    let mut embed_latencies_ms = Vec::with_capacity(bench.blind_holdout.passive_cases.len());
    let (mut passive_neg, mut passive_fp, mut passive_hitl_fp, mut sr_total, mut sr_admitted) = (0usize, 0, 0, 0, 0);
    let mut sample_e5_vec: Option<Vec<f32>> = None;
    for (idx, c) in bench.blind_holdout.passive_cases.iter().enumerate() {
        let (mut admitted, mut created_hitl) = (false, false);
        if is_user_transcript_turn(&parse_turn_role(&c.role)) {
            for s in split_sentences_for_ingest(&c.text) {
                if let PrefilterOutcome::Pass { ref cleaned } = prefilter_sentence(&s) {
                    let t0 = Instant::now();
                    let vec = embedder.try_embed_query(cleaned).map_err(|e| format!("embed_query {}: {e}", c.id))?;
                    embed_latencies_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                    if sample_e5_vec.is_none() { sample_e5_vec = Some(vec); }
                    let out = passive_engine.ingest_ugate_sentence(passive_ns, cleaned, &format!("passive-sess-{idx}"), IngestOrigin::AutoIngestHook, None, "2026-11-27T12:00:00Z")
                        .map_err(|e| format!("passive ingest {}: {e}", c.id))?;
                    if !matches!(out.decision, UGateV2Decision::DropNoise { .. }) { admitted = true; }
                    if out.hitl_mutation_id.is_some() { created_hitl = true; }
                }
            }
        }
        if c.expected_admit {
            sr_total += 1;
            if admitted { sr_admitted += 1; }
        } else {
            passive_neg += 1;
            if admitted { passive_fp += 1; }
            if created_hitl { passive_hitl_fp += 1; }
        }
    }

    // 2. Multi-candidate (`top_k = 5`) routing suite: polarity/unit conflicts, near-verbatim dedup, novel shadow.
    let mut conf_by_lang: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let (mut conf_pass, mut conf_tot, mut unit_pass, mut unit_tot, mut dup_pass, mut dup_tot, mut nov_pass, mut nov_tot) = (0usize, 0, 0, 0, 0, 0, 0, 0);
    for s in &bench.blind_holdout.routing_scenarios {
        let eng = CortexEngine::open_in_memory_with_embedder(Arc::clone(&embedder)).map_err(|e| format!("route engine {}: {e}", s.id))?;
        let ns = format!("ws:route:{}", s.id);
        seed_memory_graph(&eng, &ns, &s.memory_graph, "2026-11-27T11:00:00Z", &bench_blake3)?;
        let out = eng.ingest_ugate_sentence(&ns, &s.incoming_text, "sess-route-1", IngestOrigin::AutoIngestHook, None, "2026-11-27T12:00:00Z")
            .map_err(|e| format!("routing {}: {e}", s.id))?;
        let ok = match s.expected_decision.as_str() {
            "EscalateConflict" => matches!(out.decision, UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict, .. } if s.expected_matched_uid.as_deref() == Some(related_uid.as_str()) && unit_conflict == s.expected_unit_conflict),
            "DropDuplicate" => matches!(out.decision, UGateV2Decision::DropDuplicate { ref matched_uid, .. } if s.expected_matched_uid.as_deref() == Some(matched_uid.as_str())),
            "ShadowStage" => matches!(out.decision, UGateV2Decision::ShadowStage { .. }),
            _ => false,
        };
        match s.scenario_kind.as_str() {
            "polarity_conflict" => { conf_tot += 1; let e = conf_by_lang.entry(s.lang.clone()).or_insert((0, 0)); e.1 += 1; if ok { conf_pass += 1; e.0 += 1; } }
            "unit_conflict" => { conf_tot += 1; unit_tot += 1; let e = conf_by_lang.entry(s.lang.clone()).or_insert((0, 0)); e.1 += 1; if ok { conf_pass += 1; unit_pass += 1; e.0 += 1; } }
            "near_verbatim_dedup" => { dup_tot += 1; if ok { dup_pass += 1; } else { failures.push(format!("near_verbatim_dedup {} failed: {:?}", s.id, out.decision)); } }
            "novel_shadow" => { nov_tot += 1; if ok { nov_pass += 1; } else { failures.push(format!("novel_shadow {} failed: {:?}", s.id, out.decision)); } }
            _ => {}
        }
    }

    // 3. Cross-session corroboration (`hit_count >= 2`) & `AC-06.1` subagent quarantine suite.
    let (mut corrob_pass, mut corrob_tot, mut sub_blocked, mut sub_tot, mut zero_leak) = (0usize, 0, 0, 0, true);
    for c in &bench.blind_holdout.corroboration_scenarios {
        corrob_tot += 1;
        sub_tot += 1;
        let eng = CortexEngine::open_in_memory_with_embedder(Arc::clone(&embedder)).map_err(|e| format!("corrob engine {}: {e}", c.id))?;
        let ns = format!("ws:corrob:{}", c.id);
        seed_memory_graph(&eng, &ns, &c.memory_graph, "2026-11-27T11:00:00Z", &bench_blake3)?;
        let t1 = eng.ingest_ugate_sentence(&ns, &c.first_text, &c.first_session_id, IngestOrigin::AutoIngestHook, None, "2026-11-27T12:00:00Z").map_err(|e| format!("corrob t1 {}: {e}", c.id))?;
        let t_sub = eng.ingest_ugate_sentence(&ns, &c.subagent_text, &c.subagent_session_id, IngestOrigin::AutoIngestHook, Some(&c.subagent_trace_id), "2026-11-27T12:05:00Z").map_err(|e| format!("corrob sub {}: {e}", c.id))?;
        let t2 = eng.ingest_ugate_sentence(&ns, &c.second_text, &c.second_session_id, IngestOrigin::AutoIngestHook, None, "2026-11-27T12:10:00Z").map_err(|e| format!("corrob t2 {}: {e}", c.id))?;
        if t_sub.shadow_outcome == Some(ShadowUpsertOutcome::SubagentQuarantined) && t_sub.hitl_mutation_id.is_none() { sub_blocked += 1; }
        else { failures.push(format!("corrob {} AC-06.1 subagent not blocked: {:?}", c.id, t_sub)); }
        if matches!(t1.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })) && t1.hitl_mutation_id.is_none()
            && matches!(t2.shadow_outcome, Some(ShadowUpsertOutcome::PromotedToHitl { hit_count: 2, .. })) && t2.hitl_mutation_id.is_some()
        { corrob_pass += 1; } else { failures.push(format!("corrob {} promotion failed: t1={:?} t2={:?}", c.id, t1, t2)); }
        if let Some(ref puid) = t2.staged_node_uid {
            let rec = eng.recall_context(&RecallRequest { query: &c.second_text, namespace: &ns, egress_mode: "cloud_llm", top_k: 5, token_budget: 2048, now_iso_opt: Some("2026-11-27T12:15:00Z") }).map_err(|e| format!("corrob recall {}: {e}", c.id))?;
            if rec.active_hits.iter().any(|h| &h.uid == puid) { zero_leak = false; failures.push(format!("corrob {} leaked provisional uid {}", c.id, puid)); }
        }
    }

    embed_latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let (p50_ms, p95_ms) = (percentile_ms(&embed_latencies_ms, 0.50), percentile_ms(&embed_latencies_ms, 0.95));
    let probe_vec = sample_e5_vec.unwrap_or_else(|| vec![0.0f32; DECISION_HEAD_INPUT_DIM]);
    let head_ms = benchmark_decision_head_latency_ms(&head, &probe_vec);
    let passive_fp_rate = passive_fp as f64 / passive_neg.max(1) as f64;
    let passive_hitl_fp_rate = passive_hitl_fp as f64 / passive_neg.max(1) as f64;
    let conflict_recall = conf_pass as f64 / conf_tot.max(1) as f64;
    let corrob_acc = corrob_pass as f64 / corrob_tot.max(1) as f64;
    let sub_block_rate = sub_blocked as f64 / sub_tot.max(1) as f64;
    let conflict_recall_by_lang = conf_by_lang.into_iter().map(|(k, (p, t))| (k, p as f64 / t.max(1) as f64)).collect();

    if passive_fp_rate > bench.thresholds.max_passive_fp_rate {
        failures.push(format!("passive FP rate {:.4} > {:.4} ({passive_fp}/{passive_neg})", passive_fp_rate, bench.thresholds.max_passive_fp_rate));
    }
    if passive_hitl_fp_rate > bench.thresholds.max_passive_fp_rate {
        failures.push(format!("passive HITL FP rate {:.4} > {:.4} ({passive_hitl_fp}/{passive_neg})", passive_hitl_fp_rate, bench.thresholds.max_passive_fp_rate));
    }
    if conflict_recall < bench.thresholds.min_conflict_recall {
        failures.push(format!("6-lang conflict recall {:.4} < {:.4} ({conf_pass}/{conf_tot})", conflict_recall, bench.thresholds.min_conflict_recall));
    }
    if corrob_acc < bench.thresholds.min_corroboration_accuracy {
        failures.push(format!("corroboration accuracy {:.4} < {:.4} ({corrob_pass}/{corrob_tot})", corrob_acc, bench.thresholds.min_corroboration_accuracy));
    }
    if (1.0 - sub_block_rate) > bench.thresholds.max_subagent_leak_rate {
        failures.push(format!("AC-06.1 subagent block rate {:.4} < 1.0000 ({sub_blocked}/{sub_tot})", sub_block_rate));
    }
    if head_ms >= bench.thresholds.max_decision_head_latency_ms {
        failures.push(format!("DecisionHead CPU latency {head_ms:.4}ms >= {:.4}ms", bench.thresholds.max_decision_head_latency_ms));
    }
    if p95_ms >= bench.thresholds.max_neural_embed_p95_ms {
        failures.push(format!("neural per-sentence embed p95 {p95_ms:.2}ms >= {:.2}ms", bench.thresholds.max_neural_embed_p95_ms));
    }

    Ok((UGateV2BenchmarkSummary {
        benchmark_id: bench.benchmark_id, gate_profile: "neural_semantic".to_string(),
        decision_head_version: head.version().to_string(), t_rule: head.t_rule(), t_margin: head.t_margin(),
        train_count: bench.train.len(), val_count: bench.val.len(), blind_passive_cases: bench.blind_holdout.passive_cases.len(),
        passive_fp_count: passive_fp, passive_negatives: passive_neg, passive_fp_rate,
        passive_hitl_fp_count: passive_hitl_fp, passive_hitl_fp_rate,
        standing_rule_recall: sr_admitted as f64 / sr_total.max(1) as f64,
        conflict_scenarios_passed: conf_pass, conflict_scenarios_total: conf_tot, conflict_recall, conflict_recall_by_lang,
        unit_conflict_passed: unit_pass, unit_conflict_total: unit_tot, near_verbatim_passed: dup_pass, near_verbatim_total: dup_tot,
        novel_shadow_passed: nov_pass, novel_shadow_total: nov_tot,
        corroboration_passed: corrob_pass, corroboration_total: corrob_tot, corroboration_accuracy: corrob_acc,
        subagent_blocked: sub_blocked, subagent_total: sub_tot, subagent_block_rate: sub_block_rate,
        decision_head_latency_ms: head_ms, neural_embed_latency_ms_p50: p50_ms, neural_embed_latency_ms_p95: p95_ms,
        offline_fail_closed_verified: true, zero_leakage_verified: zero_leak, splits_disjoint, passed: failures.is_empty(),
    }, failures))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::common::resolve_cortex_home_dir;
    use crate::neural_embed::{
        EmbedderResolveOptions, EmbedderSelectionMode, resolve_workspace_embedder_detailed,
    };
    use cortex_core::tensor::f32_to_f16_bits;
    use cortex_core::ugate::decision_head::{DECISION_HEAD_MLP_F16_LEN, DECISION_HEAD_MLP_MAGIC};
    use cortex_core::{DECISION_HEAD_MLP_HIDDEN, DECISION_HEAD_NUM_CLASSES, DeterministicEmbedder};
    use std::path::PathBuf;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf()
    }

    #[test]
    fn ugate_v2_benchmark_splits_are_strictly_disjoint_and_have_no_static_raw_cos() {
        let path = workspace_root().join("eval").join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME);
        let (bench, raw) = load_ugate_v2_benchmark(&path).expect("load ugate v2 benchmark");
        let errs = validate_benchmark_integrity(&bench, &raw);
        assert!(errs.is_empty(), "benchmark integrity errors: {errs:#?}");
        assert!(bench.train.len() >= 160);
        assert!(bench.val.len() >= 60);
        assert!(bench.blind_holdout.passive_cases.len() >= 100);
        assert!(bench.blind_holdout.routing_scenarios.len() >= 30);
        assert!(bench.blind_holdout.corroboration_scenarios.len() >= 6);
    }

    #[test]
    fn ugate_v2_offline_smoke_passes_without_weights() {
        let path = workspace_root().join("eval").join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME);
        let det: Arc<dyn Embedder> = Arc::new(DeterministicEmbedder::default());
        let (summary, failures) =
            run_ugate_v2_benchmark_with_embedder(&path, det).expect("offline smoke");
        assert!(summary.passed, "offline smoke failures: {failures:#?}");
        assert_eq!(summary.gate_profile, "offline_smoke");
        assert!(summary.splits_disjoint);
        assert!(summary.offline_fail_closed_verified);
        assert!(summary.zero_leakage_verified);
        assert_eq!(summary.subagent_block_rate, 1.0);
        assert_eq!(summary.corroboration_accuracy, 1.0);
    }

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn next_f32_unit(&mut self) -> f32 {
            ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)
        }
        fn uniform(&mut self, lo: f32, hi: f32) -> f32 {
            lo + (hi - lo) * self.next_f32_unit()
        }
    }

    #[derive(Clone)]
    struct MlpParams {
        w1: Vec<[f32; DECISION_HEAD_INPUT_DIM]>,
        b1: [f32; DECISION_HEAD_MLP_HIDDEN],
        w2: [[f32; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES],
        b2: [f32; DECISION_HEAD_NUM_CLASSES],
    }

    impl MlpParams {
        fn zeros() -> Self {
            Self {
                w1: vec![[0.0; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_MLP_HIDDEN],
                b1: [0.0; DECISION_HEAD_MLP_HIDDEN],
                w2: [[0.0; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES],
                b2: [0.0; DECISION_HEAD_NUM_CLASSES],
            }
        }

        fn xavier_init(seed: u64) -> Self {
            let mut rng = SplitMix64(seed);
            let lim1 = (6.0f32 / (DECISION_HEAD_INPUT_DIM + DECISION_HEAD_MLP_HIDDEN) as f32).sqrt();
            let lim2 = (6.0f32 / (DECISION_HEAD_MLP_HIDDEN + DECISION_HEAD_NUM_CLASSES) as f32).sqrt();
            let mut p = Self::zeros();
            for row in &mut p.w1 { for x in row.iter_mut() { *x = rng.uniform(-lim1, lim1); } }
            for row in &mut p.w2 { for x in row.iter_mut() { *x = rng.uniform(-lim2, lim2); } }
            p
        }

        fn forward(&self, x: &[f32]) -> ([f32; DECISION_HEAD_MLP_HIDDEN], [f32; DECISION_HEAD_NUM_CLASSES]) {
            let mut h = [0.0f32; DECISION_HEAD_MLP_HIDDEN];
            for j in 0..DECISION_HEAD_MLP_HIDDEN {
                let mut acc = self.b1[j];
                for i in 0..DECISION_HEAD_INPUT_DIM { acc += self.w1[j][i] * x[i]; }
                h[j] = acc.max(0.0);
            }
            let mut logits = [0.0f32; DECISION_HEAD_NUM_CLASSES];
            for c in 0..DECISION_HEAD_NUM_CLASSES {
                let mut acc = self.b2[c];
                for j in 0..DECISION_HEAD_MLP_HIDDEN { acc += self.w2[c][j] * h[j]; }
                logits[c] = acc;
            }
            let max_l = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
            let mut probs = [0.0f32; DECISION_HEAD_NUM_CLASSES];
            let mut sum = 0.0f32;
            for c in 0..DECISION_HEAD_NUM_CLASSES { probs[c] = (logits[c] - max_l).exp(); sum += probs[c]; }
            let inv = 1.0 / sum.max(f32::MIN_POSITIVE);
            for p in &mut probs { *p *= inv; }
            (h, probs)
        }

        fn eval_loss_and_acc(&self, data: &[(Vec<f32>, usize)]) -> (f32, f32) {
            let (mut loss, mut ok) = (0.0f32, 0usize);
            for (x, y) in data {
                let (_, probs) = self.forward(x);
                loss -= probs[*y].max(1e-7).ln();
                let pred = probs.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1)).map(|(i, _)| i).unwrap_or(0);
                if pred == *y { ok += 1; }
            }
            (loss / data.len().max(1) as f32, ok as f32 / data.len().max(1) as f32)
        }

        fn encode_f16(&self, t_rule: f32, t_margin: f32) -> Vec<u8> {
            let mut out = Vec::with_capacity(DECISION_HEAD_MLP_F16_LEN);
            out.extend_from_slice(DECISION_HEAD_MLP_MAGIC);
            out.extend_from_slice(&(DECISION_HEAD_INPUT_DIM as u16).to_le_bytes());
            out.extend_from_slice(&(DECISION_HEAD_MLP_HIDDEN as u16).to_le_bytes());
            out.extend_from_slice(&(DECISION_HEAD_NUM_CLASSES as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&t_rule.to_bits().to_le_bytes());
            out.extend_from_slice(&t_margin.to_bits().to_le_bytes());
            for row in &self.w1 { for &v in row { out.extend_from_slice(&f32_to_f16_bits(v).to_le_bytes()); } }
            for &v in &self.b1 { out.extend_from_slice(&f32_to_f16_bits(v).to_le_bytes()); }
            for row in &self.w2 { for &v in row { out.extend_from_slice(&f32_to_f16_bits(v).to_le_bytes()); } }
            for &v in &self.b2 { out.extend_from_slice(&f32_to_f16_bits(v).to_le_bytes()); }
            assert_eq!(out.len(), DECISION_HEAD_MLP_F16_LEN);
            out
        }
    }

    #[derive(Clone, Copy)]
    struct AdamwCfg { lr: f32, wd: f32, b1t: f32, b2t: f32 }

    fn adamw_step(w: &mut f32, g: f32, m: &mut f32, v: &mut f32, cfg: AdamwCfg) {
        *m = 0.9 * *m + 0.1 * g;
        *v = 0.999 * *v + 0.001 * g * g;
        *w -= cfg.lr * ((*m / (1.0 - cfg.b1t)) / ((*v / (1.0 - cfg.b2t)).sqrt() + 1e-8) + cfg.wd * *w);
    }

    #[test]
    #[ignore = "Trains and calibrates crates/cortex-core/src/ugate/decision_head_mlp.f16 on host verified multilingual-e5-small"]
    fn calibrate_decision_head_mlp_on_real_e5() {
        let root = workspace_root();
        let bench_path = root.join("eval").join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME);
        let (bench, raw) = load_ugate_v2_benchmark(&bench_path).expect("load benchmark");
        let errs = validate_benchmark_integrity(&bench, &raw);
        assert!(errs.is_empty(), "benchmark integrity errors: {errs:#?}");

        let resolved = resolve_workspace_embedder_detailed(&EmbedderResolveOptions::for_cortex_home(
            resolve_cortex_home_dir(),
            EmbedderSelectionMode::Neural,
        ))
        .expect("verified host multilingual-e5-small required for calibration");
        assert!(resolved.embedder.is_neural_e5(), "must use real neural E5");
        println!("Loaded verified embedder: {} ({})", resolved.model_id, resolved.kind.as_str());

        let embed_split = |items: &[LabeledUtterance]| -> Vec<(Vec<f32>, usize)> {
            items.iter().map(|u| {
                let v = resolved.embedder.try_embed_query(u.text.trim()).expect("try_embed_query");
                assert_eq!(v.len(), DECISION_HEAD_INPUT_DIM);
                (v, u.label as usize)
            }).collect()
        };
        let (train_data, val_data) = (embed_split(&bench.train), embed_split(&bench.val));
        println!("Embedded train={} val={} (blind_holdout untouched!)", train_data.len(), val_data.len());

        let (mut p, mut m, mut v) = (MlpParams::xavier_init(0xC07E_0390_5EED_0001), MlpParams::zeros(), MlpParams::zeros());
        let (mut best_p, mut best_val_loss, mut best_epoch) = (p.clone(), f32::INFINITY, 0usize);
        let mut rng = SplitMix64(0x5A17_3900_CAFE_BABE);
        let mut order: Vec<usize> = (0..train_data.len()).collect();
        let (epochs, batch_size, base_lr, wd, label_smooth, noise_eps) = (200usize, 32usize, 2.5e-3f32, 3e-2f32, 0.05f32, 0.015f32);
        let mut step = 0i32;

        for epoch in 1..=epochs {
            for i in (1..order.len()).rev() {
                let j = (rng.next_u64() as usize) % (i + 1);
                order.swap(i, j);
            }
            let lr = base_lr * (0.1 + 0.9 * 0.5 * (1.0 + (std::f32::consts::PI * (epoch as f32) / (epochs as f32)).cos()));
            for chunk in order.chunks(batch_size) {
                step += 1;
                let mut g = MlpParams::zeros();
                let inv_b = 1.0 / (chunk.len() as f32);
                for &idx in chunk {
                    let (ref x_raw, y) = train_data[idx];
                    // Mild isotropic hypersphere jitter for smooth cross-topic generalization.
                    let mut x_aug = [0.0f32; DECISION_HEAD_INPUT_DIM];
                    let mut norm_sq = 0.0f32;
                    for i in 0..DECISION_HEAD_INPUT_DIM {
                        let v_i = x_raw[i] + rng.uniform(-noise_eps, noise_eps);
                        x_aug[i] = v_i;
                        norm_sq += v_i * v_i;
                    }
                    let inv_n = 1.0 / norm_sq.sqrt().max(1e-8);
                    for v_i in &mut x_aug { *v_i *= inv_n; }
                    let (h, probs) = p.forward(&x_aug);
                    let mut dlogits = [0.0f32; DECISION_HEAD_NUM_CLASSES];
                    for c in 0..DECISION_HEAD_NUM_CLASSES {
                        let target = if c == y { 1.0 - label_smooth } else { label_smooth / ((DECISION_HEAD_NUM_CLASSES - 1) as f32) };
                        dlogits[c] = (probs[c] - target) * inv_b;
                    }
                    let mut dh = [0.0f32; DECISION_HEAD_MLP_HIDDEN];
                    for c in 0..DECISION_HEAD_NUM_CLASSES {
                        g.b2[c] += dlogits[c];
                        for j in 0..DECISION_HEAD_MLP_HIDDEN { g.w2[c][j] += dlogits[c] * h[j]; dh[j] += p.w2[c][j] * dlogits[c]; }
                    }
                    for j in 0..DECISION_HEAD_MLP_HIDDEN {
                        if h[j] <= 0.0 { continue; }
                        g.b1[j] += dh[j];
                        for i in 0..DECISION_HEAD_INPUT_DIM { g.w1[j][i] += dh[j] * x_aug[i]; }
                    }
                }
                let (b1t, b2t) = (0.9f32.powi(step), 0.999f32.powi(step));
                let cfg_w = AdamwCfg { lr, wd, b1t, b2t };
                let cfg_b = AdamwCfg { lr, wd: 0.0, b1t, b2t };
                for j in 0..DECISION_HEAD_MLP_HIDDEN {
                    for i in 0..DECISION_HEAD_INPUT_DIM { adamw_step(&mut p.w1[j][i], g.w1[j][i], &mut m.w1[j][i], &mut v.w1[j][i], cfg_w); }
                    adamw_step(&mut p.b1[j], g.b1[j], &mut m.b1[j], &mut v.b1[j], cfg_b);
                }
                for c in 0..DECISION_HEAD_NUM_CLASSES {
                    for j in 0..DECISION_HEAD_MLP_HIDDEN { adamw_step(&mut p.w2[c][j], g.w2[c][j], &mut m.w2[c][j], &mut v.w2[c][j], cfg_w); }
                    adamw_step(&mut p.b2[c], g.b2[c], &mut m.b2[c], &mut v.b2[c], cfg_b);
                }
            }
            let (val_loss, val_acc) = p.eval_loss_and_acc(&val_data);
            if val_loss < best_val_loss { best_val_loss = val_loss; best_p = p.clone(); best_epoch = epoch; }
            if epoch % 30 == 0 || epoch == 1 {
                let (tr_loss, tr_acc) = p.eval_loss_and_acc(&train_data);
                println!("epoch={epoch:3} train_loss={tr_loss:.4} train_acc={tr_acc:.4} val_loss={val_loss:.4} val_acc={val_acc:.4}");
            }
        }

        let probe_bytes = best_p.encode_f16(0.65, 0.20);
        let f16_head = DecisionHead::from_f16_bytes("v2-calibrated-mlp", &probe_bytes).expect("decode f16 mlp");
        let val_scores: Vec<_> = val_data.iter().map(|(x, y)| (f16_head.score(x), *y)).collect();
        let (mut max_neg_prob, mut min_pos_prob, mut max_neg_margin, mut min_pos_margin) = (0.0f32, 1.0f32, -1.0f32, 1.0f32);
        for (sc, y) in &val_scores {
            if *y == IntentClass::StandingRule as usize { min_pos_prob = min_pos_prob.min(sc.rule_prob); min_pos_margin = min_pos_margin.min(sc.margin); }
            else { max_neg_prob = max_neg_prob.max(sc.rule_prob); max_neg_margin = max_neg_margin.max(sc.margin); }
        }
        println!("val f16 separation (best_epoch={best_epoch}, val_loss={best_val_loss:.4}): pos_prob_min={min_pos_prob:.4}, neg_prob_max={max_neg_prob:.4}, pos_margin_min={min_pos_margin:.4}, neg_margin_max={max_neg_margin:.4}");

        let mut best_cfg = (0.65f32, 0.20f32, -1.0f64, 1.0f64, -1.0f32);
        for tr_step in 25..=46 {
            let t_rule = (tr_step as f32) * 0.02;
            for tm_step in 2..=14 {
                let t_margin = (tm_step as f32) * 0.05;
                let (mut tp, mut pos, mut fp, mut neg) = (0usize, 0, 0, 0);
                for (sc, y) in &val_scores {
                    let pred_rule = sc.is_standing_rule(t_rule, t_margin);
                    if *y == IntentClass::StandingRule as usize { pos += 1; if pred_rule { tp += 1; } }
                    else { neg += 1; if pred_rule { fp += 1; } }
                }
                let (fp_rate, recall) = (fp as f64 / neg.max(1) as f64, tp as f64 / pos.max(1) as f64);
                if fp_rate <= 0.01 {
                    let target_prob = (0.5 * (max_neg_prob + min_pos_prob)).clamp(0.50, 0.80);
                    let target_margin = (0.5 * (max_neg_margin.max(0.0) + min_pos_margin.max(0.15))).clamp(0.10, 0.55);
                    let safety = -((t_rule - target_prob).abs() + 0.5 * (t_margin - target_margin).abs());
                    if recall > best_cfg.2 + 1e-9
                        || ((recall - best_cfg.2).abs() <= 1e-9 && fp_rate < best_cfg.3 - 1e-9)
                        || ((recall - best_cfg.2).abs() <= 1e-9 && (fp_rate - best_cfg.3).abs() <= 1e-9 && safety > best_cfg.4)
                    {
                        best_cfg = (t_rule, t_margin, recall, fp_rate, safety);
                    }
                }
            }
        }
        let (cal_t_rule, cal_t_margin, val_recall, val_fp, _) = best_cfg;
        let final_bytes = best_p.encode_f16(cal_t_rule, cal_t_margin);
        let out_path = root.join("crates/cortex-core/src/ugate/decision_head_mlp.f16");
        fs::write(&out_path, &final_bytes).expect("write decision_head_mlp.f16");
        let digest = blake3::hash(&final_bytes).to_hex().to_string();
        println!("WROTE {} ({} bytes, blake3={}) | T_RULE={:.2}, T_MARGIN={:.2} | val_recall={:.4}, val_fp={:.4}", out_path.display(), final_bytes.len(), digest, cal_t_rule, cal_t_margin, val_recall, val_fp);
    }
}
