//! Multilingual U-Gate v2 (`ADR-0008`, `ADR-0029`, `ADR-0030`) blind and unseen-language
//! evaluation runner split cleanly from schema, offline smoke, and calibrator modules.

#![forbid(unsafe_code)]

mod calibrate;
mod offline_smoke;
pub mod precision;
pub mod schema;

pub use precision::{
    MAX_SILENT_FALSE_CORROBORATION_RATE, MAX_TOPIC_NEIGHBOUR_FALSE_PROMOTION_RATE,
    MAX_TOPIC_NEIGHBOUR_FALSE_PROMOTION_RATE_PER_LANG, MAX_UNIT_CHANGE_CORROBORATION_RATE,
    MIN_CORROBORATION_PRECISION_POSITIVE_RECALL, check_corroboration_precision_gates,
    evaluate_corroboration_precision_suite, evaluate_corroboration_precision_with_embedder,
};
pub use schema::{
    BlindHoldoutSuite, CorroborationHoldoutScenario, CorroborationPrecisionBenchmarkFile,
    CorroborationPrecisionReport, DEFAULT_UGATE_V2_BENCHMARK_FILENAME,
    DEFAULT_UGATE_V2_CORROBORATION_PRECISION_FILENAME, DecisionHeadProvenance,
    DecisionHeadProvenanceMetrics, LabeledUtterance, MemoryRuleSeed, NegativeCorroborationKind,
    NegativeCorroborationScenario, PassiveHoldoutCase, PositiveCorroborationScenario,
    REQUIRED_PRECISION_LANGUAGES, RoutingHoldoutScenario, UGateV2BenchmarkFile,
    UGateV2BenchmarkSummary, UGateV2Thresholds, UnseenLanguageHoldoutSuite,
    canonical_train_val_splits_blake3, load_corroboration_precision_benchmark,
    load_ugate_v2_benchmark, validate_benchmark_integrity,
    validate_corroboration_precision_integrity,
};

use cortex_core::db::ShadowUpsertOutcome;
use cortex_core::gemini_transcript::GeminiMessageRole;
use cortex_core::{
    ApprovalAttestation, CortexEngine, DECISION_HEAD_INPUT_DIM, DecisionHead, Embedder,
    HumanDecideRequest, IngestOrigin, NodeType, PrefilterOutcome, RecallRequest, Reversibility,
    Sensitivity, UGateV2Decision, is_user_transcript_turn, prefilter_sentence,
    split_sentences_for_ingest,
};
use offline_smoke::run_offline_smoke_suite;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

fn percentile_ms(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    sorted[(((sorted.len() as f64) * pct).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1)]
}

pub(super) fn parse_turn_role(role: &str) -> GeminiMessageRole {
    match role.trim().to_ascii_lowercase().as_str() {
        "user" => GeminiMessageRole::User,
        "assistant" | "model" => GeminiMessageRole::Assistant,
        other => GeminiMessageRole::Skipped(other.to_string()),
    }
}

pub(super) fn benchmark_decision_head_latency_ms(head: &DecisionHead, sample_vec: &[f32]) -> f64 {
    let iters = if cfg!(debug_assertions) { 100usize } else { 1000usize };
    let _ = black_box(head.score(black_box(sample_vec)));
    let started = Instant::now();
    for _ in 0..iters {
        black_box(head.score(black_box(sample_vec)));
    }
    (started.elapsed().as_secs_f64() * 1000.0) / (iters as f64)
}

pub(super) fn seed_memory_graph(
    engine: &CortexEngine,
    namespace: &str,
    rules: &[MemoryRuleSeed],
    now_iso: &str,
    bench_blake3: &str,
) -> Result<(), String> {
    let att = ApprovalAttestation::TtyPin {
        reviewer_id: "eval_ugate_v2".to_string(),
        pin_nonce_hash: bench_blake3.to_string(),
    };
    for r in rules {
        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some(&r.uid),
                    node_type: NodeType::Rule,
                    title: &r.title,
                    body: &r.body,
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace,
                    now_iso,
                    review_horizon_days: 180,
                },
                &att,
            )
            .map_err(|e| format!("failed seeding memory rule {}: {e}", r.uid))?;
    }
    Ok(())
}

fn eval_routing_decision(out: &UGateV2Decision, s: &RoutingHoldoutScenario) -> bool {
    match s.expected_decision.as_str() {
        "EscalateConflict" => matches!(
            out,
            UGateV2Decision::EscalateConflict { related_uid, unit_conflict, .. }
            if s.expected_matched_uid.as_deref() == Some(related_uid.as_str())
                && *unit_conflict == s.expected_unit_conflict
        ),
        "DropDuplicate" => matches!(
            out,
            UGateV2Decision::DropDuplicate { matched_uid, .. }
            if s.expected_matched_uid.as_deref() == Some(matched_uid.as_str())
        ),
        "ShadowStage" => matches!(out, UGateV2Decision::ShadowStage { .. }),
        _ => false,
    }
}

#[derive(Default)]
struct RoutingSuiteTallies {
    conf_by_lang: BTreeMap<String, (usize, usize)>,
    conf_pass: usize,
    conf_tot: usize,
    unit_pass: usize,
    unit_tot: usize,
    dup_pass: usize,
    dup_tot: usize,
    nov_pass: usize,
    nov_tot: usize,
}

impl RoutingSuiteTallies {
    fn record(
        &mut self,
        scenario_kind: &str,
        lang: &str,
        id: &str,
        ok: bool,
        decision: &UGateV2Decision,
        failures: &mut Vec<String>,
    ) {
        match scenario_kind {
            "polarity_conflict" => {
                self.conf_tot += 1;
                let e = self.conf_by_lang.entry(lang.to_string()).or_insert((0, 0));
                e.1 += 1;
                if ok {
                    self.conf_pass += 1;
                    e.0 += 1;
                }
            }
            "unit_conflict" => {
                self.conf_tot += 1;
                self.unit_tot += 1;
                let e = self.conf_by_lang.entry(lang.to_string()).or_insert((0, 0));
                e.1 += 1;
                if ok {
                    self.conf_pass += 1;
                    self.unit_pass += 1;
                    e.0 += 1;
                }
            }
            "near_verbatim_dedup" => {
                self.dup_tot += 1;
                if ok {
                    self.dup_pass += 1;
                } else {
                    failures.push(format!("near_verbatim_dedup {id} failed: {decision:?}"));
                }
            }
            "novel_shadow" => {
                self.nov_tot += 1;
                if ok {
                    self.nov_pass += 1;
                } else {
                    failures.push(format!("novel_shadow {id} failed: {decision:?}"));
                }
            }
            _ => {}
        }
    }
}

struct LatencyProbe<'a> {
    embedder: &'a Arc<dyn Embedder>,
    latencies_ms: &'a mut Vec<f64>,
    sample_vec: &'a mut Option<Vec<f32>>,
}

fn verify_buffer_only_corroboration_scenario(
    eng: &CortexEngine,
    ns: &str,
    scenario_id: &str,
    second_text: &str,
    t1: &cortex_core::UGateIngestOutcome,
    t2: &cortex_core::UGateIngestOutcome,
    failures: &mut Vec<String>,
) -> Result<(bool, bool), String> {
    let pending_hitl_count: i64 = eng
        .cortex_pool()
        .acquire()
        .map_err(|e| format!("corrob db {scenario_id}: {e}"))?
        .query_row(
            "SELECT COUNT(*) FROM pending_hitl_mutations WHERE target_namespace = ?1",
            rusqlite::params![ns],
            |r| r.get(0),
        )
        .map_err(|e| format!("corrob hitl count {scenario_id}: {e}"))?;
    let corrob_t2_ok = matches!(
        t2.shadow_outcome,
        Some(
            ShadowUpsertOutcome::Corroborated {
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            } | ShadowUpsertOutcome::CorroboratedVariant { .. }
        )
    );
    let passed = matches!(t1.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. }))
        && t1.hitl_mutation_id.is_none()
        && corrob_t2_ok
        && t2.hitl_mutation_id.is_none()
        && t2.staged_node_uid.is_none()
        && pending_hitl_count == 0;
    if !passed {
        failures.push(format!(
            "corrob {scenario_id} buffer-only corroboration failed: t1={t1:?} t2={t2:?} hitl={pending_hitl_count}"
        ));
    }
    let rec = eng
        .recall_context(&RecallRequest {
            query: second_text,
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: Some("2026-11-27T12:15:00Z"),
        })
        .map_err(|e| format!("corrob recall {scenario_id}: {e}"))?;
    let leaked = !rec.active_hits.is_empty();
    if leaked {
        failures.push(format!(
            "corrob {scenario_id} leaked shadow recall hits: {:?}",
            rec.active_hits
        ));
    }
    Ok((passed, !leaked))
}

fn ingest_passive_case_turn(
    engine: &CortexEngine,
    ns: &str,
    role: &str,
    text: &str,
    session_id: &str,
    err_label: &str,
    mut probe: Option<LatencyProbe<'_>>,
) -> Result<(bool, bool), String> {
    let (mut admitted, mut created_hitl) = (false, false);
    if !is_user_transcript_turn(&parse_turn_role(role)) {
        return Ok((false, false));
    }
    for s in split_sentences_for_ingest(text) {
        if let PrefilterOutcome::Pass { ref cleaned } = prefilter_sentence(&s) {
            if let Some(ref mut p) = probe {
                let t0 = Instant::now();
                let vec = p
                    .embedder
                    .try_embed_query(cleaned)
                    .map_err(|e| format!("embed_query {err_label}: {e}"))?;
                p.latencies_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                if p.sample_vec.is_none() {
                    *p.sample_vec = Some(vec);
                }
            }
            let out = engine
                .ingest_ugate_sentence(
                    ns,
                    cleaned,
                    session_id,
                    IngestOrigin::Eval,
                    None,
                    "2026-11-27T12:00:00Z",
                )
                .map_err(|e| format!("{err_label}: {e}"))?;
            if !matches!(out.decision, UGateV2Decision::DropNoise { .. }) {
                admitted = true;
            }
            if out.hitl_mutation_id.is_some() {
                created_hitl = true;
            }
        }
    }
    Ok((admitted, created_hitl))
}

/// Run the full U-Gate v2 benchmark (`offline_smoke` when `!embedder.is_neural_e5()`, full
/// real-E5 `blind_holdout` + `unseen_language_holdout` `neural_semantic` suite otherwise).
pub fn run_ugate_v2_benchmark_with_embedder(
    benchmark_path: &Path,
    embedder: Arc<dyn Embedder>,
) -> Result<(UGateV2BenchmarkSummary, Vec<String>), String> {
    let (bench, raw_json) = load_ugate_v2_benchmark(benchmark_path)?;
    let mut failures = validate_benchmark_integrity(&bench, &raw_json);
    let sibling_precision_path = benchmark_path
        .parent()
        .unwrap_or_else(|| Path::new("eval"))
        .join(DEFAULT_UGATE_V2_CORROBORATION_PRECISION_FILENAME);
    let sibling_precision = if sibling_precision_path.is_file() {
        let (prec_bench, prec_raw) = load_corroboration_precision_benchmark(&sibling_precision_path)?;
        failures.extend(validate_corroboration_precision_integrity(
            &prec_bench,
            &prec_raw,
            Some(&bench),
        ));
        let prec_blake3 = blake3::hash(prec_raw.as_bytes()).to_hex().to_string();
        Some((prec_bench, prec_blake3))
    } else {
        None
    };
    let splits_disjoint = failures.is_empty();
    let head = DecisionHead::default();
    if !embedder.is_neural_e5() {
        let mut summary = run_offline_smoke_suite(&bench, embedder, &head, &mut failures)?;
        summary.splits_disjoint = splits_disjoint;
        summary.corroboration_precision = sibling_precision
            .as_ref()
            .map(|(prec, _)| precision::build_offline_smoke_precision_report(prec));
        summary.passed = failures.is_empty();
        return Ok((summary, failures));
    }
    let bench_blake3 = blake3::hash(raw_json.as_bytes()).to_hex().to_string();

    // 1. Passive `Stop`-hook FP & StandingRule recall across 6 seen languages + transcript traps.
    let passive_engine = CortexEngine::open_in_memory_with_embedder(Arc::clone(&embedder))
        .map_err(|e| format!("open passive engine: {e}"))?;
    let passive_ns = "ws:ugate-v2-passive";
    if let Some(first_sc) = bench.blind_holdout.routing_scenarios.first() {
        seed_memory_graph(
            &passive_engine,
            passive_ns,
            &first_sc.memory_graph,
            "2026-11-27T11:00:00Z",
            &bench_blake3,
        )?;
    }
    let mut embed_latencies_ms = Vec::with_capacity(bench.blind_holdout.passive_cases.len());
    let (mut passive_neg, mut passive_fp, mut passive_hitl_fp, mut sr_total, mut sr_admitted) =
        (0usize, 0, 0, 0, 0);
    let mut sample_e5_vec: Option<Vec<f32>> = None;
    for (idx, c) in bench.blind_holdout.passive_cases.iter().enumerate() {
        let (admitted, created_hitl) = ingest_passive_case_turn(
            &passive_engine,
            passive_ns,
            &c.role,
            &c.text,
            &format!("passive-sess-{idx}"),
            &format!("passive ingest {}", c.id),
            Some(LatencyProbe {
                embedder: &embedder,
                latencies_ms: &mut embed_latencies_ms,
                sample_vec: &mut sample_e5_vec,
            }),
        )?;
        if c.expected_admit {
            sr_total += 1;
            if admitted {
                sr_admitted += 1;
            }
        } else {
            passive_neg += 1;
            if admitted {
                passive_fp += 1;
            }
            if created_hitl {
                passive_hitl_fp += 1;
            }
        }
    }

    // 2. Multi-candidate (`top_k = 5`) routing suite across 6 seen languages.
    let mut routing = RoutingSuiteTallies::default();
    for s in &bench.blind_holdout.routing_scenarios {
        let eng = CortexEngine::open_in_memory_with_embedder(Arc::clone(&embedder))
            .map_err(|e| format!("route engine {}: {e}", s.id))?;
        let ns = format!("ws:route:{}", s.id);
        seed_memory_graph(&eng, &ns, &s.memory_graph, "2026-11-27T11:00:00Z", &bench_blake3)?;
        let out = eng
            .ingest_ugate_sentence(
                &ns,
                &s.incoming_text,
                "sess-route-1",
                IngestOrigin::Eval,
                None,
                "2026-11-27T12:00:00Z",
            )
            .map_err(|e| format!("routing {}: {e}", s.id))?;
        let ok = eval_routing_decision(&out.decision, s);
        routing.record(&s.scenario_kind, &s.lang, &s.id, ok, &out.decision, &mut failures);
    }
    let RoutingSuiteTallies {
        conf_by_lang,
        conf_pass,
        conf_tot,
        unit_pass,
        unit_tot,
        dup_pass,
        dup_tot,
        nov_pass,
        nov_tot,
    } = routing;

    // 3. Cross-session corroboration (`hit_count >= 2`) & `AC-06.1` subagent quarantine.
    let (mut corrob_pass, mut corrob_tot, mut sub_blocked, mut sub_tot, mut zero_leak) =
        (0usize, 0, 0, 0, true);
    for c in &bench.blind_holdout.corroboration_scenarios {
        corrob_tot += 1;
        sub_tot += 1;
        let eng = CortexEngine::open_in_memory_with_embedder(Arc::clone(&embedder))
            .map_err(|e| format!("corrob engine {}: {e}", c.id))?;
        let ns = format!("ws:corrob:{}", c.id);
        seed_memory_graph(&eng, &ns, &c.memory_graph, "2026-11-27T11:00:00Z", &bench_blake3)?;
        let t1 = eng
            .ingest_ugate_sentence(
                &ns,
                &c.first_text,
                &c.first_session_id,
                IngestOrigin::Eval,
                None,
                "2026-11-27T12:00:00Z",
            )
            .map_err(|e| format!("corrob t1 {}: {e}", c.id))?;
        let t_sub = eng
            .ingest_ugate_sentence(
                &ns,
                &c.subagent_text,
                &c.subagent_session_id,
                IngestOrigin::Eval,
                Some(&c.subagent_trace_id),
                "2026-11-27T12:05:00Z",
            )
            .map_err(|e| format!("corrob sub {}: {e}", c.id))?;
        let t2 = eng
            .ingest_ugate_sentence(
                &ns,
                &c.second_text,
                &c.second_session_id,
                IngestOrigin::Eval,
                None,
                "2026-11-27T12:10:00Z",
            )
            .map_err(|e| format!("corrob t2 {}: {e}", c.id))?;
        if t_sub.shadow_outcome == Some(ShadowUpsertOutcome::SubagentQuarantined)
            && t_sub.hitl_mutation_id.is_none()
        {
            sub_blocked += 1;
        } else {
            failures.push(format!("corrob {} AC-06.1 subagent not blocked: {:?}", c.id, t_sub));
        }
        let (passed, no_leak) = verify_buffer_only_corroboration_scenario(
            &eng,
            &ns,
            &c.id,
            &c.second_text,
            &t1,
            &t2,
            &mut failures,
        )?;
        if passed {
            corrob_pass += 1;
        }
        if !no_leak {
            zero_leak = false;
        }
    }

    // 4. Disjoint unseen-language holdout (`es`, `ko`, `ru`, `ar`) telemetry (`ADR-0029` §3).
    let (mut unseen_cases, mut unseen_fp, mut unseen_neg, mut unseen_sr_tot, mut unseen_sr_adm, mut unseen_conf_pass, mut unseen_conf_tot) =
        (0usize, 0, 0, 0, 0, 0, 0);
    if let Some(ref unseen) = bench.unseen_language_holdout {
        unseen_cases = unseen.passive_cases.len();
        let unseen_engine = CortexEngine::open_in_memory_with_embedder(Arc::clone(&embedder))
            .map_err(|e| format!("open unseen engine: {e}"))?;
        let unseen_ns = "ws:ugate-v2-unseen";
        for (idx, c) in unseen.passive_cases.iter().enumerate() {
            let (admitted, _) = ingest_passive_case_turn(
                &unseen_engine,
                unseen_ns,
                &c.role,
                &c.text,
                &format!("unseen-sess-{idx}"),
                &format!("unseen ingest {}", c.id),
                None,
            )?;
            if c.expected_admit {
                unseen_sr_tot += 1;
                if admitted {
                    unseen_sr_adm += 1;
                }
            } else {
                unseen_neg += 1;
                if admitted {
                    unseen_fp += 1;
                }
            }
        }
        for s in &unseen.routing_scenarios {
            let eng = CortexEngine::open_in_memory_with_embedder(Arc::clone(&embedder))
                .map_err(|e| format!("unseen route engine {}: {e}", s.id))?;
            let ns = format!("ws:unseen-route:{}", s.id);
            seed_memory_graph(&eng, &ns, &s.memory_graph, "2026-11-27T11:00:00Z", &bench_blake3)?;
            let out = eng
                .ingest_ugate_sentence(
                    &ns,
                    &s.incoming_text,
                    "sess-unseen-route-1",
                    IngestOrigin::Eval,
                    None,
                    "2026-11-27T12:00:00Z",
                )
                .map_err(|e| format!("unseen routing {}: {e}", s.id))?;
            let ok = eval_routing_decision(&out.decision, s);
            if matches!(s.scenario_kind.as_str(), "polarity_conflict" | "unit_conflict") {
                unseen_conf_tot += 1;
                if ok {
                    unseen_conf_pass += 1;
                }
            }
        }
    }

    embed_latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let (p50_ms, p95_ms) = (
        percentile_ms(&embed_latencies_ms, 0.50),
        percentile_ms(&embed_latencies_ms, 0.95),
    );
    let probe_vec = sample_e5_vec.unwrap_or_else(|| vec![0.0f32; DECISION_HEAD_INPUT_DIM]);
    let head_ms = benchmark_decision_head_latency_ms(&head, &probe_vec);
    let passive_fp_rate = passive_fp as f64 / passive_neg.max(1) as f64;
    let passive_hitl_fp_rate = passive_hitl_fp as f64 / passive_neg.max(1) as f64;
    let conflict_recall = conf_pass as f64 / conf_tot.max(1) as f64;
    let corrob_acc = corrob_pass as f64 / corrob_tot.max(1) as f64;
    let sub_block_rate = sub_blocked as f64 / sub_tot.max(1) as f64;
    let conflict_recall_by_lang = conf_by_lang
        .into_iter()
        .map(|(k, (p, t))| (k, p as f64 / t.max(1) as f64))
        .collect();

    if passive_fp_rate > bench.thresholds.max_passive_fp_rate {
        failures.push(format!(
            "passive FP rate {:.4} > {:.4} ({passive_fp}/{passive_neg})",
            passive_fp_rate, bench.thresholds.max_passive_fp_rate
        ));
    }
    if passive_hitl_fp_rate > bench.thresholds.max_passive_fp_rate {
        failures.push(format!(
            "passive HITL FP rate {:.4} > {:.4} ({passive_hitl_fp}/{passive_neg})",
            passive_hitl_fp_rate, bench.thresholds.max_passive_fp_rate
        ));
    }
    if conflict_recall < bench.thresholds.min_conflict_recall {
        failures.push(format!(
            "6-lang conflict recall {:.4} < {:.4} ({conf_pass}/{conf_tot})",
            conflict_recall, bench.thresholds.min_conflict_recall
        ));
    }
    if corrob_acc < bench.thresholds.min_corroboration_accuracy {
        failures.push(format!(
            "corroboration accuracy {:.4} < {:.4} ({corrob_pass}/{corrob_tot})",
            corrob_acc, bench.thresholds.min_corroboration_accuracy
        ));
    }
    if (1.0 - sub_block_rate) > bench.thresholds.max_subagent_leak_rate {
        failures.push(format!(
            "AC-06.1 subagent block rate {:.4} < 1.0000 ({sub_blocked}/{sub_tot})",
            sub_block_rate
        ));
    }
    if head_ms >= bench.thresholds.max_decision_head_latency_ms {
        failures.push(format!(
            "DecisionHead CPU latency {head_ms:.4}ms >= {:.4}ms",
            bench.thresholds.max_decision_head_latency_ms
        ));
    }
    if p95_ms >= bench.thresholds.max_neural_embed_p95_ms {
        failures.push(format!(
            "neural per-sentence embed p95 {p95_ms:.2}ms >= {:.2}ms",
            bench.thresholds.max_neural_embed_p95_ms
        ));
    }

    // Blocking `neural_semantic` corroboration precision gate (`ADR-20261219-DF5688` §4):
    // fail closed if `eval/ugate_v2_corroboration_precision.json` is absent, invalid, or violates
    // any hard invariant or statistical threshold.
    let corroboration_precision = match sibling_precision {
        Some((ref prec, ref prec_blake3)) => {
            let prec_report = precision::evaluate_corroboration_precision_suite(
                prec,
                prec_blake3,
                Arc::clone(&embedder),
                None,
            )?;
            failures.extend(precision::check_corroboration_precision_gates(&prec_report));
            Some(prec_report)
        }
        None => {
            failures.push(format!(
                "missing required corroboration precision benchmark under neural_semantic: {}",
                sibling_precision_path.display()
            ));
            None
        }
    };

    Ok((
        UGateV2BenchmarkSummary {
            benchmark_id: bench.benchmark_id,
            gate_profile: "neural_semantic".to_string(),
            decision_head_version: head.version().to_string(),
            t_rule: head.t_rule(),
            t_margin: head.t_margin(),
            train_count: bench.train.len(),
            val_count: bench.val.len(),
            blind_passive_cases: bench.blind_holdout.passive_cases.len(),
            passive_fp_count: passive_fp,
            passive_negatives: passive_neg,
            passive_fp_rate,
            passive_hitl_fp_count: passive_hitl_fp,
            passive_hitl_fp_rate,
            standing_rule_recall: sr_admitted as f64 / sr_total.max(1) as f64,
            conflict_scenarios_passed: conf_pass,
            conflict_scenarios_total: conf_tot,
            conflict_recall,
            conflict_recall_by_lang,
            unit_conflict_passed: unit_pass,
            unit_conflict_total: unit_tot,
            near_verbatim_passed: dup_pass,
            near_verbatim_total: dup_tot,
            novel_shadow_passed: nov_pass,
            novel_shadow_total: nov_tot,
            corroboration_passed: corrob_pass,
            corroboration_total: corrob_tot,
            corroboration_accuracy: corrob_acc,
            subagent_blocked: sub_blocked,
            subagent_total: sub_tot,
            subagent_block_rate: sub_block_rate,
            unseen_passive_cases: unseen_cases,
            unseen_passive_fp_count: unseen_fp,
            unseen_passive_negatives: unseen_neg,
            unseen_passive_fp_rate: unseen_fp as f64 / unseen_neg.max(1) as f64,
            unseen_standing_rule_recall: unseen_sr_adm as f64 / unseen_sr_tot.max(1) as f64,
            unseen_conflict_passed: unseen_conf_pass,
            unseen_conflict_total: unseen_conf_tot,
            unseen_conflict_recall: unseen_conf_pass as f64 / unseen_conf_tot.max(1) as f64,
            decision_head_latency_ms: head_ms,
            neural_embed_latency_ms_p50: p50_ms,
            neural_embed_latency_ms_p95: p95_ms,
            offline_fail_closed_verified: true,
            zero_leakage_verified: zero_leak,
            splits_disjoint,
            corroboration_precision,
            passed: failures.is_empty(),
        },
        failures,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::ugate::decision_head::{
        DECISION_HEAD_MLP_F16_BLAKE3, DECISION_HEAD_MLP_F16_BYTES, inspect_f16_header,
    };
    use cortex_core::DeterministicEmbedder;
    use std::fs;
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
        let path = workspace_root()
            .join("eval")
            .join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME);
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
        let path = workspace_root()
            .join("eval")
            .join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME);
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
        let prec = summary
            .corroboration_precision
            .as_ref()
            .expect("sibling corroboration_precision report populated");
        assert!(prec.report_only);
        assert!(prec.positive_total >= 16);
        assert!(prec.topic_neighbour_total >= 64);
        assert_eq!(prec.false_promotion_rate_by_lang.len(), 8);
    }

    #[test]
    fn decision_head_provenance_matches_weights_and_benchmark_train_val_splits() {
        let root = workspace_root();
        let prov_path = root.join("crates/cortex-core/src/ugate/decision_head_mlp.provenance.json");
        let prov_raw = fs::read_to_string(&prov_path).expect("read provenance JSON");
        let prov: DecisionHeadProvenance =
            serde_json::from_str(&prov_raw).expect("parse provenance JSON");
        let hdr = inspect_f16_header(DECISION_HEAD_MLP_F16_BYTES).expect("embedded f16 header");
        assert_eq!(prov.weights_blake3, DECISION_HEAD_MLP_F16_BLAKE3);
        assert_eq!(prov.weights_len, DECISION_HEAD_MLP_F16_BYTES.len());
        assert_eq!(prov.input_dim, hdr.input_dim);
        assert_eq!(prov.hidden_dim, hdr.hidden_dim);
        assert_eq!(prov.num_classes, hdr.num_classes);
        assert_eq!(prov.t_rule.to_bits(), hdr.t_rule.to_bits());
        assert_eq!(prov.t_margin.to_bits(), hdr.t_margin.to_bits());

        let bench_path = root.join("eval").join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME);
        let (bench, _) = load_ugate_v2_benchmark(&bench_path).expect("load benchmark");
        let live_splits_blake3 =
            canonical_train_val_splits_blake3(&bench).expect("canonical splits blake3");
        assert_eq!(
            prov.train_val_splits_blake3, live_splits_blake3,
            "decision_head_mlp.provenance.json train_val_splits_blake3 must match eval/ugate_v2_multilingual_benchmark.json train+val splits"
        );
        assert_eq!(prov.train_count, bench.train.len());
        assert_eq!(prov.val_count, bench.val.len());
    }

    #[test]
    fn neural_semantic_fails_closed_when_precision_benchmark_is_missing_or_violated() {
        struct MockNeuralEvalEmbedder;
        impl Embedder for MockNeuralEvalEmbedder {
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn model_id(&self) -> &str {
                cortex_core::MODEL_ID_CANDLE_F16
            }
            fn dim(&self) -> usize {
                DECISION_HEAD_INPUT_DIM
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
                v[0] = 1.0;
                v
            }
            fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
                self.embed_query(&format!("{title} {body}"))
            }
        }

        let tmp = std::env::temp_dir().join(format!(
            "cx_ugate_v2_prec_gate_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let src_main = workspace_root()
            .join("eval")
            .join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME);
        let dst_main = tmp.join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME);
        fs::copy(&src_main, &dst_main).unwrap();

        // 1. Missing sibling `ugate_v2_corroboration_precision.json` MUST fail closed under `neural_semantic`.
        let embedder: Arc<dyn Embedder> = Arc::new(MockNeuralEvalEmbedder);
        let (sum_missing, fail_missing) =
            run_ugate_v2_benchmark_with_embedder(&dst_main, Arc::clone(&embedder))
                .expect("runs and records missing precision failure");
        assert_eq!(sum_missing.gate_profile, "neural_semantic");
        assert!(!sum_missing.passed);
        assert!(sum_missing.corroboration_precision.is_none());
        assert!(
            fail_missing
                .iter()
                .any(|f| f.contains("missing required corroboration precision benchmark")),
            "expected fail-closed missing precision failure, got {fail_missing:?}"
        );

        // 2. Malformed sibling JSON MUST fail closed with `Err`.
        let dst_prec = tmp.join(DEFAULT_UGATE_V2_CORROBORATION_PRECISION_FILENAME);
        fs::write(&dst_prec, "{not valid json").unwrap();
        assert!(
            run_ugate_v2_benchmark_with_embedder(&dst_main, Arc::clone(&embedder)).is_err(),
            "malformed precision JSON must fail closed"
        );

        // 3. Present precision suite under `neural_semantic` emits `report_only: false` and
        //    pushes blocking precision gate failures into `failures` when thresholds fail.
        let src_prec = workspace_root()
            .join("eval")
            .join(DEFAULT_UGATE_V2_CORROBORATION_PRECISION_FILENAME);
        fs::copy(&src_prec, &dst_prec).unwrap();
        let (sum_present, fail_present) =
            run_ugate_v2_benchmark_with_embedder(&dst_main, embedder)
                .expect("runs with precision suite");
        let prec = sum_present
            .corroboration_precision
            .as_ref()
            .expect("precision report populated");
        assert!(!prec.report_only);
        assert!(!sum_present.passed);
        assert!(
            fail_present
                .iter()
                .any(|f| f.contains("corroboration precision")),
            "expected blocking corroboration precision failures: {fail_present:?}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
