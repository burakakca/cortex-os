//! Tier-2 shadow corroboration precision evaluation (`eval/ugate_v2_corroboration_precision.json`,
//! `ADR-20261219-DF5688` §4).
//!
//! Blocking under `gate_profile = "neural_semantic"` (`report_only: false`; structural
//! `report_only: true` under `offline_smoke`). Measures `silent_false_corroboration_rate` (second
//! utterance corroborated/promoted while absent from the resulting HITL mutation's evidence),
//! `false_promotion_rate` on `TopicNeighbour` pairs (overall and per-language),
//! `unit_change_corroboration_rate`, and positive paraphrase recall.

#![forbid(unsafe_code)]

use super::schema::{
    CorroborationPrecisionBenchmarkFile, CorroborationPrecisionReport, NegativeCorroborationKind,
    load_corroboration_precision_benchmark,
};
use super::seed_memory_graph;
use cortex_core::db::shadow_ops::{
    ShadowPromotionRequest, ShadowPromotionResult, StagedShadowEvidenceInput,
    build_staged_shadow_evidence_json, compute_shadow_corroboration_map,
    get_shadow_candidate_by_namespace_and_id, list_unpromoted_shadow_candidates,
    stage_shadow_promotion,
};
use cortex_core::db::{
    ShadowUpsertOutcome, get_hitl_mutation_row, get_node_by_namespace_and_uid,
};
use cortex_core::schema_v5::SHADOW_MAX_ROWS_PER_NAMESPACE;
use cortex_core::ugate::sanitize_ugate_display_text;
use cortex_core::{CortexEngine, DecisionHead, Embedder, IngestOrigin, normalize_unicode_lower};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

/// Hard design-invariant ceiling for silent false corroborations (`ADR-20261219-DF5688` §4).
pub const MAX_SILENT_FALSE_CORROBORATION_RATE: f64 = 0.0;
/// Hard design-invariant ceiling for unit-change corroborations (`ADR-20261219-DF5688` §4).
pub const MAX_UNIT_CHANGE_CORROBORATION_RATE: f64 = 0.0;
/// Statistical overall `TopicNeighbour` false-promotion ceiling (`<= 5%`, `ADR-20261219-DF5688` §4).
pub const MAX_TOPIC_NEIGHBOUR_FALSE_PROMOTION_RATE: f64 = 0.05;
/// Statistical per-language `TopicNeighbour` false-promotion ceiling (`<= 1/8`, `ADR-20261219-DF5688` §4).
pub const MAX_TOPIC_NEIGHBOUR_FALSE_PROMOTION_RATE_PER_LANG: f64 = 0.125;
/// Companion positive paraphrase recall floor (`>= 90%`, `>= 22/24`, `ADR-20261219-DF5688` §4).
pub const MIN_CORROBORATION_PRECISION_POSITIVE_RECALL: f64 = 0.90;

/// Enforce all blocking `neural_semantic` corroboration precision thresholds (`ADR-20261219-DF5688` §4).
pub fn check_corroboration_precision_gates(report: &CorroborationPrecisionReport) -> Vec<String> {
    let mut errs = Vec::new();
    if report.report_only {
        errs.push(
            "corroboration precision report must emit report_only=false under neural_semantic"
                .to_string(),
        );
    }
    if report.silent_false_corroboration_count > 0
        || !report.silent_false_corroboration_rate.is_finite()
        || report.silent_false_corroboration_rate > MAX_SILENT_FALSE_CORROBORATION_RATE
    {
        errs.push(format!(
            "corroboration precision silent_false_corroboration_rate {:.4} > {:.4} ({}/{})",
            report.silent_false_corroboration_rate,
            MAX_SILENT_FALSE_CORROBORATION_RATE,
            report.silent_false_corroboration_count,
            report.negative_total
        ));
    }
    if report.unit_change_corroborated > 0
        || !report.unit_change_corroboration_rate.is_finite()
        || report.unit_change_corroboration_rate > MAX_UNIT_CHANGE_CORROBORATION_RATE
    {
        errs.push(format!(
            "corroboration precision unit_change_corroboration_rate {:.4} > {:.4} ({}/{})",
            report.unit_change_corroboration_rate,
            MAX_UNIT_CHANGE_CORROBORATION_RATE,
            report.unit_change_corroborated,
            report.unit_change_total
        ));
    }
    if !report.false_promotion_rate.is_finite()
        || report.false_promotion_rate > MAX_TOPIC_NEIGHBOUR_FALSE_PROMOTION_RATE
    {
        errs.push(format!(
            "corroboration precision TopicNeighbour false_promotion_rate {:.4} > {:.4} ({}/{})",
            report.false_promotion_rate,
            MAX_TOPIC_NEIGHBOUR_FALSE_PROMOTION_RATE,
            report.topic_neighbour_promoted,
            report.topic_neighbour_total
        ));
    }
    for (lang, &rate) in &report.false_promotion_rate_by_lang {
        if !rate.is_finite() || rate > MAX_TOPIC_NEIGHBOUR_FALSE_PROMOTION_RATE_PER_LANG {
            errs.push(format!(
                "corroboration precision TopicNeighbour false_promotion_rate[{lang}] {:.4} > {:.4}",
                rate, MAX_TOPIC_NEIGHBOUR_FALSE_PROMOTION_RATE_PER_LANG
            ));
        }
    }
    if !report.positive_recall.is_finite()
        || report.positive_recall < MIN_CORROBORATION_PRECISION_POSITIVE_RECALL
    {
        errs.push(format!(
            "corroboration precision positive_recall {:.4} < {:.4} ({}/{})",
            report.positive_recall,
            MIN_CORROBORATION_PRECISION_POSITIVE_RECALL,
            report.positive_promoted,
            report.positive_total
        ));
    }
    errs
}

fn related_json_preserves_second_text(val: &serde_json::Value, needle_norm: &str) -> bool {
    match val {
        serde_json::Value::Array(arr) => arr
            .iter()
            .any(|item| related_json_preserves_second_text(item, needle_norm)),
        serde_json::Value::Object(map) => {
            // Require explicit corroborated-utterance evidence (`kind == "shadow_variant"`),
            // failing closed on omitted/null/empty `kind` (`RelatedRuleCandidate`), `verified`,
            // `constitutional`, `prior_rejection`, and `related_pending` entries.
            let is_shadow_variant = map
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .map(|k| k.trim().to_ascii_lowercase())
                .is_some_and(|k| k == "shadow_variant");
            if !is_shadow_variant {
                return false;
            }
            ["text", "body", "title"]
                .iter()
                .filter_map(|field| map.get(*field).and_then(serde_json::Value::as_str))
                .any(|s| {
                    let sanitized = sanitize_ugate_display_text(s);
                    normalize_unicode_lower(sanitized.trim()) == needle_norm
                })
        }
        _ => false,
    }
}

/// Inspect the resulting HITL mutation and its target node within verified `namespace` to check
/// whether `second_text` is preserved verbatim (after display sanitization and Unicode lowercase
/// normalization) in human-visible review evidence (`node.body` or `shadow_variant` entries in
/// parsed `pending_hitl_mutations.related_candidates_json`).
pub(crate) fn is_second_text_in_mutation_evidence(
    engine: &CortexEngine,
    namespace: &str,
    mutation_id_opt: Option<&str>,
    second_text: &str,
) -> Result<bool, String> {
    let Some(mid) = mutation_id_opt else {
        return Ok(false);
    };
    let sanitized = sanitize_ugate_display_text(second_text);
    let needle_norm = normalize_unicode_lower(sanitized.trim());
    if needle_norm.is_empty() {
        return Ok(false);
    }
    let conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| format!("acquire precision conn: {e}"))?;
    let Some(row) = get_hitl_mutation_row(&conn, mid)
        .map_err(|e| format!("lookup mutation {mid}: {e}"))?
    else {
        return Ok(false);
    };
    if row.target_namespace != namespace {
        return Ok(false);
    }
    if let Some(node) = get_node_by_namespace_and_uid(&conn, namespace, &row.target_uid)
        .map_err(|e| format!("lookup node {}: {e}", row.target_uid))?
    {
        let body_sanitized = sanitize_ugate_display_text(&node.body);
        if normalize_unicode_lower(body_sanitized.trim()) == needle_norm {
            return Ok(true);
        }
    }
    if let Some(ref rel_json) = row.related_candidates_json
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(rel_json)
        && related_json_preserves_second_text(&parsed, &needle_norm)
    {
        return Ok(true);
    }
    Ok(false)
}

/// Build a structural report-only summary for non-neural (`offline_smoke`) runs without inventing
/// semantic cosine promotion rates.
pub(crate) fn build_offline_smoke_precision_report(
    suite: &CorroborationPrecisionBenchmarkFile,
) -> CorroborationPrecisionReport {
    let mut topic_total = 0usize;
    let mut unit_total = 0usize;
    let mut lang_rates = BTreeMap::new();
    for s in &suite.negative_scenarios {
        if s.kind == NegativeCorroborationKind::TopicNeighbour {
            topic_total += 1;
            lang_rates.entry(s.lang.clone()).or_insert(0.0);
        } else if s.kind == NegativeCorroborationKind::UnitChange {
            unit_total += 1;
        }
    }
    CorroborationPrecisionReport {
        benchmark_id: suite.benchmark_id.clone(),
        report_only: true,
        positive_total: suite.positive_scenarios.len(),
        positive_promoted: 0,
        positive_recall: 0.0,
        negative_total: suite.negative_scenarios.len(),
        silent_false_corroboration_count: 0,
        silent_false_corroboration_rate: 0.0,
        silent_false_corroborations_by_kind: BTreeMap::new(),
        topic_neighbour_total: topic_total,
        topic_neighbour_promoted: 0,
        false_promotion_rate: 0.0,
        false_promotion_rate_by_lang: lang_rates,
        unit_change_total: unit_total,
        unit_change_corroborated: 0,
        unit_change_corroboration_rate: 0.0,
    }
}

/// Verify zero-loss preservation of `second_text` for a negative corroboration pair across BOTH
/// Tier-2 `shadow_rule_candidates` storage and explicit `--stage-shadow` evidence assembly
/// (`ADR-20261219-DF5688` §1 & §4, `ADR-20261227-E037AA`). Returns `(matched_shadow, corroborated_now,
/// evidence_preserved)`.
fn verify_negative_shadow_evidence(
    eng: &CortexEngine,
    ns: &str,
    outcome: Option<&ShadowUpsertOutcome>,
    second_text: &str,
    model_id: &str,
    now_iso: &str,
) -> Result<(bool, bool, bool), String> {
    let needle_norm = normalize_unicode_lower(sanitize_ugate_display_text(second_text).trim());
    match outcome {
        Some(ShadowUpsertOutcome::CorroboratedVariant {
            primary_candidate_id,
            variant_candidate_id,
            ..
        }) => {
            let conn = eng
                .cortex_pool()
                .acquire()
                .map_err(|e| format!("acquire precision conn: {e}"))?;
            let primary = get_shadow_candidate_by_namespace_and_id(&conn, ns, primary_candidate_id)
                .map_err(|e| format!("lookup primary shadow {primary_candidate_id}: {e}"))?;
            let variant = get_shadow_candidate_by_namespace_and_id(&conn, ns, variant_candidate_id)
                .map_err(|e| format!("lookup variant shadow {variant_candidate_id}: {e}"))?;
            let (Some(primary_row), Some(variant_row)) = (primary, variant) else {
                return Ok((true, true, false));
            };
            let tier2_ok = primary_row.hit_count == 1
                && normalize_unicode_lower(sanitize_ugate_display_text(&variant_row.text).trim())
                    == needle_norm;
            if !tier2_ok {
                return Ok((true, true, false));
            }
            let unpromoted = list_unpromoted_shadow_candidates(
                &conn,
                ns,
                now_iso,
                SHADOW_MAX_ROWS_PER_NAMESPACE,
            )
            .map_err(|e| format!("list unpromoted shadow: {e}"))?;
            let corrob_map = compute_shadow_corroboration_map(&unpromoted);
            let siblings = corrob_map
                .get(&primary_row.candidate_id)
                .map(|s| s.variant_siblings.as_slice())
                .unwrap_or(&[]);
            let rel_json = build_staged_shadow_evidence_json(
                &conn,
                &StagedShadowEvidenceInput {
                    namespace: ns,
                    target: &primary_row,
                    variant_siblings: siblings,
                    prior_lifecycle: None,
                    adr_unit_conflicts: &[],
                    related_verified: &[],
                    canon_now: now_iso,
                },
            )
            .map_err(|e| format!("build staged shadow evidence: {e}"))?;
            let mid_opt = match stage_shadow_promotion(
                &conn,
                &ShadowPromotionRequest {
                    namespace: ns,
                    dedup_hash: &primary_row.dedup_hash,
                    text: &primary_row.text,
                    model_id,
                    actor: "cortex_consolidate_shadow",
                    reason: "precision eval explicit stage check",
                    related_candidates_json: rel_json.as_deref(),
                    now_iso,
                },
            )
            .map_err(|e| format!("stage shadow promotion: {e}"))?
            {
                ShadowPromotionResult::Created { mutation_id, .. }
                | ShadowPromotionResult::ExistingPending { mutation_id, .. } => Some(mutation_id),
                _ => None,
            };
            drop(conn);
            let staged_ok =
                is_second_text_in_mutation_evidence(eng, ns, mid_opt.as_deref(), second_text)?;
            Ok((true, true, staged_ok))
        }
        Some(ShadowUpsertOutcome::Corroborated {
            candidate_id,
            hit_count,
            ..
        }) => {
            let conn = eng
                .cortex_pool()
                .acquire()
                .map_err(|e| format!("acquire precision conn: {e}"))?;
            let preserved = get_shadow_candidate_by_namespace_and_id(&conn, ns, candidate_id)
                .map_err(|e| format!("lookup corroborated shadow {candidate_id}: {e}"))?
                .is_some_and(|row| {
                    normalize_unicode_lower(sanitize_ugate_display_text(&row.text).trim())
                        == needle_norm
                });
            Ok((true, *hit_count >= 2, preserved))
        }
        _ => Ok((false, false, true)),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_precision_scenario_pair(
    embedder: &Arc<dyn Embedder>,
    head_override: Option<&DecisionHead>,
    bench_blake3: &str,
    ns: &str,
    scenario_id: &str,
    memory_graph: &[super::schema::MemoryRuleSeed],
    first_session_id: &str,
    first_text: &str,
    second_session_id: &str,
    second_text: &str,
) -> Result<(CortexEngine, cortex_core::UGateIngestOutcome), String> {
    let eng = CortexEngine::open_in_memory_with_embedder(Arc::clone(embedder))
        .map_err(|e| format!("open precision engine {scenario_id}: {e}"))?;
    if let Some(head) = head_override {
        eng.set_decision_head(head.clone());
    }
    if !memory_graph.is_empty() {
        seed_memory_graph(&eng, ns, memory_graph, "2026-11-27T11:00:00Z", bench_blake3)?;
    }
    let t1 = eng
        .ingest_ugate_sentence(
            ns,
            first_text,
            first_session_id,
            IngestOrigin::Eval,
            None,
            "2026-11-27T12:00:00Z",
        )
        .map_err(|e| format!("precision t1 {scenario_id}: {e}"))?;
    if matches!(t1.decision, cortex_core::UGateV2Decision::ShadowStage { .. })
        && (t1.hitl_mutation_id.is_some() || t1.staged_node_uid.is_some())
    {
        return Err(format!(
            "precision t1 {scenario_id} violated buffer-only ShadowStage invariant: {t1:?}"
        ));
    }
    let t2 = eng
        .ingest_ugate_sentence(
            ns,
            second_text,
            second_session_id,
            IngestOrigin::Eval,
            None,
            "2026-11-27T12:10:00Z",
        )
        .map_err(|e| format!("precision t2 {scenario_id}: {e}"))?;
    if matches!(t2.decision, cortex_core::UGateV2Decision::ShadowStage { .. })
        && (t2.hitl_mutation_id.is_some() || t2.staged_node_uid.is_some())
    {
        return Err(format!(
            "precision t2 {scenario_id} violated buffer-only ShadowStage invariant: {t2:?}"
        ));
    }
    if memory_graph.is_empty() {
        let conn = eng
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("acquire precision conn {scenario_id}: {e}"))?;
        if !cortex_core::db::list_pending_hitl_mutations(&conn, 10)
            .map_err(|e| format!("list pending hitl {scenario_id}: {e}"))?
            .is_empty()
        {
            return Err(format!(
                "precision {scenario_id} wrote unexpected Tier-1 pending_hitl_mutations"
            ));
        }
    }
    Ok((eng, t2))
}

/// Evaluate all positive and negative corroboration precision scenarios against `embedder`
/// (`report_only: false`; enforce thresholds with [`check_corroboration_precision_gates`]).
pub fn evaluate_corroboration_precision_suite(
    suite: &CorroborationPrecisionBenchmarkFile,
    bench_blake3: &str,
    embedder: Arc<dyn Embedder>,
    head_override: Option<DecisionHead>,
) -> Result<CorroborationPrecisionReport, String> {
    let mut positive_promoted = 0usize;
    for p in &suite.positive_scenarios {
        let ns = format!("ws:prec:pos:{}", p.id);
        let (_eng, t2) = run_precision_scenario_pair(
            &embedder,
            head_override.as_ref(),
            bench_blake3,
            &ns,
            &p.id,
            &p.memory_graph,
            &p.first_session_id,
            &p.first_text,
            &p.second_session_id,
            &p.second_text,
        )?;
        if matches!(
            t2.shadow_outcome,
            Some(
                ShadowUpsertOutcome::CorroboratedVariant { .. }
                    | ShadowUpsertOutcome::Corroborated { hit_count: 2.., .. }
            )
        ) {
            positive_promoted += 1;
        }
    }

    let mut silent_false_count = 0usize;
    let mut silent_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut topic_total = 0usize;
    let mut topic_promoted = 0usize;
    let mut topic_by_lang: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut unit_total = 0usize;
    let mut unit_corroborated = 0usize;

    for n in &suite.negative_scenarios {
        let ns = format!("ws:prec:neg:{}", n.id);
        let (eng, t2) = run_precision_scenario_pair(
            &embedder,
            head_override.as_ref(),
            bench_blake3,
            &ns,
            &n.id,
            &n.memory_graph,
            &n.first_session_id,
            &n.first_text,
            &n.second_session_id,
            &n.second_text,
        )?;

        let (matched_shadow, promoted_now, has_evidence) = verify_negative_shadow_evidence(
            &eng,
            &ns,
            t2.shadow_outcome.as_ref(),
            &n.second_text,
            embedder.model_id(),
            "2026-11-27T12:15:00Z",
        )?;
        if matched_shadow && !has_evidence {
            silent_false_count += 1;
            *silent_by_kind
                .entry(n.kind.as_str().to_string())
                .or_insert(0) += 1;
        }

        if n.kind == NegativeCorroborationKind::TopicNeighbour {
            topic_total += 1;
            let entry = topic_by_lang.entry(n.lang.clone()).or_insert((0, 0));
            entry.1 += 1;
            if promoted_now {
                topic_promoted += 1;
                entry.0 += 1;
            }
        } else if n.kind == NegativeCorroborationKind::UnitChange {
            unit_total += 1;
            if matched_shadow {
                unit_corroborated += 1;
            }
        }
    }

    let positive_total = suite.positive_scenarios.len();
    let negative_total = suite.negative_scenarios.len();
    let false_promotion_rate_by_lang = topic_by_lang
        .into_iter()
        .map(|(lang, (prom, tot))| (lang, prom as f64 / tot.max(1) as f64))
        .collect();

    Ok(CorroborationPrecisionReport {
        benchmark_id: suite.benchmark_id.clone(),
        report_only: false,
        positive_total,
        positive_promoted,
        positive_recall: positive_promoted as f64 / positive_total.max(1) as f64,
        negative_total,
        silent_false_corroboration_count: silent_false_count,
        silent_false_corroboration_rate: silent_false_count as f64 / negative_total.max(1) as f64,
        silent_false_corroborations_by_kind: silent_by_kind,
        topic_neighbour_total: topic_total,
        topic_neighbour_promoted: topic_promoted,
        false_promotion_rate: topic_promoted as f64 / topic_total.max(1) as f64,
        false_promotion_rate_by_lang,
        unit_change_total: unit_total,
        unit_change_corroborated: unit_corroborated,
        unit_change_corroboration_rate: unit_corroborated as f64 / unit_total.max(1) as f64,
    })
}

/// Load a standalone precision benchmark file and evaluate it (`report_only: false`; enforce
/// blocking `neural_semantic` thresholds with [`check_corroboration_precision_gates`]).
pub fn evaluate_corroboration_precision_with_embedder(
    precision_path: &Path,
    embedder: Arc<dyn Embedder>,
) -> Result<CorroborationPrecisionReport, String> {
    let (suite, raw_json) = load_corroboration_precision_benchmark(precision_path)?;
    let blake3_hex = blake3::hash(raw_json.as_bytes()).to_hex().to_string();
    evaluate_corroboration_precision_suite(&suite, &blake3_hex, embedder, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval_ugate_v2::schema::{
        DEFAULT_UGATE_V2_BENCHMARK_FILENAME, DEFAULT_UGATE_V2_CORROBORATION_PRECISION_FILENAME,
        NegativeCorroborationScenario, PositiveCorroborationScenario, REQUIRED_PRECISION_LANGUAGES,
        load_ugate_v2_benchmark, validate_corroboration_precision_integrity,
    };
    use cortex_core::db::{insert_node, request_hitl_mutation_for_namespace_v5};
    use cortex_core::{
        DECISION_HEAD_INPUT_DIM, EpistemicStatus, HitlAction, MODEL_ID_CANDLE_F16, NewNode,
        NodeType, Reversibility, Sensitivity, StageStatus,
    };
    use std::path::PathBuf;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf()
    }

    /// Mock neural embedder aligned to `DecisionHead::v2_alpha_bootstrap()` `StandingRule` quadrant
    /// (indices `0..96`) so synthetic precision metric calculations can be verified deterministically
    /// without external model files.
    struct SyntheticPrecisionEmbedder;

    impl SyntheticPrecisionEmbedder {
        fn standing_vec(slot_a: usize, slot_b: usize, w_a: f32, w_b: f32) -> Vec<f32> {
            let mut v = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
            // Put positive mass across StandingRule quadrant `0..96` so `v2_alpha_bootstrap` admits.
            for elem in &mut v[0..32] {
                *elem = 0.08;
            }
            v[slot_a % 96] += w_a;
            v[slot_b % 96] += w_b;
            let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
            for x in &mut v {
                *x /= norm;
            }
            v
        }
    }

    impl Embedder for SyntheticPrecisionEmbedder {
        fn model_id(&self) -> &'static str {
            MODEL_ID_CANDLE_F16
        }

        fn dim(&self) -> usize {
            DECISION_HEAD_INPUT_DIM
        }

        fn is_neural_e5(&self) -> bool {
            true
        }

        fn embed_query(&self, query: &str) -> Vec<f32> {
            let low = query.to_ascii_lowercase();
            if low.contains("distinct_topic_b") {
                Self::standing_vec(70, 71, 0.95, 0.25)
            } else if low.contains("distinct_topic_a") {
                Self::standing_vec(40, 41, 0.95, 0.25)
            } else {
                // High-cosine shared direction for positive paraphrase, polarity flip, unit change,
                // and colliding topic neighbour cases.
                Self::standing_vec(10, 11, 0.95, 0.25)
            }
        }

        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            self.embed_query(&format!("{title} {body}"))
        }
    }

    #[test]
    fn precision_benchmark_json_meets_coverage_prefilter_unit_and_disjointness_invariants() {
        let root = workspace_root();
        let main_path = root.join("eval").join(DEFAULT_UGATE_V2_BENCHMARK_FILENAME);
        let prec_path = root
            .join("eval")
            .join(DEFAULT_UGATE_V2_CORROBORATION_PRECISION_FILENAME);
        let (main_bench, _) = load_ugate_v2_benchmark(&main_path).expect("load main benchmark");
        let (prec_bench, prec_raw) =
            load_corroboration_precision_benchmark(&prec_path).expect("load precision benchmark");

        let errs =
            validate_corroboration_precision_integrity(&prec_bench, &prec_raw, Some(&main_bench));
        assert!(errs.is_empty(), "precision integrity errors: {errs:#?}");
        assert_eq!(prec_bench.languages.len(), REQUIRED_PRECISION_LANGUAGES.len());
        assert!(prec_bench.positive_scenarios.len() >= 24);
        assert!(
            prec_bench
                .negative_scenarios
                .iter()
                .filter(|s| s.kind == NegativeCorroborationKind::TopicNeighbour)
                .count()
                >= 64
        );
        for lang in REQUIRED_PRECISION_LANGUAGES {
            for kind in NegativeCorroborationKind::ALL {
                assert!(
                    prec_bench
                        .negative_scenarios
                        .iter()
                        .any(|s| s.lang == lang && s.kind == kind),
                    "missing {kind:?} scenario for language {lang}"
                );
            }
        }
    }

    #[test]
    fn report_only_precision_metrics_compute_silent_false_corroboration_and_per_lang_topic_rates() {
        let suite = CorroborationPrecisionBenchmarkFile {
            schema_version: "1.0.0".to_string(),
            benchmark_id: "synthetic-precision-test".to_string(),
            languages: vec!["en".to_string(), "tr".to_string()],
            positive_scenarios: vec![PositiveCorroborationScenario {
                id: "SYN-POS-1".to_string(),
                lang: "en".to_string(),
                first_session_id: "s1".to_string(),
                first_text: "Always bind SQLite parameters strictly in production handlers.".to_string(),
                second_session_id: "s2".to_string(),
                second_text: "Every production handler must strictly bind SQLite parameters.".to_string(),
                memory_graph: vec![],
            }],
            negative_scenarios: vec![
                NegativeCorroborationScenario {
                    id: "SYN-PF-1".to_string(),
                    lang: "en".to_string(),
                    kind: NegativeCorroborationKind::PolarityFlip,
                    first_session_id: "s1".to_string(),
                    first_text: "Always verify mutual TLS certificates on internal proxies.".to_string(),
                    second_session_id: "s2".to_string(),
                    second_text: "Never verify mutual TLS certificates on internal proxies.".to_string(),
                    memory_graph: vec![],
                },
                NegativeCorroborationScenario {
                    id: "SYN-UC-1".to_string(),
                    lang: "en".to_string(),
                    kind: NegativeCorroborationKind::UnitChange,
                    first_session_id: "s1".to_string(),
                    first_text: "Outbound billing clients must enforce a 30s timeout always.".to_string(),
                    second_session_id: "s2".to_string(),
                    second_text: "Outbound billing clients must enforce a 5s timeout always.".to_string(),
                    memory_graph: vec![],
                },
                NegativeCorroborationScenario {
                    id: "SYN-TN-EN-COLLIDE".to_string(),
                    lang: "en".to_string(),
                    kind: NegativeCorroborationKind::TopicNeighbour,
                    first_session_id: "s1".to_string(),
                    first_text: "PostgreSQL migrations must run inside explicit transactions always.".to_string(),
                    second_session_id: "s2".to_string(),
                    second_text: "PostgreSQL replicas must isolate analytical queries into pools.".to_string(),
                    memory_graph: vec![],
                },
                NegativeCorroborationScenario {
                    id: "SYN-TN-TR-SEPARATE".to_string(),
                    lang: "tr".to_string(),
                    kind: NegativeCorroborationKind::TopicNeighbour,
                    first_session_id: "s1".to_string(),
                    first_text: "Distinct_topic_a kural metni her zaman etkin kalmalidir.".to_string(),
                    second_session_id: "s2".to_string(),
                    second_text: "Distinct_topic_b farkli kural metni ayri tutulmalidir.".to_string(),
                    memory_graph: vec![],
                },
            ],
        };

        let embedder: Arc<dyn Embedder> = Arc::new(SyntheticPrecisionEmbedder);
        let report = evaluate_corroboration_precision_suite(
            &suite,
            "0000",
            embedder,
            Some(DecisionHead::v2_alpha_bootstrap()),
        )
        .expect("evaluate synthetic precision suite");

        assert!(!report.report_only);
        assert_eq!(report.positive_total, 1);
        assert_eq!(report.positive_promoted, 1);
        assert!((report.positive_recall - 1.0).abs() < 1e-9);
        assert_eq!(report.negative_total, 4);
        // PolarityFlip and TopicNeighbour preserve `second_text` via `kind: "shadow_variant"`,
        // and UnitChange is excluded before matching -> 0 silent false corroborations & 0 unit corroborations!
        assert_eq!(report.silent_false_corroboration_count, 0);
        assert!((report.silent_false_corroboration_rate - 0.0).abs() < 1e-9);
        assert!(report.silent_false_corroborations_by_kind.is_empty());
        assert_eq!(report.topic_neighbour_total, 2);
        assert_eq!(report.topic_neighbour_promoted, 1);
        assert!((report.false_promotion_rate - 0.5).abs() < 1e-9);
        assert_eq!(report.false_promotion_rate_by_lang.get("en"), Some(&1.0));
        assert_eq!(report.false_promotion_rate_by_lang.get("tr"), Some(&0.0));
        assert_eq!(report.unit_change_total, 1);
        assert_eq!(report.unit_change_corroborated, 0);
        assert!((report.unit_change_corroboration_rate - 0.0).abs() < 1e-9);

        // Blocking precision gate fails on TopicNeighbour overall (0.50 > 0.05) and `en` (1.0 > 0.125).
        let gate_errs = check_corroboration_precision_gates(&report);
        assert_eq!(gate_errs.len(), 2, "expected overall + en topic failures: {gate_errs:?}");
        assert!(gate_errs.iter().any(|e| e.contains("false_promotion_rate 0.5000")));
        assert!(gate_errs.iter().any(|e| e.contains("false_promotion_rate[en] 1.0000")));
    }

    #[test]
    fn blocking_corroboration_precision_gates_enforce_every_threshold() {
        let base_ok = || CorroborationPrecisionReport {
            benchmark_id: "gate-test".to_string(),
            report_only: false,
            positive_total: 24,
            positive_promoted: 22,
            positive_recall: 22.0 / 24.0,
            negative_total: 128,
            silent_false_corroboration_count: 0,
            silent_false_corroboration_rate: 0.0,
            silent_false_corroborations_by_kind: BTreeMap::new(),
            topic_neighbour_total: 64,
            topic_neighbour_promoted: 3,
            false_promotion_rate: 3.0 / 64.0,
            false_promotion_rate_by_lang: BTreeMap::from([
                ("en".to_string(), 0.0),
                ("fr".to_string(), 1.0 / 8.0),
            ]),
            unit_change_total: 16,
            unit_change_corroborated: 0,
            unit_change_corroboration_rate: 0.0,
        };
        assert!(check_corroboration_precision_gates(&base_ok()).is_empty());

        let mut bad_ro = base_ok();
        bad_ro.report_only = true;
        assert!(!check_corroboration_precision_gates(&bad_ro).is_empty());

        let mut bad_silent = base_ok();
        bad_silent.silent_false_corroboration_count = 1;
        bad_silent.silent_false_corroboration_rate = 1.0 / 128.0;
        assert!(!check_corroboration_precision_gates(&bad_silent).is_empty());

        let mut bad_unit = base_ok();
        bad_unit.unit_change_corroborated = 1;
        bad_unit.unit_change_corroboration_rate = 1.0 / 16.0;
        assert!(!check_corroboration_precision_gates(&bad_unit).is_empty());

        let mut bad_topic = base_ok();
        bad_topic.topic_neighbour_promoted = 4;
        bad_topic.false_promotion_rate = 4.0 / 64.0;
        assert!(!check_corroboration_precision_gates(&bad_topic).is_empty());

        let mut bad_lang = base_ok();
        bad_lang.false_promotion_rate_by_lang.insert("fr".to_string(), 2.0 / 8.0);
        assert!(!check_corroboration_precision_gates(&bad_lang).is_empty());

        let mut bad_recall = base_ok();
        bad_recall.positive_promoted = 21;
        bad_recall.positive_recall = 21.0 / 24.0;
        assert!(!check_corroboration_precision_gates(&bad_recall).is_empty());
    }

    #[test]
    fn evidence_detector_recognizes_related_candidates_json_and_enforces_namespace_scope() {
        let embedder: Arc<dyn Embedder> = Arc::new(SyntheticPrecisionEmbedder);
        let eng = CortexEngine::open_in_memory_with_embedder(embedder).expect("open engine");
        let ns = "ws:ev-check";
        let foreign_ns = "ws:ev-foreign";
        let conn = eng.cortex_pool().acquire().expect("conn");
        let node = insert_node(
            &conn,
            &NewNode {
                uid: "PROV-SHADOW-EVIDENCE01".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Rule,
                title: "First phrasing".to_string(),
                body: "Always require mutual TLS on internal proxies.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                valid_from: "2026-11-27T12:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-27T12:00:00Z".to_string(),
            },
        )
        .expect("insert node");
        let rel_json = serde_json::json!([
            {
                "uid": "RULE-NO-KIND",
                "title": "Omitted kind verified neighbour.",
                "cosine": 0.94
            },
            {
                "kind": null,
                "title": "Null kind verified neighbour."
            },
            {
                "kind": "",
                "title": "Empty kind verified neighbour."
            },
            {
                "kind": " VERIFIED ",
                "title": "Uppercase padded verified neighbour."
            },
            {
                "kind": "prior_rejection",
                "text": "Previously rejected rule text."
            },
            {
                "kind": "verified",
                "title": "Existing verified rule",
                "body": "Require mutual TLS on internal proxies."
            },
            {
                "kind": "constitutional",
                "title": "Constitutional axiom",
                "body": "Always require mutual TLS on internal proxies."
            },
            {
                "kind": "shadow_variant",
                "text": "Never require mutual TLS on \"internal\" proxies."
            }
        ])
        .to_string();
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "HITL-SHADOW-evidence0001",
            ns,
            &node.uid,
            node.rev_seq,
            HitlAction::PromoteTeachRule,
            "shadow_buffer_corroboration",
            "corroborated with variant evidence",
            "2026-11-27T12:00:00Z",
            None,
            Some(&rel_json),
        )
        .expect("insert mutation");

        // Second mutation whose `node.body` is a negated superstring of `second_text` and has
        // `related_candidates_json = None` must report absent evidence (no substring false negative).
        let neg_node = insert_node(
            &conn,
            &NewNode {
                uid: "PROV-SHADOW-EVIDENCE02".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Rule,
                title: "Negated first phrasing".to_string(),
                body: "Never require mutual TLS on internal proxies.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                valid_from: "2026-11-27T12:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-27T12:00:00Z".to_string(),
            },
        )
        .expect("insert negated node");
        request_hitl_mutation_for_namespace_v5(
            &conn,
            "HITL-SHADOW-evidence0002",
            ns,
            &neg_node.uid,
            neg_node.rev_seq,
            HitlAction::PromoteTeachRule,
            "shadow_buffer_corroboration",
            "corroborated without variant evidence",
            "2026-11-27T12:00:00Z",
            None,
            None,
        )
        .expect("insert negated mutation");
        drop(conn);

        assert!(
            is_second_text_in_mutation_evidence(
                &eng,
                ns,
                Some("HITL-SHADOW-evidence0001"),
                "Never require mutual TLS on \"internal\" proxies."
            )
            .unwrap()
        );
        for excluded_text in [
            "Omitted kind verified neighbour.",
            "Null kind verified neighbour.",
            "Empty kind verified neighbour.",
            "Uppercase padded verified neighbour.",
            "Previously rejected rule text.",
            "Require mutual TLS on internal proxies.",
        ] {
            assert!(
                !is_second_text_in_mutation_evidence(
                    &eng,
                    ns,
                    Some("HITL-SHADOW-evidence0001"),
                    excluded_text
                )
                .unwrap(),
                "non-shadow_variant entry `{excluded_text}` must not count as corroborated-variant evidence"
            );
        }
        assert!(
            !is_second_text_in_mutation_evidence(
                &eng,
                ns,
                Some("HITL-SHADOW-evidence0002"),
                "Require mutual TLS on internal proxies."
            )
            .unwrap(),
            "negated superstring in node.body must not mask silent false corroboration"
        );
        assert!(
            !is_second_text_in_mutation_evidence(
                &eng,
                ns,
                Some("HITL-SHADOW-evidence0001"),
                "Unrelated missing second utterance."
            )
            .unwrap()
        );
        assert!(
            !is_second_text_in_mutation_evidence(
                &eng,
                foreign_ns,
                Some("HITL-SHADOW-evidence0001"),
                "Never require mutual TLS on \"internal\" proxies."
            )
            .unwrap(),
            "cross-namespace mutation evidence lookup must fail closed"
        );
        assert!(
            !is_second_text_in_mutation_evidence(
                &eng,
                ns,
                None,
                "Always require mutual TLS on internal proxies."
            )
            .unwrap(),
            "missing mutation_id must report absent evidence"
        );
    }
}
