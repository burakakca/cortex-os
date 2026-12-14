//! Schema definitions, canonical split hashing, provenance verification, and integrity checks
//! for the multilingual U-Gate v2 benchmark (`ADR-0008`, `ADR-0029`, `ADR-0030`).

#![forbid(unsafe_code)]

use cortex_core::util::write_canonical_json_bytes;
use cortex_core::{IntentClass, normalize_unicode_lower};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

pub const DEFAULT_UGATE_V2_BENCHMARK_FILENAME: &str = "ugate_v2_multilingual_benchmark.json";
pub const REQUIRED_LANGUAGES: [&str; 6] = ["en", "tr", "de", "fr", "ja", "zh"];
pub const REQUIRED_UNSEEN_LANGUAGES: [&str; 4] = ["es", "ko", "ru", "ar"];

#[derive(Debug, Clone, Deserialize)]
pub struct UGateV2BenchmarkFile {
    pub schema_version: String,
    pub benchmark_id: String,
    pub languages: Vec<String>,
    pub thresholds: UGateV2Thresholds,
    pub train: Vec<LabeledUtterance>,
    pub val: Vec<LabeledUtterance>,
    pub blind_holdout: BlindHoldoutSuite,
    #[serde(default)]
    pub unseen_language_holdout: Option<UnseenLanguageHoldoutSuite>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
pub struct UnseenLanguageHoldoutSuite {
    pub languages: Vec<String>,
    pub passive_cases: Vec<PassiveHoldoutCase>,
    pub routing_scenarios: Vec<RoutingHoldoutScenario>,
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
pub struct DecisionHeadProvenanceMetrics {
    pub val_recall: f64,
    pub val_fp_rate: f64,
    pub blind_passive_fp_rate: Option<f64>,
    pub blind_standing_rule_recall: Option<f64>,
    pub unseen_passive_fp_rate: Option<f64>,
    pub unseen_standing_rule_recall: Option<f64>,
    pub perturbation_agreement_at_013: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionHeadProvenance {
    pub schema_version: String,
    pub weights_file: String,
    pub weights_blake3: String,
    pub weights_len: usize,
    pub input_dim: usize,
    pub hidden_dim: usize,
    pub num_classes: usize,
    pub architecture: String,
    pub t_rule: f32,
    pub t_margin: f32,
    pub train_val_splits_blake3: String,
    pub benchmark_file_blake3: String,
    pub benchmark_id: String,
    pub train_count: usize,
    pub val_count: usize,
    pub rng_seeds: Vec<String>,
    pub embedder_model_id: String,
    pub metrics: DecisionHeadProvenanceMetrics,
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
    #[serde(default)]
    pub unseen_passive_cases: usize,
    #[serde(default)]
    pub unseen_passive_fp_count: usize,
    #[serde(default)]
    pub unseen_passive_negatives: usize,
    #[serde(default)]
    pub unseen_passive_fp_rate: f64,
    #[serde(default)]
    pub unseen_standing_rule_recall: f64,
    #[serde(default)]
    pub unseen_conflict_passed: usize,
    #[serde(default)]
    pub unseen_conflict_total: usize,
    #[serde(default)]
    pub unseen_conflict_recall: f64,
    pub decision_head_latency_ms: f64,
    pub neural_embed_latency_ms_p50: f64,
    pub neural_embed_latency_ms_p95: f64,
    pub offline_fail_closed_verified: bool,
    pub zero_leakage_verified: bool,
    pub splits_disjoint: bool,
    pub passed: bool,
}

pub fn load_ugate_v2_benchmark(path: &Path) -> Result<(UGateV2BenchmarkFile, String), String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let parsed: UGateV2BenchmarkFile = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid U-Gate v2 benchmark JSON {}: {e}", path.display()))?;
    Ok((parsed, raw))
}

/// Compute the canonical BLAKE3 digest strictly over the `train` and `val` splits (`ADR-0029` §2)
/// so expanding blind or unseen holdouts never churns calibration digests.
pub fn canonical_train_val_splits_blake3(bench: &UGateV2BenchmarkFile) -> Result<String, String> {
    let payload = serde_json::json!({
        "train": bench.train,
        "val": bench.val,
    });
    let mut canonical = Vec::with_capacity(64 * 1024);
    write_canonical_json_bytes(&payload, &mut canonical);
    Ok(blake3::hash(&canonical).to_hex().to_string())
}

fn collect_routing_texts(scenarios: &[RoutingHoldoutScenario], out: &mut HashSet<String>, errs: &mut Vec<String>) {
    for s in scenarios {
        if s.memory_graph.len() != 5 {
            errs.push(format!(
                "routing {} memory_graph.len()={} != 5",
                s.id,
                s.memory_graph.len()
            ));
        }
        out.insert(normalize_unicode_lower(&s.incoming_text));
        for m in &s.memory_graph {
            out.insert(normalize_unicode_lower(&m.body));
        }
    }
}

/// Validate strict `train`/`val`/`blind_holdout`/`unseen_language_holdout` disjointness,
/// zero language overlap between seen and unseen splits, zero static cosine floats,
/// balanced coverage across seen/unseen languages, and `top_k == 5` verified rule graphs.
pub fn validate_benchmark_integrity(bench: &UGateV2BenchmarkFile, raw_json: &str) -> Vec<String> {
    let mut errs = Vec::new();
    if raw_json.contains("raw_cos") {
        errs.push("benchmark JSON must not contain static raw_cos fields".to_string());
    }
    let seen_langs: HashSet<&str> = bench.languages.iter().map(String::as_str).collect();
    for lang in REQUIRED_LANGUAGES {
        if !seen_langs.contains(lang) {
            errs.push(format!("missing language {lang}"));
        }
        if !bench.train.iter().any(|u| u.lang == lang) {
            errs.push(format!("train missing {lang}"));
        }
        if !bench.val.iter().any(|u| u.lang == lang) {
            errs.push(format!("val missing {lang}"));
        }
        if !bench.blind_holdout.passive_cases.iter().any(|c| c.lang == lang) {
            errs.push(format!("passive missing {lang}"));
        }
        if !bench
            .blind_holdout
            .routing_scenarios
            .iter()
            .any(|s| s.lang == lang && s.scenario_kind == "polarity_conflict")
        {
            errs.push(format!("routing missing polarity_conflict for {lang}"));
        }
        if !bench
            .blind_holdout
            .routing_scenarios
            .iter()
            .any(|s| s.lang == lang && s.scenario_kind == "unit_conflict")
        {
            errs.push(format!("routing missing unit_conflict for {lang}"));
        }
        if !bench
            .blind_holdout
            .corroboration_scenarios
            .iter()
            .any(|c| c.lang == lang)
        {
            errs.push(format!("corroboration missing {lang}"));
        }
    }

    let mut seen_ids = HashSet::new();
    for id in bench
        .train
        .iter()
        .map(|u| u.id.as_str())
        .chain(bench.val.iter().map(|u| u.id.as_str()))
        .chain(bench.blind_holdout.passive_cases.iter().map(|c| c.id.as_str()))
        .chain(bench.blind_holdout.routing_scenarios.iter().map(|s| s.id.as_str()))
        .chain(bench.blind_holdout.corroboration_scenarios.iter().map(|c| c.id.as_str()))
    {
        if !seen_ids.insert(id.to_string()) {
            errs.push(format!("duplicate benchmark id {id}"));
        }
    }

    let train_set: HashSet<String> = bench
        .train
        .iter()
        .map(|u| normalize_unicode_lower(&u.text))
        .collect();
    let val_set: HashSet<String> = bench
        .val
        .iter()
        .map(|u| normalize_unicode_lower(&u.text))
        .collect();
    let mut bh_set = HashSet::new();
    for c in &bench.blind_holdout.passive_cases {
        bh_set.insert(normalize_unicode_lower(&c.text));
    }
    collect_routing_texts(&bench.blind_holdout.routing_scenarios, &mut bh_set, &mut errs);
    for c in &bench.blind_holdout.corroboration_scenarios {
        if c.memory_graph.len() != 5 {
            errs.push(format!(
                "corrob {} memory_graph.len()={} != 5",
                c.id,
                c.memory_graph.len()
            ));
        }
        for t in [&c.first_text, &c.second_text, &c.subagent_text] {
            bh_set.insert(normalize_unicode_lower(t));
        }
        for m in &c.memory_graph {
            bh_set.insert(normalize_unicode_lower(&m.body));
        }
    }
    let (tv, tb, vb) = (
        train_set.intersection(&val_set).count(),
        train_set.intersection(&bh_set).count(),
        val_set.intersection(&bh_set).count(),
    );
    if tv > 0 || tb > 0 || vb > 0 {
        errs.push(format!(
            "split leakage detected (train∩val={tv}, train∩blind={tb}, val∩blind={vb})"
        ));
    }

    if let Some(ref unseen) = bench.unseen_language_holdout {
        let train_val_langs: HashSet<&str> = bench
            .train
            .iter()
            .chain(bench.val.iter())
            .map(|u| u.lang.as_str())
            .collect();
        for lang in REQUIRED_UNSEEN_LANGUAGES {
            if !unseen.languages.iter().any(|l| l == lang) {
                errs.push(format!("unseen_language_holdout missing language {lang}"));
            }
            if train_val_langs.contains(lang) || seen_langs.contains(lang) {
                errs.push(format!(
                    "unseen language {lang} leaked into train/val/seen languages"
                ));
            }
            if !unseen.passive_cases.iter().any(|c| c.lang == lang && c.expected_admit) {
                errs.push(format!("unseen passive missing StandingRule for {lang}"));
            }
            if !unseen.passive_cases.iter().any(|c| c.lang == lang && !c.expected_admit) {
                errs.push(format!("unseen passive missing negatives for {lang}"));
            }
            if !unseen
                .routing_scenarios
                .iter()
                .any(|s| s.lang == lang && s.scenario_kind == "polarity_conflict")
            {
                errs.push(format!("unseen routing missing polarity_conflict for {lang}"));
            }
            if !unseen
                .routing_scenarios
                .iter()
                .any(|s| s.lang == lang && s.scenario_kind == "unit_conflict")
            {
                errs.push(format!("unseen routing missing unit_conflict for {lang}"));
            }
            if !unseen
                .routing_scenarios
                .iter()
                .any(|s| s.lang == lang && s.scenario_kind == "near_verbatim_dedup")
            {
                errs.push(format!("unseen routing missing near_verbatim_dedup for {lang}"));
            }
            if !unseen
                .routing_scenarios
                .iter()
                .any(|s| s.lang == lang && s.scenario_kind == "novel_shadow")
            {
                errs.push(format!("unseen routing missing novel_shadow for {lang}"));
            }
        }
        let mut unseen_set = HashSet::new();
        for c in &unseen.passive_cases {
            if !seen_ids.insert(c.id.clone()) {
                errs.push(format!("duplicate benchmark id {}", c.id));
            }
            if train_val_langs.contains(c.lang.as_str()) {
                errs.push(format!("unseen passive {} uses seen language {}", c.id, c.lang));
            }
            unseen_set.insert(normalize_unicode_lower(&c.text));
        }
        for s in &unseen.routing_scenarios {
            if !seen_ids.insert(s.id.clone()) {
                errs.push(format!("duplicate benchmark id {}", s.id));
            }
            if train_val_langs.contains(s.lang.as_str()) {
                errs.push(format!("unseen routing {} uses seen language {}", s.id, s.lang));
            }
        }
        collect_routing_texts(&unseen.routing_scenarios, &mut unseen_set, &mut errs);
        let (tu, vu, bu) = (
            train_set.intersection(&unseen_set).count(),
            val_set.intersection(&unseen_set).count(),
            bh_set.intersection(&unseen_set).count(),
        );
        if tu > 0 || vu > 0 || bu > 0 {
            errs.push(format!(
                "unseen split leakage detected (train∩unseen={tu}, val∩unseen={vu}, blind∩unseen={bu})"
            ));
        }
    } else {
        errs.push("benchmark JSON missing required unseen_language_holdout split".to_string());
    }
    errs
}
