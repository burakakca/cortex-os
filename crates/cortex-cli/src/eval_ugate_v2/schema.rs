//! Schema definitions, canonical split hashing, provenance verification, and integrity checks
//! for the multilingual U-Gate v2 benchmark (`ADR-0008`, `ADR-0029`, `ADR-0030`).

#![forbid(unsafe_code)]

use cortex_core::util::write_canonical_json_bytes;
use cortex_core::{
    IntentClass, PrefilterOutcome, extract_canonical_unit_params, normalize_unicode_lower,
    prefilter_sentence, unit_params_conflict,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

pub const DEFAULT_UGATE_V2_BENCHMARK_FILENAME: &str = "ugate_v2_multilingual_benchmark.json";
pub const DEFAULT_UGATE_V2_CORROBORATION_PRECISION_FILENAME: &str =
    "ugate_v2_corroboration_precision.json";
pub const REQUIRED_LANGUAGES: [&str; 6] = ["en", "tr", "de", "fr", "ja", "zh"];
pub const REQUIRED_UNSEEN_LANGUAGES: [&str; 4] = ["es", "ko", "ru", "ar"];
pub const REQUIRED_PRECISION_LANGUAGES: [&str; 8] =
    ["en", "tr", "de", "fr", "ja", "zh", "ko", "th"];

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NegativeCorroborationKind {
    PolarityFlip,
    AntonymFlip,
    UnitChange,
    TopicNeighbour,
    OperatorFlip,
}

impl NegativeCorroborationKind {
    pub const ALL: [Self; 5] = [
        Self::PolarityFlip,
        Self::AntonymFlip,
        Self::UnitChange,
        Self::TopicNeighbour,
        Self::OperatorFlip,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolarityFlip => "PolarityFlip",
            Self::AntonymFlip => "AntonymFlip",
            Self::UnitChange => "UnitChange",
            Self::TopicNeighbour => "TopicNeighbour",
            Self::OperatorFlip => "OperatorFlip",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct NegativeCorroborationScenario {
    pub id: String,
    pub lang: String,
    pub kind: NegativeCorroborationKind,
    pub first_session_id: String,
    pub first_text: String,
    pub second_session_id: String,
    pub second_text: String,
    #[serde(default)]
    pub memory_graph: Vec<MemoryRuleSeed>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PositiveCorroborationScenario {
    pub id: String,
    pub lang: String,
    pub first_session_id: String,
    pub first_text: String,
    pub second_session_id: String,
    pub second_text: String,
    #[serde(default)]
    pub memory_graph: Vec<MemoryRuleSeed>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CorroborationPrecisionBenchmarkFile {
    pub schema_version: String,
    pub benchmark_id: String,
    pub languages: Vec<String>,
    #[serde(default)]
    pub positive_scenarios: Vec<PositiveCorroborationScenario>,
    #[serde(default)]
    pub negative_scenarios: Vec<NegativeCorroborationScenario>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CorroborationPrecisionReport {
    pub benchmark_id: String,
    pub report_only: bool,
    pub positive_total: usize,
    pub positive_promoted: usize,
    pub positive_recall: f64,
    pub negative_total: usize,
    pub silent_false_corroboration_count: usize,
    pub silent_false_corroboration_rate: f64,
    pub silent_false_corroborations_by_kind: BTreeMap<String, usize>,
    pub topic_neighbour_total: usize,
    pub topic_neighbour_promoted: usize,
    pub false_promotion_rate: f64,
    pub false_promotion_rate_by_lang: BTreeMap<String, f64>,
    pub unit_change_total: usize,
    pub unit_change_corroborated: usize,
    pub unit_change_corroboration_rate: f64,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corroboration_precision: Option<CorroborationPrecisionReport>,
    pub passed: bool,
}

pub fn load_corroboration_precision_benchmark(
    path: &Path,
) -> Result<(CorroborationPrecisionBenchmarkFile, String), String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let parsed: CorroborationPrecisionBenchmarkFile = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "invalid corroboration precision benchmark JSON {}: {e}",
            path.display()
        )
    })?;
    Ok((parsed, raw))
}

/// Validate structural completeness, prefilter admission, unit-conflict invariants, and
/// train/val disjointness for the standalone corroboration precision benchmark file.
pub fn validate_corroboration_precision_integrity(
    suite: &CorroborationPrecisionBenchmarkFile,
    raw_json: &str,
    main_bench_opt: Option<&UGateV2BenchmarkFile>,
) -> Vec<String> {
    let mut errs = Vec::new();
    if raw_json.contains("raw_cos") {
        errs.push("precision benchmark JSON must not contain static raw_cos fields".to_string());
    }
    let declared_langs: HashSet<&str> = suite.languages.iter().map(String::as_str).collect();
    for lang in REQUIRED_PRECISION_LANGUAGES {
        if !declared_langs.contains(lang) {
            errs.push(format!("precision benchmark missing language {lang}"));
        }
        let pos_count = suite
            .positive_scenarios
            .iter()
            .filter(|s| s.lang == lang)
            .count();
        if pos_count < 2 {
            errs.push(format!(
                "precision benchmark language {lang} has {pos_count} positive scenarios (expected >= 2)"
            ));
        }
        let topic_count = suite
            .negative_scenarios
            .iter()
            .filter(|s| s.lang == lang && s.kind == NegativeCorroborationKind::TopicNeighbour)
            .count();
        if topic_count < 8 {
            errs.push(format!(
                "precision benchmark language {lang} has {topic_count} TopicNeighbour scenarios (expected >= 8)"
            ));
        }
        let distinct_kinds: HashSet<NegativeCorroborationKind> = suite
            .negative_scenarios
            .iter()
            .filter(|s| s.lang == lang)
            .map(|s| s.kind)
            .collect();
        if distinct_kinds.len() < 4 {
            errs.push(format!(
                "precision benchmark language {lang} covers only {} negative kinds (expected >= 4)",
                distinct_kinds.len()
            ));
        }
    }
    if suite.positive_scenarios.len() < 16 {
        errs.push(format!(
            "precision benchmark positive_scenarios len {} < 16",
            suite.positive_scenarios.len()
        ));
    }
    let total_topic_neighbours = suite
        .negative_scenarios
        .iter()
        .filter(|s| s.kind == NegativeCorroborationKind::TopicNeighbour)
        .count();
    if total_topic_neighbours < 64 {
        errs.push(format!(
            "precision benchmark TopicNeighbour count {total_topic_neighbours} < 64"
        ));
    }

    let mut seen_ids = HashSet::new();
    let mut seen_scenario_texts = HashSet::new();
    let mut precision_texts = HashSet::new();
    let mut check_pair =
        |id: &str, lang: &str, s1: &str, t1: &str, s2: &str, t2: &str, mem: &[MemoryRuleSeed]| {
            if id.trim().is_empty() {
                errs.push("precision scenario has empty id".to_string());
            } else if !seen_ids.insert(id.to_string()) {
                errs.push(format!("duplicate precision scenario id {id}"));
            }
            if !declared_langs.contains(lang) {
                errs.push(format!("precision scenario {id} uses undeclared language {lang}"));
            }
            if s1.trim().is_empty() || s2.trim().is_empty() || s1.trim() == s2.trim() {
                errs.push(format!(
                    "precision scenario {id} requires two distinct non-empty session IDs"
                ));
            }
            let n1 = normalize_unicode_lower(t1);
            let n2 = normalize_unicode_lower(t2);
            if n1.is_empty() || n2.is_empty() || n1 == n2 {
                errs.push(format!(
                    "precision scenario {id} requires two distinct non-empty texts"
                ));
            }
            if !matches!(prefilter_sentence(t1), PrefilterOutcome::Pass { .. }) {
                errs.push(format!(
                    "precision scenario {id} first_text dropped by prefilter"
                ));
            }
            if !matches!(prefilter_sentence(t2), PrefilterOutcome::Pass { .. }) {
                errs.push(format!(
                    "precision scenario {id} second_text dropped by prefilter"
                ));
            }
            if !n1.is_empty() && !seen_scenario_texts.insert(n1.clone()) {
                errs.push(format!(
                    "precision scenario {id} duplicates first_text used in another scenario"
                ));
            }
            if !n2.is_empty() && n2 != n1 && !seen_scenario_texts.insert(n2.clone()) {
                errs.push(format!(
                    "precision scenario {id} duplicates second_text used in another scenario"
                ));
            }
            precision_texts.insert(n1);
            precision_texts.insert(n2);
            for m in mem {
                precision_texts.insert(normalize_unicode_lower(&m.body));
            }
        };

    for p in &suite.positive_scenarios {
        check_pair(
            &p.id,
            &p.lang,
            &p.first_session_id,
            &p.first_text,
            &p.second_session_id,
            &p.second_text,
            &p.memory_graph,
        );
    }
    for n in &suite.negative_scenarios {
        check_pair(
            &n.id,
            &n.lang,
            &n.first_session_id,
            &n.first_text,
            &n.second_session_id,
            &n.second_text,
            &n.memory_graph,
        );
    }
    drop(check_pair);
    for p in &suite.positive_scenarios {
        let p1 = extract_canonical_unit_params(&p.first_text);
        let p2 = extract_canonical_unit_params(&p.second_text);
        if unit_params_conflict(&p1, &p2) {
            errs.push(format!(
                "precision positive scenario {} triggers unexpected unit_params_conflict (p1={p1:?}, p2={p2:?})",
                p.id
            ));
        }
    }
    for n in &suite.negative_scenarios {
        if n.kind == NegativeCorroborationKind::UnitChange {
            let p1 = extract_canonical_unit_params(&n.first_text);
            let p2 = extract_canonical_unit_params(&n.second_text);
            if !unit_params_conflict(&p1, &p2) {
                errs.push(format!(
                    "precision UnitChange scenario {} does not trigger unit_params_conflict (p1={p1:?}, p2={p2:?})",
                    n.id
                ));
            }
        }
    }

    if let Some(bench) = main_bench_opt {
        let train_val: HashSet<String> = bench
            .train
            .iter()
            .chain(bench.val.iter())
            .map(|u| normalize_unicode_lower(&u.text))
            .collect();
        let leaked = train_val.intersection(&precision_texts).count();
        if leaked > 0 {
            errs.push(format!(
                "precision benchmark leaked {leaked} text(s) from main benchmark train/val splits"
            ));
        }
    }
    errs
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
