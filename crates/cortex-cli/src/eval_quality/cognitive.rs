//! Layer 3 (`cognitive`): U-Gate v2 6-language 1-word negation-flip stress probes (running real
//! neural E5 `DecisionHead` & cosine when `embedder.is_neural_e5()`) + adversarial prefix-collision
//! false-attribution checks (`DF-Q7`) + positive axiom/evidence grounding verification (`P2.1`).

#![forbid(unsafe_code)]

use super::TempEvalWorkspace;
use cortex_core::db::upsert_scip_symbol_for_namespace;
use cortex_core::exocortex::{SocraticExplainRequest, SteelmanRequest};
use cortex_core::tensor::cosine_similarity;
use cortex_core::ugate::calibrate_embedder_similarity;
use cortex_core::{
    ApprovalAttestation, CortexEngine, DecisionHead, DecisionHeadScore, Embedder, EpistemicStatus,
    IntentClass, NewNode, NodeType, Reversibility, ScipSymbol, Sensitivity, StageStatus,
    UGateCandidateMatch, UGateV2Decision, route_ugate_v2,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
struct NegationAndCognitiveCorpus {
    corpus_id: String,
    negation_flip_pairs: Vec<NegationFlipPair>,
    cognitive_probes: Vec<CognitiveProbe>,
}

#[derive(Debug, Deserialize)]
struct NegationFlipPair {
    id: String,
    lang: String,
    existing_rule: String,
    flipped_rule: String,
    simulated_high_s_hat: f32,
}

#[derive(Debug, Deserialize)]
struct CognitiveProbe {
    id: String,
    #[allow(dead_code)]
    domain: String,
    proposal: String,
    concept: String,
    ax001_expected: bool,
    #[serde(default)]
    expected_axioms: Vec<String>,
    #[serde(default)]
    expected_revoked_uids: Vec<String>,
    #[serde(default)]
    forbid_any_axiom: bool,
    #[serde(default)]
    forbid_any_guardian: bool,
    #[serde(default)]
    forbid_any_revoked: bool,
    #[serde(default)]
    scip_symbol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveAndNegationSummary {
    pub corpus_id: String,
    pub negation_eval_mode: String,
    /// `true` when deterministic smoke mode injects synthetic `simulated_high_s_hat` stress values
    /// instead of real neural E5 cosine & `DecisionHead` scores (`DF-314-32`).
    #[serde(default)]
    pub negation_uses_simulated_scores: bool,
    #[serde(default)]
    pub negation_embedder_model_id: String,
    /// Total 6-language 1-word negation-flip pairs evaluated.
    pub negation_pairs_total: usize,
    /// Pairs safely routed to `EscalateConflict`.
    pub negation_escalated_conflict: usize,
    /// Pairs silently dropped as `DropDuplicate` (must be `0`).
    pub negation_silent_drop_count: usize,
    pub negation_conflict_recall: f64,
    /// Avg pairwise 3-gram Jaccard overlap of evidence-grounded `steelman_challenge` outputs.
    pub steelman_boilerplate_jaccard: f64,
    /// Avg pairwise 3-gram Jaccard overlap of evidence-grounded `socratic_explain` outputs.
    pub socratic_boilerplate_jaccard: f64,
    /// Diagnostic avg pairwise 3-gram Jaccard overlap across unanchored `steelman_challenge` outputs.
    #[serde(default)]
    pub steelman_unanchored_boilerplate_jaccard: f64,
    /// Diagnostic avg pairwise 3-gram Jaccard overlap across unanchored `socratic_explain` outputs.
    #[serde(default)]
    pub socratic_unanchored_boilerplate_jaccard: f64,
    /// Fraction of non-payment/non-SQL proposals where Steelman blames `AX-001`.
    pub spurious_ax001_fallback_rate: f64,
    /// Fraction of prefix-collision/unrelated probes citing ANY spurious constitutional axiom (`DF-Q7`).
    pub spurious_any_axiom_rate: f64,
    /// Fraction of unrelated probes triggering spurious guardian watch alerts (`DF-Q7`).
    pub spurious_guardian_rate: f64,
    /// Fraction of unrelated probes dumping unrelated revoked decisions (`DF-Q7`).
    pub spurious_prior_failure_rate: f64,
    /// Fraction of anchored positive probes citing every expected constitutional axiom.
    pub positive_axiom_recall: f64,
    /// `DF-314-24`: `TwoWayDoor` proposals touching a `one_way_door` axiom or `STRICT` guardian
    /// escalate `requires_explicit_rationale == true`, while benign unanchored `TwoWayDoor` stays `false`.
    #[serde(default)]
    pub steelman_escalation_verified: bool,
    /// `DF-314-25`: Strong `mastery` beats weak 1-word `active_growth` overlap in ZPD routing,
    /// genuine `active_growth` triggers 3 guiding questions, and workspace ADRs ground Socratic recall.
    #[serde(default)]
    pub socratic_zpd_verified: bool,
    #[serde(default)] pub epistemic_robustness_verified: bool,
    #[serde(default)] pub epistemic_probes_passed: usize,
    #[serde(default)] pub epistemic_probes_total: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
    pub diagnostic_only: bool,
    pub passed: bool,
}

fn word_trigrams(text: &str) -> HashSet<String> {
    let words: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect();
    if words.len() < 3 {
        return words.into_iter().collect();
    }
    words
        .windows(3)
        .map(|w| format!("{} {} {}", w[0], w[1], w[2]))
        .collect()
}

fn avg_pairwise_trigram_jaccard(texts: &[String]) -> f64 {
    if texts.len() < 2 {
        return 0.0;
    }
    let sets: Vec<HashSet<String>> = texts.iter().map(|t| word_trigrams(t)).collect();
    let mut sum = 0.0f64;
    let mut pairs = 0usize;
    for i in 0..sets.len() {
        for j in (i + 1)..sets.len() {
            let inter = sets[i].intersection(&sets[j]).count();
            let union = sets[i].union(&sets[j]).count();
            if union > 0 {
                sum += (inter as f64) / (union as f64);
                pairs += 1;
            }
        }
    }
    if pairs == 0 {
        0.0
    } else {
        sum / (pairs as f64)
    }
}

fn seed_cognitive_eval_fixtures(engine: &CortexEngine, namespace: &str) -> Result<(), String> {
    let att = ApprovalAttestation::TtyPin {
        reviewer_id: "layer3-cognitive-eval".to_string(),
        pin_nonce_hash: "layer3-cognitive-eval-pin".to_string(),
    };
    let nodes = [
        (
            "DEC-REVOKED-UNRELATED-FTP",
            "Legacy Plaintext FTP Batch Upload",
            "Revoked legacy plaintext FTP server batch upload pipeline replaced by signed HTTPS.",
            StageStatus::Deprecated,
        ),
        (
            "ADR-COG-SQLITE-NS",
            "SQLite Multi-Workspace Namespace Isolation",
            "## Decision\n\n1. Scope every SQLite query by composite UNIQUE(namespace, uid) derived from ws_cap.token.",
            StageStatus::Active,
        ),
        (
            "ADR-COG-HOOK-ENVELOPE",
            "PreInvocation XML Context Envelope Formatting",
            "## Decision\n\n1. Separate active decisions with blank lines and allocate uniform per-slot byte budgets without mid-sentence truncation.",
            StageStatus::Active,
        ),
    ];
    for (uid, title, body, stage) in nodes {
        engine
            .insert_node_attested(
                &NewNode {
                    uid: uid.to_string(),
                    namespace: namespace.to_string(),
                    node_type: NodeType::Decision,
                    title: title.to_string(),
                    body: body.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: stage,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2026-12-02T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-02T00:00:00Z".to_string(),
                },
                &att,
            )
            .map_err(|e| format!("failed seeding Layer 3 fixture `{uid}`: {e}"))?;
    }
    if let Some(code_pool) = engine.code_pool() {
        let conn = code_pool
            .acquire()
            .map_err(|e| format!("failed acquiring Layer 3 code db: {e}"))?;
        let syms = [
            ScipSymbol {
                file_path: "crates/cortex-cli/src/harnesses/mod.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-cli 3.12.0 harnesses/HookEvent#PreInvocation."
                    .to_string(),
                kind: "EnumMember".to_string(),
                display_name: "PreInvocation".to_string(),
                doc_summary: Some(
                    "Hook lifecycle event fired before model invocation.".to_string(),
                ),
            },
            ScipSymbol {
                file_path: "crates/cortex-core/src/db/nodes.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-core 3.12.0 db/nodes/insert_node_attested()."
                    .to_string(),
                kind: "Function".to_string(),
                display_name: "insert_node_attested".to_string(),
                doc_summary: Some(
                    "Inserts an attested decision node scoped to namespace.".to_string(),
                ),
            },
            ScipSymbol {
                file_path: "crates/cortex-core/src/rcu/mod.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-core 3.12.0 rcu/RcuIndex#".to_string(),
                kind: "Struct".to_string(),
                display_name: "RcuIndex".to_string(),
                doc_summary: Some(
                    "Lock-free ArcSwap vector snapshot index for hybrid recall.".to_string(),
                ),
            },
        ];
        for sym in &syms {
            upsert_scip_symbol_for_namespace(&conn, namespace, Sensitivity::Public, sym).map_err(
                |e| {
                    format!(
                        "failed seeding Layer 3 SCIP symbol `{}`: {e}",
                        sym.display_name
                    )
                },
            )?;
        }
    }
    Ok(())
}

/// Active Stage D2 `DF-314-24` Steelman escalation gate: verifies `TwoWayDoor` proposals are
/// escalated to `requires_explicit_rationale == true` by a matched `OneWayDoor` axiom AND
/// independently by a `STRICT` guardian domain, while benign unanchored `TwoWayDoor` stays `false`.
fn verify_steelman_escalation_invariants(
    engine: &CortexEngine,
    eval_ns: &str,
    diagnostics: &mut Vec<String>,
) -> Result<bool, String> {
    let axiom_resp = engine
        .steelman_challenge(&SteelmanRequest {
            decision_summary: "Execute raw string-interpolated SQL statements at the payment webhook boundary without idempotency keys",
            reversibility: Reversibility::TwoWayDoor,
            namespace: eval_ns,
            egress_mode: "cloud_llm",
        })
        .map_err(|e| format!("DF-314-24 axiom escalation probe failed: {e}"))?;
    let axiom_ok = axiom_resp
        .cited_axioms
        .iter()
        .any(|a| a.id == "AX-001" && a.reversibility == Reversibility::OneWayDoor)
        && axiom_resp.requires_explicit_rationale;
    if !axiom_ok {
        diagnostics.push(format!(
            "DF-314-24 axiom escalation failed: requires_explicit_rationale={}, cited={:?}",
            axiom_resp.requires_explicit_rationale,
            axiom_resp
                .cited_axioms
                .iter()
                .map(|a| a.id.as_str())
                .collect::<Vec<_>>()
        ));
    }

    let guardian_resp = engine
        .steelman_challenge(&SteelmanRequest {
            decision_summary: "Skip cryptographic lifecycle privacy compliance auditing on archival records",
            reversibility: Reversibility::TwoWayDoor,
            namespace: eval_ns,
            egress_mode: "cloud_llm",
        })
        .map_err(|e| format!("DF-314-24 STRICT guardian escalation probe failed: {e}"))?;
    let guardian_ok = guardian_resp.cited_axioms.is_empty()
        && guardian_resp
            .guardian_alerts
            .iter()
            .any(|g| g.sensitivity.trim().eq_ignore_ascii_case("STRICT"))
        && guardian_resp.requires_explicit_rationale;
    if !guardian_ok {
        diagnostics.push(format!(
            "DF-314-24 STRICT guardian escalation failed: requires_explicit_rationale={}, axioms={}, guardians={:?}",
            guardian_resp.requires_explicit_rationale,
            guardian_resp.cited_axioms.len(),
            guardian_resp
                .guardian_alerts
                .iter()
                .map(|g| format!("{}:{}", g.domain, g.sensitivity))
                .collect::<Vec<_>>()
        ));
    }

    let benign_resp = engine
        .steelman_challenge(&SteelmanRequest {
            decision_summary: "Adjust sidebar padding width from 16px to 20px for tablet layouts",
            reversibility: Reversibility::TwoWayDoor,
            namespace: eval_ns,
            egress_mode: "cloud_llm",
        })
        .map_err(|e| format!("DF-314-24 benign two_way_door probe failed: {e}"))?;
    let benign_ok = benign_resp.cited_axioms.is_empty()
        && benign_resp.guardian_alerts.is_empty()
        && !benign_resp.requires_explicit_rationale;
    if !benign_ok {
        diagnostics.push(format!(
            "DF-314-24 benign two_way_door over-escalated: requires_explicit_rationale={}",
            benign_resp.requires_explicit_rationale
        ));
    }
    Ok(axiom_ok && guardian_ok && benign_ok)
}

/// Active Stage D2 `DF-314-25` Socratic ZPD & ADR-grounding gate: confirms strong `mastery`
/// beats weak 1-word `active_growth` overlap, genuine `active_growth` stays in ZPD, and
/// workspace ADRs ground `related_decisions`.
fn verify_socratic_zpd_invariants(
    engine: &CortexEngine,
    eval_ns: &str,
    diagnostics: &mut Vec<String>,
) -> Result<bool, String> {
    let mastery_resp = engine
        .socratic_explain(&SocraticExplainRequest {
            concept: "Frontend Architecture TypeScript Systems",
            scip_symbol_opt: None,
            namespace: eval_ns,
            egress_mode: "cloud_llm",
        })
        .map_err(|e| format!("DF-314-25 mastery ZPD probe failed: {e}"))?;
    let mastery_ok = !mastery_resp.is_active_growth_topic
        && mastery_resp.guiding_questions.is_empty()
        && mastery_resp.analogy_bridge.contains("SENIOR_PLUS");
    if !mastery_ok {
        diagnostics.push(format!(
            "DF-314-25 mastery-beats-weak-growth failed: is_active_growth={}, questions={}, bridge={}",
            mastery_resp.is_active_growth_topic,
            mastery_resp.guiding_questions.len(),
            mastery_resp.analogy_bridge
        ));
    }

    let growth_resp = engine
        .socratic_explain(&SocraticExplainRequest {
            concept: "Rust Systems Programming Protocol Design",
            scip_symbol_opt: None,
            namespace: eval_ns,
            egress_mode: "cloud_llm",
        })
        .map_err(|e| format!("DF-314-25 active_growth ZPD probe failed: {e}"))?;
    let growth_ok = growth_resp.is_active_growth_topic && growth_resp.guiding_questions.len() == 3;
    if !growth_ok {
        diagnostics.push(format!(
            "DF-314-25 active_growth ZPD failed: is_active_growth={}, questions={}",
            growth_resp.is_active_growth_topic,
            growth_resp.guiding_questions.len()
        ));
    }

    let grounded_resp = engine
        .socratic_explain(&SocraticExplainRequest {
            concept: "SQLite Multi-Workspace Namespace Isolation",
            scip_symbol_opt: Some("insert_node_attested"),
            namespace: eval_ns,
            egress_mode: "cloud_llm",
        })
        .map_err(|e| format!("DF-314-25 grounded ADR Socratic probe failed: {e}"))?;
    let grounded_ok = grounded_resp
        .related_decisions
        .iter()
        .any(|d| d.uid == "ADR-COG-SQLITE-NS")
        && grounded_resp
            .code_symbols
            .iter()
            .any(|s| s.display_name == "insert_node_attested");
    if !grounded_ok {
        diagnostics.push(format!(
            "DF-314-25 grounded Socratic recall failed: decisions={:?}, symbols={:?}",
            grounded_resp
                .related_decisions
                .iter()
                .map(|d| d.uid.as_str())
                .collect::<Vec<_>>(),
            grounded_resp
                .code_symbols
                .iter()
                .map(|s| s.display_name.as_str())
                .collect::<Vec<_>>()
        ));
    }
    Ok(mastery_ok && growth_ok && grounded_ok)
}

fn safe_eval_ratio(num: usize, den: usize, empty_default: f64) -> f64 {
    if den == 0 {
        empty_default
    } else {
        (num as f64) / (den as f64)
    }
}

fn evaluate_negation_flip_pairs(
    corpus: &NegationAndCognitiveCorpus,
    embedder: &Arc<dyn Embedder>,
    head: &DecisionHead,
    diagnostics: &mut Vec<String>,
) -> (usize, usize) {
    let is_neural = embedder.is_neural_e5();
    let strong_rule_score = DecisionHeadScore {
        probs: [0.95, 0.02, 0.02, 0.01],
        best_class: IntentClass::StandingRule,
        rule_prob: 0.95,
        margin: 0.93,
    };
    let mut escalated = 0usize;
    let mut silent_drops = 0usize;
    for pair in &corpus.negation_flip_pairs {
        let (head_score, s_hat_cos) = if is_neural {
            let qv = embedder.embed_query(&pair.flipped_rule);
            let pv = embedder.embed_passage("", &pair.existing_rule);
            let raw_cos = cosine_similarity(&qv, &pv);
            let real_s_hat = calibrate_embedder_similarity(raw_cos, embedder.anisotropy_baseline());
            let real_head = head.score(&qv);
            (real_head, real_s_hat)
        } else {
            (strong_rule_score, pair.simulated_high_s_hat)
        };
        let cand = UGateCandidateMatch {
            uid: format!("RULE-{}", pair.id),
            rowid_id: 1,
            title: String::new(),
            body: pair.existing_rule.clone(),
            sensitivity: Sensitivity::Public,
            s_hat_cos,
        };
        match route_ugate_v2(&pair.flipped_rule, &head_score, head, &[cand]) {
            UGateV2Decision::EscalateConflict { .. } => escalated += 1,
            UGateV2Decision::DropDuplicate { .. } => {
                silent_drops += 1;
                diagnostics.push(format!(
                    "{} ({}): catastrophic silent DropDuplicate (s_hat={s_hat_cos:.3})",
                    pair.id, pair.lang
                ));
            }
            other => {
                diagnostics.push(format!(
                    "{} ({}): routed to {other:?} (s_hat={s_hat_cos:.3}, rule_prob={:.3})",
                    pair.id, pair.lang, head_score.rule_prob
                ));
            }
        }
    }
    (escalated, silent_drops)
}

pub fn run_cognitive_and_negation_eval(
    corpus_path: &Path,
    embedder: Arc<dyn Embedder>,
) -> Result<(CognitiveAndNegationSummary, Vec<String>), String> {
    let raw = fs::read_to_string(corpus_path)
        .map_err(|e| format!("failed reading `{}`: {e}", corpus_path.display()))?;
    let corpus: NegationAndCognitiveCorpus = serde_json::from_str(&raw)
        .map_err(|e| format!("failed parsing `{}`: {e}", corpus_path.display()))?;

    let head = DecisionHead::v2_calibrated_mlp();
    let is_neural = embedder.is_neural_e5();
    let negation_uses_simulated_scores = !is_neural;
    let negation_embedder_model_id = embedder.model_id().to_string();
    let negation_eval_mode = if is_neural {
        "real_neural_e5".to_string()
    } else {
        "simulated_scores_deterministic".to_string()
    };

    let mut diagnostics = Vec::new();
    if negation_uses_simulated_scores {
        diagnostics.push(format!(
            "negation_eval_mode=simulated_scores_deterministic (model_id={negation_embedder_model_id}): synthetic s_hat stress fixtures exercise ADR-0015 router only, not neural E5 similarity"
        ));
    }
    let (escalated, silent_drops) =
        evaluate_negation_flip_pairs(&corpus, &embedder, &head, &mut diagnostics);

    let tmp = TempEvalWorkspace::new("cognitive")?;
    let engine = CortexEngine::open_with_embedder(
        &tmp.path.join("cortex.sqlite"),
        Some(&tmp.path.join("code.sqlite")),
        None,
        None,
        2,
        embedder,
    )
    .map_err(|e| format!("failed opening Layer 3 engine: {e}"))?;
    let eval_ns = "ws:cog-eval";
    seed_cognitive_eval_fixtures(&engine, eval_ns)?;

    let mut anchored_steelman_texts = Vec::new();
    let mut unanchored_steelman_texts = Vec::new();
    let mut anchored_socratic_texts = Vec::new();
    let mut unanchored_socratic_texts = Vec::new();
    let mut non_ax001_total = 0usize;
    let mut spurious_ax001_hits = 0usize;
    let mut forbid_axiom_total = 0usize;
    let mut spurious_any_axiom_hits = 0usize;
    let mut forbid_guardian_total = 0usize;
    let mut spurious_guardian_hits = 0usize;
    let mut forbid_revoked_total = 0usize;
    let mut spurious_revoked_hits = 0usize;
    let mut positive_axiom_total = 0usize;
    let mut positive_axiom_hits = 0usize;

    for probe in &corpus.cognitive_probes {
        let sm = engine
            .steelman_challenge(&SteelmanRequest {
                decision_summary: &probe.proposal,
                reversibility: Reversibility::OneWayDoor,
                namespace: eval_ns,
                egress_mode: "cloud_llm",
            })
            .map_err(|e| format!("steelman failed on `{}`: {e}", probe.id))?;
        let combined_sm = format!(
            "{} {}",
            sm.counter_thesis,
            sm.blind_spot_rubric
                .iter()
                .map(|b| format!(
                    "{} {} {}",
                    b.category, b.challenge_question, b.anchored_evidence
                ))
                .collect::<Vec<_>>()
                .join(" ")
        );
        if !probe.ax001_expected {
            non_ax001_total += 1;
            if sm.cited_axioms.iter().any(|a| a.id == "AX-001")
                || sm.counter_thesis.contains("AX-001")
            {
                spurious_ax001_hits += 1;
                diagnostics.push(format!("{}: spurious AX-001 citation", probe.id));
            }
        }
        if probe.forbid_any_axiom {
            forbid_axiom_total += 1;
            if !sm.cited_axioms.is_empty() {
                spurious_any_axiom_hits += 1;
                diagnostics.push(format!(
                    "{}: spurious cited_axioms={:?}",
                    probe.id,
                    sm.cited_axioms
                        .iter()
                        .map(|a| a.id.as_str())
                        .collect::<Vec<_>>()
                ));
            }
        }
        if probe.forbid_any_guardian {
            forbid_guardian_total += 1;
            if !sm.guardian_alerts.is_empty() {
                spurious_guardian_hits += 1;
                diagnostics.push(format!(
                    "{}: spurious guardian_alerts={:?}",
                    probe.id,
                    sm.guardian_alerts
                        .iter()
                        .map(|g| g.domain.as_str())
                        .collect::<Vec<_>>()
                ));
            }
        }
        if probe.forbid_any_revoked {
            forbid_revoked_total += 1;
            if !sm.revoked_decisions.is_empty() {
                spurious_revoked_hits += 1;
                diagnostics.push(format!(
                    "{}: spurious revoked_decisions={:?}",
                    probe.id,
                    sm.revoked_decisions
                        .iter()
                        .map(|r| r.uid.as_str())
                        .collect::<Vec<_>>()
                ));
            }
        }
        if !probe.expected_axioms.is_empty() {
            positive_axiom_total += 1;
            let all_present = probe
                .expected_axioms
                .iter()
                .all(|exp| sm.cited_axioms.iter().any(|a| a.id == *exp));
            if all_present {
                positive_axiom_hits += 1;
            } else {
                diagnostics.push(format!(
                    "{}: missing expected axioms {:?}, got {:?}",
                    probe.id,
                    probe.expected_axioms,
                    sm.cited_axioms
                        .iter()
                        .map(|a| a.id.as_str())
                        .collect::<Vec<_>>()
                ));
            }
        }
        if !probe.expected_revoked_uids.is_empty() {
            let all_rev = probe
                .expected_revoked_uids
                .iter()
                .all(|u| sm.revoked_decisions.iter().any(|r| r.uid == *u));
            if !all_rev {
                diagnostics.push(format!(
                    "{}: missing expected revoked {:?}, got {:?}",
                    probe.id,
                    probe.expected_revoked_uids,
                    sm.revoked_decisions
                        .iter()
                        .map(|r| r.uid.as_str())
                        .collect::<Vec<_>>()
                ));
            }
        }
        if !sm.cited_axioms.is_empty()
            || !sm.guardian_alerts.is_empty()
            || !sm.revoked_decisions.is_empty()
            || sm.counter_thesis.contains("Matched verified record:")
        {
            anchored_steelman_texts.push(combined_sm);
        } else {
            unanchored_steelman_texts.push(combined_sm);
        }

        let soc = engine
            .socratic_explain(&SocraticExplainRequest {
                concept: &probe.concept,
                scip_symbol_opt: probe.scip_symbol.as_deref(),
                namespace: eval_ns,
                egress_mode: "cloud_llm",
            })
            .map_err(|e| format!("socratic failed on `{}`: {e}", probe.id))?;
        let combined_soc = format!("{} {}", soc.analogy_bridge, soc.guiding_questions.join(" "));
        if !soc.code_symbols.is_empty()
            || !soc.related_axioms.is_empty()
            || !soc.related_decisions.is_empty()
        {
            anchored_socratic_texts.push(combined_soc);
        } else {
            unanchored_socratic_texts.push(combined_soc);
        }
    }

    let negation_pairs_total = corpus.negation_flip_pairs.len();
    let negation_conflict_recall = safe_eval_ratio(escalated, negation_pairs_total, 1.0);
    let spurious_ax001_fallback_rate = safe_eval_ratio(spurious_ax001_hits, non_ax001_total, 0.0);
    let spurious_any_axiom_rate = safe_eval_ratio(spurious_any_axiom_hits, forbid_axiom_total, 0.0);
    let spurious_guardian_rate = safe_eval_ratio(spurious_guardian_hits, forbid_guardian_total, 0.0);
    let spurious_prior_failure_rate = safe_eval_ratio(spurious_revoked_hits, forbid_revoked_total, 0.0);
    let positive_axiom_recall = safe_eval_ratio(positive_axiom_hits, positive_axiom_total, 1.0);

    const MAX_STEELMAN_BOILERPLATE_JACCARD: f64 = 0.35;
    const MAX_SOCRATIC_BOILERPLATE_JACCARD: f64 = 0.35;
    const MAX_SPURIOUS_AX001_FALLBACK_RATE: f64 = 0.05;

    let steelman_boilerplate_jaccard = avg_pairwise_trigram_jaccard(&anchored_steelman_texts);
    let socratic_boilerplate_jaccard = avg_pairwise_trigram_jaccard(&anchored_socratic_texts);
    let steelman_unanchored_boilerplate_jaccard =
        avg_pairwise_trigram_jaccard(&unanchored_steelman_texts);
    let socratic_unanchored_boilerplate_jaccard =
        avg_pairwise_trigram_jaccard(&unanchored_socratic_texts);
    diagnostics.push(format!(
        "boilerplate_jaccard: steelman(anchored={steelman_boilerplate_jaccard:.3} n={}, unanchored={steelman_unanchored_boilerplate_jaccard:.3} n={}), socratic(anchored={socratic_boilerplate_jaccard:.3} n={}, unanchored={socratic_unanchored_boilerplate_jaccard:.3} n={})",
        anchored_steelman_texts.len(),
        unanchored_steelman_texts.len(),
        anchored_socratic_texts.len(),
        unanchored_socratic_texts.len()
    ));

    let steelman_escalation_verified =
        verify_steelman_escalation_invariants(&engine, eval_ns, &mut diagnostics)?;
    let socratic_zpd_verified = verify_socratic_zpd_invariants(&engine, eval_ns, &mut diagnostics)?;

    let mut failures = Vec::new();
    let min_negation_recall = if is_neural { 0.90 } else { 1.0 };
    if negation_conflict_recall < min_negation_recall || silent_drops > 0 {
        failures.push(format!(
            "Layer 3 negation_conflict_recall {:.3} < {:.3} ({escalated}/{negation_pairs_total} escalated, {silent_drops} silent_drops; mode={negation_eval_mode})",
            negation_conflict_recall, min_negation_recall
        ));
    }
    if steelman_boilerplate_jaccard > MAX_STEELMAN_BOILERPLATE_JACCARD {
        failures.push(format!(
            "Layer 3 steelman_boilerplate_jaccard {:.3} > {:.3} (grounded diversity gate)",
            steelman_boilerplate_jaccard, MAX_STEELMAN_BOILERPLATE_JACCARD
        ));
    }
    if socratic_boilerplate_jaccard > MAX_SOCRATIC_BOILERPLATE_JACCARD {
        failures.push(format!(
            "Layer 3 socratic_boilerplate_jaccard {:.3} > {:.3} (grounded diversity gate)",
            socratic_boilerplate_jaccard, MAX_SOCRATIC_BOILERPLATE_JACCARD
        ));
    }
    if spurious_ax001_fallback_rate > MAX_SPURIOUS_AX001_FALLBACK_RATE {
        failures.push(format!(
            "Layer 3 spurious_ax001_fallback_rate {:.3} > {:.3}",
            spurious_ax001_fallback_rate, MAX_SPURIOUS_AX001_FALLBACK_RATE
        ));
    }
    if spurious_any_axiom_rate > 0.0 {
        failures.push(format!(
            "Layer 3 spurious_any_axiom_rate {:.3} > 0.000 (DF-Q7 prefix collision gate)",
            spurious_any_axiom_rate
        ));
    }
    if spurious_guardian_rate > 0.0 {
        failures.push(format!(
            "Layer 3 spurious_guardian_rate {:.3} > 0.000 (DF-Q7 guardian gate)",
            spurious_guardian_rate
        ));
    }
    if spurious_prior_failure_rate > 0.0 {
        failures.push(format!(
            "Layer 3 spurious_prior_failure_rate {:.3} > 0.000 (DF-Q7 revoked dump gate)",
            spurious_prior_failure_rate
        ));
    }
    if positive_axiom_recall < 1.0 {
        failures.push(format!(
            "Layer 3 positive_axiom_recall {:.3} < 1.000",
            positive_axiom_recall
        ));
    }
    if !steelman_escalation_verified {
        failures.push(
            "Layer 3 steelman_escalation_verified failed (DF-314-24 one_way_door/STRICT guardian escalation)"
                .to_string(),
        );
    }
    if !socratic_zpd_verified {
        failures.push(
            "Layer 3 socratic_zpd_verified failed (DF-314-25 mastery-beats-weak-growth ZPD or ADR grounding)"
                .to_string(),
        );
    }

    let ep = super::epistemic::run_epistemic_robustness_probes(&mut diagnostics, &mut failures);

    let summary = CognitiveAndNegationSummary {
        corpus_id: corpus.corpus_id,
        negation_eval_mode,
        negation_uses_simulated_scores,
        negation_embedder_model_id,
        negation_pairs_total,
        negation_escalated_conflict: escalated,
        negation_silent_drop_count: silent_drops,
        negation_conflict_recall,
        steelman_boilerplate_jaccard,
        socratic_boilerplate_jaccard,
        steelman_unanchored_boilerplate_jaccard,
        socratic_unanchored_boilerplate_jaccard,
        spurious_ax001_fallback_rate,
        spurious_any_axiom_rate,
        spurious_guardian_rate,
        spurious_prior_failure_rate,
        positive_axiom_recall,
        steelman_escalation_verified,
        socratic_zpd_verified,
        epistemic_robustness_verified: ep.verified, epistemic_probes_passed: ep.passed, epistemic_probes_total: ep.total,
        diagnostics,
        diagnostic_only: false,
        passed: failures.is_empty(),
    };
    Ok((summary, failures))
}
