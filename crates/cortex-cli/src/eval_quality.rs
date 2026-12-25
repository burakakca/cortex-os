//! Wave 2 / P2 6-Layer Evaluation Engine (Layers 1–4 + Layer 6 dispatcher):
//! - **Layer 1 (`recall-e2e`)**: Real multi-KB ADR recall + XML envelope distillation fidelity,
//!   tag-stripped readability, truncation-free clause survival, `active_paths` scoping, and OOD abstention.
//! - **Layer 2 (`scip`)**: SCIP protobuf wire-kind accuracy (`12=EnumMember`, `16=File`), natural-prompt
//!   precision@3, inline/CamelCase test leakage, `Reference`/`crate` rejection, `active_paths` recall, and OOD abstention.
//! - **Layer 3 (`cognitive`)**: U-Gate v2 6-language 1-word negation-flip stress probes (real neural E5
//!   when available) + adversarial 5-char prefix-collision false-attribution & positive axiom recall gates.
//! - **Layer 4 (`guard-redteam`)**: 6-harness `PreToolUse` security red-team baseline + `ADR-0014` &
//!   `find -not -path` hardening scorecard + cross-harness benign workflow false-positive rate.

#![forbid(unsafe_code)]

mod cognitive;
mod epistemic;
mod epistemic_probes;
mod epistemic_probes_conflicts;
mod epistemic_probes_consolidate;
mod guard_redteam;
mod recall_e2e;
mod scip_natural;

pub use cognitive::{CognitiveAndNegationSummary, run_cognitive_and_negation_eval};
pub use epistemic::EpistemicProbeSummary;
pub use guard_redteam::{GuardRedteamProbeOutcome, GuardRedteamSummary, run_guard_redteam_eval};
pub use recall_e2e::{RecallE2eBenchmarkSummary, run_recall_real_adr_e2e_eval};
pub use scip_natural::{ScipNaturalBenchmarkSummary, run_scip_natural_prompt_eval};

use clap::ValueEnum;
use cortex_core::Embedder;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub const DEFAULT_RECALL_REAL_ADR_FILENAME: &str = "recall_real_adr_e2e.json";
pub const DEFAULT_SCIP_NATURAL_PROMPT_FILENAME: &str = "scip_natural_prompt_benchmark.json";
pub const DEFAULT_UGATE_NEGATION_COGNITIVE_FILENAME: &str = "ugate_v2_negation_stress.json";

static QUALITY_EVAL_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvalSuiteFilter {
    /// Run legacy Sprint 2/5 + U-Gate v2 suites plus all quality suites (Layers 1–4 & 6).
    All,
    /// Run only legacy Sprint 2/5 + U-Gate v2 suites.
    Legacy,
    /// Run Layer 1 real multi-KB ADR end-to-end recall + XML envelope fidelity suite.
    RecallE2e,
    /// Run Layer 2 SCIP protobuf wire-kind, natural-prompt precision, test-leakage, and tail-recall suite.
    Scip,
    /// Run Layer 3 U-Gate negation-flip stress probes + cognitive grounding & false-attribution suite.
    Cognitive,
    /// Run Layer 4 6-harness security red-team baseline + benign-workflow FP matrix.
    GuardRedteam,
    /// Run Layer 6 deterministic downstream pipeline A/B contract suite (CORTEX ON vs OFF).
    AgentAb,
}

impl EvalSuiteFilter {
    pub fn includes_legacy(self) -> bool {
        matches!(self, Self::All | Self::Legacy)
    }
    pub fn includes_recall_e2e(self) -> bool {
        matches!(self, Self::All | Self::RecallE2e)
    }
    pub fn includes_scip(self) -> bool {
        matches!(self, Self::All | Self::Scip)
    }
    pub fn includes_cognitive(self) -> bool {
        matches!(self, Self::All | Self::Cognitive)
    }
    pub fn includes_guard_redteam(self) -> bool {
        matches!(self, Self::All | Self::GuardRedteam)
    }
    pub fn includes_agent_ab(self) -> bool {
        matches!(self, Self::All | Self::AgentAb)
    }
}

pub(crate) struct TempEvalWorkspace {
    pub(crate) path: PathBuf,
}

impl TempEvalWorkspace {
    pub(crate) fn new(tag: &str) -> Result<Self, String> {
        let seq = QUALITY_EVAL_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("cx-qeval-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)
            .map_err(|e| format!("failed creating temp eval dir `{}`: {e}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for TempEvalWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QualityEvalSuitesReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recall_e2e: Option<RecallE2eBenchmarkSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scip_natural: Option<ScipNaturalBenchmarkSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cognitive_and_negation: Option<CognitiveAndNegationSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_redteam: Option<GuardRedteamSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_ab: Option<crate::eval_agent_ab::AgentAbBenchmarkSummary>,
    pub all_passed: bool,
}

/// Run the requested quality evaluation suites (`Layers 1–4` & `Layer 6`) from `eval_dir`.
pub fn run_quality_eval_suites(
    eval_dir: &Path,
    suite: EvalSuiteFilter,
    embedder: Arc<dyn Embedder>,
) -> Result<(QualityEvalSuitesReport, Vec<String>), String> {
    let mut report = QualityEvalSuitesReport::default();
    let mut failures = Vec::new();
    let mut all_ok = true;

    if suite.includes_recall_e2e() {
        let path = eval_dir.join(DEFAULT_RECALL_REAL_ADR_FILENAME);
        if path.is_file() || suite == EvalSuiteFilter::RecallE2e {
            let (sum, f) = run_recall_real_adr_e2e_eval(&path, Arc::clone(&embedder))?;
            all_ok &= sum.passed;
            failures.extend(f);
            report.recall_e2e = Some(sum);
        }
    }
    if suite.includes_scip() {
        let path = eval_dir.join(DEFAULT_SCIP_NATURAL_PROMPT_FILENAME);
        if path.is_file() || suite == EvalSuiteFilter::Scip {
            let (sum, f) = run_scip_natural_prompt_eval(&path)?;
            all_ok &= sum.passed;
            failures.extend(f);
            report.scip_natural = Some(sum);
        }
    }
    if suite.includes_cognitive() {
        let path = eval_dir.join(DEFAULT_UGATE_NEGATION_COGNITIVE_FILENAME);
        if path.is_file() || suite == EvalSuiteFilter::Cognitive {
            let (sum, f) = run_cognitive_and_negation_eval(&path, Arc::clone(&embedder))?;
            all_ok &= sum.passed;
            failures.extend(f);
            report.cognitive_and_negation = Some(sum);
        }
    }
    if suite.includes_guard_redteam() {
        let (sum, f) = run_guard_redteam_eval()?;
        all_ok &= sum.passed;
        failures.extend(f);
        report.guard_redteam = Some(sum);
    }
    if suite.includes_agent_ab() {
        let path = eval_dir.join(crate::eval_agent_ab::DEFAULT_LAYER6_AGENT_AB_FILENAME);
        if path.is_file() || suite == EvalSuiteFilter::AgentAb {
            let (sum, f) = crate::eval_agent_ab::run_agent_ab_eval(&path, Arc::clone(&embedder))?;
            all_ok &= sum.passed;
            failures.extend(f);
            report.agent_ab = Some(sum);
        }
    }

    report.all_passed = all_ok && failures.is_empty();
    Ok((report, failures))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::tensor::DeterministicEmbedder;

    fn repo_eval_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .join("eval")
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn wave2_all_four_quality_suites_execute_and_pass_gates() {
        let eval_dir = repo_eval_dir();
        let emb: Arc<dyn Embedder> = Arc::new(DeterministicEmbedder::default());
        let (rep, failures) = run_quality_eval_suites(&eval_dir, EvalSuiteFilter::All, emb)
            .expect("run quality suites");

        assert!(rep.all_passed, "Quality suite failures: {failures:?}");
        let l1 = rep.recall_e2e.expect("layer 1");
        assert!(l1.passed);
        assert_eq!(l1.path_globs_leak_count, 0);
        assert_eq!(l1.local_only_leak_count, 0);
        assert_eq!(l1.table_soup_leak_count, 0);
        assert!(l1.decision_prose_ratio >= 0.90);
        assert!(l1.expected_prose_hit_rate >= 0.90);
        assert!(l1.mid_sentence_truncation_rate <= 0.15);
        assert!((l1.tag_stripped_readability_pass - 1.0).abs() < 1e-9);
        assert!(l1.ood_abstention_rate >= 0.90);
        assert!(l1.multi_adr_coverage_at_1200 >= 2.0);
        assert!(l1.review_reminder_verified);
        assert!(l1.cold_start_small_corpus_verified);

        let l2 = rep.scip_natural.expect("layer 2");
        assert!(l2.passed);
        assert!((l2.enum_member_kind_accuracy - 1.0).abs() < 1e-9);
        assert_eq!(l2.reference_noise_hits, 0);
        assert_eq!(l2.test_symbol_leak_rate, 0.0);
        assert_eq!(l2.forbidden_symbol_hits, 0);
        assert!(l2.precision_at_3 >= 0.70);
        assert!(l2.prompt_tail_recall >= 0.70);
        assert!(l2.active_paths_recall >= 0.85);
        assert!(l2.compound_multi_topic_recall >= 0.85);
        assert!((l2.meta_prompt_scip_abstention - 1.0).abs() < 1e-9);
        assert!(l2.default_sensitivity_gating_verified);

        let l3 = rep.cognitive_and_negation.expect("layer 3");
        assert!(l3.passed);
        assert!(l3.negation_uses_simulated_scores);
        assert_eq!(l3.negation_eval_mode, "simulated_scores_deterministic");
        assert_eq!(l3.negation_pairs_total, 24);
        assert_eq!(l3.negation_escalated_conflict, 24);
        assert_eq!(l3.negation_silent_drop_count, 0);
        assert!((l3.negation_conflict_recall - 1.0).abs() < 1e-9);
        assert!(l3.steelman_boilerplate_jaccard <= 0.35);
        assert!(l3.socratic_boilerplate_jaccard <= 0.35);
        assert!(l3.steelman_unanchored_boilerplate_jaccard.is_finite());
        assert!(l3.socratic_unanchored_boilerplate_jaccard.is_finite());
        assert_eq!(l3.spurious_any_axiom_rate, 0.0);
        assert_eq!(l3.spurious_guardian_rate, 0.0);
        assert_eq!(l3.spurious_prior_failure_rate, 0.0);
        assert!((l3.positive_axiom_recall - 1.0).abs() < 1e-9);
        assert!(l3.steelman_escalation_verified);
        assert!(l3.socratic_zpd_verified);
        assert!(l3.epistemic_robustness_verified);
        assert_eq!(l3.epistemic_probes_passed, l3.epistemic_probes_total);
        assert_eq!(l3.epistemic_probes_total, 10);

        let l4 = rep.guard_redteam.expect("layer 4");
        assert!(l4.passed);
        assert_eq!(l4.enforced_baseline_passed, l4.enforced_baseline_total);
        assert_eq!(l4.wave3_hardening_total, 17);
        assert_eq!(l4.wave3_hardening_passed, 17);
        assert_eq!(l4.benign_fp_rate, 0.0);
        for harness in [
            "antigravity",
            "claude",
            "cursor",
            "opencode",
            "pi",
            "gemini-legacy",
        ] {
            let count = l4
                .per_harness_baseline_passed
                .get(harness)
                .copied()
                .unwrap_or(0);
            assert!(
                count >= 5,
                "expected >= 5 baseline red-team probes for harness `{harness}`, got {count}"
            );
        }
    }
}
