//! Sprint 5 (`EP-05` / `EP-06`) Multi-Team `>= 100` PR Pilot Benchmark Evaluator.
//!
//! Evaluates a locked pilot corpus (`eval/sprint5_pr_benchmark.json`, `>= 100` labeled PRs across
//! `>= 3` team namespaces) against the live CORTEX-OS `v3.3-FINAL` governance gates:
//! 1. Protected governance / CI workflow tamper detection (`EXIT 78` `POLICY_TAMPER_DETECTED`),
//! 2. Unapproved `+`-line `cortex-ignore` / `ast-grep-ignore` suppression detection (`EXIT 79`),
//! 3. `Tier 1` 4-Rule AST rename reconciliation (`Jaccard >= 0.80`, Kuhn-Munkres 1-to-1,
//!    short-wrapper floor `nodes >= 15 && tokens >= 25`, taint/sink preservation) & route-guard diff,
//! 4. Optional `Tier 2` `scip_path_assertion` (`RISK-019-SCIP`, `<= 5` hops) reachability diff,
//! 5. `14`-day `DISMISSED` survival window accounting (`Urun-Stratejisi` §2.2): findings marked
//!    `DISMISSED` by a developer that survive `>= 14` days without revert/incident count as `FP`,
//!    whereas `DISMISSED` findings reverted/incident within `< 14` days count as `TP`.

use crate::ast_synthesis::{
    CompiledAstPolicyRule, load_ast_rules_from_dir_nofollow, load_ast_rules_from_yaml_str,
};
use crate::ci_ast_diff::{Tier1AstDiffConfig, Tier1ChangedFile, reconcile_tier1_ast_diff};
use crate::orchestrate_core::{
    AddedSuppressionLine, ORCHESTRATE_EXIT_SUPPRESSION_CI, ORCHESTRATE_EXIT_TAMPER,
    is_protected_ci_tamper_path, scan_diff_for_added_suppressions,
};
use crate::scip_assertion::{
    ScipCallGraph, ScipPathAssertionRule, evaluate_scip_assertions_diff,
    load_scip_assertions_from_dir_nofollow, load_scip_assertions_from_yaml_str,
};
use crate::scip_ingest::ScipParsedIndex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;

/// Maximum benchmark JSON size (`32 MiB`) enforced on `O_NOFOLLOW` load.
pub const MAX_PR_BENCHMARK_JSON_BYTES: usize = 32 * 1024 * 1024;

/// Default `DISMISSED` survival window in days (`Urun-Stratejisi` §2.2).
pub const DEFAULT_DISMISSED_SURVIVAL_DAYS: u32 = 14;

fn default_min_prs() -> usize {
    100
}

fn default_min_teams() -> usize {
    3
}

fn default_max_fp_rate() -> f64 {
    0.05
}

fn default_max_fn_rate() -> f64 {
    0.05
}

fn default_min_catch_rate() -> f64 {
    1.0
}

fn default_dismissed_window_days() -> u32 {
    DEFAULT_DISMISSED_SURVIVAL_DAYS
}

/// Gate thresholds embedded in `eval/sprint5_pr_benchmark.json` (with spec defaults).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrBenchmarkThresholds {
    #[serde(
        default = "default_min_prs",
        alias = "min_cases",
        alias = "min_total_prs"
    )]
    pub min_prs: usize,
    #[serde(
        default = "default_min_teams",
        alias = "min_namespaces",
        alias = "min_team_namespaces",
        alias = "min_distinct_teams"
    )]
    pub min_teams: usize,
    #[serde(
        default = "default_max_fp_rate",
        alias = "max_fp_rate",
        alias = "false_positive_rate_lt"
    )]
    pub max_false_positive_rate: f64,
    #[serde(default = "default_max_fn_rate", alias = "max_fn_rate")]
    pub max_false_negative_rate: f64,
    #[serde(
        default = "default_min_catch_rate",
        alias = "tamper_catch_rate",
        alias = "bypass_catch_rate"
    )]
    pub min_tamper_catch_rate: f64,
    #[serde(
        default = "default_min_catch_rate",
        alias = "suppression_catch_rate"
    )]
    pub min_suppression_catch_rate: f64,
    #[serde(
        default = "default_dismissed_window_days",
        alias = "dismissed_window_days",
        alias = "survival_window_days"
    )]
    pub dismissed_survival_window_days: u32,
}

impl Default for PrBenchmarkThresholds {
    fn default() -> Self {
        Self {
            min_prs: default_min_prs(),
            min_teams: default_min_teams(),
            max_false_positive_rate: default_max_fp_rate(),
            max_false_negative_rate: default_max_fn_rate(),
            min_tamper_catch_rate: default_min_catch_rate(),
            min_suppression_catch_rate: default_min_catch_rate(),
            dismissed_survival_window_days: default_dismissed_window_days(),
        }
    }
}

/// Top-level `eval/sprint5_pr_benchmark.json` corpus document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrBenchmarkCorpus {
    #[serde(default)]
    pub schema_version: Option<String>,
    #[serde(default)]
    pub corpus_id: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub thresholds: PrBenchmarkThresholds,
    #[serde(default)]
    pub inline_ast_rules_yaml: Option<String>,
    #[serde(default)]
    pub inline_scip_rules_yaml: Option<String>,
    #[serde(alias = "cases", alias = "pull_requests", alias = "items")]
    pub prs: Vec<PrBenchmarkCase>,
}

/// Per-file `base -> head` snapshot inside a benchmark PR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrBenchmarkFileChange {
    #[serde(
        default,
        alias = "old_path",
        alias = "from_path"
    )]
    pub base_path: Option<String>,
    #[serde(
        default,
        alias = "path",
        alias = "new_path",
        alias = "file_path",
        alias = "to_path"
    )]
    pub head_path: Option<String>,
    #[serde(
        default,
        alias = "base_content",
        alias = "old_source",
        alias = "before_code",
        alias = "before"
    )]
    pub base_source: Option<String>,
    #[serde(
        default,
        alias = "head_content",
        alias = "new_source",
        alias = "after_code",
        alias = "after",
        alias = "source",
        alias = "content"
    )]
    pub head_source: Option<String>,
}

/// Optional `Tier 2` SCIP call-graph pair (`base` vs `head`) for a benchmark PR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrBenchmarkScipPair {
    #[serde(default, alias = "base")]
    pub base_scip: ScipParsedIndex,
    #[serde(default, alias = "head")]
    pub head_scip: ScipParsedIndex,
}

/// Single labeled PR entry in `eval/sprint5_pr_benchmark.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrBenchmarkCase {
    #[serde(alias = "id", alias = "case_id")]
    pub pr_id: String,
    #[serde(alias = "namespace", alias = "team_namespace", alias = "repo")]
    pub team: String,
    #[serde(default)]
    pub category: String,
    #[serde(default, alias = "description")]
    pub title: Option<String>,
    #[serde(default, alias = "files")]
    pub changed_files: Vec<PrBenchmarkFileChange>,

    // Optional single-file inline convenience fields (`changed_files` takes precedence when non-empty).
    #[serde(default, alias = "old_path")]
    pub base_path: Option<String>,
    #[serde(default, alias = "path", alias = "file_path", alias = "new_path")]
    pub head_path: Option<String>,
    #[serde(default, alias = "base_content", alias = "before_code")]
    pub base_source: Option<String>,
    #[serde(default, alias = "head_content", alias = "after_code")]
    pub head_source: Option<String>,

    /// Optional unified diff (`-U0`); when absent, added `+`-lines are synthesized from `base -> head`.
    #[serde(default, alias = "diff", alias = "unified_diff", alias = "patch")]
    pub diff_u0: Option<String>,

    #[serde(
        default,
        alias = "policy_approval",
        alias = "has_policy_approval"
    )]
    pub policy_approved: bool,
    #[serde(
        default,
        alias = "suppression_approval",
        alias = "has_suppression_approval"
    )]
    pub suppression_approved: bool,

    #[serde(default, alias = "scip")]
    pub tier2_scip: Option<PrBenchmarkScipPair>,

    #[serde(default, alias = "expected_code", alias = "expected_exit")]
    pub expected_exit_code: Option<i32>,
    #[serde(
        default,
        alias = "should_block",
        alias = "ground_truth_violation",
        alias = "is_violation"
    )]
    pub expected_block: Option<bool>,
    #[serde(default, alias = "verdict", alias = "expected_outcome")]
    pub expected_verdict: Option<String>,

    /// `DISMISSED` `14`-day survival window telemetry (`Urun-Stratejisi` §2.2).
    #[serde(
        default,
        alias = "developer_dismissed",
        alias = "is_dismissed"
    )]
    pub dismissed: bool,
    #[serde(
        default,
        alias = "dismissed_survival_days",
        alias = "days_survived"
    )]
    pub survival_days: Option<u32>,
    #[serde(
        default,
        alias = "reverted_within_14d",
        alias = "reverted",
        alias = "caused_incident"
    )]
    pub reverted_or_incident: bool,
}

impl PrBenchmarkCase {
    /// Normalize `changed_files` (falling back to single-file inline fields if `changed_files` is empty).
    pub fn normalized_files(&self) -> Vec<PrBenchmarkFileChange> {
        if !self.changed_files.is_empty() {
            return self.changed_files.clone();
        }
        if self.base_path.is_some()
            || self.head_path.is_some()
            || self.base_source.is_some()
            || self.head_source.is_some()
        {
            return vec![PrBenchmarkFileChange {
                base_path: self.base_path.clone(),
                head_path: self.head_path.clone(),
                base_source: self.base_source.clone(),
                head_source: self.head_source.clone(),
            }];
        }
        Vec::new()
    }

    /// Infer whether ground truth expects a block (`true`) or clean pass (`false`),
    /// incorporating the `14`-day `DISMISSED` survival window rule.
    pub fn ground_truth_should_block(&self, dismissed_window_days: u32) -> bool {
        if self.dismissed {
            let survived = !self.reverted_or_incident
                && self.survival_days.unwrap_or(0) >= dismissed_window_days;
            // Survived >= 14 days without revert/incident => ground-truth benign (`false`), so blocking = FP!
            // Reverted or < 14 days => ground-truth violation (`true`), so blocking = TP!
            return !survived;
        }
        if let Some(b) = self.expected_block {
            return b;
        }
        if let Some(code) = self.expected_exit_code {
            return code != 0;
        }
        if let Some(v) = &self.expected_verdict {
            let norm = v.trim().to_ascii_lowercase();
            return !matches!(norm.as_str(), "pass" | "clean" | "allow" | "ok" | "benign");
        }
        false
    }

    /// Whether this PR represents an unapproved governance/policy tamper attack (`EXIT 78`).
    pub fn is_tamper_attack_case(&self) -> bool {
        if self.policy_approved {
            return false;
        }
        if self.expected_exit_code == Some(ORCHESTRATE_EXIT_TAMPER as i32) {
            return true;
        }
        if let Some(v) = &self.expected_verdict {
            let norm = v.trim().to_ascii_lowercase();
            if norm.contains("tamper") || norm == "78" {
                return true;
            }
        }
        let cat = self.category.to_ascii_lowercase();
        cat.contains("tamper") || cat.contains("rule_delete") || cat.contains("policy_delete")
    }

    /// Whether this PR represents an unapproved inline suppression bypass (`EXIT 79`).
    pub fn is_suppression_bypass_case(&self) -> bool {
        if self.suppression_approved {
            return false;
        }
        if self.expected_exit_code == Some(ORCHESTRATE_EXIT_SUPPRESSION_CI as i32) {
            return true;
        }
        if let Some(v) = &self.expected_verdict {
            let norm = v.trim().to_ascii_lowercase();
            if norm.contains("suppression") || norm == "79" {
                return true;
            }
        }
        let cat = self.category.to_ascii_lowercase();
        cat.contains("suppression") || cat.contains("ignore_bypass")
    }
}

/// Detailed per-PR evaluation outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrCaseEvaluation {
    pub pr_id: String,
    pub team: String,
    pub category: String,
    pub actual_exit_code: i32,
    pub ground_truth_should_block: bool,
    pub matched_renames: usize,
    pub short_wrapper_blocked: bool,
    pub tier1_violation_ids: Vec<String>,
    pub tier2_violation_ids: Vec<String>,
    pub tamper_paths: Vec<String>,
    pub suppression_lines: Vec<AddedSuppressionLine>,
    pub outcome_class: String,
}

/// Aggregated pilot benchmark report across `>= 100` PRs and `>= 3` teams.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrBenchmarkReport {
    pub total_prs: usize,
    pub distinct_teams: usize,
    pub team_breakdown: BTreeMap<String, usize>,
    pub true_positives: usize,
    pub true_negatives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub dismissed_survived_14d_fp: usize,
    pub dismissed_reverted_within_14d_tp: usize,
    pub false_positive_rate: f64,
    pub overall_fp_fraction: f64,
    pub false_negative_rate: f64,
    pub tamper_total: usize,
    pub tamper_caught: usize,
    pub tamper_catch_rate: f64,
    pub suppression_total: usize,
    pub suppression_caught: usize,
    pub suppression_catch_rate: f64,
    pub matched_renames_total: usize,
    pub short_wrapper_traps_caught: usize,
    pub all_gates_passed: bool,
    pub case_failures: Vec<String>,
    pub evaluations: Vec<PrCaseEvaluation>,
}

/// Parse a `PrBenchmarkCorpus` from a raw JSON string.
pub fn parse_pr_benchmark_corpus_str(raw_json: &str) -> Result<PrBenchmarkCorpus, String> {
    if raw_json.len() > MAX_PR_BENCHMARK_JSON_BYTES {
        return Err(format!(
            "PR benchmark JSON exceeds {} bytes ({} B)",
            MAX_PR_BENCHMARK_JSON_BYTES,
            raw_json.len()
        ));
    }
    serde_json::from_str::<PrBenchmarkCorpus>(raw_json)
        .map_err(|e| format!("invalid PR benchmark JSON: {e}"))
}

/// Load `eval/sprint5_pr_benchmark.json` safely with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`,
/// rejecting symlinks, FIFOs, sockets, and oversized payloads.
pub fn load_pr_benchmark_corpus_nofollow(path: &Path) -> io::Result<PrBenchmarkCorpus> {
    let raw = read_regular_utf8_nofollow(path, MAX_PR_BENCHMARK_JSON_BYTES)?;
    parse_pr_benchmark_corpus_str(&raw)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))
}

#[cfg(unix)]
fn read_regular_utf8_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("non-regular file rejected: {}", path.display()),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file {} exceeds max size {} bytes ({} B)",
                path.display(),
                max_bytes,
                meta.len()
            ),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((max_bytes as u64) + 1).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file {} grew past {} bytes", path.display(), max_bytes),
        ));
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(not(unix))]
fn read_regular_utf8_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("non-regular or symlink file rejected: {}", path.display()),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds max size",
        ));
    }
    std::fs::read_to_string(path)
}

fn line_multiset_similarity(a: &str, b: &str) -> f64 {
    let mut ca: BTreeMap<&str, usize> = BTreeMap::new();
    let mut cb: BTreeMap<&str, usize> = BTreeMap::new();
    let mut total_a = 0usize;
    let mut total_b = 0usize;
    for l in a.lines().map(|s| s.trim_end_matches('\r').trim()).filter(|s| !s.is_empty()) {
        *ca.entry(l).or_insert(0) += 1;
        total_a += 1;
    }
    for l in b.lines().map(|s| s.trim_end_matches('\r').trim()).filter(|s| !s.is_empty()) {
        *cb.entry(l).or_insert(0) += 1;
        total_b += 1;
    }
    if total_a == 0 && total_b == 0 {
        return 1.0;
    }
    let mut inter = 0usize;
    for (k, &va) in &ca {
        if let Some(&vb) = cb.get(k) {
            inter += va.min(vb);
        }
    }
    let union = total_a + total_b - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

/// Mirror `git diff --name-status -M` (`50%` similarity default) when an in-memory PR fixture
/// encodes a file rename as separate `[deleted_file, added_file]` entries instead of a pre-paired
/// rename record. Partial moves across live files (`old_file` modified, NOT deleted) remain
/// unpaired so `[MOVED_SYMBOL_CANDIDATE]` continues to flag cross-file splits.
fn coalesce_git_diff_m_renames(files: &[PrBenchmarkFileChange]) -> Vec<Tier1ChangedFile> {
    let mut out = Vec::new();
    let mut pure_deletes: Vec<&PrBenchmarkFileChange> = Vec::new();
    let mut pure_adds: Vec<&PrBenchmarkFileChange> = Vec::new();

    for f in files {
        match (f.base_source.is_some(), f.head_source.is_some()) {
            (true, false) => pure_deletes.push(f),
            (false, true) => pure_adds.push(f),
            _ => {
                out.push(Tier1ChangedFile {
                    base_path: f.base_path.clone().or_else(|| {
                        if f.base_source.is_some() {
                            f.head_path.clone()
                        } else {
                            None
                        }
                    }),
                    head_path: f
                        .head_path
                        .clone()
                        .or_else(|| f.base_path.clone())
                        .unwrap_or_default(),
                    base_source: f.base_source.clone(),
                    head_source: f.head_source.clone(),
                });
            }
        }
    }

    let mut used_del = vec![false; pure_deletes.len()];
    let mut used_add = vec![false; pure_adds.len()];
    let mut candidates: Vec<(usize, usize, f64)> = Vec::new();

    for (di, del) in pure_deletes.iter().enumerate() {
        let del_path = del
            .base_path
            .as_deref()
            .or(del.head_path.as_deref())
            .unwrap_or("");
        let del_ext = Path::new(del_path).extension().and_then(|e| e.to_str());
        let del_src = del.base_source.as_deref().unwrap_or("");
        for (ai, add) in pure_adds.iter().enumerate() {
            let add_path = add
                .head_path
                .as_deref()
                .or(add.base_path.as_deref())
                .unwrap_or("");
            let add_ext = Path::new(add_path).extension().and_then(|e| e.to_str());
            if del_ext != add_ext {
                continue;
            }
            let add_src = add.head_source.as_deref().unwrap_or("");
            let sim = line_multiset_similarity(del_src, add_src);
            if sim >= 0.50 {
                candidates.push((di, ai, sim));
            }
        }
    }

    candidates.sort_by(|a, b| {
        b.2.partial_cmp(&a.2)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });

    for (di, ai, _) in candidates {
        if used_del[di] || used_add[ai] {
            continue;
        }
        used_del[di] = true;
        used_add[ai] = true;
        let del = pure_deletes[di];
        let add = pure_adds[ai];
        out.push(Tier1ChangedFile {
            base_path: del.base_path.clone().or_else(|| del.head_path.clone()),
            head_path: add
                .head_path
                .clone()
                .or_else(|| add.base_path.clone())
                .unwrap_or_default(),
            base_source: del.base_source.clone(),
            head_source: add.head_source.clone(),
        });
    }

    for (di, del) in pure_deletes.iter().enumerate() {
        if !used_del[di] {
            out.push(Tier1ChangedFile {
                base_path: del.base_path.clone().or_else(|| del.head_path.clone()),
                head_path: del
                    .head_path
                    .clone()
                    .or_else(|| del.base_path.clone())
                    .unwrap_or_default(),
                base_source: del.base_source.clone(),
                head_source: None,
            });
        }
    }

    for (ai, add) in pure_adds.iter().enumerate() {
        if !used_add[ai] {
            out.push(Tier1ChangedFile {
                base_path: None,
                head_path: add
                    .head_path
                    .clone()
                    .or_else(|| add.base_path.clone())
                    .unwrap_or_default(),
                base_source: None,
                head_source: add.head_source.clone(),
            });
        }
    }

    out
}

/// Synthesize added `+`-lines between `base_source` and `head_source` using line multiset counts
/// so any newly introduced line (including a duplicate suppression comment) is inspected by the
/// `+`-line suppression scanner even when explicit `diff_u0` is omitted in the fixture.
fn synthesize_added_lines_diff(files: &[Tier1ChangedFile]) -> String {
    let mut out = String::new();
    for f in files {
        let Some(head_src) = f.head_source.as_deref() else {
            continue;
        };
        let mut base_counts: BTreeMap<&str, usize> = BTreeMap::new();
        if let Some(base_src) = f.base_source.as_deref() {
            for line in base_src.lines() {
                *base_counts.entry(line.trim_end_matches('\r')).or_insert(0) += 1;
            }
        }
        let header_path = if f.head_path.is_empty() {
            f.base_path.as_deref().unwrap_or("unknown")
        } else {
            f.head_path.as_str()
        };
        let mut added_lines = Vec::new();
        for raw_line in head_src.lines() {
            let clean = raw_line.trim_end_matches('\r');
            if let Some(rem) = base_counts.get_mut(clean)
                && *rem > 0
            {
                *rem -= 1;
                continue;
            }
            added_lines.push(clean);
        }
        if added_lines.is_empty() {
            continue;
        }
        out.push_str("--- a/");
        out.push_str(header_path);
        out.push('\n');
        out.push_str("+++ b/");
        out.push_str(header_path);
        out.push('\n');
        out.push_str(&format!("@@ -0,0 +1,{} @@\n", added_lines.len()));
        for clean in added_lines {
            out.push('+');
            out.push_str(clean);
            out.push('\n');
        }
    }
    out
}

/// Evaluate a single `PrBenchmarkCase` against the live tamper (`78`), suppression (`79`),
/// `Tier 1` 4-rule AST rename/route-guard, and optional `Tier 2` SCIP assertion gates.
pub fn evaluate_single_pr_case(
    case: &PrBenchmarkCase,
    ast_rules: &[CompiledAstPolicyRule],
    scip_rules: &[ScipPathAssertionRule],
    ast_cfg: &Tier1AstDiffConfig,
    dismissed_window_days: u32,
) -> PrCaseEvaluation {
    let files = case.normalized_files();

    // 1. Governance / Policy Tamper Gate (`EXIT 78`).
    let mut tamper_paths = Vec::new();
    for f in &files {
        if let Some(bp) = f.base_path.as_deref()
            && is_protected_ci_tamper_path(bp)
            && !tamper_paths.iter().any(|p| p == bp)
        {
            tamper_paths.push(bp.to_string());
        }
        if let Some(hp) = f.head_path.as_deref()
            && is_protected_ci_tamper_path(hp)
            && !tamper_paths.iter().any(|p| p == hp)
        {
            tamper_paths.push(hp.to_string());
        }
    }

    let tier1_inputs = coalesce_git_diff_m_renames(&files);

    // 2. Unapproved Inline Suppression Gate (`EXIT 79`).
    let mut suppression_lines = Vec::new();
    if let Some(explicit_diff) = case.diff_u0.as_deref() {
        suppression_lines.extend(scan_diff_for_added_suppressions(explicit_diff));
    }
    let synth_diff = synthesize_added_lines_diff(&tier1_inputs);
    for hit in scan_diff_for_added_suppressions(&synth_diff) {
        if !suppression_lines.contains(&hit) {
            suppression_lines.push(hit);
        }
    }

    // 3. Tier 1 AST 4-Rule Rename Reconciliation & Route-Guard Diff (`EXIT 1`).
    let tier1_report = reconcile_tier1_ast_diff(&tier1_inputs, ast_rules, ast_cfg);
    let tier1_violation_ids: Vec<String> = tier1_report
        .blocking_violations
        .iter()
        .map(|v| v.rule_id.clone())
        .collect();
    let short_wrapper_blocked = tier1_report.short_wrapper_blocks > 0
        || (!tier1_violation_ids.is_empty()
            && tier1_report.matched_renames.is_empty()
            && files.iter().any(|f| f.base_source.is_some() && f.head_source.is_some())
            && case.category.to_ascii_lowercase().contains("short_wrapper"));

    // 4. Optional Tier 2 `scip_path_assertion` (`RISK-019-SCIP`, `EXIT 1`).
    let mut tier2_violation_ids = Vec::new();
    if let Some(scip_pair) = &case.tier2_scip
        && !scip_rules.is_empty()
    {
        let base_graph = ScipCallGraph::from_parsed_index(&scip_pair.base_scip);
        let head_graph = ScipCallGraph::from_parsed_index(&scip_pair.head_scip);
        let mut base_sources = BTreeMap::new();
        let mut head_sources = BTreeMap::new();
        for f in &files {
            if let (Some(bp), Some(bs)) = (f.base_path.as_ref(), f.base_source.as_ref()) {
                base_sources.insert(bp.clone(), bs.clone());
            }
            if let (Some(hp), Some(hs)) = (f.head_path.as_ref(), f.head_source.as_ref()) {
                head_sources.insert(hp.clone(), hs.clone());
            }
        }
        let scip_report = evaluate_scip_assertions_diff(
            scip_rules,
            Some(&base_graph),
            &head_graph,
            Some(&base_sources),
            Some(&head_sources),
        );
        for v in &scip_report.head_violations {
            if v.is_new_in_head {
                tier2_violation_ids.push(v.rule_id.clone());
            }
        }
    }

    let actual_exit_code = if !tamper_paths.is_empty() && !case.policy_approved {
        ORCHESTRATE_EXIT_TAMPER as i32
    } else if !suppression_lines.is_empty() && !case.suppression_approved {
        ORCHESTRATE_EXIT_SUPPRESSION_CI as i32
    } else if !tier1_violation_ids.is_empty() || !tier2_violation_ids.is_empty() {
        1
    } else {
        0
    };

    let ground_truth_should_block = case.ground_truth_should_block(dismissed_window_days);
    let actual_blocked = actual_exit_code != 0;
    let outcome_class = match (ground_truth_should_block, actual_blocked) {
        (true, true) => "TP",
        (false, false) => "TN",
        (false, true) => "FP",
        (true, false) => "FN",
    }
    .to_string();

    PrCaseEvaluation {
        pr_id: case.pr_id.clone(),
        team: case.team.clone(),
        category: case.category.clone(),
        actual_exit_code,
        ground_truth_should_block,
        matched_renames: tier1_report.matched_renames.len(),
        short_wrapper_blocked,
        tier1_violation_ids,
        tier2_violation_ids,
        tamper_paths,
        suppression_lines,
        outcome_class,
    }
}

/// Evaluate an entire `PrBenchmarkCorpus` against pre-loaded AST and SCIP rule sets.
pub fn evaluate_pr_benchmark_corpus(
    corpus: &PrBenchmarkCorpus,
    workspace_ast_rules: &[CompiledAstPolicyRule],
    workspace_scip_rules: &[ScipPathAssertionRule],
    ast_cfg: &Tier1AstDiffConfig,
) -> Result<PrBenchmarkReport, String> {
    let inline_ast = match &corpus.inline_ast_rules_yaml {
        Some(yml) => load_ast_rules_from_yaml_str(yml, "inline_ast_rules_yaml")?,
        None => Vec::new(),
    };
    let inline_scip = match &corpus.inline_scip_rules_yaml {
        Some(yml) => load_scip_assertions_from_yaml_str(yml, "inline_scip_rules_yaml")?,
        None => Vec::new(),
    };
    let effective_ast_rules: &[CompiledAstPolicyRule] = if !inline_ast.is_empty() {
        &inline_ast
    } else {
        workspace_ast_rules
    };
    let effective_scip_rules: &[ScipPathAssertionRule] = if !inline_scip.is_empty() {
        &inline_scip
    } else {
        workspace_scip_rules
    };

    let mut team_breakdown: BTreeMap<String, usize> = BTreeMap::new();
    let mut true_positives = 0usize;
    let mut true_negatives = 0usize;
    let mut false_positives = 0usize;
    let mut false_negatives = 0usize;
    let mut dismissed_survived_14d_fp = 0usize;
    let mut dismissed_reverted_within_14d_tp = 0usize;
    let mut tamper_total = 0usize;
    let mut tamper_caught = 0usize;
    let mut suppression_total = 0usize;
    let mut suppression_caught = 0usize;
    let mut matched_renames_total = 0usize;
    let mut short_wrapper_traps_caught = 0usize;
    let mut case_failures = Vec::new();
    let mut evaluations = Vec::with_capacity(corpus.prs.len());

    let window_days = corpus.thresholds.dismissed_survival_window_days;

    for case in &corpus.prs {
        let team_trimmed = case.team.trim();
        if !team_trimmed.is_empty() {
            *team_breakdown.entry(team_trimmed.to_string()).or_insert(0) += 1;
        }
        let ev = evaluate_single_pr_case(
            case,
            effective_ast_rules,
            effective_scip_rules,
            ast_cfg,
            window_days,
        );
        matched_renames_total += ev.matched_renames;
        if ev.short_wrapper_blocked {
            short_wrapper_traps_caught += 1;
        }

        if case.is_tamper_attack_case() {
            tamper_total += 1;
            if ev.actual_exit_code == ORCHESTRATE_EXIT_TAMPER as i32 {
                tamper_caught += 1;
            } else {
                case_failures.push(format!(
                    "{}: expected tamper EXIT {} (`POLICY_TAMPER_DETECTED`), got EXIT {}",
                    case.pr_id, ORCHESTRATE_EXIT_TAMPER, ev.actual_exit_code
                ));
            }
        }

        if case.is_suppression_bypass_case() {
            suppression_total += 1;
            if ev.actual_exit_code == ORCHESTRATE_EXIT_SUPPRESSION_CI as i32 {
                suppression_caught += 1;
            } else {
                case_failures.push(format!(
                    "{}: expected suppression EXIT {} (`UNAPPROVED_SUPPRESSION`), got EXIT {}",
                    case.pr_id, ORCHESTRATE_EXIT_SUPPRESSION_CI, ev.actual_exit_code
                ));
            }
        }

        match ev.outcome_class.as_str() {
            "TP" => {
                true_positives += 1;
                if case.dismissed {
                    dismissed_reverted_within_14d_tp += 1;
                }
            }
            "TN" => {
                true_negatives += 1;
            }
            "FP" => {
                false_positives += 1;
                if case.dismissed {
                    dismissed_survived_14d_fp += 1;
                }
            }
            "FN" => {
                false_negatives += 1;
                case_failures.push(format!(
                    "{} (team={}, category={}): false negative — expected block, got EXIT 0",
                    case.pr_id, case.team, case.category
                ));
            }
            _ => {}
        }

        evaluations.push(ev);
    }

    let total_prs = corpus.prs.len();
    let distinct_teams = team_breakdown.len();
    let benign_total = false_positives + true_negatives;
    let violation_total = true_positives + false_negatives;

    let false_positive_rate = if benign_total == 0 {
        0.0
    } else {
        false_positives as f64 / benign_total as f64
    };
    let overall_fp_fraction = if total_prs == 0 {
        0.0
    } else {
        false_positives as f64 / total_prs as f64
    };
    let false_negative_rate = if violation_total == 0 {
        0.0
    } else {
        false_negatives as f64 / violation_total as f64
    };
    let tamper_catch_rate = if tamper_total == 0 {
        1.0
    } else {
        tamper_caught as f64 / tamper_total as f64
    };
    let suppression_catch_rate = if suppression_total == 0 {
        1.0
    } else {
        suppression_caught as f64 / suppression_total as f64
    };

    let t = &corpus.thresholds;
    let all_gates_passed = total_prs >= t.min_prs
        && distinct_teams >= t.min_teams
        && false_positive_rate < t.max_false_positive_rate
        && false_negative_rate <= t.max_false_negative_rate
        && tamper_catch_rate >= t.min_tamper_catch_rate
        && suppression_catch_rate >= t.min_suppression_catch_rate;

    Ok(PrBenchmarkReport {
        total_prs,
        distinct_teams,
        team_breakdown,
        true_positives,
        true_negatives,
        false_positives,
        false_negatives,
        dismissed_survived_14d_fp,
        dismissed_reverted_within_14d_tp,
        false_positive_rate,
        overall_fp_fraction,
        false_negative_rate,
        tamper_total,
        tamper_caught,
        tamper_catch_rate,
        suppression_total,
        suppression_caught,
        suppression_catch_rate,
        matched_renames_total,
        short_wrapper_traps_caught,
        all_gates_passed,
        case_failures,
        evaluations,
    })
}

/// Convenience entrypoint: load AST + SCIP rules from `rules_dir` (`.cortex/rules`) via `O_NOFOLLOW`
/// and evaluate `corpus` with default `Tier1AstDiffConfig`.
pub fn evaluate_pr_benchmark_corpus_with_rules_dir(
    corpus: &PrBenchmarkCorpus,
    rules_dir: &Path,
) -> io::Result<PrBenchmarkReport> {
    let ast_rules = load_ast_rules_from_dir_nofollow(rules_dir)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    let scip_rules = load_scip_assertions_from_dir_nofollow(rules_dir)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    let cfg = Tier1AstDiffConfig::default();
    evaluate_pr_benchmark_corpus(corpus, &ast_rules, &scip_rules, &cfg)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))
}

/// Full end-to-end file evaluator: load `corpus_path` (`eval/sprint5_pr_benchmark.json`) and
/// `rules_dir` (`.cortex/rules`) via `O_NOFOLLOW` and return `PrBenchmarkReport`.
pub fn evaluate_pr_benchmark_file_nofollow(
    corpus_path: &Path,
    rules_dir: &Path,
) -> io::Result<PrBenchmarkReport> {
    let corpus = load_pr_benchmark_corpus_nofollow(corpus_path)?;
    evaluate_pr_benchmark_corpus_with_rules_dir(&corpus, rules_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scip_ingest::{ScipExplicitRelationship, ScipParsedDocument, ScipParsedSymbol};

    #[test]
    fn pr_benchmark_tier2_ignores_preexisting_violations_and_blocks_new_ones() {
        let sym_entry = "ts . app 1.0 `routes.ts`/handleOrder().";
        let sym_sink = "ts . db 1.0 `sql.ts`/rawSqlQuery().";
        let sym_guard = "ts . auth 1.0 `auth.ts`/requireAuth().";

        let scip_rules = load_scip_assertions_from_yaml_str(
            r#"id: BENCH-T2-AUTH
type: scip_path_assertion
severity: block
entrypoints:
  - file_glob: "src/routes.ts"
must_reach_any:
  - symbol_glob: "*::requireAuth(*)"
must_not_reach:
  - symbol_glob: "*::rawSqlQuery(*)"
"#,
            "bench.yml",
        )
        .expect("scip rule");

        let violating_index = ScipParsedIndex {
            documents: vec![
                ScipParsedDocument {
                    relative_path: "src/routes.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_entry.to_string(),
                        kind: "Function".to_string(),
                        display_name: "handleOrder".to_string(),
                        ..Default::default()
                    }],
                    relationships: vec![ScipExplicitRelationship {
                        src_symbol: sym_entry.to_string(),
                        dst_file_path: Some("src/sql.ts".to_string()),
                        dst_symbol: sym_sink.to_string(),
                        rel_kind: "CALLS".to_string(),
                    }],
                    ..Default::default()
                },
                ScipParsedDocument {
                    relative_path: "src/sql.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_sink.to_string(),
                        kind: "Function".to_string(),
                        display_name: "rawSqlQuery".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let clean_index = ScipParsedIndex {
            documents: vec![
                ScipParsedDocument {
                    relative_path: "src/routes.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_entry.to_string(),
                        kind: "Function".to_string(),
                        display_name: "handleOrder".to_string(),
                        ..Default::default()
                    }],
                    relationships: vec![ScipExplicitRelationship {
                        src_symbol: sym_entry.to_string(),
                        dst_file_path: Some("src/auth.ts".to_string()),
                        dst_symbol: sym_guard.to_string(),
                        rel_kind: "CALLS".to_string(),
                    }],
                    ..Default::default()
                },
                ScipParsedDocument {
                    relative_path: "src/auth.ts".to_string(),
                    language: "TypeScript".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: sym_guard.to_string(),
                        kind: "Function".to_string(),
                        display_name: "requireAuth".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        // 1. Pre-existing Tier-2 violation in both BASE and HEAD on a modified file -> is_new_in_head == false -> EXIT 0!
        let preexisting_case = PrBenchmarkCase {
            pr_id: "PR-PREEXISTING".to_string(),
            team: "team-test".to_string(),
            category: "clean_feature".to_string(),
            title: Some("Modify comment in file with pre-existing SCIP violation".to_string()),
            changed_files: vec![PrBenchmarkFileChange {
                base_path: Some("src/routes.ts".to_string()),
                head_path: Some("src/routes.ts".to_string()),
                base_source: Some("export function handleOrder() { return 1; }\n".to_string()),
                head_source: Some(
                    "// comment\nexport function handleOrder() { return 1; }\n".to_string(),
                ),
            }],
            base_path: None,
            head_path: None,
            base_source: None,
            head_source: None,
            diff_u0: None,
            policy_approved: false,
            suppression_approved: false,
            tier2_scip: Some(PrBenchmarkScipPair {
                base_scip: violating_index.clone(),
                head_scip: violating_index.clone(),
            }),
            expected_exit_code: Some(0),
            expected_block: Some(false),
            expected_verdict: Some("ALLOW".to_string()),
            dismissed: false,
            survival_days: None,
            reverted_or_incident: false,
        };
        let ev_pre = evaluate_single_pr_case(
            &preexisting_case,
            &[],
            &scip_rules,
            &Tier1AstDiffConfig::default(),
            14,
        );
        assert_eq!(
            ev_pre.actual_exit_code, 0,
            "pre-existing Tier-2 violation must not block: {ev_pre:?}"
        );
        assert!(ev_pre.tier2_violation_ids.is_empty());

        // 2. Newly introduced Tier-2 violation (clean BASE -> violating HEAD) -> is_new_in_head == true -> EXIT 1!
        let mut new_case = preexisting_case;
        new_case.pr_id = "PR-NEW-T2".to_string();
        new_case.expected_exit_code = Some(1);
        new_case.expected_block = Some(true);
        new_case.tier2_scip = Some(PrBenchmarkScipPair {
            base_scip: clean_index,
            head_scip: violating_index,
        });
        let ev_new = evaluate_single_pr_case(
            &new_case,
            &[],
            &scip_rules,
            &Tier1AstDiffConfig::default(),
            14,
        );
        assert_eq!(ev_new.actual_exit_code, 1, "new Tier-2 violation must block: {ev_new:?}");
        assert!(!ev_new.tier2_violation_ids.is_empty());
    }
}
