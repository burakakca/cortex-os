//! Deterministic, zero-model codebase-reality and ADR drift detection engine.
//!
//! Verifies local workspace `docs/adr/` cryptographic integrity, duplicate UIDs, dead `path_globs`,
//! broken normative decision-section file citations, `DOC-05`-freshness-gated SCIP symbol drift,
//! review horizon and bounded non-merge Git churn staleness, concurrent WAL-safe read-only SQLite
//! sync/supersession drift, and deterministic physical-unit parameter conflicts without loading
//! ML models or creating SQLite sidecars when WAL/SHM are absent.

#![forbid(unsafe_code)]

mod adr_scan;
mod axiom_coherence;
mod churn;
pub(crate) mod citations;
pub(crate) mod conflicts;
mod db_sync;
mod enforcement;
pub(crate) mod glob_hygiene;
mod lifecycle;
mod links;
pub mod review_support;
mod scip_drift;
mod scip_lookup;
mod scip_probes;
mod sqlite_ro;
pub mod steelman_drift;
pub(crate) mod unit_scan;
mod vanilla;
mod workspace_files;

pub use glob_hygiene::CODE_ADR_BROAD_PATH_GLOBS;
pub use sqlite_ro::{OpenRoOutcome, open_sqlite_readonly_wal_safe};
pub use vanilla::{
    CODE_ADR_VANILLA_BROKEN_RELATIVE_LINK, CODE_ADR_VANILLA_DUPLICATE_PREFIX,
    CODE_ADR_VANILLA_INVALID_DATE, CODE_ADR_VANILLA_STATUS_DRIFT,
};
pub use workspace_files::{is_os_sandbox_eperm_io, is_os_sandbox_eperm_msg};

use crate::adr_id::derive_canonical_adr_fallback_uid;
use crate::adr_registry::{AdrLintSeverity, MAX_ADR_FILE_BYTES};
use crate::adr_registry_local::{LocalAdrLintContext, lint_local_adr_markdown_with_parsed};
use crate::critic::glob_matches_path;
use crate::md_sync::MarkdownFrontmatter;
use crate::path_globs::extract_path_globs_from_text;
use crate::retrieval::normalize_retrieval_egress;
use crate::schema::{EpistemicStatus, Sensitivity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use workspace_files::{AdrReadFailure, collect_workspace_context};

pub use links::ActiveConflictPreviewItem;
pub use conflicts::{
    UnitBearingClause, canonical_verbatim_normative_key, clauses_share_subject,
    extract_normative_text_for_node, extract_unit_bearing_clauses_for_node,
    find_unit_conflicts_for_clauses, find_unit_conflicts_for_nodes, globs_overlap_expanded,
    sets_conflict_for_dimension,
};
pub const CODE_ADR_BROKEN_STAMP: &str = "ADR_BROKEN_STAMP";
pub const CODE_ADR_DUPLICATE_UID: &str = "ADR_DUPLICATE_UID";
pub const CODE_ADR_SYNC_DRIFT: &str = "ADR_SYNC_DRIFT";
pub const CODE_ADR_DANGLING_LINK: &str = "ADR_DANGLING_LINK";
pub const CODE_ADR_DEPENDS_ON_CYCLE: &str = "ADR_DEPENDS_ON_CYCLE";
pub const CODE_ADR_ACTIVE_SUPERSEDED: &str = "ADR_ACTIVE_SUPERSEDED";
pub const CODE_ADR_ACTIVE_CONFLICT: &str = "ADR_ACTIVE_CONFLICT";
pub const CODE_ADR_DEAD_PATH_GLOBS: &str = "ADR_DEAD_PATH_GLOBS";
pub const CODE_ADR_BROKEN_FILE_CITATION: &str = "ADR_BROKEN_FILE_CITATION";
pub const CODE_ADR_DRIFTED_SYMBOLS: &str = "ADR_DRIFTED_SYMBOLS";
pub const CODE_ADR_SCIP_CHECK_INCOMPLETE: &str = "ADR_SCIP_CHECK_INCOMPLETE";
pub const CODE_ADR_REVIEW_DUE: &str = "ADR_REVIEW_DUE";
pub const CODE_ADR_CHURN_STALE: &str = "ADR_CHURN_STALE";
pub const CODE_ADR_UNIT_PARAM_CONFLICT: &str = "ADR_UNIT_PARAM_CONFLICT";
pub const CODE_ADR_CONTESTED: &str = "ADR_CONTESTED";
pub const CODE_ADR_LIFECYCLE_INVALID: &str = "ADR_LIFECYCLE_INVALID";
pub const CODE_ADR_LIFECYCLE_UNPINNED: &str = "ADR_LIFECYCLE_UNPINNED";
pub const CODE_AXIOM_DUPLICATE_ID: &str = "AXIOM_DUPLICATE_ID";
pub const CODE_AXIOM_UNIT_CONFLICT: &str = "AXIOM_UNIT_CONFLICT";
pub const CODE_AXIOM_NEAR_DUPLICATE: &str = "AXIOM_NEAR_DUPLICATE";
pub const CODE_RULE_DANGLING_ADR_LINK: &str = "RULE_DANGLING_ADR_LINK";
pub const CODE_RULE_ENFORCES_RETIRED_ADR: &str = "RULE_ENFORCES_RETIRED_ADR";
pub const CODE_RULE_ENFORCES_PROVISIONAL_ADR: &str = "RULE_ENFORCES_PROVISIONAL_ADR";
pub const CODE_ADR_VERIFIED_BY_MISMATCH: &str = "ADR_VERIFIED_BY_MISMATCH";

pub const DEFAULT_CHURN_MIN_AGE_DAYS: i64 = 30;
pub const DEFAULT_CHURN_COMMIT_THRESHOLD: usize = 25;
pub const DEFAULT_MAX_GIT_LOG_COMMITS: usize = 500;

const MAX_BRACE_EXPANSIONS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdrHealthSeverity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrHealthFinding {
    pub code: String,
    pub severity: AdrHealthSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DbSyncStatus {
    Checked,
    Absent,
    SandboxRestricted,
    Unreadable,
}

impl DbSyncStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Checked => "checked",
            Self::Absent => "absent",
            Self::SandboxRestricted => "sandbox_restricted",
            Self::Unreadable => "unreadable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScipHealthStatus {
    Fresh,
    StaleSkipped,
    Absent,
    NotIndexed,
    LocalOnlySkipped,
    PartialLocalOnlySkipped,
    HeadUnavailable,
    SandboxRestricted,
    Unreadable,
}

impl ScipHealthStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::StaleSkipped => "stale_skipped",
            Self::Absent => "absent",
            Self::NotIndexed => "not_indexed",
            Self::LocalOnlySkipped => "local_only_skipped",
            Self::PartialLocalOnlySkipped => "partial_local_only_skipped",
            Self::HeadUnavailable => "head_unavailable",
            Self::SandboxRestricted => "sandbox_restricted",
            Self::Unreadable => "unreadable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrEnforcementBadge {
    pub uid: String,
    pub badge: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enforcing_rules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_rules: Vec<String>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrHealthSummary {
    pub docs_adr_present: bool,
    pub total_files: usize,
    pub active_sealed_adrs: usize,
    pub provisional_adrs: usize,
    pub superseded_or_deprecated_adrs: usize,
    pub local_only_skipped_adrs: usize,
    /// Pre-truncation count of `enforcement_badges` entries with `"enforced_in_ci"` status
    /// (covering active sealed ADRs, active verified DB-only decisions when DB-checked, and
    /// enforced visible constitutional axioms).
    #[serde(default)]
    pub enforced_in_ci_adrs: usize,
    /// Pre-truncation count of `enforcement_badges` entries with `"advisory"` status.
    #[serde(default)]
    pub advisory_enforced_adrs: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub info_count: usize,
    pub db_sync_status: DbSyncStatus,
    pub scip_status: ScipHealthStatus,
    pub git_log_truncated: bool,
    pub shallow_repo: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scip_detail: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scip_timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scip_timeout_cause: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_detail: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vanilla_mode: bool,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub vanilla_adrs: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_adr_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrHealthReport {
    pub ok: bool,
    pub strict: bool,
    pub summary: AdrHealthSummary,
    pub findings: Vec<AdrHealthFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enforcement_badges: Vec<AdrEnforcementBadge>,
}

#[derive(Debug, Clone)]
pub struct AdrHealthConfig {
    pub workspace: PathBuf,
    pub namespace: String,
    pub db_path: Option<PathBuf>,
    pub code_db_path: Option<PathBuf>,
    pub cortex_home: Option<PathBuf>,
    pub effective_egress: String,
    pub now_iso: String,
    pub expected_euid: u32,
    pub strict: bool,
    pub allow_shm_create: bool,
    pub churn_min_age_days: i64,
    pub churn_commit_threshold: usize,
    pub max_git_log_commits: usize,
    pub vanilla: bool,
    pub adr_dir_override: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdrHealthError {
    Tamper(String),
    UsageOrLimit(String),
}

impl fmt::Display for AdrHealthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tamper(m) | Self::UsageOrLimit(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for AdrHealthError {}

pub(crate) struct ParsedLocalAdr {
    pub(crate) raw_file_idx: Option<usize>,
    pub(crate) rel_path: String,
    pub(crate) uid: String,
    pub(crate) title: String,
    pub(crate) parsed_body: String,
    pub(crate) frontmatter: MarkdownFrontmatter,
    pub(crate) path_globs: Vec<String>,
    pub(crate) effective_sensitivity: Sensitivity,
    pub(crate) is_active_sealed: bool,
    pub(crate) is_retired: bool,
    pub(crate) has_broken_stamp: bool,
}

pub(crate) enum GlobExpansion {
    Patterns(Vec<String>),
    Unverifiable,
}

/// Strict normative decision-section heading predicate shared across file-citation and
/// unit-conflict checks (excludes generic `## Summary`, `## Executive Summary`, and `## Policy`).
pub(crate) fn is_strict_normative_decision_heading(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("## ") else {
        return false;
    };
    let t = rest.trim().to_ascii_lowercase();
    matches!(
        t.as_str(),
        "decision"
            | "decisions"
            | "decision outcome"
            | "architecture decision"
            | "contract"
            | "invariants"
            | "rules"
            | "karar"
            | "kararlar"
    ) || t.starts_with("decision ")
        || t.starts_with("decision:")
}

fn expand_braces_once(pat: &str) -> GlobExpansion {
    let mut results = vec![pat.to_string()];
    loop {
        let mut next_results = Vec::new();
        let mut expanded_any = false;
        for current in results {
            let Some(open) = current.find('{') else {
                if current.contains('}') {
                    return GlobExpansion::Unverifiable;
                }
                next_results.push(current);
                continue;
            };
            let rest = &current[open + 1..];
            let Some(rel_close) = rest.find('}') else {
                return GlobExpansion::Unverifiable;
            };
            let inner = &rest[..rel_close];
            // Nested braces are rejected as unverifiable rather than truncated into false positives.
            if inner.contains('{') || inner.is_empty() {
                return GlobExpansion::Unverifiable;
            }
            let prefix = &current[..open];
            let suffix = &rest[rel_close + 1..];
            expanded_any = true;
            for alt in inner.split(',') {
                let candidate = format!("{prefix}{alt}{suffix}");
                next_results.push(candidate);
                if next_results.len() > MAX_BRACE_EXPANSIONS {
                    return GlobExpansion::Unverifiable;
                }
            }
        }
        results = next_results;
        if !expanded_any {
            return GlobExpansion::Patterns(results);
        }
    }
}

/// Normalize trailing directory slashes (`dir/` -> `dir/**`) and expand safe single-level
/// brace groups (`src/**/*.{ts,tsx}`), marking malformed/nested/`> 16` expansions unverifiable.
pub(crate) fn expand_normalized_glob(raw_glob: &str) -> GlobExpansion {
    let trimmed = raw_glob.trim().replace('\\', "/");
    let mut stripped = trimmed.as_str();
    while let Some(rest) = stripped.strip_prefix("./") {
        stripped = rest;
    }
    if stripped.is_empty() {
        return GlobExpansion::Unverifiable;
    }
    let normalized = if stripped.ends_with('/') {
        format!("{stripped}**")
    } else {
        stripped.to_string()
    };
    expand_braces_once(&normalized)
}

pub(crate) fn adr_globs_match_path(path_globs: &[String], rel_path: &str) -> bool {
    path_globs.iter().any(|g| match expand_normalized_glob(g) {
        GlobExpansion::Patterns(pats) => pats.iter().any(|p| glob_matches_path(p, rel_path)),
        GlobExpansion::Unverifiable => false,
    })
}

pub(crate) fn adr_effective_globs_match_path(
    path_globs: &[String],
    exclude_path_globs: &[String],
    rel_path: &str,
) -> bool {
    if !exclude_path_globs.is_empty() && adr_globs_match_path(exclude_path_globs, rel_path) {
        return false;
    }
    adr_globs_match_path(path_globs, rel_path)
}

fn derive_fallback_title(body: &str, uid: &str) -> String {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(h) = trimmed.strip_prefix('#') {
            let clean = h.trim_start_matches('#').trim();
            if !clean.is_empty() {
                return clean.to_string();
            }
        }
    }
    format!("Architecture Decision {uid}")
}

pub(crate) fn is_literal_non_wildcard_glob(pat: &str) -> bool {
    !pat.contains('*') && !pat.contains('?') && !pat.contains('[') && !pat.contains('{')
}

fn emit_duplicate_uid_findings(
    uid_occurrences: &BTreeMap<String, Vec<(String, bool)>>,
    strictly_local: bool,
    findings: &mut Vec<AdrHealthFinding>,
) {
    for (upper_uid, entries) in uid_occurrences {
        if entries.len() <= 1 {
            continue;
        }
        let involves_local_only = entries.iter().any(|(_, is_lo)| *is_lo);
        if !strictly_local && involves_local_only {
            let safe_path = entries
                .iter()
                .find(|(_, is_lo)| !*is_lo)
                .map(|(p, _)| p.clone())
                .unwrap_or_else(|| "docs/adr".to_string());
            findings.push(AdrHealthFinding {
                code: CODE_ADR_DUPLICATE_UID.to_string(),
                severity: AdrHealthSeverity::Error,
                uid: None,
                related_uid: None,
                path: Some(safe_path),
                message: "duplicate ADR UID detected in docs/adr (details redacted under cloud_llm)"
                    .to_string(),
            });
        } else {
            let paths: Vec<&str> = entries.iter().map(|(p, _)| p.as_str()).collect();
            findings.push(AdrHealthFinding {
                code: CODE_ADR_DUPLICATE_UID.to_string(),
                severity: AdrHealthSeverity::Error,
                uid: Some(upper_uid.clone()),
                related_uid: None,
                path: Some(paths[0].to_string()),
                message: format!(
                    "duplicate ADR UID `{upper_uid}` declared in multiple files: {}",
                    paths.join(", ")
                ),
            });
        }
    }
}

struct ParsedLocalBatch {
    parsed_adrs: Vec<ParsedLocalAdr>,
    uid_occurrences: BTreeMap<String, Vec<(String, bool)>>,
    local_only_skipped_adrs: usize,
    provisional_adrs: usize,
}

fn push_read_failure_finding(
    file: &workspace_files::RawAdrFile,
    err: &AdrReadFailure,
    strictly_local: bool,
    findings: &mut Vec<AdrHealthFinding>,
) {
    let msg = match err {
        AdrReadFailure::SizeLimitExceeded(sz) if strictly_local => {
            format!("ADR_SIZE_LIMIT_EXCEEDED: file ({sz} B) exceeds {MAX_ADR_FILE_BYTES} B limit")
        }
        AdrReadFailure::SizeLimitExceeded(_) => {
            "local ADR integrity check failed (codes: ADR_SIZE_LIMIT_EXCEEDED); details redacted under cloud_llm".to_string()
        }
        AdrReadFailure::InvalidUtf8OrNul(err_msg) if strictly_local => err_msg.clone(),
        AdrReadFailure::InvalidUtf8OrNul(_) => {
            "local ADR integrity check failed (codes: INVALID_ENCODING); details redacted under cloud_llm".to_string()
        }
    };
    findings.push(AdrHealthFinding {
        code: CODE_ADR_BROKEN_STAMP.to_string(),
        severity: AdrHealthSeverity::Error,
        uid: None,
        related_uid: None,
        path: strictly_local.then(|| file.rel_path.clone()),
        message: msg,
    });
}

struct ParsedLocalRecordInput<'a> {
    file_idx: usize,
    rel_path: &'a str,
    parsed: crate::md_sync::ParsedAdrDocument,
    lint_rep: &'a crate::adr_registry::AdrLintReport,
    lint_err_codes: &'a [String],
    strictly_local: bool,
}

fn record_parsed_local_adr(
    input: ParsedLocalRecordInput<'_>,
    batch: &mut ParsedLocalBatch,
    findings: &mut Vec<AdrHealthFinding>,
) {
    let ParsedLocalRecordInput {
        file_idx,
        rel_path,
        parsed,
        lint_rep,
        lint_err_codes,
        strictly_local,
    } = input;
    let fm = parsed.frontmatter;
    let effective_sensitivity = fm.sensitivity.unwrap_or(Sensitivity::LocalOnly);
    let is_local_only = effective_sensitivity == Sensitivity::LocalOnly;
    let uid = fm
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_canonical_adr_fallback_uid(Path::new(rel_path)));
    let path_globs = if !fm.path_globs.is_empty() {
        fm.path_globs.clone()
    } else {
        parsed
            .raw_frontmatter_yaml
            .as_deref()
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };
    let parsed_body = if parsed.body.is_empty() {
        fm.title.clone().unwrap_or_else(|| uid.clone())
    } else {
        parsed.body
    };
    let title = fm
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_fallback_title(&parsed_body, &uid));

    if fm.epistemic_status != Some(EpistemicStatus::HumanVerified)
        && fm.epistemic_status != Some(EpistemicStatus::Constitutional)
    {
        batch.provisional_adrs += 1;
    }
    if !strictly_local && is_local_only {
        batch.local_only_skipped_adrs += 1;
    }
    let has_broken_stamp = !lint_rep.ok;
    if has_broken_stamp {
        let (out_uid, msg) = if !strictly_local && is_local_only {
            (
                None,
                format!(
                    "local ADR integrity check failed (codes: {}); details redacted under cloud_llm",
                    lint_err_codes.join(", ")
                ),
            )
        } else {
            let details: Vec<String> = lint_rep
                .findings
                .iter()
                .filter(|f| f.severity == AdrLintSeverity::Error)
                .map(|f| format!("[{}] {}", f.code, f.message))
                .collect();
            (Some(uid.clone()), details.join("; "))
        };
        findings.push(AdrHealthFinding {
            code: CODE_ADR_BROKEN_STAMP.to_string(),
            severity: AdrHealthSeverity::Error,
            uid: out_uid,
            related_uid: None,
            path: (strictly_local || !is_local_only).then(|| rel_path.to_string()),
            message: msg,
        });
    }
    batch
        .uid_occurrences
        .entry(uid.to_ascii_uppercase())
        .or_default()
        .push((rel_path.to_string(), is_local_only));
    batch.parsed_adrs.push(ParsedLocalAdr {
        raw_file_idx: Some(file_idx),
        rel_path: rel_path.to_string(),
        uid,
        title,
        parsed_body,
        frontmatter: fm,
        path_globs,
        effective_sensitivity,
        is_active_sealed: false,
        is_retired: false,
        has_broken_stamp,
    });
}

fn parse_and_lint_local_adrs(
    ws_ctx: &workspace_files::WorkspaceContext,
    config: &AdrHealthConfig,
    strictly_local: bool,
    findings: &mut Vec<AdrHealthFinding>,
) -> ParsedLocalBatch {
    let mut batch = ParsedLocalBatch {
        parsed_adrs: Vec::new(),
        uid_occurrences: BTreeMap::new(),
        local_only_skipped_adrs: 0,
        provisional_adrs: 0,
    };
    let lint_ctx = LocalAdrLintContext {
        maintainers: ws_ctx.maintainers.as_ref(),
        policy_lock: ws_ctx.policy_lock.as_ref(),
        now_iso: &config.now_iso,
    };
    for (file_idx, file) in ws_ctx.adr_files.iter().enumerate() {
        let raw = match &file.content {
            Ok(s) => s,
            Err(err) => {
                push_read_failure_finding(file, err, strictly_local, findings);
                continue;
            }
        };
        let (lint_rep, parsed_res) =
            lint_local_adr_markdown_with_parsed(raw, &file.rel_path, &lint_ctx);
        let lint_err_codes: Vec<String> = lint_rep
            .findings
            .iter()
            .filter(|f| f.severity == AdrLintSeverity::Error)
            .map(|f| f.code.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        match parsed_res {
            Ok(parsed) => record_parsed_local_adr(
                ParsedLocalRecordInput {
                    file_idx,
                    rel_path: &file.rel_path,
                    parsed,
                    lint_rep: &lint_rep,
                    lint_err_codes: &lint_err_codes,
                    strictly_local,
                },
                &mut batch,
                findings,
            ),
            Err(parse_err) => {
                let msg = if strictly_local {
                    format!("INVALID_FRONTMATTER: {parse_err}")
                } else {
                    let codes = if lint_err_codes.is_empty() {
                        "INVALID_FRONTMATTER".to_string()
                    } else {
                        lint_err_codes.join(", ")
                    };
                    format!(
                        "local ADR integrity check failed (codes: {codes}); details redacted under cloud_llm"
                    )
                };
                findings.push(AdrHealthFinding {
                    code: CODE_ADR_BROKEN_STAMP.to_string(),
                    severity: AdrHealthSeverity::Error,
                    uid: None,
                    related_uid: None,
                    path: strictly_local.then(|| file.rel_path.clone()),
                    message: msg,
                });
            }
        }
    }
    batch
}

/// Evaluate local ADR health and codebase-reality drift strictly read-only (`StatelessZeroDb`).
pub fn evaluate_adr_health(config: &AdrHealthConfig) -> Result<AdrHealthReport, AdrHealthError> {
    let egress = normalize_retrieval_egress(&config.effective_egress);
    let strictly_local = egress == "strictly_local";
    let ws_ctx = collect_workspace_context(
        &config.workspace,
        config.expected_euid,
        strictly_local,
        config.adr_dir_override.as_deref(),
        config.vanilla,
    )?;
    if config.vanilla {
        return vanilla::evaluate_adr_health_vanilla(&ws_ctx, config, strictly_local);
    }

    let mut findings: Vec<AdrHealthFinding> = Vec::new();
    let ParsedLocalBatch {
        mut parsed_adrs,
        uid_occurrences,
        local_only_skipped_adrs,
        provisional_adrs,
    } = parse_and_lint_local_adrs(&ws_ctx, config, strictly_local, &mut findings);

    // 2. `ADR_DUPLICATE_UID` across scanned ADR directory.
    emit_duplicate_uid_findings(&uid_occurrences, strictly_local, &mut findings);

    // 3. Collect superseded UIDs declared by valid sealed on-disk ADRs.
    let mut superseded_on_disk: HashSet<String> = HashSet::new();
    for adr in &parsed_adrs {
        if adr.has_broken_stamp
            || adr.frontmatter.epistemic_status != Some(EpistemicStatus::HumanVerified)
        {
            continue;
        }
        if !strictly_local && adr.effective_sensitivity == Sensitivity::LocalOnly {
            continue;
        }
        for target in &adr.frontmatter.supersedes {
            let up = target.trim().to_ascii_uppercase();
            if !up.is_empty() && !up.eq_ignore_ascii_case(&adr.uid) {
                superseded_on_disk.insert(up);
            }
        }
    }

    // 3b. Verify `_cortex/adr_lifecycle.json` (team SSHSIG or solo host-local keyed-MAC pin).
    let mut lc_outcome =
        lifecycle::evaluate_lifecycle_ledger_health(&parsed_adrs, &ws_ctx, config, strictly_local)?;
    lifecycle::suppress_rotated_deprecated_stamp_errors(
        &lc_outcome.rotated_signer_deprecated_ok,
        &mut parsed_adrs,
        &mut findings,
    );
    findings.extend(std::mem::take(&mut lc_outcome.findings));

    // 4. Inspect read-only `cortex.sqlite` (`ADR_SYNC_DRIFT` & `ADR_ACTIVE_SUPERSEDED`).
    let mut db_outcome = db_sync::inspect_db_sync_and_superseded(
        &parsed_adrs,
        &superseded_on_disk,
        &lc_outcome.ledger_deprecated_uids,
        config,
    )?;
    findings.extend(std::mem::take(&mut db_outcome.findings));

    // 5. Finalize active-sealed eligibility (skip retired, provisional, broken, and cloud-hidden).
    let mut active_sealed_adrs = 0usize;
    let mut superseded_or_deprecated_adrs = 0usize;
    let mut visible_docs_adr_uids: HashSet<String> = HashSet::new();
    for adr in &mut parsed_adrs {
        let egress_visible = strictly_local || adr.effective_sensitivity != Sensitivity::LocalOnly;
        let up = adr.uid.to_ascii_uppercase();
        if egress_visible {
            visible_docs_adr_uids.insert(up.clone());
        }
        if adr.has_broken_stamp
            || adr.frontmatter.epistemic_status != Some(EpistemicStatus::HumanVerified)
        {
            continue;
        }
        let retired = superseded_on_disk.contains(&up)
            || db_outcome.deprecated_or_archived_uids.contains(&up)
            || lc_outcome.ledger_deprecated_uids.contains(&up);
        if retired {
            adr.is_retired = true;
            superseded_or_deprecated_adrs += 1;
            continue;
        }
        if egress_visible {
            adr.is_active_sealed = true;
            active_sealed_adrs += 1;
        }
    }

    // 6. `ADR_DANGLING_LINK`, rule `enforces:` checks, `verified_by:` parity, and enforcement badges.
    links::check_dangling_links(
        &parsed_adrs,
        &visible_docs_adr_uids,
        &superseded_on_disk,
        &lc_outcome.ledger_deprecated_visible_meta,
        &lc_outcome.ledger_superseded_by,
        &ws_ctx,
        &db_outcome,
        strictly_local,
        &mut findings,
    );
    let enforcement_badges = enforcement::evaluate_rule_enforcement_health(
        &enforcement::EnforcementHealthInput {
            parsed_adrs: &parsed_adrs,
            visible_docs_adr_uids: &visible_docs_adr_uids,
            superseded_on_disk: &superseded_on_disk,
            ledger_deprecated_visible_meta: &lc_outcome.ledger_deprecated_visible_meta,
            ws_ctx: &ws_ctx,
            db_outcome: &db_outcome,
            strictly_local,
        },
        &mut findings,
    );

    // 6b. Merge `last_reviewed_at` & `contested` across verified ledger and read-only SQLite.
    let merged_last_reviewed = lifecycle::merge_last_reviewed_maps(
        db_outcome.db_last_reviewed_by_upper,
        lc_outcome.ledger_last_reviewed_by_upper,
    );
    let mut merged_contested = db_outcome.db_contested_uids;
    merged_contested.extend(lc_outcome.ledger_contested_uids);
    lifecycle::emit_contested_findings(&parsed_adrs, &merged_contested, &mut findings);

    // 7. Reality-drift checks on active sealed ADRs (sharing one pre-indexed tracked-files table).
    let tracked_index = glob_hygiene::TrackedFilesIndex::build(&ws_ctx.tracked_files);
    glob_hygiene::check_dead_path_globs_indexed(
        &parsed_adrs,
        &ws_ctx,
        &tracked_index,
        config.expected_euid,
        &mut findings,
    );
    glob_hygiene::check_broad_path_globs_indexed(&parsed_adrs, &tracked_index, &mut findings);
    citations::check_broken_file_citations(
        &parsed_adrs,
        &ws_ctx,
        config.expected_euid,
        &mut findings,
    );
    let mut scip_outcome = scip_drift::check_scip_symbol_drift(&parsed_adrs, &ws_ctx, config)?;
    findings.extend(std::mem::take(&mut scip_outcome.findings));

    let churn_outcome =
        churn::check_review_and_churn(&parsed_adrs, &ws_ctx, &merged_last_reviewed, config);
    findings.extend(churn_outcome.findings);

    conflicts::check_unit_param_conflicts_indexed(&parsed_adrs, &tracked_index, &mut findings);
    axiom_coherence::check_constitution_axiom_coherence(&ws_ctx, &mut findings);

    Ok(assemble_adr_health_report(
        config.strict,
        &ws_ctx,
        config.adr_dir_override.is_some(),
        active_sealed_adrs,
        provisional_adrs,
        superseded_or_deprecated_adrs,
        local_only_skipped_adrs,
        db_outcome.status,
        db_outcome.detail,
        lc_outcome.pin_sandbox_restricted,
        scip_outcome,
        churn_outcome.git_log_truncated,
        findings,
        enforcement_badges,
    ))
}

#[allow(clippy::too_many_arguments)]
fn assemble_adr_health_report(
    strict: bool,
    ws_ctx: &workspace_files::WorkspaceContext,
    has_dir_override: bool,
    active_sealed_adrs: usize,
    provisional_adrs: usize,
    superseded_or_deprecated_adrs: usize,
    local_only_skipped_adrs: usize,
    db_sync_status: DbSyncStatus,
    db_detail_opt: Option<String>,
    pin_sandbox_restricted: bool,
    scip_outcome: scip_drift::ScipDriftOutcome,
    git_log_truncated: bool,
    mut findings: Vec<AdrHealthFinding>,
    enforcement_badges: Vec<AdrEnforcementBadge>,
) -> AdrHealthReport {
    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.uid.cmp(&b.uid))
            .then_with(|| a.related_uid.cmp(&b.related_uid))
            .then_with(|| a.message.cmp(&b.message))
    });
    let error_count = findings
        .iter()
        .filter(|f| f.severity == AdrHealthSeverity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == AdrHealthSeverity::Warning)
        .count();
    let info_count = findings
        .iter()
        .filter(|f| f.severity == AdrHealthSeverity::Info)
        .count();
    let enforced_in_ci_adrs = enforcement_badges
        .iter()
        .filter(|b| b.status == "enforced_in_ci")
        .count();
    let advisory_enforced_adrs = enforcement_badges
        .iter()
        .filter(|b| b.status == "advisory")
        .count();
    let ok = error_count == 0 && (!strict || warning_count == 0);
    let mut db_detail_parts = Vec::new();
    if let Some(d) = db_detail_opt {
        db_detail_parts.push(d);
    }
    if ws_ctx.governance_sandbox_restricted {
        db_detail_parts.push("governance lockfile sandbox_restricted".to_string());
    }
    if pin_sandbox_restricted {
        db_detail_parts.push("lifecycle pin sandbox_restricted".to_string());
    }
    AdrHealthReport {
        ok,
        strict,
        summary: AdrHealthSummary {
            docs_adr_present: ws_ctx.docs_adr_present,
            total_files: ws_ctx.adr_files.len(),
            active_sealed_adrs,
            provisional_adrs,
            superseded_or_deprecated_adrs,
            local_only_skipped_adrs,
            enforced_in_ci_adrs,
            advisory_enforced_adrs,
            error_count,
            warning_count,
            info_count,
            db_sync_status,
            scip_status: scip_outcome.status,
            git_log_truncated,
            shallow_repo: ws_ctx.shallow_repo,
            scip_detail: scip_outcome.detail,
            scip_timed_out: scip_outcome.scip_timed_out,
            scip_timeout_cause: scip_outcome.scip_timeout_cause,
            db_detail: (!db_detail_parts.is_empty()).then(|| db_detail_parts.join("; ")),
            vanilla_mode: false,
            vanilla_adrs: 0,
            resolved_adr_dir: has_dir_override.then(|| ws_ctx.resolved_adr_dir.clone()).flatten(),
        },
        findings,
        enforcement_badges,
    }
}

#[cfg(test)]
mod tests;
