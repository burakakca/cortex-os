//! `PolicyControls` (`v1.3`), template presets, solo-safe baseline, and monotonic
//! glob-subsumption + posture ratchet (`merge_policy_ratchet`, `ADR-0003`, `ADR-0011`, `ADR-0020`, `ADR-0021`).

#![forbid(unsafe_code)]

use crate::ci_ast_diff::{
    DEFAULT_MAX_FANOUT_FILES, DEFAULT_MIN_AST_NODES, DEFAULT_MIN_NORMALIZED_TOKENS,
};
use crate::exocortex::Constitution;
use crate::fs_safe::verify_no_symlink_chain_full as verify_no_symlink_chain;
use crate::path_policy_glob::{
    MAX_PATH_POLICY_PATTERNS, pattern_subsumes, validate_path_policy_pattern,
    validate_relaxed_default_tier2a_pattern,
};
use crate::policy_ratchet::io::read_regular_utf8_nofollow;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::Path;
use std::str::FromStr;

pub const MAX_POLICY_CONTROLS_BYTES: usize = 64 * 1024;

#[inline]
fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyTemplateKind {
    Strict,
    Balanced,
    Startup,
}

impl PolicyTemplateKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Balanced => "balanced",
            Self::Startup => "startup",
        }
    }
}

impl fmt::Display for PolicyTemplateKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PolicyTemplateKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "balanced" => Ok(Self::Balanced),
            "startup" => Ok(Self::Startup),
            other => Err(format!(
                "invalid policy template `{other}` (expected `strict`, `balanced`, or `startup`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalHostPolicy {
    HandsOff,
    ReadonlyAllowed,
    StrictGrantRequired,
}

impl ExternalHostPolicy {
    pub const fn rank(self) -> u8 {
        match self {
            Self::HandsOff => 0,
            Self::ReadonlyAllowed => 1,
            Self::StrictGrantRequired => 2,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HandsOff => "hands_off",
            Self::ReadonlyAllowed => "readonly_allowed",
            Self::StrictGrantRequired => "strict_grant_required",
        }
    }
}

impl fmt::Display for ExternalHostPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ExternalHostPolicy {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hands_off" | "hands-off" => Ok(Self::HandsOff),
            "readonly_allowed" | "readonly-allowed" => Ok(Self::ReadonlyAllowed),
            "strict_grant_required" | "strict-grant-required" => Ok(Self::StrictGrantRequired),
            other => Err(format!(
                "invalid external_host_policy `{other}` (expected `hands_off`, `readonly_allowed`, or `strict_grant_required`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitLocalWritePolicy {
    WorkspaceAllowed,
    GrantRequired,
}

impl GitLocalWritePolicy {
    pub const fn rank(self) -> u8 {
        match self {
            Self::WorkspaceAllowed => 0,
            Self::GrantRequired => 1,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceAllowed => "workspace_allowed",
            Self::GrantRequired => "grant_required",
        }
    }
}

impl fmt::Display for GitLocalWritePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GitLocalWritePolicy {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "workspace_allowed" | "workspace-allowed" => Ok(Self::WorkspaceAllowed),
            "grant_required" | "grant-required" => Ok(Self::GrantRequired),
            other => Err(format!(
                "invalid git_local_write_policy `{other}` (expected `workspace_allowed` or `grant_required`)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyControls {
    pub max_fanout_files: usize,
    pub min_ast_nodes: usize,
    pub min_normalized_tokens: usize,
    pub quorum_two_way_door: usize,
    pub quorum_one_way_door: usize,
    pub allow_inline_suppressions: bool,
    pub egress_mode: String,
    pub rule_severities: BTreeMap<String, String>,
    pub required_axiom_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub protected_paths_tier1: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub protected_paths_tier2a: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub relaxed_default_tier2a_paths: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ci_block_custom_tier2a: bool,
    #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
    pub external_host_policy: Option<ExternalHostPolicy>,
    #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
    pub git_local_write_policy: Option<GitLocalWritePolicy>,
}

impl Default for PolicyControls {
    fn default() -> Self {
        Self::from_template(PolicyTemplateKind::Balanced)
    }
}

impl PolicyControls {
    pub fn from_template(kind: PolicyTemplateKind) -> Self {
        let to_set = |ids: &[&str]| ids.iter().map(|s| (*s).to_string()).collect();
        match kind {
            PolicyTemplateKind::Strict => Self {
                max_fanout_files: 16,
                min_ast_nodes: 25,
                min_normalized_tokens: 40,
                quorum_two_way_door: 2,
                quorum_one_way_door: 2,
                allow_inline_suppressions: false,
                egress_mode: "strictly_local".to_string(),
                rule_severities: BTreeMap::new(),
                required_axiom_ids: to_set(&["AX-001", "AX-002", "AX-003", "AX-004"]),
                protected_paths_tier1: BTreeSet::new(),
                protected_paths_tier2a: to_set(&["scripts/**"]),
                relaxed_default_tier2a_paths: BTreeSet::new(),
                ci_block_custom_tier2a: false,
                external_host_policy: Some(ExternalHostPolicy::StrictGrantRequired),
                git_local_write_policy: Some(GitLocalWritePolicy::GrantRequired),
            },
            PolicyTemplateKind::Balanced => Self {
                max_fanout_files: DEFAULT_MAX_FANOUT_FILES,
                min_ast_nodes: DEFAULT_MIN_AST_NODES,
                min_normalized_tokens: DEFAULT_MIN_NORMALIZED_TOKENS,
                quorum_two_way_door: 1,
                quorum_one_way_door: 2,
                allow_inline_suppressions: false,
                egress_mode: "cloud_llm".to_string(),
                rule_severities: BTreeMap::new(),
                required_axiom_ids: to_set(&["AX-001", "AX-002", "AX-003"]),
                protected_paths_tier1: BTreeSet::new(),
                protected_paths_tier2a: BTreeSet::new(),
                relaxed_default_tier2a_paths: BTreeSet::new(),
                ci_block_custom_tier2a: false,
                external_host_policy: Some(ExternalHostPolicy::HandsOff),
                git_local_write_policy: Some(GitLocalWritePolicy::WorkspaceAllowed),
            },
            PolicyTemplateKind::Startup => Self {
                max_fanout_files: 500,
                min_ast_nodes: 6,
                min_normalized_tokens: 10,
                quorum_two_way_door: 1,
                quorum_one_way_door: 1,
                allow_inline_suppressions: true,
                egress_mode: "cloud_llm".to_string(),
                rule_severities: BTreeMap::new(),
                required_axiom_ids: to_set(&["AX-001"]),
                protected_paths_tier1: BTreeSet::new(),
                protected_paths_tier2a: BTreeSet::new(),
                relaxed_default_tier2a_paths: BTreeSet::new(),
                ci_block_custom_tier2a: false,
                external_host_policy: Some(ExternalHostPolicy::HandsOff),
                git_local_write_policy: Some(GitLocalWritePolicy::WorkspaceAllowed),
            },
        }
    }

    /// Reconcile governance template strictness with an optional domain archetype preset (`ADR-0024` §3.2).
    pub fn from_template_and_preset(
        kind: PolicyTemplateKind,
        preset: Option<crate::policy_ratchet::presets::ConstitutionPreset>,
    ) -> Self {
        crate::policy_ratchet::presets::policy_controls_from_template_and_preset(kind, preset)
    }

    /// Solo-safe initial baseline when minting a repository's first `policy.lock.json` via
    /// `cortex policy` (`ADR-0011` §4, `ADR-0020` §3, `ADR-0021` §3): leaves `required_axiom_ids`
    /// empty when `_genesis/constitution.yaml` is absent on disk, uses `quorum_one_way_door.max(1)`,
    /// and initializes v1.3 posture fields to `HandsOff` / `WorkspaceAllowed`.
    pub fn minimal_solo_baseline(
        constitution_on_disk: bool,
        required_axioms: BTreeSet<String>,
        quorum_one_way_door: u32,
    ) -> Self {
        Self {
            max_fanout_files: DEFAULT_MAX_FANOUT_FILES,
            min_ast_nodes: DEFAULT_MIN_AST_NODES,
            min_normalized_tokens: DEFAULT_MIN_NORMALIZED_TOKENS,
            quorum_two_way_door: 1,
            quorum_one_way_door: (quorum_one_way_door as usize).max(1),
            allow_inline_suppressions: false,
            egress_mode: "cloud_llm".to_string(),
            rule_severities: BTreeMap::new(),
            required_axiom_ids: if constitution_on_disk {
                required_axioms
            } else {
                BTreeSet::new()
            },
            protected_paths_tier1: BTreeSet::new(),
            protected_paths_tier2a: BTreeSet::new(),
            relaxed_default_tier2a_paths: BTreeSet::new(),
            ci_block_custom_tier2a: false,
            external_host_policy: Some(ExternalHostPolicy::HandsOff),
            git_local_write_policy: Some(GitLocalWritePolicy::WorkspaceAllowed),
        }
    }

    /// Fail-closed resolution for `external_host_policy` (`ADR-0020` §3): absent `None`
    /// (legacy `"1.0"`/`"1.1"`/`"1.2"` lockfiles or `--parent-policy` files omitting the key)
    /// ALWAYS resolves to [`ExternalHostPolicy::StrictGrantRequired`].
    pub fn effective_external_host_policy(&self) -> ExternalHostPolicy {
        self.external_host_policy
            .unwrap_or(ExternalHostPolicy::StrictGrantRequired)
    }

    /// Fail-closed resolution for `git_local_write_policy` (`ADR-0021` §3): absent `None`
    /// (legacy `"1.0"`/`"1.1"`/`"1.2"` lockfiles or `--parent-policy` files omitting the key)
    /// ALWAYS resolves to [`GitLocalWritePolicy::GrantRequired`].
    pub fn effective_git_local_write_policy(&self) -> GitLocalWritePolicy {
        self.git_local_write_policy
            .unwrap_or(GitLocalWritePolicy::GrantRequired)
    }

    /// Explicitly materialize absent `None` v1.3 posture fields to their fail-closed legacy
    /// equivalents (`StrictGrantRequired` / `GrantRequired`) when upgrading or resealing legacy
    /// `"1.0"`/`"1.1"`/`"1.2"` lockfiles into `"1.3"` (`ADR-0020` §3, `ADR-0021` §3).
    pub fn materialize_v1_3_defaults(&mut self) {
        if self.external_host_policy.is_none() {
            self.external_host_policy = Some(ExternalHostPolicy::StrictGrantRequired);
        }
        if self.git_local_write_policy.is_none() {
            self.git_local_write_policy = Some(GitLocalWritePolicy::GrantRequired);
        }
    }

    pub fn from_yaml_or_json_str(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_POLICY_CONTROLS_BYTES {
            return Err(format!("policy controls exceed {MAX_POLICY_CONTROLS_BYTES} bytes cap"));
        }
        let controls: Self =
            serde_yaml::from_str(raw).map_err(|e| format!("invalid policy controls schema: {e}"))?;
        if let Err(errs) = validate_policy_controls_paths(&controls) {
            return Err(format!("invalid policy path controls: {}", errs.join("; ")));
        }
        Ok(controls)
    }

    pub fn load_from_path_nofollow(path: &Path) -> io::Result<Self> {
        verify_no_symlink_chain(path)
            .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
        let text = read_regular_utf8_nofollow(path, MAX_POLICY_CONTROLS_BYTES)?;
        Self::from_yaml_or_json_str(&text)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))
    }
}

/// Validate all v1.2 path-policy pattern sets in `controls` (`ADR-0011` §2).
pub fn validate_policy_controls_paths(controls: &PolicyControls) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    if controls.protected_paths_tier1.len() > MAX_PATH_POLICY_PATTERNS {
        errs.push(format!(
            "protected_paths_tier1 exceeds {MAX_PATH_POLICY_PATTERNS} patterns limit"
        ));
    }
    if controls.protected_paths_tier2a.len() > MAX_PATH_POLICY_PATTERNS {
        errs.push(format!(
            "protected_paths_tier2a exceeds {MAX_PATH_POLICY_PATTERNS} patterns limit"
        ));
    }
    if controls.relaxed_default_tier2a_paths.len() > MAX_PATH_POLICY_PATTERNS {
        errs.push(format!(
            "relaxed_default_tier2a_paths exceeds {MAX_PATH_POLICY_PATTERNS} patterns limit"
        ));
    }
    for p in &controls.protected_paths_tier1 {
        if let Err(e) = validate_path_policy_pattern(p) {
            errs.push(format!("protected_paths_tier1: {e}"));
        }
    }
    for p in &controls.protected_paths_tier2a {
        if let Err(e) = validate_path_policy_pattern(p) {
            errs.push(format!("protected_paths_tier2a: {e}"));
        }
    }
    for p in &controls.relaxed_default_tier2a_paths {
        if let Err(e) = validate_relaxed_default_tier2a_pattern(p) {
            errs.push(e);
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

pub fn rule_severity_rank(sev: &str) -> Option<u8> {
    crate::yaml_rule_severity::rule_enforcement_severity_rank(sev)
}

pub fn egress_strictness_rank(mode: &str) -> Option<u8> {
    match mode.trim() {
        "strictly_local" => Some(2),
        "cloud_llm" => Some(1),
        _ => None,
    }
}

/// Untrimmed exact `egress_mode` matcher (`ADR-0026` §3): accepts strictly `"strictly_local"`
/// (`Ok(2)`) or `"cloud_llm"` (`Ok(1)`), failing closed with `POLICY_TAMPER_DETECTED` on any
/// uppercase, leading/trailing whitespace, newline, or unrecognized value.
pub fn egress_strictness_rank_exact(mode: &str) -> Result<u8, String> {
    match mode {
        "strictly_local" => Ok(2),
        "cloud_llm" => Ok(1),
        other => Err(format!(
            "POLICY_TAMPER_DETECTED: invalid or non-canonical egress_mode `{}` (expected exact `strictly_local` or `cloud_llm`)",
            other.escape_debug()
        )),
    }
}

/// Fail-closed check ensuring `effective_egress_mode` satisfies the locked `PolicyControls.egress_mode` floor.
pub fn check_egress_allowed(
    controls: &PolicyControls,
    effective_egress_mode: &str,
) -> Result<(), String> {
    let required = egress_strictness_rank(&controls.egress_mode).ok_or_else(|| {
        format!(
            "POLICY_TAMPER_DETECTED: invalid locked egress_mode `{}` in policy.lock.json",
            controls.egress_mode
        )
    })?;
    let actual = egress_strictness_rank(effective_egress_mode).ok_or_else(|| {
        format!(
            "POLICY_EGRESS_DENIED: invalid effective egress_mode `{effective_egress_mode}`"
        )
    })?;
    if actual < required {
        return Err(format!(
            "POLICY_EGRESS_DENIED: policy.lock.json requires egress_mode=`{}` (session requested `{effective_egress_mode}`)",
            controls.egress_mode.trim()
        ));
    }
    Ok(())
}

/// Return the locked minimum human approval quorum floor for a decision/mutation (`ADR-0003`).
pub fn effective_quorum_floor(controls: &PolicyControls, is_high_risk: bool) -> usize {
    if is_high_risk {
        controls
            .quorum_one_way_door
            .max(controls.quorum_two_way_door)
            .max(1)
    } else {
        controls.quorum_two_way_door.max(1)
    }
}

/// Minimum trimmed character length for a required constitutional axiom statement (`DF-314-33`).
const MIN_REQUIRED_AXIOM_STATEMENT_CHARS: usize = 10;

/// Return violations for any mandatory axiom ID in `controls.required_axiom_ids` missing from
/// `constitution`, carrying an empty/stub statement (`< 10` trimmed chars), or downgraded from
/// `one_way_door` when `controls.quorum_one_way_door >= 2 || !controls.allow_inline_suppressions`.
pub fn check_required_axioms(
    controls: &PolicyControls,
    constitution: &Constitution,
) -> Vec<String> {
    let mut violations = Vec::new();
    let enforce_one_way_floor =
        controls.quorum_one_way_door >= 2 || !controls.allow_inline_suppressions;
    for req_id in &controls.required_axiom_ids {
        let trimmed = req_id.trim();
        if trimmed.is_empty() {
            continue;
        }
        let matching: Vec<&crate::exocortex::ConstitutionAxiom> = constitution
            .axioms
            .iter()
            .filter(|ax| ax.id.trim().eq_ignore_ascii_case(trimmed))
            .collect();
        if matching.is_empty() {
            violations.push(format!(
                "POLICY_AXIOM_MISSING: required axiom `{trimmed}` from policy.lock.json is missing from `_genesis/constitution.yaml`"
            ));
            continue;
        }
        for ax in matching {
            let stmt_chars = ax.statement.trim().chars().count();
            if stmt_chars < MIN_REQUIRED_AXIOM_STATEMENT_CHARS {
                violations.push(format!(
                    "POLICY_AXIOM_EMPTY_STATEMENT: required axiom `{trimmed}` in `_genesis/constitution.yaml` has an empty or stub statement ({stmt_chars} chars < {MIN_REQUIRED_AXIOM_STATEMENT_CHARS})"
                ));
            }
            if enforce_one_way_floor && ax.reversibility != crate::schema::Reversibility::OneWayDoor {
                violations.push(format!(
                    "POLICY_AXIOM_REVERSIBILITY_DOWNGRADED: required axiom `{trimmed}` in `_genesis/constitution.yaml` is `{}` (locked policy requires `one_way_door`)",
                    ax.reversibility.as_str()
                ));
            }
        }
    }
    violations
}

/// Return violations for any locked `controls.rule_severities` entry missing from or downgraded in `loaded_rules`.
pub fn check_rule_severities(
    controls: &PolicyControls,
    loaded_rules: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut violations = Vec::new();
    for (rule_id, req_sev) in &controls.rule_severities {
        let Some(req_rank) = rule_severity_rank(req_sev) else {
            violations.push(format!(
                "POLICY_RULE_SEVERITY_INVALID: locked rule `{rule_id}` has invalid severity `{req_sev}`"
            ));
            continue;
        };
        if req_rank == 0 {
            continue;
        }
        match loaded_rules.get(rule_id) {
            None => violations.push(format!(
                "POLICY_RULE_MISSING: required rule `{rule_id}` (min severity `{req_sev}`) from policy.lock.json is missing from `.cortex/rules/`"
            )),
            Some(actual_sev) => match rule_severity_rank(actual_sev) {
                Some(actual_rank) if actual_rank < req_rank => violations.push(format!(
                    "POLICY_RULE_DOWNGRADED: rule `{rule_id}` severity `{actual_sev}` is below locked floor `{req_sev}`"
                )),
                None => violations.push(format!(
                    "POLICY_RULE_SEVERITY_INVALID: rule `{rule_id}` has invalid severity `{actual_sev}`"
                )),
                Some(_) => {}
            },
        }
    }
    violations
}

/// Strictness Ratchet (`parent -> child`): fails closed with specific violations if `child` relaxes ANY bound
/// (numeric/quorum/egress/rule/axiom bounds + `ADR-0011` glob-subsumption path controls & `ci_block_custom_tier2a`).
pub fn merge_policy_ratchet(
    parent: &PolicyControls,
    child: &PolicyControls,
) -> Result<PolicyControls, Vec<String>> {
    let mut v = Vec::new();
    if let Err(errs) = validate_policy_controls_paths(parent) {
        v.extend(errs.into_iter().map(|e| format!("invalid parent {e}")));
    }
    if let Err(errs) = validate_policy_controls_paths(child) {
        v.extend(errs.into_iter().map(|e| format!("invalid child {e}")));
    }
    if child.max_fanout_files > parent.max_fanout_files {
        v.push(format!("max_fanout_files relaxed: child ({}) > parent ({})", child.max_fanout_files, parent.max_fanout_files));
    }
    if child.min_ast_nodes < parent.min_ast_nodes {
        v.push(format!("min_ast_nodes relaxed: child ({}) < parent ({})", child.min_ast_nodes, parent.min_ast_nodes));
    }
    if child.min_normalized_tokens < parent.min_normalized_tokens {
        v.push(format!("min_normalized_tokens relaxed: child ({}) < parent ({})", child.min_normalized_tokens, parent.min_normalized_tokens));
    }
    if child.quorum_two_way_door < parent.quorum_two_way_door {
        v.push(format!("quorum_two_way_door relaxed: child ({}) < parent ({})", child.quorum_two_way_door, parent.quorum_two_way_door));
    }
    if child.quorum_one_way_door < parent.quorum_one_way_door {
        v.push(format!("quorum_one_way_door relaxed: child ({}) < parent ({})", child.quorum_one_way_door, parent.quorum_one_way_door));
    }
    if !parent.allow_inline_suppressions && child.allow_inline_suppressions {
        v.push("allow_inline_suppressions relaxed: parent forbids inline suppressions".to_string());
    }
    match (egress_strictness_rank(&parent.egress_mode), egress_strictness_rank(&child.egress_mode)) {
        (Some(p), Some(c)) if c < p => {
            v.push(format!("egress_mode relaxed from `{}` to `{}`", parent.egress_mode, child.egress_mode));
        }
        (None, _) => v.push(format!("invalid parent egress_mode `{}`", parent.egress_mode)),
        (_, None) => v.push(format!("invalid child egress_mode `{}`", child.egress_mode)),
        _ => {}
    }
    for (rule_id, p_sev) in &parent.rule_severities {
        let Some(p_rank) = rule_severity_rank(p_sev) else {
            v.push(format!("invalid parent severity `{p_sev}` on rule `{rule_id}`"));
            continue;
        };
        match child.rule_severities.get(rule_id) {
            None => v.push(format!("rule_severities dropped mandatory parent rule `{rule_id}` (`{p_sev}`)")),
            Some(c_sev) => match rule_severity_rank(c_sev) {
                Some(c_rank) if c_rank < p_rank => {
                    v.push(format!("rule_severities downgraded `{rule_id}` from `{p_sev}` to `{c_sev}`"));
                }
                None => v.push(format!("invalid child severity `{c_sev}` on rule `{rule_id}`")),
                Some(_) => {}
            },
        }
    }
    for ax_id in &parent.required_axiom_ids {
        if !child.required_axiom_ids.contains(ax_id) {
            v.push(format!("required_axiom_ids dropped mandatory parent axiom `{ax_id}`"));
        }
    }
    for p in &parent.protected_paths_tier1 {
        if !child.protected_paths_tier1.iter().any(|c| pattern_subsumes(c, p)) {
            v.push(format!(
                "protected_paths_tier1 relaxed: parent pattern `{p}` is not subsumed by child protected_paths_tier1"
            ));
        }
    }
    for p in &parent.protected_paths_tier2a {
        let covered = child.protected_paths_tier1.iter().any(|c| pattern_subsumes(c, p))
            || child.protected_paths_tier2a.iter().any(|c| pattern_subsumes(c, p));
        if !covered {
            v.push(format!(
                "protected_paths_tier2a relaxed: parent pattern `{p}` is not subsumed by child protected_paths_tier1 or protected_paths_tier2a"
            ));
        }
    }
    for c in &child.relaxed_default_tier2a_paths {
        if !parent.relaxed_default_tier2a_paths.iter().any(|p| pattern_subsumes(p, c)) {
            v.push(format!(
                "relaxed_default_tier2a_paths widened: child relaxation `{c}` is not subsumed by parent relaxed_default_tier2a_paths"
            ));
        }
    }
    if parent.ci_block_custom_tier2a && !child.ci_block_custom_tier2a {
        v.push("ci_block_custom_tier2a relaxed: parent requires CI blocking on custom Tier-2A paths".to_string());
    }
    let parent_host = parent.effective_external_host_policy();
    let child_host = child.effective_external_host_policy();
    if child_host.rank() < parent_host.rank() {
        v.push(format!(
            "external_host_policy relaxed from `{}` to `{}`",
            parent_host.as_str(),
            child_host.as_str()
        ));
    }
    let parent_git = parent.effective_git_local_write_policy();
    let child_git = child.effective_git_local_write_policy();
    if child_git.rank() < parent_git.rank() {
        v.push(format!(
            "git_local_write_policy relaxed from `{}` to `{}`",
            parent_git.as_str(),
            child_git.as_str()
        ));
    }
    if !v.is_empty() {
        return Err(v);
    }

    let mut merged_rules = parent.rule_severities.clone();
    for (k, val) in &child.rule_severities {
        merged_rules.insert(k.clone(), val.clone());
    }
    let merged_tier1 = child.protected_paths_tier1.clone();
    let merged_tier2a: BTreeSet<String> = child
        .protected_paths_tier2a
        .iter()
        .filter(|t2a| !merged_tier1.iter().any(|t1| pattern_subsumes(t1, t2a)))
        .cloned()
        .collect();

    Ok(PolicyControls {
        max_fanout_files: child.max_fanout_files,
        min_ast_nodes: child.min_ast_nodes,
        min_normalized_tokens: child.min_normalized_tokens,
        quorum_two_way_door: child.quorum_two_way_door,
        quorum_one_way_door: child.quorum_one_way_door,
        allow_inline_suppressions: child.allow_inline_suppressions,
        egress_mode: child.egress_mode.trim().to_string(),
        rule_severities: merged_rules,
        required_axiom_ids: parent.required_axiom_ids.union(&child.required_axiom_ids).cloned().collect(),
        protected_paths_tier1: merged_tier1,
        protected_paths_tier2a: merged_tier2a,
        relaxed_default_tier2a_paths: child.relaxed_default_tier2a_paths.clone(),
        ci_block_custom_tier2a: parent.ci_block_custom_tier2a || child.ci_block_custom_tier2a,
        external_host_policy: child.external_host_policy,
        git_local_write_policy: child.git_local_write_policy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn df31428_from_template_emits_zero_dead_unprovided_rule_severities() {
        for kind in [
            PolicyTemplateKind::Strict,
            PolicyTemplateKind::Balanced,
            PolicyTemplateKind::Startup,
        ] {
            let controls = PolicyControls::from_template(kind);
            assert!(
                controls.rule_severities.is_empty(),
                "template {kind:?} must not lock dead/unprovided rule_severities: {:?}",
                controls.rule_severities
            );
        }
    }

    #[test]
    fn df31433_check_required_axioms_rejects_empty_stub_and_downgraded_reversibility() {
        use crate::exocortex::calibrate_constitution_from_answers;
        use crate::schema::Reversibility;

        let balanced = PolicyControls::from_template(PolicyTemplateKind::Balanced);

        // 1. Empty statement -> POLICY_AXIOM_EMPTY_STATEMENT.
        let mut empty_const = Constitution::default_profile();
        empty_const.axioms[0].statement = "   ".to_string();
        let v_empty = check_required_axioms(&balanced, &empty_const);
        assert!(
            v_empty
                .iter()
                .any(|m| m.contains("POLICY_AXIOM_EMPTY_STATEMENT") && m.contains("AX-001")),
            "empty axiom statement must fail: {v_empty:?}"
        );

        // 2. Stub statement (< 10 trimmed chars) -> POLICY_AXIOM_EMPTY_STATEMENT.
        let mut stub_const = Constitution::default_profile();
        stub_const.axioms[1].statement = "  TBD   ".to_string();
        let v_stub = check_required_axioms(&balanced, &stub_const);
        assert!(
            v_stub
                .iter()
                .any(|m| m.contains("POLICY_AXIOM_EMPTY_STATEMENT") && m.contains("AX-002")),
            "stub axiom statement must fail: {v_stub:?}"
        );

        // 3. Downgraded reversibility under Balanced/Strict/locked solo -> POLICY_AXIOM_REVERSIBILITY_DOWNGRADED.
        let mut downgraded = Constitution::default_profile();
        downgraded.axioms[0].reversibility = Reversibility::TwoWayDoor;
        let v_bal = check_required_axioms(&balanced, &downgraded);
        assert!(
            v_bal.iter().any(|m| m.contains("POLICY_AXIOM_REVERSIBILITY_DOWNGRADED")
                && m.contains("AX-001")),
            "balanced policy must reject downgraded required axiom: {v_bal:?}"
        );

        let solo_locked = PolicyControls::minimal_solo_baseline(
            true,
            BTreeSet::from(["AX-001".to_string()]),
            1,
        );
        let v_solo_locked = check_required_axioms(&solo_locked, &downgraded);
        assert!(
            v_solo_locked
                .iter()
                .any(|m| m.contains("POLICY_AXIOM_REVERSIBILITY_DOWNGRADED")
                    && m.contains("AX-001")),
            "locked policy with !allow_inline_suppressions must reject downgraded required axiom: {v_solo_locked:?}"
        );

        // 4. Preserves solo DIL-10=B / DIL-11=B calibration under relaxed Startup controls
        //    (`quorum_one_way_door == 1 && allow_inline_suppressions == true`), while still
        //    rejecting empty/stub statements!
        let startup = PolicyControls::from_template(PolicyTemplateKind::Startup);
        let mut dil_answers = [0u8; 12];
        dil_answers[9] = 1; // DIL-10 = B -> AX-001 TwoWayDoor
        dil_answers[10] = 1; // DIL-11 = B -> AX-003 TwoWayDoor
        let mut cal_const = calibrate_constitution_from_answers(&dil_answers, None, None);
        assert_eq!(cal_const.axioms[0].reversibility, Reversibility::TwoWayDoor);
        assert!(
            check_required_axioms(&startup, &cal_const).is_empty(),
            "relaxed Startup solo controls must preserve DIL-10=B/DIL-11=B calibration"
        );
        cal_const.axioms[0].statement = "short".to_string();
        assert!(
            check_required_axioms(&startup, &cal_const)
                .iter()
                .any(|m| m.contains("POLICY_AXIOM_EMPTY_STATEMENT")),
            "stub statement must still be rejected even under Startup"
        );
    }

    #[test]
    fn adr0026_egress_strictness_rank_exact_rejects_untrimmed_uppercase_and_unknown() {
        assert_eq!(egress_strictness_rank_exact("strictly_local"), Ok(2));
        assert_eq!(egress_strictness_rank_exact("cloud_llm"), Ok(1));

        for invalid in [
            "STRICTLY_LOCAL",
            "CLOUD_LLM",
            " strictly_local ",
            " strictly_local",
            "strictly_local ",
            "strictly_local\n",
            " cloud_llm\n",
            "\tcloud_llm",
            "",
            "local",
            "offline",
        ] {
            let err = match egress_strictness_rank_exact(invalid) {
                Err(err) => err,
                Ok(rank) => {
                    panic!("expected exact matcher rejection for `{invalid:?}`, got Ok({rank})")
                }
            };
            assert!(
                err.contains("POLICY_TAMPER_DETECTED"),
                "expected POLICY_TAMPER_DETECTED for `{invalid:?}`, got: {err}"
            );
        }
    }

    #[test]
    fn rule_severity_rank_and_policy_ratchet_accept_scip_blocking_severities() {
        for blocking in ["error", "block", "critical", "high", "deny", " CRITICAL ", "High"] {
            assert_eq!(
                rule_severity_rank(blocking),
                Some(3),
                "blocking severity `{blocking}` must rank Some(3)"
            );
        }
        for advisory_warn in ["warn", "warning", " Warning "] {
            assert_eq!(rule_severity_rank(advisory_warn), Some(2));
        }
        for advisory_info in ["info", "note", "hint"] {
            assert_eq!(rule_severity_rank(advisory_info), Some(1));
        }
        for off in ["off", "none", "disabled"] {
            assert_eq!(rule_severity_rank(off), Some(0));
        }
        for invalid in ["", "   ", "blocker", "unknown"] {
            assert_eq!(rule_severity_rank(invalid), None);
        }

        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        controls.rule_severities = BTreeMap::from([
            ("scip-crit".to_string(), "critical".to_string()),
            ("scip-high".to_string(), "high".to_string()),
            ("scip-deny".to_string(), "deny".to_string()),
        ]);
        let matching_loaded = BTreeMap::from([
            ("scip-crit".to_string(), "critical".to_string()),
            ("scip-high".to_string(), "block".to_string()),
            ("scip-deny".to_string(), "error".to_string()),
        ]);
        assert!(
            check_rule_severities(&controls, &matching_loaded).is_empty(),
            "equivalent blocking severities must satisfy critical/high/deny locks"
        );

        let downgraded_loaded = BTreeMap::from([
            ("scip-crit".to_string(), "warning".to_string()),
            ("scip-high".to_string(), "high".to_string()),
            ("scip-deny".to_string(), "deny".to_string()),
        ]);
        let violations = check_rule_severities(&controls, &downgraded_loaded);
        assert!(
            violations
                .iter()
                .any(|v| v.contains("POLICY_RULE_DOWNGRADED") && v.contains("scip-crit")),
            "downgrading a critical rule to warning must fail closed: {violations:?}"
        );

        let mut child_ok = controls.clone();
        child_ok.rule_severities = BTreeMap::from([
            ("scip-crit".to_string(), "deny".to_string()),
            ("scip-high".to_string(), "critical".to_string()),
            ("scip-deny".to_string(), "high".to_string()),
            ("scip-extra".to_string(), "critical".to_string()),
        ]);
        let merged = merge_policy_ratchet(&controls, &child_ok)
            .expect("equivalent or tighter critical/high/deny floors must merge");
        assert_eq!(
            merged.rule_severities.get("scip-crit").map(String::as_str),
            Some("deny")
        );
        assert_eq!(
            merged.rule_severities.get("scip-extra").map(String::as_str),
            Some("critical")
        );

        let mut child_downgraded = controls.clone();
        child_downgraded
            .rule_severities
            .insert("scip-deny".to_string(), "warning".to_string());
        let merge_errs = merge_policy_ratchet(&controls, &child_downgraded)
            .expect_err("downgrading deny to warning in child ratchet must fail closed");
        assert!(
            merge_errs
                .iter()
                .any(|e| e.contains("downgraded") && e.contains("scip-deny")),
            "expected downgrade error for scip-deny: {merge_errs:?}"
        );
    }
}
