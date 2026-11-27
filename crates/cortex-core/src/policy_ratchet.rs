//! Hierarchical Policy Inheritance ("Strictness Ratchet"), `policy.lock.json` (`O_NOFOLLOW` + `BLAKE3`),
//! Ready-Made Governance Templates (`Strict`, `Balanced`, `Startup`), and `~/.cortex/profile.yaml`
//! Personal ZPD Overlay (`D5`, P1 Team Governance).

#![forbid(unsafe_code)]

use crate::ci_ast_diff::{
    DEFAULT_MAX_FANOUT_FILES, DEFAULT_MIN_AST_NODES, DEFAULT_MIN_NORMALIZED_TOKENS,
};
use crate::critic::MAX_PACK_FILE_BYTES;
use crate::exocortex::{
    ActiveGrowthEntry, Constitution, ConstitutionAxiom, GuardianWatchEntry, IdentityProfile,
    MasteryEntry,
};
use crate::fs_safe::{
    open_read_nofollow, verify_no_symlink_chain_full as verify_no_symlink_chain,
    write_atomic_nofollow_mode,
};
use crate::ipc_auth::{constant_time_eq, current_euid};
use crate::maintainers::MAX_MAINTAINERS_TOML_BYTES;
use crate::schema::Reversibility;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

pub const POLICY_LOCK_FILENAME: &str = "policy.lock.json";
pub const POLICY_LOCK_SCHEMA_VERSION: &str = "1.1";
pub const POLICY_LOCK_LEGACY_SCHEMA_VERSION: &str = "1.0";
pub const MAX_POLICY_CONTROLS_BYTES: usize = 64 * 1024;
pub const MAX_POLICY_LOCK_BYTES: usize = 256 * 1024;
pub const MAX_PERSONAL_PROFILE_BYTES: usize = 32 * 1024;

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
                rule_severities: BTreeMap::from([
                    ("no-raw-sql-concat".to_string(), "block".to_string()),
                    ("require-session-tenant-id".to_string(), "block".to_string()),
                ]),
                required_axiom_ids: to_set(&["AX-001", "AX-002", "AX-003", "AX-004"]),
            },
            PolicyTemplateKind::Balanced => Self {
                max_fanout_files: DEFAULT_MAX_FANOUT_FILES,
                min_ast_nodes: DEFAULT_MIN_AST_NODES,
                min_normalized_tokens: DEFAULT_MIN_NORMALIZED_TOKENS,
                quorum_two_way_door: 1,
                quorum_one_way_door: 2,
                allow_inline_suppressions: false,
                egress_mode: "cloud_llm".to_string(),
                rule_severities: BTreeMap::from([(
                    "no-raw-sql-concat".to_string(),
                    "block".to_string(),
                )]),
                required_axiom_ids: to_set(&["AX-001", "AX-002", "AX-003"]),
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
            },
        }
    }

    pub fn from_yaml_or_json_str(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_POLICY_CONTROLS_BYTES {
            return Err(format!("policy controls exceed {MAX_POLICY_CONTROLS_BYTES} bytes cap"));
        }
        serde_yaml::from_str(raw).map_err(|e| format!("invalid policy controls schema: {e}"))
    }

    pub fn load_from_path_nofollow(path: &Path) -> io::Result<Self> {
        verify_no_symlink_chain(path)
            .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
        let text = read_regular_utf8_nofollow(path, MAX_POLICY_CONTROLS_BYTES)?;
        Self::from_yaml_or_json_str(&text)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))
    }
}

pub fn rule_severity_rank(sev: &str) -> Option<u8> {
    match sev.trim().to_ascii_lowercase().as_str() {
        "block" | "error" => Some(3),
        "warn" | "warning" => Some(2),
        "info" | "note" | "hint" => Some(1),
        "off" | "none" | "disabled" => Some(0),
        _ => None,
    }
}

pub fn egress_strictness_rank(mode: &str) -> Option<u8> {
    match mode.trim() {
        "strictly_local" => Some(2),
        "cloud_llm" => Some(1),
        _ => None,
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

/// Return violations for any mandatory axiom ID in `controls.required_axiom_ids` missing from `constitution`.
pub fn check_required_axioms(
    controls: &PolicyControls,
    constitution: &Constitution,
) -> Vec<String> {
    let mut violations = Vec::new();
    for req_id in &controls.required_axiom_ids {
        let trimmed = req_id.trim();
        if trimmed.is_empty() {
            continue;
        }
        let present = constitution
            .axioms
            .iter()
            .any(|ax| ax.id.trim().eq_ignore_ascii_case(trimmed));
        if !present {
            violations.push(format!(
                "POLICY_AXIOM_MISSING: required axiom `{trimmed}` from policy.lock.json is missing from `_genesis/constitution.yaml`"
            ));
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

/// Strictness Ratchet (`parent -> child`): fails closed with specific violations if `child` relaxes ANY bound.
pub fn merge_policy_ratchet(
    parent: &PolicyControls,
    child: &PolicyControls,
) -> Result<PolicyControls, Vec<String>> {
    let mut v = Vec::new();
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
    if !v.is_empty() {
        return Err(v);
    }

    let mut merged_rules = parent.rule_severities.clone();
    for (k, val) in &child.rule_severities {
        merged_rules.insert(k.clone(), val.clone());
    }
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
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyLockfile {
    pub schema_version: String,
    pub effective_controls: PolicyControls,
    pub hierarchy: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constitution_blake3: Option<String>,
    #[serde(default)]
    pub rules_blake3: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainers_blake3: Option<String>,
    #[serde(default)]
    pub packs_blake3: BTreeMap<String, String>,
    pub lock_blake3: String,
}

#[derive(Serialize)]
struct CanonicalLockPayload<'a> {
    schema_version: &'a str,
    effective_controls: &'a PolicyControls,
    hierarchy: &'a [String],
    constitution_blake3: &'a Option<String>,
    rules_blake3: &'a BTreeMap<String, String>,
    maintainers_blake3: &'a Option<String>,
    packs_blake3: &'a BTreeMap<String, String>,
}

#[derive(Serialize)]
struct CanonicalLockPayloadV1<'a> {
    schema_version: &'a str,
    effective_controls: &'a PolicyControls,
    hierarchy: &'a [String],
    constitution_blake3: &'a Option<String>,
    rules_blake3: &'a BTreeMap<String, String>,
}

struct WorkspacePolicyDigests {
    constitution_blake3: Option<String>,
    rules_blake3: BTreeMap<String, String>,
    maintainers_blake3: Option<String>,
    packs_blake3: BTreeMap<String, String>,
}

/// Verified pre-upgrade `policy.lock.json` state returned by [`verify_policy_lock_for_upgrade`] (`H10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradePolicyLockState {
    LegacyV1(PolicyLockfile),
    CurrentV1_1(PolicyLockfile),
}

impl UpgradePolicyLockState {
    pub fn lockfile(&self) -> &PolicyLockfile {
        match self {
            Self::LegacyV1(lock) | Self::CurrentV1_1(lock) => lock,
        }
    }

    pub fn into_lockfile(self) -> PolicyLockfile {
        match self {
            Self::LegacyV1(lock) | Self::CurrentV1_1(lock) => lock,
        }
    }

    pub fn is_legacy_v1(&self) -> bool {
        matches!(self, Self::LegacyV1(_))
    }
}

/// Walk every component from root through `workspace_root` down to `target`, rejecting any symlink
/// component or `..` traversal within the workspace-relative tail (`L5`).
pub fn verify_workspace_target_no_symlink_chain(
    workspace_root: &Path,
    target: &Path,
) -> Result<(), String> {
    verify_no_symlink_chain(workspace_root)?;
    if let Ok(rel) = target.strip_prefix(workspace_root) {
        let mut cursor = workspace_root.to_path_buf();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    cursor.push(seg);
                    match fs::symlink_metadata(&cursor) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            return Err(format!(
                                "POLICY_TAMPER_DETECTED: refusing symlinked workspace path `{}`",
                                cursor.display()
                            ));
                        }
                        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                            return Err(format!(
                                "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
                                cursor.display()
                            ));
                        }
                        _ => {}
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: refusing unsafe path component in `{}`",
                        target.display()
                    ));
                }
            }
        }
        Ok(())
    } else {
        verify_no_symlink_chain(target)
    }
}

fn read_regular_bytes_nofollow_with_uid(
    path: &Path,
    max_bytes: usize,
    expected_uid: Option<u32>,
) -> io::Result<Vec<u8>> {
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("symlink rejected (`O_NOFOLLOW`): {}", path.display()),
        ));
    }
    let mut f = open_read_nofollow(path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} invalid or exceeds {max_bytes} bytes limit", path.display()),
        ));
    }
    if let Some(uid) = expected_uid
        && meta.uid() != uid
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "POLICY_TAMPER_DETECTED: {} UID mismatch (expected {}, got {})",
                path.display(),
                uid,
                meta.uid()
            ),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut f).take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file read exceeded limit"));
    }
    Ok(buf)
}

fn read_regular_bytes_nofollow(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    read_regular_bytes_nofollow_with_uid(path, max_bytes, None)
}

fn read_regular_utf8_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
    String::from_utf8(read_regular_bytes_nofollow(path, max_bytes)?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn read_regular_utf8_nofollow_for_uid(
    path: &Path,
    max_bytes: usize,
    expected_uid: u32,
) -> io::Result<String> {
    String::from_utf8(read_regular_bytes_nofollow_with_uid(
        path,
        max_bytes,
        Some(expected_uid),
    )?)
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

const MAX_POLICY_RULES_WALK_DEPTH: usize = 8;

fn collect_rule_digests_recursive(
    root_dir: &Path,
    cur_dir: &Path,
    depth: usize,
    rules_blake3: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let entries = fs::read_dir(cur_dir).map_err(|e| e.to_string())?;
    let mut paths = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| e.to_string())?;
        paths.push(entry.path());
    }
    paths.sort();

    for path in paths {
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: lstat `{}` failed: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("POLICY_TAMPER_DETECTED: symlink rule `{}`", path.display()));
        }
        if meta.is_dir() {
            if depth >= MAX_POLICY_RULES_WALK_DEPTH {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: `.cortex/rules` recursion depth exceeds {MAX_POLICY_RULES_WALK_DEPTH} at `{}`",
                    path.display()
                ));
            }
            collect_rule_digests_recursive(root_dir, &path, depth + 1, rules_blake3)?;
        } else if meta.file_type().is_file()
            && path.extension().and_then(|s| s.to_str()).is_some_and(|ext| {
                ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml")
            })
        {
            let bytes = read_regular_bytes_nofollow(&path, crate::ast_synthesis::MAX_POLICY_RULE_YAML_BYTES)
                .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
            let rel = path
                .strip_prefix(root_dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            rules_blake3.insert(rel, blake3::hash(&bytes).to_hex().to_string());
        }
    }
    Ok(())
}

fn snapshot_workspace_policy_digests(
    workspace_root: &Path,
) -> Result<WorkspacePolicyDigests, String> {
    verify_no_symlink_chain(workspace_root)?;
    let mut constitution_blake3 = None;
    let mut maintainers_blake3 = None;
    let genesis_dir = workspace_root.join("_genesis");
    verify_workspace_target_no_symlink_chain(workspace_root, &genesis_dir)?;
    if let Ok(gmeta) = fs::symlink_metadata(&genesis_dir) {
        if gmeta.file_type().is_symlink() {
            return Err("POLICY_TAMPER_DETECTED: `_genesis` is a symlink".to_string());
        }
        let constitution_path = genesis_dir.join("constitution.yaml");
        verify_workspace_target_no_symlink_chain(workspace_root, &constitution_path)?;
        match read_regular_bytes_nofollow(&constitution_path, crate::exocortex::MAX_CONSTITUTION_BYTES) {
            Ok(bytes) => constitution_blake3 = Some(blake3::hash(&bytes).to_hex().to_string()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("POLICY_TAMPER_DETECTED: {e}")),
        }
        let maintainers_path = genesis_dir.join("maintainers.toml");
        verify_workspace_target_no_symlink_chain(workspace_root, &maintainers_path)?;
        match read_regular_bytes_nofollow(&maintainers_path, MAX_MAINTAINERS_TOML_BYTES) {
            Ok(bytes) => {
                let text = std::str::from_utf8(&bytes).map_err(|e| {
                    format!("POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` is not valid UTF-8: {e}")
                })?;
                let _ = crate::maintainers::MaintainersRegistry::from_toml_str(text).map_err(|e| {
                    format!("POLICY_TAMPER_DETECTED: invalid `_genesis/maintainers.toml`: {e}")
                })?;
                maintainers_blake3 = Some(blake3::hash(&bytes).to_hex().to_string());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("POLICY_TAMPER_DETECTED: {e}")),
        }
    }

    let mut rules_blake3 = BTreeMap::new();
    let cortex_dir = workspace_root.join(".cortex");
    verify_workspace_target_no_symlink_chain(workspace_root, &cortex_dir)?;
    if let Ok(cmeta) = fs::symlink_metadata(&cortex_dir) {
        if cmeta.file_type().is_symlink() {
            return Err("POLICY_TAMPER_DETECTED: `.cortex` is a symlink".to_string());
        }
        let rules_dir = cortex_dir.join("rules");
        verify_workspace_target_no_symlink_chain(workspace_root, &rules_dir)?;
        if let Ok(rmeta) = fs::symlink_metadata(&rules_dir) {
            if rmeta.file_type().is_symlink() {
                return Err("POLICY_TAMPER_DETECTED: `.cortex/rules` is a symlink".to_string());
            }
            if rmeta.is_dir() {
                collect_rule_digests_recursive(&rules_dir, &rules_dir, 0, &mut rules_blake3)?;
            }
        }
    }

    let mut packs_blake3 = BTreeMap::new();
    let packs_dir = workspace_root.join(".cortex-pack");
    verify_workspace_target_no_symlink_chain(workspace_root, &packs_dir)?;
    if let Ok(pmeta) = fs::symlink_metadata(&packs_dir) {
        if pmeta.file_type().is_symlink() {
            return Err("POLICY_TAMPER_DETECTED: `.cortex-pack` is a symlink".to_string());
        }
        if pmeta.is_dir() {
            let entries = fs::read_dir(&packs_dir)
                .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed reading `.cortex-pack`: {e}"))?;
            let mut paths = Vec::new();
            for entry_res in entries {
                let entry = entry_res.map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
                paths.push(entry.path());
            }
            paths.sort();
            for path in paths {
                let meta = fs::symlink_metadata(&path).map_err(|e| {
                    format!("POLICY_TAMPER_DETECTED: lstat `{}` failed: {e}", path.display())
                })?;
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: symlink pack `{}`",
                        path.display()
                    ));
                }
                if meta.file_type().is_file()
                    && path
                        .extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("pack"))
                {
                    let bytes = read_regular_bytes_nofollow(&path, MAX_PACK_FILE_BYTES)
                        .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
                    let rel = path
                        .strip_prefix(&packs_dir)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    packs_blake3.insert(rel, blake3::hash(&bytes).to_hex().to_string());
                }
            }
        }
    }

    Ok(WorkspacePolicyDigests {
        constitution_blake3,
        rules_blake3,
        maintainers_blake3,
        packs_blake3,
    })
}

fn compute_canonical_lock_blake3(
    schema_version: &str,
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: &Option<String>,
    rules_blake3: &BTreeMap<String, String>,
    maintainers_blake3: &Option<String>,
    packs_blake3: &BTreeMap<String, String>,
) -> String {
    let bytes = serde_json::to_vec(&CanonicalLockPayload {
        schema_version,
        effective_controls: controls,
        hierarchy,
        constitution_blake3,
        rules_blake3,
        maintainers_blake3,
        packs_blake3,
    })
    .unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

fn compute_canonical_lock_blake3_v1(
    schema_version: &str,
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: &Option<String>,
    rules_blake3: &BTreeMap<String, String>,
) -> String {
    let bytes = serde_json::to_vec(&CanonicalLockPayloadV1 {
        schema_version,
        effective_controls: controls,
        hierarchy,
        constitution_blake3,
        rules_blake3,
    })
    .unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

/// Compute a deterministic `PolicyLockfile` (`policy.lock.json`, `schema_version = "1.1"`).
/// Propagates symlink/tamper/I/O errors fail-closed (`ADR-0003`).
pub fn compute_policy_lock(
    workspace_root: &Path,
    controls: &PolicyControls,
    hierarchy: &[String],
) -> Result<PolicyLockfile, String> {
    verify_no_symlink_chain(workspace_root)?;
    let digests = snapshot_workspace_policy_digests(workspace_root)?;
    let lock_blake3 = compute_canonical_lock_blake3(
        POLICY_LOCK_SCHEMA_VERSION,
        controls,
        hierarchy,
        &digests.constitution_blake3,
        &digests.rules_blake3,
        &digests.maintainers_blake3,
        &digests.packs_blake3,
    );
    Ok(PolicyLockfile {
        schema_version: POLICY_LOCK_SCHEMA_VERSION.to_string(),
        effective_controls: controls.clone(),
        hierarchy: hierarchy.to_vec(),
        constitution_blake3: digests.constitution_blake3,
        rules_blake3: digests.rules_blake3,
        maintainers_blake3: digests.maintainers_blake3,
        packs_blake3: digests.packs_blake3,
        lock_blake3,
    })
}

/// Atomically write `<workspace_root>/policy.lock.json` via `O_NOFOLLOW`.
pub fn write_policy_lock_nofollow(
    workspace_root: &Path,
    lock: &PolicyLockfile,
) -> io::Result<PathBuf> {
    verify_no_symlink_chain(workspace_root)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let final_path = workspace_root.join(POLICY_LOCK_FILENAME);
    verify_workspace_target_no_symlink_chain(workspace_root, &final_path)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let mut rendered = serde_json::to_string_pretty(lock)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    rendered.push('\n');
    write_atomic_nofollow_mode(&final_path, rendered.as_bytes(), 0o644, 0o755)?;
    Ok(final_path)
}

/// Parse and cryptographically verify a serialized `policy.lock.json` string (`schema_version = "1.1"`)
/// without consulting the workspace filesystem (used for Git base blob verification in `ci-check`).
pub fn verify_policy_lock_str_canonical(raw: &str) -> Result<PolicyLockfile, String> {
    if raw.len() > MAX_POLICY_LOCK_BYTES {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: policy.lock.json exceeds {MAX_POLICY_LOCK_BYTES} bytes limit"
        ));
    }
    let parsed: PolicyLockfile = serde_json::from_str(raw)
        .map_err(|e| format!("POLICY_LOCK_INVALID: malformed policy.lock.json: {e}"))?;
    if parsed.schema_version.trim() == POLICY_LOCK_LEGACY_SCHEMA_VERSION {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: policy.lock.json uses legacy schema_version `{}` (expected `{}` sealing maintainers_blake3 + packs_blake3); run `cortex upgrade` or `cortex init --write-policy-lock` to upgrade",
            POLICY_LOCK_LEGACY_SCHEMA_VERSION, POLICY_LOCK_SCHEMA_VERSION
        ));
    }
    if parsed.schema_version.trim() != POLICY_LOCK_SCHEMA_VERSION {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: unsupported policy.lock.json schema_version `{}` (expected `{}`)",
            parsed.schema_version, POLICY_LOCK_SCHEMA_VERSION
        ));
    }
    let expected = compute_canonical_lock_blake3(
        &parsed.schema_version,
        &parsed.effective_controls,
        &parsed.hierarchy,
        &parsed.constitution_blake3,
        &parsed.rules_blake3,
        &parsed.maintainers_blake3,
        &parsed.packs_blake3,
    );
    let claimed = parsed.lock_blake3.trim().to_ascii_lowercase();
    if !constant_time_eq(expected.as_bytes(), claimed.as_bytes()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: policy.lock.json BLAKE3 mismatch (expected {expected}, got {claimed})"
        ));
    }
    Ok(parsed)
}

/// Verify `<workspace_root>/policy.lock.json` via `O_NOFOLLOW` + constant-time `BLAKE3` check
/// across `_genesis/constitution.yaml`, `.cortex/rules/**`, `_genesis/maintainers.toml`, and
/// `.cortex-pack/*.pack` (`ADR-0003`).
pub fn verify_policy_lock_nofollow(workspace_root: &Path) -> Result<Option<PolicyLockfile>, String> {
    let lock_path = workspace_root.join(POLICY_LOCK_FILENAME);
    verify_workspace_target_no_symlink_chain(workspace_root, &lock_path)?;
    let raw = match read_regular_utf8_nofollow(&lock_path, MAX_POLICY_LOCK_BYTES) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("POLICY_TAMPER_DETECTED: {e}")),
    };
    let parsed = verify_policy_lock_str_canonical(&raw)?;
    let live = snapshot_workspace_policy_digests(workspace_root)?;
    if live.constitution_blake3 != parsed.constitution_blake3 {
        return Err("POLICY_TAMPER_DETECTED: `_genesis/constitution.yaml` drifted from policy.lock.json".to_string());
    }
    if live.rules_blake3 != parsed.rules_blake3 {
        return Err("POLICY_TAMPER_DETECTED: `.cortex/rules` drifted from policy.lock.json".to_string());
    }
    if live.maintainers_blake3 != parsed.maintainers_blake3 {
        return Err("POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` drifted from policy.lock.json".to_string());
    }
    if live.packs_blake3 != parsed.packs_blake3 {
        return Err("POLICY_TAMPER_DETECTED: `.cortex-pack` drifted from policy.lock.json".to_string());
    }
    Ok(Some(parsed))
}

/// Inspect `<workspace_root>/policy.lock.json` for `cortex upgrade` (`ADR-0001`/`ADR-0003`, `H10`):
/// - Returns `Ok(Some(UpgradePolicyLockState::LegacyV1(lock)))` if `policy.lock.json` is an intact,
///   untampered legacy `1.0` lockfile matching disk.
/// - Returns `Ok(Some(UpgradePolicyLockState::CurrentV1_1(lock)))` if `policy.lock.json` is an
///   intact, untampered current `1.1` lockfile matching disk.
/// - Returns `Ok(None)` if `policy.lock.json` is absent.
/// - Returns `Err("POLICY_TAMPER_DETECTED: ...")` if tampered, drifted, symlinked, or malformed.
pub fn verify_policy_lock_for_upgrade(
    workspace_root: &Path,
) -> Result<Option<UpgradePolicyLockState>, String> {
    let lock_path = workspace_root.join(POLICY_LOCK_FILENAME);
    verify_workspace_target_no_symlink_chain(workspace_root, &lock_path)?;
    let raw = match read_regular_utf8_nofollow(&lock_path, MAX_POLICY_LOCK_BYTES) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("POLICY_TAMPER_DETECTED: {e}")),
    };
    let parsed: PolicyLockfile = serde_json::from_str(&raw)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: malformed policy.lock.json: {e}"))?;
    if parsed.schema_version.trim() == POLICY_LOCK_SCHEMA_VERSION {
        let verified = verify_policy_lock_nofollow(workspace_root)?.ok_or_else(|| {
            "POLICY_TAMPER_DETECTED: policy.lock.json disappeared during verification".to_string()
        })?;
        return Ok(Some(UpgradePolicyLockState::CurrentV1_1(verified)));
    }
    if parsed.schema_version.trim() != POLICY_LOCK_LEGACY_SCHEMA_VERSION {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: unsupported policy.lock.json schema_version `{}`",
            parsed.schema_version
        ));
    }
    let expected = compute_canonical_lock_blake3_v1(
        &parsed.schema_version,
        &parsed.effective_controls,
        &parsed.hierarchy,
        &parsed.constitution_blake3,
        &parsed.rules_blake3,
    );
    let claimed = parsed.lock_blake3.trim().to_ascii_lowercase();
    if !constant_time_eq(expected.as_bytes(), claimed.as_bytes()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: legacy policy.lock.json v1.0 BLAKE3 mismatch (expected {expected}, got {claimed})"
        ));
    }
    let live = snapshot_workspace_policy_digests(workspace_root)?;
    if live.constitution_blake3 != parsed.constitution_blake3 {
        return Err("POLICY_TAMPER_DETECTED: `_genesis/constitution.yaml` drifted from legacy policy.lock.json v1.0".to_string());
    }
    if live.rules_blake3 != parsed.rules_blake3 {
        return Err("POLICY_TAMPER_DETECTED: `.cortex/rules` drifted from legacy policy.lock.json v1.0".to_string());
    }
    Ok(Some(UpgradePolicyLockState::LegacyV1(parsed)))
}

/// Inspect `<workspace_root>/policy.lock.json` exclusively for legacy `1.0` upgrade checks:
/// - Returns `Ok(Some(v1_lock))` ONLY if `policy.lock.json` is an intact, untampered legacy `1.0`
///   lockfile whose `lock_blake3`, `constitution_blake3`, and `rules_blake3` all match disk.
/// - Returns `Ok(None)` if `policy.lock.json` is absent or already at intact `schema_version = "1.1"`.
/// - Returns `Err("POLICY_TAMPER_DETECTED: ...")` if `policy.lock.json` is tampered/drifted/malformed.
pub fn verify_legacy_v1_policy_lock_for_upgrade(
    workspace_root: &Path,
) -> Result<Option<PolicyLockfile>, String> {
    match verify_policy_lock_for_upgrade(workspace_root)? {
        Some(UpgradePolicyLockState::LegacyV1(lock)) => Ok(Some(lock)),
        Some(UpgradePolicyLockState::CurrentV1_1(_)) | None => Ok(None),
    }
}

/// Locate and verify `policy.lock.json` at the nearest Git repository root containing `start_path`
/// (mirroring `find_ancestor_maintainers_nofollow`, ignoring untrusted nested lockfiles).
pub fn find_ancestor_policy_lock_nofollow(start_path: &Path) -> Result<Option<PolicyLockfile>, String> {
    let mut cur = if start_path.is_dir() {
        start_path.to_path_buf()
    } else {
        match start_path.parent() {
            Some(p) => p.to_path_buf(),
            None => return Ok(None),
        }
    };
    let mut git_root: Option<PathBuf> = None;
    let mut fallback_root: Option<PathBuf> = None;
    for _ in 0..12 {
        if cur.join(".git").exists() {
            git_root = Some(cur);
            break;
        }
        if fallback_root.is_none() && cur.join(POLICY_LOCK_FILENAME).exists() {
            fallback_root = Some(cur.clone());
        }
        if !cur.pop() {
            break;
        }
    }
    let Some(root) = git_root.or(fallback_root) else {
        return Ok(None);
    };
    verify_policy_lock_nofollow(&root)
}

/// Construct a [`Constitution`] from `Strict`, `Balanced`, or `Startup` governance templates.
pub fn build_constitution_from_template(
    kind: PolicyTemplateKind,
    project_id: Option<&str>,
) -> Constitution {
    let mut doc = Constitution::default_profile();
    doc.project_id = project_id.map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned);
    match kind {
        PolicyTemplateKind::Strict => {
            doc.identity.profile = "Strict Zero-Trust Enterprise & Regulated Systems Governance".to_string();
            doc.expertise_map.guardian_watch = vec![
                GuardianWatchEntry {
                    domain: "Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance".to_string(),
                    sensitivity: "STRICT".to_string(),
                },
                GuardianWatchEntry {
                    domain: "Inference Token Economics, Cloud Egress & Air-Gapped Local Isolation".to_string(),
                    sensitivity: "STRICT".to_string(),
                },
            ];
            for ax in &mut doc.axioms {
                ax.reversibility = Reversibility::OneWayDoor;
                ax.review_horizon_days = 90;
                ax.weight = (ax.weight + 0.01).min(0.99);
            }
            doc.axioms.push(ConstitutionAxiom {
                id: "AX-004".to_string(),
                statement: "High-risk one-way-door mutations require multi-maintainer quorum approval and strict local egress isolation.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                weight: 0.97,
                review_horizon_days: 90,
            });
        }
        PolicyTemplateKind::Balanced => {}
        PolicyTemplateKind::Startup => {
            doc.identity.profile = "High-Velocity Startup Engineering with One-Way-Door Guardrails".to_string();
            doc.expertise_map.mastery = vec![MasteryEntry {
                domain: "Rapid Product Iteration, Full-Stack Delivery & Pragmatic Operations".to_string(),
                level: "SENIOR_PLUS".to_string(),
            }];
            doc.expertise_map.active_growth = vec![ActiveGrowthEntry {
                domain: "Distributed Fault Isolation & Security Boundaries".to_string(),
                target_level: "STAFF".to_string(),
            }];
            if let Some(gw) = doc.expertise_map.guardian_watch.get_mut(1) {
                gw.sensitivity = "MODERATE".to_string();
            }
            for ax in &mut doc.axioms {
                ax.review_horizon_days = 90;
                if ax.id != "AX-001" {
                    ax.reversibility = Reversibility::TwoWayDoor;
                    ax.weight = 0.84;
                }
            }
        }
    }
    doc
}

fn default_profile_version() -> String {
    "3.3".to_string()
}

/// Strictly pedagogical ZPD overlay allowed in `$CORTEX_HOME/profile.yaml` (`ADR-0003`).
/// Structurally excludes `guardian_watch` (`#[serde(deny_unknown_fields)]`) so a workstation-local
/// personal profile can NEVER weaken or override project compliance/security boundaries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalExpertiseOverlay {
    #[serde(default)]
    pub mastery: Vec<MasteryEntry>,
    #[serde(default)]
    pub active_growth: Vec<ActiveGrowthEntry>,
}

/// Developer-local ZPD & language overlay (`$CORTEX_HOME/profile.yaml` or `~/.cortex/profile.yaml`,
/// `<= 32 KiB`, `O_NOFOLLOW`, `ADR-0003`). Rejects `guardian_watch`, `axioms`, `project_id`, and
/// any unknown/normative fields fail-closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalProfile {
    #[serde(default = "default_profile_version")]
    pub version: String,
    #[serde(default)]
    pub identity: Option<IdentityProfile>,
    #[serde(default)]
    pub expertise_map: Option<PersonalExpertiseOverlay>,
}

impl PersonalProfile {
    pub fn from_yaml_str(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_PERSONAL_PROFILE_BYTES {
            return Err(format!("personal profile.yaml exceeds {MAX_PERSONAL_PROFILE_BYTES} bytes limit"));
        }
        serde_yaml::from_str(raw).map_err(|e| format!("invalid personal profile.yaml: {e}"))
    }

    pub fn load_from_path_nofollow(path: &Path) -> io::Result<Option<Self>> {
        Self::load_from_path_nofollow_for_uid(path, current_euid())
    }

    pub fn load_from_path_nofollow_for_uid(
        path: &Path,
        expected_uid: u32,
    ) -> io::Result<Option<Self>> {
        verify_no_symlink_chain(path)
            .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
        match read_regular_utf8_nofollow_for_uid(path, MAX_PERSONAL_PROFILE_BYTES, expected_uid) {
            Ok(raw) => Self::from_yaml_str(&raw)
                .map(Some)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Load `<cortex_home>/profile.yaml` with full ancestor symlink verification and `O_NOFOLLOW`.
    pub fn load_for_cortex_home_nofollow(cortex_home: &Path) -> io::Result<Option<Self>> {
        Self::load_from_path_nofollow(&cortex_home.join("profile.yaml"))
    }

    /// Resolve `$CORTEX_HOME/profile.yaml` first, falling back to `$HOME/.cortex/profile.yaml` (`ADR-0003`).
    pub fn load_default_home_nofollow() -> io::Result<Option<Self>> {
        if let Some(ch) = std::env::var_os("CORTEX_HOME").filter(|v| !v.is_empty()) {
            return Self::load_for_cortex_home_nofollow(Path::new(&ch));
        }
        let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from) else {
            return Ok(None);
        };
        Self::load_for_cortex_home_nofollow(&home.join(".cortex"))
    }
}

/// Overlay personal `identity`, `mastery`, and `active_growth` onto `repo_constitution` without
/// modifying repository `guardian_watch`, `axioms`, `project_id`, or `version` (`ADR-0003`).
pub fn merge_personal_profile_into_constitution(
    repo_constitution: &Constitution,
    personal: &PersonalProfile,
) -> Constitution {
    let mut out = repo_constitution.clone();
    if let Some(ref id) = personal.identity {
        out.identity = id.clone();
    }
    if let Some(ref exp) = personal.expertise_map {
        if !exp.mastery.is_empty() {
            out.expertise_map.mastery = exp.mastery.clone();
        }
        if !exp.active_growth.is_empty() {
            out.expertise_map.active_growth = exp.active_growth.clone();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_profile_rejects_uid_mismatch_and_accepts_owner_uid() {
        let dir = std::env::temp_dir().join(format!(
            "cx-profile-uid-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let profile_path = dir.join("profile.yaml");
        fs::write(
            &profile_path,
            "version: \"3.3\"\nidentity:\n  profile: \"Staff Engineer\"\n  primary_language: \"en\"\n  preserve_english_terms: true\n",
        )
        .unwrap();

        let err = PersonalProfile::load_from_path_nofollow_for_uid(&profile_path, u32::MAX)
            .expect_err("UID mismatch must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("UID mismatch"));

        let loaded = PersonalProfile::load_from_path_nofollow(&profile_path)
            .expect("owner UID load succeeds")
            .expect("profile present");
        assert_eq!(
            loaded.identity.as_ref().map(|i| i.profile.as_str()),
            Some("Staff Engineer")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_lock_parse_validates_maintainers_toml_fail_closed() {
        let dir = std::env::temp_dir().join(format!("cx-lock-maint-val-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("_genesis")).unwrap();

        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);

        // Unknown top-level key (`quorum = 2`) MUST fail closed before sealing!
        fs::write(
            dir.join("_genesis/maintainers.toml"),
            "quorum = 2\n[[maintainers]]\nid = \"alice\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\"\n",
        )
        .unwrap();
        let err_unknown = compute_policy_lock(&dir, &controls, &[])
            .expect_err("malformed maintainers.toml must fail closed during compute_policy_lock");
        assert!(
            err_unknown.contains("POLICY_TAMPER_DETECTED")
                && err_unknown.contains("quorum_two_way_door"),
            "{err_unknown}"
        );

        // Valid RBAC maintainers.toml seals cleanly and verifies cleanly.
        let valid_toml = "\
version = \"1\"
quorum_two_way_door = 1
quorum_one_way_door = 2

[[maintainers]]
id = \"alice-sec\"
name = \"Alice\"
role = \"security\"
pubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\"
scopes = [\"crates/auth/**\", \"infra/**\"]

[[approval_policies]]
name = \"auth-boundary\"
path_globs = [\"crates/auth/**\"]
risk_tags = [\"security\", \"one_way_door\"]
min_quorum = 2
required_roles = [\"security\"]
veto_roles = [\"security\", \"architect\"]
";
        fs::write(dir.join("_genesis/maintainers.toml"), valid_toml).unwrap();
        let lock = compute_policy_lock(&dir, &controls, &[]).expect("valid RBAC toml seals");
        assert_eq!(lock.schema_version, POLICY_LOCK_SCHEMA_VERSION);
        write_policy_lock_nofollow(&dir, &lock).unwrap();
        assert!(verify_policy_lock_nofollow(&dir).expect("verify intact").is_some());

        // Even if someone manually crafts a matching BLAKE3 lock over a malformed maintainers.toml,
        // `verify_policy_lock_nofollow` MUST reject it fail-closed on parse validation!
        let bad_toml = "[[maintainers]]\nid = \"alice\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\"\nscopes = []\n";
        fs::write(dir.join("_genesis/maintainers.toml"), bad_toml).unwrap();
        let bad_hash = blake3::hash(bad_toml.as_bytes()).to_hex().to_string();
        let mut forged_lock = lock.clone();
        forged_lock.maintainers_blake3 = Some(bad_hash);
        forged_lock.lock_blake3 = compute_canonical_lock_blake3(
            &forged_lock.schema_version,
            &forged_lock.effective_controls,
            &forged_lock.hierarchy,
            &forged_lock.constitution_blake3,
            &forged_lock.rules_blake3,
            &forged_lock.maintainers_blake3,
            &forged_lock.packs_blake3,
        );
        write_policy_lock_nofollow(&dir, &forged_lock).unwrap();
        let err_verify = verify_policy_lock_nofollow(&dir)
            .expect_err("verify_policy_lock_nofollow must parse-validate maintainers.toml");
        assert!(
            err_verify.contains("POLICY_TAMPER_DETECTED") && err_verify.contains("scopes = []"),
            "{err_verify}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h10_verify_policy_lock_for_upgrade_distinguishes_v1_v1_1_and_tamper() {
        let dir = std::env::temp_dir().join(format!("cx-h10-upgrade-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("_genesis")).unwrap();
        fs::create_dir_all(dir.join(".cortex/rules")).unwrap();
        fs::write(dir.join("_genesis/constitution.yaml"), "version: \"3.3\"\nproject_id: \"h10\"\n")
            .unwrap();
        fs::write(dir.join(".cortex/rules/r1.yaml"), "id: r1\n").unwrap();

        // 1. Absent lockfile returns `Ok(None)`.
        assert!(verify_policy_lock_for_upgrade(&dir).expect("absent lock").is_none());

        // 2. Valid legacy v1.0 lockfile returns `Ok(Some(UpgradePolicyLockState::LegacyV1(_)))`.
        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let digests = snapshot_workspace_policy_digests(&dir).expect("digests");
        let v1_hash = compute_canonical_lock_blake3_v1(
            "1.0",
            &controls,
            &[],
            &digests.constitution_blake3,
            &digests.rules_blake3,
        );
        let v1_lock = PolicyLockfile {
            schema_version: "1.0".to_string(),
            effective_controls: controls.clone(),
            hierarchy: Vec::new(),
            constitution_blake3: digests.constitution_blake3.clone(),
            rules_blake3: digests.rules_blake3.clone(),
            maintainers_blake3: None,
            packs_blake3: BTreeMap::new(),
            lock_blake3: v1_hash,
        };
        write_policy_lock_nofollow(&dir, &v1_lock).unwrap();

        let state_v1 = verify_policy_lock_for_upgrade(&dir)
            .expect("v1 lock verifies for upgrade")
            .expect("some lock");
        assert!(state_v1.is_legacy_v1());
        assert!(matches!(state_v1, UpgradePolicyLockState::LegacyV1(_)));
        assert!(verify_legacy_v1_policy_lock_for_upgrade(&dir).expect("compat v1").is_some());

        // 3. Tampering constitution under legacy v1.0 lock MUST fail closed!
        fs::write(
            dir.join("_genesis/constitution.yaml"),
            "version: \"3.3\"\nproject_id: \"tampered\"\n",
        )
        .unwrap();
        let err_v1_tamper = verify_policy_lock_for_upgrade(&dir)
            .expect_err("tampered v1 lock must fail closed");
        assert!(err_v1_tamper.contains("POLICY_TAMPER_DETECTED"), "{err_v1_tamper}");

        // 4. Valid current v1.1 lockfile returns `Ok(Some(UpgradePolicyLockState::CurrentV1_1(_)))`,
        //    while `verify_legacy_v1_policy_lock_for_upgrade` returns `Ok(None)`.
        let v1_1_lock = compute_policy_lock(&dir, &controls, &[]).expect("compute v1.1");
        write_policy_lock_nofollow(&dir, &v1_1_lock).unwrap();
        let state_v1_1 = verify_policy_lock_for_upgrade(&dir)
            .expect("v1.1 lock verifies for upgrade")
            .expect("some lock");
        assert!(!state_v1_1.is_legacy_v1());
        assert!(matches!(state_v1_1, UpgradePolicyLockState::CurrentV1_1(_)));
        assert!(verify_legacy_v1_policy_lock_for_upgrade(&dir).expect("compat v1.1").is_none());

        // 5. Tampering rules under current v1.1 lock MUST fail closed!
        fs::write(dir.join(".cortex/rules/r1.yaml"), "id: tampered\n").unwrap();
        let err_v1_1_tamper = verify_policy_lock_for_upgrade(&dir)
            .expect_err("tampered v1.1 lock must fail closed");
        assert!(err_v1_1_tamper.contains("POLICY_TAMPER_DETECTED"), "{err_v1_1_tamper}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn l5_verify_no_symlink_chain_walks_every_component_from_root_to_target() {
        let base = std::env::temp_dir().join(format!("cx-l5-symchain-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_ws = base.join("real_ws");
        fs::create_dir_all(real_ws.join("_genesis")).unwrap();
        fs::create_dir_all(real_ws.join(".cortex/rules")).unwrap();
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("evil.yaml"), "id: evil\n").unwrap();

        // 1. Symlinked grandparent ABOVE workspace root MUST be rejected!
        let sym_gp = base.join("sym_gp");
        std::os::unix::fs::symlink(&real_ws, &sym_gp).unwrap();
        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let err_gp = compute_policy_lock(&sym_gp, &controls, &[])
            .expect_err("symlinked workspace grandparent must fail closed");
        assert!(err_gp.contains("POLICY_TAMPER_DETECTED"), "{err_gp}");

        // 2. Symlinked nested subdir inside `.cortex/rules` MUST be rejected!
        let sym_sub = real_ws.join(".cortex/rules/nested_link");
        std::os::unix::fs::symlink(&outside, &sym_sub).unwrap();
        let err_sub = compute_policy_lock(&real_ws, &controls, &[])
            .expect_err("symlinked subdir inside .cortex/rules must fail closed");
        assert!(err_sub.contains("POLICY_TAMPER_DETECTED"), "{err_sub}");

        // 3. `..` parent traversal inside workspace target check MUST be rejected!
        let err_dotdot = verify_workspace_target_no_symlink_chain(
            &real_ws,
            &real_ws.join("_genesis/../outside/evil.yaml"),
        )
        .expect_err("parent traversal must fail closed");
        assert!(err_dotdot.contains("POLICY_TAMPER_DETECTED"), "{err_dotdot}");

        let _ = fs::remove_dir_all(&base);
    }
}
