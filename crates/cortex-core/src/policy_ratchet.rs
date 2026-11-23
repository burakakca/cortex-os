//! Hierarchical Policy Inheritance ("Strictness Ratchet"), `policy.lock.json` (`O_NOFOLLOW` + `BLAKE3`),
//! Ready-Made Governance Templates (`Strict`, `Balanced`, `Startup`), and `~/.cortex/profile.yaml`
//! Personal ZPD Overlay (`D5`, P1 Team Governance).

#![forbid(unsafe_code)]

use crate::ci_ast_diff::{
    DEFAULT_MAX_FANOUT_FILES, DEFAULT_MIN_AST_NODES, DEFAULT_MIN_NORMALIZED_TOKENS,
};
use crate::exocortex::{
    ActiveGrowthEntry, Constitution, ConstitutionAxiom, ExpertiseMap, GuardianWatchEntry,
    IdentityProfile, MasteryEntry,
};
use crate::ipc_auth::constant_time_eq;
use crate::schema::Reversibility;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub const POLICY_LOCK_FILENAME: &str = "policy.lock.json";
pub const POLICY_LOCK_SCHEMA_VERSION: &str = "1.0";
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
        let text = read_regular_utf8_nofollow(path, MAX_POLICY_CONTROLS_BYTES)?;
        Self::from_yaml_or_json_str(&text)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))
    }
}

fn rule_severity_rank(sev: &str) -> Option<u8> {
    match sev.trim().to_ascii_lowercase().as_str() {
        "block" | "error" => Some(3),
        "warn" | "warning" => Some(2),
        "info" | "note" | "hint" => Some(1),
        "off" | "none" | "disabled" => Some(0),
        _ => None,
    }
}

fn egress_strictness_rank(mode: &str) -> Option<u8> {
    match mode.trim() {
        "strictly_local" => Some(2),
        "cloud_llm" => Some(1),
        _ => None,
    }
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
    pub lock_blake3: String,
}

#[derive(Serialize)]
struct CanonicalLockPayload<'a> {
    schema_version: &'a str,
    effective_controls: &'a PolicyControls,
    hierarchy: &'a [String],
    constitution_blake3: &'a Option<String>,
    rules_blake3: &'a BTreeMap<String, String>,
}

fn read_regular_bytes_nofollow(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    if fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("symlink rejected (`O_NOFOLLOW`): {}", path.display()),
        ));
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} invalid or exceeds {max_bytes} bytes limit", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut f).take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file read exceeded limit"));
    }
    Ok(buf)
}

fn read_regular_utf8_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
    String::from_utf8(read_regular_bytes_nofollow(path, max_bytes)?)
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
) -> Result<(Option<String>, BTreeMap<String, String>), String> {
    let mut constitution_blake3 = None;
    let genesis_dir = workspace_root.join("_genesis");
    if let Ok(gmeta) = fs::symlink_metadata(&genesis_dir) {
        if gmeta.file_type().is_symlink() {
            return Err("POLICY_TAMPER_DETECTED: `_genesis` is a symlink".to_string());
        }
        match read_regular_bytes_nofollow(&genesis_dir.join("constitution.yaml"), crate::exocortex::MAX_CONSTITUTION_BYTES) {
            Ok(bytes) => constitution_blake3 = Some(blake3::hash(&bytes).to_hex().to_string()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("POLICY_TAMPER_DETECTED: {e}")),
        }
    }

    let mut rules_blake3 = BTreeMap::new();
    let cortex_dir = workspace_root.join(".cortex");
    if let Ok(cmeta) = fs::symlink_metadata(&cortex_dir) {
        if cmeta.file_type().is_symlink() {
            return Err("POLICY_TAMPER_DETECTED: `.cortex` is a symlink".to_string());
        }
        let rules_dir = cortex_dir.join("rules");
        if let Ok(rmeta) = fs::symlink_metadata(&rules_dir) {
            if rmeta.file_type().is_symlink() {
                return Err("POLICY_TAMPER_DETECTED: `.cortex/rules` is a symlink".to_string());
            }
            if rmeta.is_dir() {
                collect_rule_digests_recursive(&rules_dir, &rules_dir, 0, &mut rules_blake3)?;
            }
        }
    }
    Ok((constitution_blake3, rules_blake3))
}

fn compute_canonical_lock_blake3(
    schema_version: &str,
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: &Option<String>,
    rules_blake3: &BTreeMap<String, String>,
) -> String {
    let bytes = serde_json::to_vec(&CanonicalLockPayload {
        schema_version,
        effective_controls: controls,
        hierarchy,
        constitution_blake3,
        rules_blake3,
    })
    .unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

/// Compute a deterministic `PolicyLockfile` (`policy.lock.json`).
pub fn compute_policy_lock(
    workspace_root: &Path,
    controls: &PolicyControls,
    hierarchy: &[String],
) -> PolicyLockfile {
    let (constitution_blake3, rules_blake3) =
        snapshot_workspace_policy_digests(workspace_root).unwrap_or((None, BTreeMap::new()));
    let lock_blake3 = compute_canonical_lock_blake3(
        POLICY_LOCK_SCHEMA_VERSION,
        controls,
        hierarchy,
        &constitution_blake3,
        &rules_blake3,
    );
    PolicyLockfile {
        schema_version: POLICY_LOCK_SCHEMA_VERSION.to_string(),
        effective_controls: controls.clone(),
        hierarchy: hierarchy.to_vec(),
        constitution_blake3,
        rules_blake3,
        lock_blake3,
    }
}

/// Atomically write `<workspace_root>/policy.lock.json` via `O_NOFOLLOW`.
pub fn write_policy_lock_nofollow(
    workspace_root: &Path,
    lock: &PolicyLockfile,
) -> io::Result<PathBuf> {
    if let Ok(meta) = fs::symlink_metadata(workspace_root)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "workspace root is a symlink"));
    }
    fs::DirBuilder::new().recursive(true).mode(0o755).create(workspace_root)?;
    let final_path = workspace_root.join(POLICY_LOCK_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&final_path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "policy.lock.json is a symlink"));
    }
    let mut rendered = serde_json::to_string_pretty(lock)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    rendered.push('\n');
    let tmp_path = workspace_root.join(format!(".policy.lock.json.tmp.{}", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)?;
        f.write_all(rendered.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

/// Verify `<workspace_root>/policy.lock.json` via `O_NOFOLLOW` + constant-time `BLAKE3` check.
pub fn verify_policy_lock_nofollow(workspace_root: &Path) -> Result<Option<PolicyLockfile>, String> {
    if let Ok(meta) = fs::symlink_metadata(workspace_root)
        && meta.file_type().is_symlink()
    {
        return Err("POLICY_TAMPER_DETECTED: workspace root is a symlink".to_string());
    }
    let lock_path = workspace_root.join(POLICY_LOCK_FILENAME);
    let raw = match read_regular_utf8_nofollow(&lock_path, MAX_POLICY_LOCK_BYTES) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("POLICY_TAMPER_DETECTED: {e}")),
    };
    let parsed: PolicyLockfile = serde_json::from_str(&raw)
        .map_err(|e| format!("POLICY_LOCK_INVALID: malformed policy.lock.json: {e}"))?;
    let expected = compute_canonical_lock_blake3(
        &parsed.schema_version,
        &parsed.effective_controls,
        &parsed.hierarchy,
        &parsed.constitution_blake3,
        &parsed.rules_blake3,
    );
    let claimed = parsed.lock_blake3.trim().to_ascii_lowercase();
    if !constant_time_eq(expected.as_bytes(), claimed.as_bytes()) {
        return Err(format!("POLICY_TAMPER_DETECTED: policy.lock.json BLAKE3 mismatch (expected {expected}, got {claimed})"));
    }
    let (live_const, live_rules) = snapshot_workspace_policy_digests(workspace_root)?;
    if live_const != parsed.constitution_blake3 {
        return Err("POLICY_TAMPER_DETECTED: `_genesis/constitution.yaml` drifted from policy.lock.json".to_string());
    }
    if live_rules != parsed.rules_blake3 {
        return Err("POLICY_TAMPER_DETECTED: `.cortex/rules` drifted from policy.lock.json".to_string());
    }
    Ok(Some(parsed))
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

/// Developer-local ZPD & language overlay (`~/.cortex/profile.yaml`, `<= 32 KiB`, `O_NOFOLLOW`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersonalProfile {
    #[serde(default = "default_profile_version")]
    pub version: String,
    #[serde(default)]
    pub identity: Option<IdentityProfile>,
    #[serde(default)]
    pub expertise_map: Option<ExpertiseMap>,
}

impl PersonalProfile {
    pub fn from_yaml_str(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_PERSONAL_PROFILE_BYTES {
            return Err(format!("personal profile.yaml exceeds {MAX_PERSONAL_PROFILE_BYTES} bytes limit"));
        }
        serde_yaml::from_str(raw).map_err(|e| format!("invalid personal profile.yaml: {e}"))
    }

    pub fn load_from_path_nofollow(path: &Path) -> io::Result<Option<Self>> {
        if let Some(parent) = path.parent()
            && parent.file_name().and_then(|s| s.to_str()) == Some(".cortex")
            && let Ok(pmeta) = fs::symlink_metadata(parent)
            && pmeta.file_type().is_symlink()
        {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "`~/.cortex` must not be a symlink"));
        }
        match read_regular_utf8_nofollow(path, MAX_PERSONAL_PROFILE_BYTES) {
            Ok(raw) => Self::from_yaml_str(&raw)
                .map(Some)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn load_default_home_nofollow() -> io::Result<Option<Self>> {
        let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from) else {
            return Ok(None);
        };
        Self::load_from_path_nofollow(&home.join(".cortex").join("profile.yaml"))
    }
}

/// Overlay personal `identity` and `expertise_map` onto `repo_constitution` without modifying
/// repository `axioms`, `project_id`, or `version`.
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
        if !exp.guardian_watch.is_empty() {
            out.expertise_map.guardian_watch = exp.guardian_watch.clone();
        }
    }
    out
}
