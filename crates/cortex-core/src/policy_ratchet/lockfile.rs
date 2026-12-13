//! Cryptographic `policy.lock.json` computation, verification (`schema_version` `"1.1"` / `"1.2"` / `"1.3"`),
//! raw-JSON anti-smuggling, and `< 0.2 ms` fast path-policy loader (`ADR-0003`, `ADR-0011`, `ADR-0020`, `ADR-0021`).

#![forbid(unsafe_code)]

use crate::fs_safe::{
    verify_no_symlink_chain_full as verify_no_symlink_chain, write_atomic_nofollow_mode,
};
use crate::ipc_auth::constant_time_eq;
use crate::path_policy_glob::RepoPathPolicy;
use crate::policy_ratchet::controls::{
    PolicyControls, egress_strictness_rank_exact, validate_policy_controls_paths,
};
use crate::policy_ratchet::io::{
    read_regular_utf8_nofollow, snapshot_workspace_policy_digests,
    verify_workspace_target_no_symlink_chain,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

pub const POLICY_LOCK_FILENAME: &str = "policy.lock.json";
pub const POLICY_LOCK_LEGACY_SCHEMA_VERSION: &str = "1.0";
pub const POLICY_LOCK_V1_1_SCHEMA_VERSION: &str = "1.1";
pub const POLICY_LOCK_V1_2_SCHEMA_VERSION: &str = "1.2";
pub const POLICY_LOCK_SCHEMA_VERSION: &str = "1.3";
pub const MAX_POLICY_LOCK_BYTES: usize = 256 * 1024;

const V1_2_SMUGGLE_KEYS: &[&str] = &[
    "protected_paths_tier1",
    "protected_paths_tier2a",
    "relaxed_default_tier2a_paths",
    "ci_block_custom_tier2a",
    "parent_controls_floor",
];

const V1_3_SMUGGLE_KEYS: &[&str] = &[
    "external_host_policy",
    "git_local_write_policy",
];

#[inline]
fn is_false_bool(b: &bool) -> bool {
    !*b
}

#[inline]
fn is_empty_str_set(set: &&BTreeSet<String>) -> bool {
    set.is_empty()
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_controls_floor: Option<PolicyControls>,
    pub lock_blake3: String,
}

#[derive(Serialize)]
struct CanonicalPolicyControlsV1<'a> {
    max_fanout_files: usize,
    min_ast_nodes: usize,
    min_normalized_tokens: usize,
    quorum_two_way_door: usize,
    quorum_one_way_door: usize,
    allow_inline_suppressions: bool,
    egress_mode: &'a str,
    rule_severities: &'a BTreeMap<String, String>,
    required_axiom_ids: &'a BTreeSet<String>,
}

impl<'a> From<&'a PolicyControls> for CanonicalPolicyControlsV1<'a> {
    fn from(c: &'a PolicyControls) -> Self {
        Self {
            max_fanout_files: c.max_fanout_files,
            min_ast_nodes: c.min_ast_nodes,
            min_normalized_tokens: c.min_normalized_tokens,
            quorum_two_way_door: c.quorum_two_way_door,
            quorum_one_way_door: c.quorum_one_way_door,
            allow_inline_suppressions: c.allow_inline_suppressions,
            egress_mode: &c.egress_mode,
            rule_severities: &c.rule_severities,
            required_axiom_ids: &c.required_axiom_ids,
        }
    }
}

#[derive(Serialize)]
struct CanonicalLockPayloadV1<'a> {
    schema_version: &'a str,
    effective_controls: CanonicalPolicyControlsV1<'a>,
    hierarchy: &'a [String],
    constitution_blake3: &'a Option<String>,
    rules_blake3: &'a BTreeMap<String, String>,
}

#[derive(Serialize)]
struct CanonicalLockPayloadV1_1<'a> {
    schema_version: &'a str,
    effective_controls: CanonicalPolicyControlsV1<'a>,
    hierarchy: &'a [String],
    constitution_blake3: &'a Option<String>,
    rules_blake3: &'a BTreeMap<String, String>,
    maintainers_blake3: &'a Option<String>,
    packs_blake3: &'a BTreeMap<String, String>,
}

/// Frozen canonical 13-key representation of `PolicyControls` for `schema_version = "1.2"`
/// preserving 100% byte-identical BLAKE3 digests across N-1 upgrades (`ADR-0020`, `ADR-0021`).
#[derive(Serialize)]
struct CanonicalPolicyControlsV1_2<'a> {
    max_fanout_files: usize,
    min_ast_nodes: usize,
    min_normalized_tokens: usize,
    quorum_two_way_door: usize,
    quorum_one_way_door: usize,
    allow_inline_suppressions: bool,
    egress_mode: &'a str,
    rule_severities: &'a BTreeMap<String, String>,
    required_axiom_ids: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_str_set")]
    protected_paths_tier1: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_str_set")]
    protected_paths_tier2a: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_str_set")]
    relaxed_default_tier2a_paths: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_false_bool")]
    ci_block_custom_tier2a: bool,
}

impl<'a> From<&'a PolicyControls> for CanonicalPolicyControlsV1_2<'a> {
    fn from(c: &'a PolicyControls) -> Self {
        Self {
            max_fanout_files: c.max_fanout_files,
            min_ast_nodes: c.min_ast_nodes,
            min_normalized_tokens: c.min_normalized_tokens,
            quorum_two_way_door: c.quorum_two_way_door,
            quorum_one_way_door: c.quorum_one_way_door,
            allow_inline_suppressions: c.allow_inline_suppressions,
            egress_mode: &c.egress_mode,
            rule_severities: &c.rule_severities,
            required_axiom_ids: &c.required_axiom_ids,
            protected_paths_tier1: &c.protected_paths_tier1,
            protected_paths_tier2a: &c.protected_paths_tier2a,
            relaxed_default_tier2a_paths: &c.relaxed_default_tier2a_paths,
            ci_block_custom_tier2a: c.ci_block_custom_tier2a,
        }
    }
}

#[derive(Serialize)]
struct CanonicalLockPayloadV1_2<'a> {
    schema_version: &'a str,
    effective_controls: CanonicalPolicyControlsV1_2<'a>,
    hierarchy: &'a [String],
    constitution_blake3: &'a Option<String>,
    rules_blake3: &'a BTreeMap<String, String>,
    maintainers_blake3: &'a Option<String>,
    packs_blake3: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_controls_floor: Option<CanonicalPolicyControlsV1_2<'a>>,
}

#[derive(Serialize)]
struct CanonicalLockPayloadV1_3<'a> {
    schema_version: &'a str,
    effective_controls: &'a PolicyControls,
    hierarchy: &'a [String],
    constitution_blake3: &'a Option<String>,
    rules_blake3: &'a BTreeMap<String, String>,
    maintainers_blake3: &'a Option<String>,
    packs_blake3: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_controls_floor: &'a Option<PolicyControls>,
}

/// Verified pre-upgrade `policy.lock.json` state returned by [`verify_policy_lock_for_upgrade`] (`H10`).
/// Keeps its 2-variant enum shape (`CurrentV1_1` holds verified `1.1`, `1.2`, or `1.3` lockfiles;
/// use [`Self::is_v1_2`] and [`Self::is_v1_3`]).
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

    pub fn is_v1_2(&self) -> bool {
        matches!(
            self,
            Self::CurrentV1_1(lock)
                if matches!(
                    lock.schema_version.trim(),
                    POLICY_LOCK_V1_2_SCHEMA_VERSION | POLICY_LOCK_SCHEMA_VERSION
                )
        )
    }

    pub fn is_v1_3(&self) -> bool {
        matches!(
            self,
            Self::CurrentV1_1(lock) if lock.schema_version.trim() == POLICY_LOCK_SCHEMA_VERSION
        )
    }
}

pub(super) fn compute_canonical_lock_blake3_v1(
    schema_version: &str,
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: &Option<String>,
    rules_blake3: &BTreeMap<String, String>,
) -> String {
    let bytes = serde_json::to_vec(&CanonicalLockPayloadV1 {
        schema_version,
        effective_controls: CanonicalPolicyControlsV1::from(controls),
        hierarchy,
        constitution_blake3,
        rules_blake3,
    })
    .unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

fn compute_canonical_lock_blake3_v1_1(lock: &PolicyLockfile) -> String {
    let bytes = serde_json::to_vec(&CanonicalLockPayloadV1_1 {
        schema_version: &lock.schema_version,
        effective_controls: CanonicalPolicyControlsV1::from(&lock.effective_controls),
        hierarchy: &lock.hierarchy,
        constitution_blake3: &lock.constitution_blake3,
        rules_blake3: &lock.rules_blake3,
        maintainers_blake3: &lock.maintainers_blake3,
        packs_blake3: &lock.packs_blake3,
    })
    .unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compute_canonical_lock_blake3_v1_2(
    schema_version: &str,
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: &Option<String>,
    rules_blake3: &BTreeMap<String, String>,
    maintainers_blake3: &Option<String>,
    packs_blake3: &BTreeMap<String, String>,
    parent_controls_floor: &Option<PolicyControls>,
) -> String {
    let bytes = serde_json::to_vec(&CanonicalLockPayloadV1_2 {
        schema_version,
        effective_controls: CanonicalPolicyControlsV1_2::from(controls),
        hierarchy,
        constitution_blake3,
        rules_blake3,
        maintainers_blake3,
        packs_blake3,
        parent_controls_floor: parent_controls_floor
            .as_ref()
            .map(CanonicalPolicyControlsV1_2::from),
    })
    .unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compute_canonical_lock_blake3_v1_3(
    schema_version: &str,
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: &Option<String>,
    rules_blake3: &BTreeMap<String, String>,
    maintainers_blake3: &Option<String>,
    packs_blake3: &BTreeMap<String, String>,
    parent_controls_floor: &Option<PolicyControls>,
) -> String {
    let bytes = serde_json::to_vec(&CanonicalLockPayloadV1_3 {
        schema_version,
        effective_controls: controls,
        hierarchy,
        constitution_blake3,
        rules_blake3,
        maintainers_blake3,
        packs_blake3,
        parent_controls_floor,
    })
    .unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

fn reject_smuggled_keys_in_json(
    raw_val: &serde_json::Value,
    schema_version: &str,
    forbidden_keys: &[&str],
    label: &str,
) -> Result<(), String> {
    let Some(root) = raw_val.as_object() else {
        return Err("POLICY_TAMPER_DETECTED: policy.lock.json root must be a JSON object".to_string());
    };
    for &key in forbidden_keys {
        if root.contains_key(key) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: {label} key `{key}` is forbidden in policy.lock.json schema_version `{schema_version}`"
            ));
        }
    }
    for (section, obj_label) in [
        ("effective_controls", "control"),
        ("parent_controls_floor", "parent_controls_floor control"),
    ] {
        if let Some(obj) = root.get(section).and_then(serde_json::Value::as_object) {
            for &key in forbidden_keys {
                if obj.contains_key(key) {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: {label} {obj_label} `{key}` is forbidden in policy.lock.json schema_version `{schema_version}`"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn reject_legacy_smuggled_keys(raw_val: &serde_json::Value, schema_version: &str) -> Result<(), String> {
    reject_smuggled_keys_in_json(raw_val, schema_version, V1_3_SMUGGLE_KEYS, "v1.3")?;
    if schema_version != POLICY_LOCK_V1_2_SCHEMA_VERSION {
        reject_smuggled_keys_in_json(raw_val, schema_version, V1_2_SMUGGLE_KEYS, "v1.2")?;
    }
    Ok(())
}

fn read_lock_str_nofollow_opt(ws_root: &Path) -> Result<Option<String>, String> {
    let lock_path = ws_root.join(POLICY_LOCK_FILENAME);
    verify_workspace_target_no_symlink_chain(ws_root, &lock_path)?;
    match read_regular_utf8_nofollow(&lock_path, MAX_POLICY_LOCK_BYTES) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("POLICY_TAMPER_DETECTED: {e}")),
    }
}

/// Compute a deterministic `PolicyLockfile` (`policy.lock.json`, `schema_version = "1.3"`) with an
/// optional persisted `parent_controls_floor`. Validates all path controls fail-closed (`ADR-0011`, `ADR-0020`, `ADR-0021`).
pub fn compute_policy_lock_with_parent_floor(
    workspace_root: &Path,
    controls: &PolicyControls,
    hierarchy: &[String],
    parent_controls_floor: Option<&PolicyControls>,
) -> Result<PolicyLockfile, String> {
    if let Err(errs) = validate_policy_controls_paths(controls) {
        return Err(format!("POLICY_TAMPER_DETECTED: {}", errs.join("; ")));
    }
    if let Some(floor) = parent_controls_floor
        && let Err(errs) = validate_policy_controls_paths(floor)
    {
        return Err(format!("POLICY_TAMPER_DETECTED: invalid parent_controls_floor: {}", errs.join("; ")));
    }
    verify_no_symlink_chain(workspace_root)?;
    let digests = snapshot_workspace_policy_digests(workspace_root)?;
    let floor_owned = parent_controls_floor.cloned();
    let lock_blake3 = compute_canonical_lock_blake3_v1_3(
        POLICY_LOCK_SCHEMA_VERSION,
        controls,
        hierarchy,
        &digests.constitution_blake3,
        &digests.rules_blake3,
        &digests.maintainers_blake3,
        &digests.packs_blake3,
        &floor_owned,
    );
    Ok(PolicyLockfile {
        schema_version: POLICY_LOCK_SCHEMA_VERSION.to_string(),
        effective_controls: controls.clone(),
        hierarchy: hierarchy.to_vec(),
        constitution_blake3: digests.constitution_blake3,
        rules_blake3: digests.rules_blake3,
        maintainers_blake3: digests.maintainers_blake3,
        packs_blake3: digests.packs_blake3,
        parent_controls_floor: floor_owned,
        lock_blake3,
    })
}

/// Compute a deterministic `PolicyLockfile` (`policy.lock.json`, `schema_version = "1.3"`).
pub fn compute_policy_lock(
    workspace_root: &Path,
    controls: &PolicyControls,
    hierarchy: &[String],
) -> Result<PolicyLockfile, String> {
    compute_policy_lock_with_parent_floor(workspace_root, controls, hierarchy, None)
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

/// Parse and cryptographically verify a serialized `policy.lock.json` string (`"1.1"`, `"1.2"`, or `"1.3"`)
/// without consulting the workspace filesystem. Strictly rejects `"1.0"` (`ADR-0003` §3) and
/// rejects any smuggled v1.2/v1.3 keys inside legacy schema versions (`ADR-0011` §1, `ADR-0020` §3, `ADR-0021` §3).
pub fn verify_policy_lock_str_canonical(raw: &str) -> Result<PolicyLockfile, String> {
    if raw.len() > MAX_POLICY_LOCK_BYTES {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: policy.lock.json exceeds {MAX_POLICY_LOCK_BYTES} bytes limit"
        ));
    }
    let raw_val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| format!("POLICY_LOCK_INVALID: malformed policy.lock.json: {e}"))?;
    let parsed: PolicyLockfile = serde_json::from_value(raw_val.clone())
        .map_err(|e| format!("POLICY_LOCK_INVALID: malformed policy.lock.json: {e}"))?;
    let ver = parsed.schema_version.trim();
    if ver == POLICY_LOCK_LEGACY_SCHEMA_VERSION {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: policy.lock.json uses legacy schema_version `{}` (expected `{}`, `{}`, or `{}` sealing maintainers_blake3 + packs_blake3); run `cortex upgrade` or `cortex init --write-policy-lock` to upgrade",
            POLICY_LOCK_LEGACY_SCHEMA_VERSION,
            POLICY_LOCK_V1_1_SCHEMA_VERSION,
            POLICY_LOCK_V1_2_SCHEMA_VERSION,
            POLICY_LOCK_SCHEMA_VERSION
        ));
    }
    let expected = match ver {
        POLICY_LOCK_V1_1_SCHEMA_VERSION => {
            reject_legacy_smuggled_keys(&raw_val, POLICY_LOCK_V1_1_SCHEMA_VERSION)?;
            compute_canonical_lock_blake3_v1_1(&parsed)
        }
        POLICY_LOCK_V1_2_SCHEMA_VERSION => {
            reject_legacy_smuggled_keys(&raw_val, POLICY_LOCK_V1_2_SCHEMA_VERSION)?;
            if let Err(errs) = validate_policy_controls_paths(&parsed.effective_controls) {
                return Err(format!("POLICY_TAMPER_DETECTED: {}", errs.join("; ")));
            }
            if let Some(ref floor) = parsed.parent_controls_floor
                && let Err(errs) = validate_policy_controls_paths(floor)
            {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: invalid parent_controls_floor: {}",
                    errs.join("; ")
                ));
            }
            compute_canonical_lock_blake3_v1_2(
                &parsed.schema_version,
                &parsed.effective_controls,
                &parsed.hierarchy,
                &parsed.constitution_blake3,
                &parsed.rules_blake3,
                &parsed.maintainers_blake3,
                &parsed.packs_blake3,
                &parsed.parent_controls_floor,
            )
        }
        POLICY_LOCK_SCHEMA_VERSION => {
            if let Err(errs) = validate_policy_controls_paths(&parsed.effective_controls) {
                return Err(format!("POLICY_TAMPER_DETECTED: {}", errs.join("; ")));
            }
            if let Some(ref floor) = parsed.parent_controls_floor
                && let Err(errs) = validate_policy_controls_paths(floor)
            {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: invalid parent_controls_floor: {}",
                    errs.join("; ")
                ));
            }
            compute_canonical_lock_blake3_v1_3(
                &parsed.schema_version,
                &parsed.effective_controls,
                &parsed.hierarchy,
                &parsed.constitution_blake3,
                &parsed.rules_blake3,
                &parsed.maintainers_blake3,
                &parsed.packs_blake3,
                &parsed.parent_controls_floor,
            )
        }
        _ => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: unsupported policy.lock.json schema_version `{}` (expected `{}`, `{}`, or `{}`)",
                parsed.schema_version,
                POLICY_LOCK_V1_1_SCHEMA_VERSION,
                POLICY_LOCK_V1_2_SCHEMA_VERSION,
                POLICY_LOCK_SCHEMA_VERSION
            ));
        }
    };
    let claimed = parsed.lock_blake3.trim().to_ascii_lowercase();
    if !constant_time_eq(expected.as_bytes(), claimed.as_bytes()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: policy.lock.json BLAKE3 mismatch (expected {expected}, got {claimed})"
        ));
    }
    Ok(parsed)
}

/// Fast `< 0.2 ms` `policy.lock.json` canonical verifier (`ADR-0003`, `ADR-0011`):
/// verifies symlink-free chain + `O_NOFOLLOW` read + canonical `lock_blake3` + glob validation
/// on `<ws_root>/policy.lock.json` WITHOUT walking `_genesis/`, `.cortex/rules/`, or `.cortex-pack/`.
/// Returns `Ok(None)` when `policy.lock.json` is absent.
pub fn verify_policy_lock_canonical_fast(ws_root: &Path) -> Result<Option<PolicyLockfile>, String> {
    let Some(raw) = read_lock_str_nofollow_opt(ws_root)? else {
        return Ok(None);
    };
    verify_policy_lock_str_canonical(&raw).map(Some)
}

/// Fast `< 0.2 ms` `PreToolUse` / `Stop` / grant-CLI loader (`ADR-0011` §3):
/// verifies symlink-free chain + `O_NOFOLLOW` read + canonical `lock_blake3` + glob validation
/// on `<ws_root>/policy.lock.json` WITHOUT walking `_genesis/`, `.cortex/rules/`, or `.cortex-pack/`.
/// Returns `Ok(RepoPathPolicy::empty())` when `policy.lock.json` is absent.
pub fn load_verified_repo_path_policy_fast(ws_root: &Path) -> Result<RepoPathPolicy, String> {
    let Some(parsed) = verify_policy_lock_canonical_fast(ws_root)? else {
        return Ok(RepoPathPolicy::empty());
    };
    RepoPathPolicy::from_controls(&parsed.effective_controls)
}

/// Verify `<workspace_root>/policy.lock.json` via `O_NOFOLLOW` + constant-time `BLAKE3` check
/// across `_genesis/constitution.yaml`, `.cortex/rules/**`, `_genesis/maintainers.toml`, and
/// `.cortex-pack/*.pack` (`ADR-0003`, `ADR-0011`).
pub fn verify_policy_lock_nofollow(workspace_root: &Path) -> Result<Option<PolicyLockfile>, String> {
    let Some(raw) = read_lock_str_nofollow_opt(workspace_root)? else {
        return Ok(None);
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

/// Inspect `<workspace_root>/policy.lock.json` for `cortex upgrade` (`ADR-0001`/`ADR-0003`/`ADR-0011`).
pub fn verify_policy_lock_for_upgrade(
    workspace_root: &Path,
) -> Result<Option<UpgradePolicyLockState>, String> {
    let Some(raw) = read_lock_str_nofollow_opt(workspace_root)? else {
        return Ok(None);
    };
    let raw_val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: malformed policy.lock.json: {e}"))?;
    let parsed: PolicyLockfile = serde_json::from_value(raw_val.clone())
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: malformed policy.lock.json: {e}"))?;
    let ver = parsed.schema_version.trim();
    if matches!(
        ver,
        POLICY_LOCK_V1_1_SCHEMA_VERSION
            | POLICY_LOCK_V1_2_SCHEMA_VERSION
            | POLICY_LOCK_SCHEMA_VERSION
    ) {
        let verified = verify_policy_lock_nofollow(workspace_root)?.ok_or_else(|| {
            "POLICY_TAMPER_DETECTED: policy.lock.json disappeared during verification".to_string()
        })?;
        return Ok(Some(UpgradePolicyLockState::CurrentV1_1(verified)));
    }
    if ver != POLICY_LOCK_LEGACY_SCHEMA_VERSION {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: unsupported policy.lock.json schema_version `{}`",
            parsed.schema_version
        ));
    }
    reject_legacy_smuggled_keys(&raw_val, POLICY_LOCK_LEGACY_SCHEMA_VERSION)?;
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

/// Inspect `<workspace_root>/policy.lock.json` exclusively for legacy `1.0` upgrade checks.
pub fn verify_legacy_v1_policy_lock_for_upgrade(
    workspace_root: &Path,
) -> Result<Option<PolicyLockfile>, String> {
    match verify_policy_lock_for_upgrade(workspace_root)? {
        Some(UpgradePolicyLockState::LegacyV1(lock)) => Ok(Some(lock)),
        Some(UpgradePolicyLockState::CurrentV1_1(_)) | None => Ok(None),
    }
}

/// Evaluate BOTH `effective_controls.egress_mode` and `parent_controls_floor.egress_mode` on a
/// verified [`PolicyLockfile`] via [`egress_strictness_rank_exact`] (`ADR-0026` §3).
/// Never discards `parent_controls_floor` and never short-circuits malformed floor values.
pub fn policy_lock_egress_strictly_local(lock: &PolicyLockfile) -> Result<bool, String> {
    let effective_rank = egress_strictness_rank_exact(&lock.effective_controls.egress_mode)?;
    let floor_rank = match lock.parent_controls_floor.as_ref() {
        Some(floor) => Some(egress_strictness_rank_exact(&floor.egress_mode)?),
        None => None,
    };
    Ok(effective_rank >= 2 || floor_rank.is_some_and(|rank| rank >= 2))
}

/// Resolve the fail-closed `task_base ∪ caller_workspace` `strictly_local` union across two
/// optional verified [`PolicyLockfile`]s (`ADR-0026` §3), evaluating both `effective_controls`
/// and `parent_controls_floor` on each side without short-circuiting invalid values.
pub fn resolve_policy_lock_union_egress_strictly_local(
    task_base_lock: Option<&PolicyLockfile>,
    caller_workspace_lock: Option<&PolicyLockfile>,
) -> Result<bool, String> {
    let base_strict = match task_base_lock {
        Some(lock) => policy_lock_egress_strictly_local(lock)?,
        None => false,
    };
    let caller_strict = match caller_workspace_lock {
        Some(lock) => policy_lock_egress_strictly_local(lock)?,
        None => false,
    };
    Ok(base_strict || caller_strict)
}

/// Locate and verify `policy.lock.json` at the nearest Git repository root containing `start_path`.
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
