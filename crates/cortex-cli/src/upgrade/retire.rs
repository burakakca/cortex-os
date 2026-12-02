//! Pristine-only retirement of deprecated Cortex-managed workspace paths (`Wave 2` Phase 5).
//!
//! Security & non-destructive invariants:
//! - Every retired path tracked in `.cortex/managed.lock.json` is backed up into
//!   `BackupManifest.files` BEFORE removal so `cortex upgrade --rollback` restores it
//!   byte-identically.
//! - A deprecated file is deleted & untracked ONLY if its on-disk SHA-256 matches its recorded
//!   `template_hash` or a known historical pristine template hash (with `verify_dir_chain_nofollow`
//!   and regular non-symlink leaf verification immediately before deletion).
//! - If locally modified (or explicitly customized), the file is NEVER deleted — it is detached
//!   from `.cortex/managed.lock.json` and surfaced as `UserDataPreserved` with a clear notice.

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::verify_dir_chain_nofollow;
use crate::ipc::constant_time_eq;
use crate::upgrade::catalog::{
    CanonicalTemplate, ExtraHistoricalBases, is_explicit_user_data_path, match_historical_template,
};
use crate::upgrade::manifest::{
    ManagedLockManifest, ManagedMode, validate_manifest_rel_path,
};
use crate::upgrade::planner::MAX_MANAGED_READ_BYTES;
use crate::upgrade::read_regular_bytes_nofollow;
use crate::upgrade::types::{PlanEntry, UpgradeClass, UpgradeError};
use crate::upgrade::validators::is_policy_lock_sealed_path_norm;
use cortex_core::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

/// Descriptor of a previously Cortex-managed workspace template path retired in a newer release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeprecatedManagedPath {
    pub rel_path: &'static str,
    pub removed_in_version: &'static str,
    pub reason: &'static str,
}

/// Static catalog of retired Cortex-managed workspace paths.
///
/// Populated whenever a previously shipped managed template path is discontinued.
pub const DEPRECATED_MANAGED_PATHS: &[DeprecatedManagedPath] = &[];

/// Classification outcome for a single deprecated path tracked in `.cortex/managed.lock.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetiredPathDecision {
    /// On-disk regular file matches recorded `template_hash` or a historical pristine digest:
    /// safe to back up, delete (`O_NOFOLLOW`), and untrack from `.cortex/managed.lock.json`.
    DeleteAndUntrack {
        rel_path: String,
        on_disk_sha256: String,
    },
    /// Already absent on disk while still tracked in `.cortex/managed.lock.json`: untrack cleanly.
    UntrackMissing { rel_path: String },
    /// Locally modified on disk: NEVER delete; detach from `.cortex/managed.lock.json` and
    /// surface as `UserDataPreserved`.
    DetachModified { rel_path: String },
}

impl RetiredPathDecision {
    pub fn rel_path(&self) -> &str {
        match self {
            Self::DeleteAndUntrack { rel_path, .. }
            | Self::UntrackMissing { rel_path }
            | Self::DetachModified { rel_path } => rel_path,
        }
    }

    pub fn to_plan_entry(&self) -> PlanEntry {
        match self {
            Self::DeleteAndUntrack { rel_path, .. } => PlanEntry {
                path: rel_path.clone(),
                classification: UpgradeClass::SafeTemplateUpdate,
                detail: "deprecated pristine managed template will be backed up, removed, and untracked from managed.lock.json"
                    .to_string(),
                mode: Some(ManagedMode::FullTemplate),
            },
            Self::UntrackMissing { rel_path } => PlanEntry {
                path: rel_path.clone(),
                classification: UpgradeClass::SafeTemplateUpdate,
                detail: "deprecated managed template already absent on disk; entry will be untracked from managed.lock.json"
                    .to_string(),
                mode: Some(ManagedMode::FullTemplate),
            },
            Self::DetachModified { rel_path } => PlanEntry {
                path: rel_path.clone(),
                classification: UpgradeClass::UserDataPreserved,
                detail: "deprecated managed template has local modifications; file preserved on disk (never deleted) and detached from managed.lock.json"
                    .to_string(),
                mode: None,
            },
        }
    }
}

/// Staged pristine file removal verified against its expected on-disk SHA-256 right before unlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedRemoval {
    pub rel_path: String,
    pub expected_on_disk_sha256: String,
}

/// Resolve the active list of deprecated managed relative paths (production table plus optional
/// deterministic override for test suites).
pub fn active_deprecated_managed_paths(override_paths: Option<&[String]>) -> Vec<String> {
    let mut out = BTreeSet::new();
    for entry in DEPRECATED_MANAGED_PATHS {
        out.insert(entry.rel_path.to_string());
    }
    if let Some(extra) = override_paths {
        for rel in extra {
            out.insert(rel.clone());
        }
    }
    out.into_iter().collect()
}

fn verify_parent_chain_for_rel(workspace_root: &Path, rel_path: &str) -> Result<(), UpgradeError> {
    let segs: Vec<&str> = rel_path.split('/').collect();
    if segs.len() > 1 {
        verify_dir_chain_nofollow(workspace_root, &segs[..segs.len() - 1])
            .map_err(UpgradeError::PolicyTamper)?;
    }
    Ok(())
}

/// Evaluate all deprecated paths tracked in `existing_manifest` (excluding any path still active
/// in `catalog`, any explicit user-data path, or any `policy.lock.json`-sealed path).
pub fn evaluate_deprecated_managed_paths(
    workspace_root: &Path,
    existing_manifest: Option<&ManagedLockManifest>,
    catalog: &BTreeMap<String, CanonicalTemplate>,
    extra_historical_bases: &ExtraHistoricalBases,
    override_paths: Option<&[String]>,
) -> Result<Vec<RetiredPathDecision>, UpgradeError> {
    let Some(manifest) = existing_manifest else {
        return Ok(Vec::new());
    };
    let candidates = active_deprecated_managed_paths(override_paths);
    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    let mut decisions = Vec::new();
    for rel in candidates {
        validate_manifest_rel_path(&rel).map_err(UpgradeError::PolicyTamper)?;
        if catalog.contains_key(&rel)
            || is_explicit_user_data_path(&rel)
            || is_policy_lock_sealed_path_norm(&rel)
        {
            continue;
        }
        let Some(recorded) = manifest.entries.get(&rel) else {
            continue;
        };
        if recorded.mode == ManagedMode::KeyManagedConstitution {
            continue;
        }

        verify_parent_chain_for_rel(workspace_root, &rel)?;
        let full = workspace_root.join(&rel);
        match fs::symlink_metadata(&full) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                decisions.push(RetiredPathDecision::UntrackMissing { rel_path: rel });
            }
            Err(e) => {
                return Err(UpgradeError::UsageOrIo(format!(
                    "failed stating deprecated managed path `{rel}`: {e}"
                )));
            }
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(UpgradeError::PolicyTamper(format!(
                    "POLICY_TAMPER_DETECTED: deprecated managed path `{rel}` must be a regular non-symlink file"
                )));
            }
            Ok(_) => {
                let bytes = read_regular_bytes_nofollow(&full, MAX_MANAGED_READ_BYTES).map_err(
                    |e| {
                        if e.kind() == io::ErrorKind::PermissionDenied {
                            UpgradeError::PolicyTamper(format!("POLICY_TAMPER_DETECTED: {e}"))
                        } else {
                            UpgradeError::UsageOrIo(format!("failed reading `{rel}`: {e}"))
                        }
                    },
                )?;
                let on_disk_sha = sha256_hex(&bytes);
                let is_pristine = recorded.customization.is_none()
                    && (constant_time_eq(
                        on_disk_sha.as_bytes(),
                        recorded.template_hash.as_bytes(),
                    ) || match_historical_template(&rel, &on_disk_sha, extra_historical_bases)
                        .is_some());
                if is_pristine {
                    decisions.push(RetiredPathDecision::DeleteAndUntrack {
                        rel_path: rel,
                        on_disk_sha256: on_disk_sha,
                    });
                } else {
                    decisions.push(RetiredPathDecision::DetachModified { rel_path: rel });
                }
            }
        }
    }
    Ok(decisions)
}

/// Collect relative paths of deprecated managed files that MUST be included in `BackupManifest`
/// BEFORE step 4 deletion/detachment so `cortex upgrade --rollback` restores them byte-identically.
pub fn deprecated_paths_for_backup(decisions: &[RetiredPathDecision]) -> Vec<String> {
    decisions
        .iter()
        .filter(|d| !matches!(d, RetiredPathDecision::UntrackMissing { .. }))
        .map(|d| d.rel_path().to_string())
        .collect()
}

/// Re-verify ancestor non-symlink chain, regular non-symlink leaf, and exact pristine SHA-256
/// digest immediately before unlinking a retired managed template (closes Step 3 -> Step 4 TOCTOU).
pub fn remove_pristine_retired_file_nofollow(
    workspace_root: &Path,
    removal: &StagedRemoval,
) -> Result<bool, UpgradeError> {
    validate_manifest_rel_path(&removal.rel_path).map_err(UpgradeError::PolicyTamper)?;
    verify_parent_chain_for_rel(workspace_root, &removal.rel_path)?;

    let full = workspace_root.join(&removal.rel_path);
    match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(UpgradeError::UsageOrIo(format!(
                "failed stating retired file `{}` before unlink: {e}",
                removal.rel_path
            )));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(UpgradeError::PolicyTamper(format!(
                "POLICY_TAMPER_DETECTED: refusing to unlink symlink/non-regular retired path `{}`",
                removal.rel_path
            )));
        }
        Ok(_) => {}
    }

    let bytes = read_regular_bytes_nofollow(&full, MAX_MANAGED_READ_BYTES).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            UpgradeError::PolicyTamper(format!("POLICY_TAMPER_DETECTED: {e}"))
        } else {
            UpgradeError::UsageOrIo(format!(
                "failed verifying retired file `{}` before unlink: {e}",
                removal.rel_path
            ))
        }
    })?;
    let actual_sha = sha256_hex(&bytes);
    if !constant_time_eq(
        actual_sha.as_bytes(),
        removal.expected_on_disk_sha256.as_bytes(),
    ) {
        return Err(UpgradeError::PolicyTamper(format!(
            "POLICY_TAMPER_DETECTED: retired path `{}` changed on disk before unlink; refusing deletion",
            removal.rel_path
        )));
    }

    fs::remove_file(&full).map_err(|e| {
        UpgradeError::UsageOrIo(format!(
            "failed removing retired pristine file `{}`: {e}",
            removal.rel_path
        ))
    })?;
    Ok(true)
}
