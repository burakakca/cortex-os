//! Human `/dev/tty` merge resolution (`cortex upgrade --resolve <REL_PATH>`) enforcing
//! single-open pure-buffer validation + hashing, verified backups before overwrite,
//! Category A/B/C policy, and verified non-symlink `*.cortex-merge` cleanup (`ADR-0018` §3).

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::verify_dir_chain_nofollow;
use crate::ipc::{constant_time_eq, current_euid};
use crate::upgrade::backup::{create_verified_backup, verify_backups_dir_security};
use crate::upgrade::base_cache::{gc_base_cache_safe, store_canonical_base_nofollow};
use crate::upgrade::catalog::build_workspace_template_catalog;
use crate::upgrade::engine::{
    HumanApproval, UpgradeError, UpgradeOptions, format_git_commit_guidance,
};
use crate::upgrade::journal::{JournalState, load_journal_nofollow};
use crate::upgrade::local_prefs::resolve_effective_bootstrap_options;
use crate::upgrade::manifest::{
    CustomizationRecord, MANIFEST_REL_PATH, ManagedEntry, ManagedMode, ManifestError, SemverDelta,
    classify_semver_delta, is_workstation_local_git_hook_path, load_manifest_nofollow,
    parse_semver, validate_manifest_rel_path, write_manifest_nofollow,
};
use crate::upgrade::validators::{
    CustomizationCategory, ManagedValidationError, audit_manifest_customizations_nofollow,
    classify_customization_category, is_explicit_category_a_kernel_norm,
    is_policy_lock_sealed_path_norm, normalize_managed_rel_path, validate_customized_managed_bytes,
};
use crate::upgrade::{read_regular_bytes_nofollow, write_file_nofollow_mode};
use cortex_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const MAX_RESOLVE_READ_BYTES: u64 = 8 * 1024 * 1024;

/// Resolution action for `cortex upgrade --resolve <REL_PATH>` (`ADR-0018` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolveMode {
    AcceptLocal,
    AcceptMerged,
    AcceptTemplate,
}

impl ResolveMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AcceptLocal => "accept_local",
            Self::AcceptMerged => "accept_merged",
            Self::AcceptTemplate => "accept_template",
        }
    }
}

/// Structured result of `resolve_merge_verified`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveReport {
    pub path: String,
    pub mode: ResolveMode,
    pub target_version: String,
    pub customized: bool,
    pub final_sha256: String,
    pub template_sha256: String,
    pub sidecar_removed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_id: Option<String>,
    pub manifest_path: PathBuf,
    pub git_commit_guidance: String,
}

fn verify_rel_parent_chain_nofollow(workspace_root: &Path, rel_path: &str) -> Result<(), UpgradeError> {
    let segs: Vec<&str> = rel_path.split('/').collect();
    if segs.len() > 1 {
        let parents = &segs[..segs.len() - 1];
        match verify_dir_chain_nofollow(workspace_root, parents) {
            Ok(_) => {}
            Err(msg) => return Err(UpgradeError::PolicyTamper(msg)),
        }
    }
    Ok(())
}

/// Read `<workspace_root>/<rel_path>` in a single `O_NOFOLLOW` open (`<= 8 MiB`) after verifying
/// every ancestor directory is a real non-symlink directory (`ADR-0018` §3 zero validate-then-hash TOCTOU).
fn read_single_open_nofollow(workspace_root: &Path, rel_path: &str) -> Result<Vec<u8>, UpgradeError> {
    verify_rel_parent_chain_nofollow(workspace_root, rel_path)?;
    let full = workspace_root.join(rel_path);
    let meta = fs::symlink_metadata(&full).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            UpgradeError::UsageOrIo(format!("resolution target `{rel_path}` does not exist"))
        } else {
            UpgradeError::UsageOrIo(format!("failed stating `{rel_path}`: {e}"))
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(UpgradeError::PolicyTamper(format!(
            "POLICY_TAMPER_DETECTED: refusing symlink/non-regular file `{rel_path}`"
        )));
    }
    read_regular_bytes_nofollow(&full, MAX_RESOLVE_READ_BYTES).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            UpgradeError::PolicyTamper(format!("POLICY_TAMPER_DETECTED: {e}"))
        } else {
            UpgradeError::UsageOrIo(format!("failed reading `{rel_path}`: {e}"))
        }
    })
}

/// Remove `<rel_path>.cortex-merge` ONLY after verifying its ancestor directory chain and leaf
/// `symlink_metadata` (`!is_symlink() && is_file()`), failing closed with `EXIT 78` on tamper
/// and returning `Ok(false)` cleanly when no sidecar exists (`ADR-0018` §3).
pub fn remove_merge_sidecar_verified(
    workspace_root: &Path,
    rel_path: &str,
) -> Result<bool, UpgradeError> {
    let sidecar_rel = format!("{rel_path}.cortex-merge");
    verify_rel_parent_chain_nofollow(workspace_root, &sidecar_rel)?;
    let full = workspace_root.join(&sidecar_rel);
    match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(UpgradeError::UsageOrIo(format!(
            "failed stating sidecar `{sidecar_rel}`: {e}"
        ))),
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            Err(UpgradeError::PolicyTamper(format!(
                "POLICY_TAMPER_DETECTED: refusing to unlink symlink/non-regular sidecar `{sidecar_rel}`"
            )))
        }
        Ok(_) => {
            fs::remove_file(&full).map_err(|e| {
                UpgradeError::UsageOrIo(format!("failed removing sidecar `{sidecar_rel}`: {e}"))
            })?;
            Ok(true)
        }
    }
}

/// Execute human `/dev/tty`-approved merge resolution on a single managed path (`ADR-0018` §3).
pub fn resolve_merge_verified(
    opts: &UpgradeOptions,
    raw_rel_path: &str,
    mode: ResolveMode,
    _approval: HumanApproval,
) -> Result<ResolveReport, UpgradeError> {
    let rel_path = raw_rel_path.trim().replace('\\', "/");
    let rel_path = rel_path.trim_start_matches("./").to_string();
    validate_manifest_rel_path(&rel_path).map_err(UpgradeError::PolicyTamper)?;

    verify_backups_dir_security(&opts.workspace, Some(&opts.cortex_home), current_euid())
        .map_err(UpgradeError::PolicyTamper)?;

    // Refuse resolution while an incomplete upgrade journal is active (`ADR-0018` §3).
    if let Some(prev) = load_journal_nofollow(&opts.workspace, &opts.cortex_home).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            UpgradeError::PolicyTamper(e.to_string())
        } else {
            UpgradeError::UsageOrIo(format!("failed loading upgrade journal: {e}"))
        }
    })? && prev.state != JournalState::Completed
        && prev.state != JournalState::RolledBack
    {
        return Err(UpgradeError::JournalConflict(format!(
            "an incomplete upgrade journal (upgrade_id={}, backup_id={}) is active; finish or run `cortex upgrade --rollback {}` before `--resolve`",
            &prev.upgrade_id[..12.min(prev.upgrade_id.len())],
            prev.backup_id,
            prev.backup_id
        )));
    }

    let mut manifest = load_manifest_nofollow(&opts.workspace)
        .map_err(|e| match e {
            ManifestError::TamperedOrMalformed(msg) => UpgradeError::PolicyTamper(msg),
            ManifestError::Io(msg) => UpgradeError::UsageOrIo(msg),
        })?
        .ok_or_else(|| {
            UpgradeError::MissingManifest(
                "workspace lacks `.cortex/managed.lock.json`; run `cortex upgrade --adopt` first"
                    .to_string(),
            )
        })?;

    let to_version = opts.effective_target_version();
    let max_v = manifest.max_managed_version();
    if classify_semver_delta(&max_v, &to_version) == Some(SemverDelta::Downgrade) {
        return Err(UpgradeError::BinaryOlderThanWorkspace(format!(
            "workspace managed_version `{max_v}` is newer than running binary `{to_version}`; upgrade your binary before running `cortex upgrade --resolve`"
        )));
    }

    // Category A / policy.lock.json-sealed normalized checks BEFORE exact manifest lookup so
    // mixed-case APFS variants (e.g. `Profiles/.SRT-Settings.JSON`, `_GENESIS/Constitution.YAML`)
    // always fail closed with `EXIT 78` (`PolicyTamper`) rather than `EXIT 64` (`ADR-0018` §3).
    if is_policy_lock_sealed_path_norm(&rel_path) {
        return Err(UpgradeError::PolicyTamper(format!(
            "POLICY_TAMPER_DETECTED: `--resolve` is forbidden on `{rel_path}` (KeyManagedConstitution / policy.lock.json-sealed path); repair YAML manually and run standard `cortex upgrade` so Step 4b re-seals `policy.lock.json` monotonically"
        )));
    }
    if (is_explicit_category_a_kernel_norm(&rel_path)
        || is_workstation_local_git_hook_path(&rel_path))
        && mode != ResolveMode::AcceptTemplate
    {
        return Err(UpgradeError::PolicyTamper(format!(
            "POLICY_TAMPER_DETECTED: `{rel_path}` is a Category A non-customizable security kernel; only `--accept-template` is permitted"
        )));
    }
    if is_workstation_local_git_hook_path(&rel_path) {
        return Err(UpgradeError::UsageOrIo(format!(
            "`{rel_path}` is a workstation-local git hook excluded from `.cortex/managed.lock.json` (ADR-0023); run `cortex upgrade` to prune legacy manifest entries and upgrade managed hooks, or `cortex init --target <harness> --git-hooks` to install hooks"
        )));
    }

    // Reject arbitrary paths not already tracked in `manifest.entries` (`ADR-0018` §3).
    let existing_entry = match manifest.entries.get(&rel_path).cloned() {
        Some(entry) => entry,
        None => {
            let norm_req = normalize_managed_rel_path(&rel_path);
            if let Some(canonical_key) = manifest
                .entries
                .keys()
                .find(|k| normalize_managed_rel_path(k) == norm_req)
            {
                return Err(UpgradeError::PolicyTamper(format!(
                    "POLICY_TAMPER_DETECTED: `{rel_path}` does not match canonical manifest path casing `{canonical_key}`"
                )));
            }
            return Err(UpgradeError::UsageOrIo(format!(
                "`{rel_path}` is not tracked in `.cortex/managed.lock.json`; refusing to inject arbitrary path into Tier-0"
            )));
        }
    };

    if existing_entry.mode == ManagedMode::KeyManagedConstitution {
        return Err(UpgradeError::PolicyTamper(format!(
            "POLICY_TAMPER_DETECTED: `--resolve` is forbidden on `{rel_path}` (KeyManagedConstitution / policy.lock.json-sealed path); repair YAML manually and run standard `cortex upgrade` so Step 4b re-seals `policy.lock.json` monotonically"
        )));
    }

    let category = classify_customization_category(&rel_path);
    if category == CustomizationCategory::CategoryA && mode != ResolveMode::AcceptTemplate {
        return Err(UpgradeError::PolicyTamper(format!(
            "POLICY_TAMPER_DETECTED: `{rel_path}` is a Category A non-customizable security kernel; only `--accept-template` is permitted"
        )));
    }

    // Audit all other customized entries in `.cortex/managed.lock.json` fail-closed (`ADR-0018` §3).
    audit_manifest_customizations_nofollow(
        &opts.workspace,
        Some(&opts.cortex_home),
        &manifest,
        Some(&rel_path),
    )
    .map_err(UpgradeError::PolicyTamper)?;

    // Resolve effective BootstrapOptions identically to `plan_upgrade` (`ADR-0018` §3).
    let (resolved_boot_opts, resolved_profile) = resolve_effective_bootstrap_options(
        &opts.workspace,
        Some(&opts.cortex_home),
        Some(&manifest),
        &opts.bootstrap_options,
        &opts.profile_overrides,
    )
    .map_err(UpgradeError::PolicyTamper)?;

    let catalog = if let Some(ref custom) = opts.catalog_override {
        custom.clone()
    } else {
        build_workspace_template_catalog(&opts.workspace, Some(&manifest), &resolved_boot_opts)
    };
    let target_tpl = catalog.get(&rel_path).ok_or_else(|| {
        UpgradeError::UsageOrIo(format!(
            "`{rel_path}` has no canonical template in the active catalog"
        ))
    })?;

    let mut backup_id_out: Option<String> = None;

    let final_sha256: String = match mode {
        ResolveMode::AcceptLocal => {
            // Single-open in-memory read -> validate conflict markers + Category B/C -> hash.
            let bytes = read_single_open_nofollow(&opts.workspace, &rel_path)?;
            validate_customized_managed_bytes(
                &rel_path,
                &bytes,
                Some(&opts.workspace),
                Some(&opts.cortex_home),
            )
            .map_err(|e| match e {
                ManagedValidationError::ConflictMarkers(m) => UpgradeError::UsageOrIo(m),
                ManagedValidationError::PolicyTamper(m) => UpgradeError::PolicyTamper(m),
            })?;
            sha256_hex(&bytes)
        }
        ResolveMode::AcceptMerged => {
            let sidecar_rel = format!("{rel_path}.cortex-merge");
            let merged_bytes = read_single_open_nofollow(&opts.workspace, &sidecar_rel)?;
            validate_customized_managed_bytes(
                &rel_path,
                &merged_bytes,
                Some(&opts.workspace),
                Some(&opts.cortex_home),
            )
            .map_err(|e| match e {
                ManagedValidationError::ConflictMarkers(m) => UpgradeError::UsageOrIo(m),
                ManagedValidationError::PolicyTamper(m) => UpgradeError::PolicyTamper(m),
            })?;
            // Verified backup before overwriting `<rel_path>` (`AX-001`).
            let (_, bmanifest) = create_verified_backup(
                &opts.workspace,
                &opts.cortex_home,
                &existing_entry.managed_version,
                &to_version,
                std::slice::from_ref(&rel_path),
                &[],
            )
            .map_err(|e| {
                if e.kind() == io::ErrorKind::PermissionDenied {
                    UpgradeError::PolicyTamper(e.to_string())
                } else {
                    UpgradeError::UsageOrIo(format!("verified backup failed before --accept-merged: {e}"))
                }
            })?;
            backup_id_out = Some(bmanifest.backup_id);
            verify_rel_parent_chain_nofollow(&opts.workspace, &rel_path)?;
            write_file_nofollow_mode(
                &opts.workspace.join(&rel_path),
                &merged_bytes,
                target_tpl.file_mode,
            )
            .map_err(|e| {
                UpgradeError::UsageOrIo(format!("failed writing merged `{rel_path}`: {e}"))
            })?;
            sha256_hex(&merged_bytes)
        }
        ResolveMode::AcceptTemplate => {
            // Verified backup before overwriting `<rel_path>` (`AX-001`).
            let (_, bmanifest) = create_verified_backup(
                &opts.workspace,
                &opts.cortex_home,
                &existing_entry.managed_version,
                &to_version,
                std::slice::from_ref(&rel_path),
                &[],
            )
            .map_err(|e| {
                if e.kind() == io::ErrorKind::PermissionDenied {
                    UpgradeError::PolicyTamper(e.to_string())
                } else {
                    UpgradeError::UsageOrIo(format!("verified backup failed before --accept-template: {e}"))
                }
            })?;
            backup_id_out = Some(bmanifest.backup_id);
            verify_rel_parent_chain_nofollow(&opts.workspace, &rel_path)?;
            write_file_nofollow_mode(
                &opts.workspace.join(&rel_path),
                &target_tpl.content,
                target_tpl.file_mode,
            )
            .map_err(|e| {
                UpgradeError::UsageOrIo(format!("failed writing canonical `{rel_path}`: {e}"))
            })?;
            target_tpl.template_hash.clone()
        }
    };

    // Remove `<rel_path>.cortex-merge` strictly after non-symlink verification.
    let sidecar_removed = remove_merge_sidecar_verified(&opts.workspace, &rel_path)?;

    // Cache canonical base bytes out-of-tree for future 3-way merges (`ADR-0018` §4).
    let _ = store_canonical_base_nofollow(&opts.cortex_home, &opts.workspace, &target_tpl.content);

    let customization = if constant_time_eq(
        final_sha256.as_bytes(),
        target_tpl.template_hash.as_bytes(),
    ) {
        None
    } else {
        Some(CustomizationRecord {
            local_hash: final_sha256.clone(),
            acknowledged_version: to_version.clone(),
        })
    };
    let customized = customization.is_some();

    manifest.entries.insert(
        rel_path.clone(),
        ManagedEntry {
            managed_version: to_version.clone(),
            template_hash: target_tpl.template_hash.clone(),
            mode: existing_entry.mode,
            customization,
        },
    );
    if manifest.bootstrap_profile.is_none()
        || opts.profile_overrides.lean_profile.is_some()
        || opts.profile_overrides.oss_contributor.is_some()
    {
        manifest.bootstrap_profile = Some(resolved_profile);
    }
    if parse_semver(&to_version) >= parse_semver(&manifest.cortex_version) {
        manifest.cortex_version = to_version.clone();
    }

    let manifest_path = write_manifest_nofollow(&opts.workspace, &manifest)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed writing manifest: {e}")))?;

    gc_base_cache_safe(&opts.workspace, &opts.cortex_home, &manifest);

    let modified = vec![rel_path.clone(), MANIFEST_REL_PATH.to_string()];
    let git_commit_guidance = format_git_commit_guidance(
        &modified,
        &existing_entry.managed_version,
        &to_version,
    );

    Ok(ResolveReport {
        path: rel_path,
        mode,
        target_version: to_version,
        customized,
        final_sha256,
        template_sha256: target_tpl.template_hash.clone(),
        sidecar_removed,
        backup_id: backup_id_out,
        manifest_path,
        git_commit_guidance,
    })
}
