//! Legacy workspace adoption (`--adopt`) and verified backup rollback (`--rollback`)
//! orchestration (`ADR-0001`, `ADR-0018`).

#![forbid(unsafe_code)]

use crate::harnesses::git_hooks::{
    CANONICAL_MANAGED_GIT_HOOKS, inspect_local_git_hook_nofollow,
};
use crate::ipc::{constant_time_eq, current_euid};
use crate::upgrade::backup::{
    RollbackReport, restore_verified_backup, verify_backups_dir_security,
};
use crate::upgrade::catalog::{
    discover_user_data_paths, historical_v350_hash_for, is_explicit_user_data_path,
    match_historical_template,
};
use crate::upgrade::engine::{
    AdoptEntryReport, AdoptReport, HumanApproval, UpgradeError, UpgradeOptions,
    ensure_daemon_socket_not_listening, format_git_commit_guidance, read_on_disk_template_hash,
    resolve_catalog,
};
use crate::upgrade::journal::{
    JournalState, cleanup_staged_payload, load_journal_nofollow, save_journal_nofollow,
};
use crate::upgrade::local_prefs::{
    resolve_effective_bootstrap_options, write_local_prefs_nofollow,
};
use crate::upgrade::manifest::{
    MANIFEST_REL_PATH, ManagedEntry, ManagedLockManifest, ManagedMode, ManifestError,
    is_workstation_local_git_hook_path, load_manifest_nofollow, write_manifest_nofollow,
};

/// Preview or execute `--adopt` for a legacy workspace lacking `.cortex/managed.lock.json`.
///
/// Matches each existing managed file against current canonical templates and the embedded
/// historical (`3.5.0`..`3.12.0`) template hash tables:
/// - Pristine match at current binary version -> recorded at `current_version`.
/// - Pristine match at a historical version -> recorded at that historical version with its exact
///   hash so a follow-up `cortex upgrade` classifies it cleanly as `SAFE_TEMPLATE_UPDATE`.
/// - Locally customized managed file -> recorded with the expected `3.5.0` (or canonical) hash so
///   a follow-up `cortex upgrade` classifies it as `CONFLICT_NEEDS_MERGE` and NEVER overwrites edits.
pub fn adopt_workspace_plan(
    opts: &UpgradeOptions,
) -> Result<(ManagedLockManifest, AdoptReport), UpgradeError> {
    verify_backups_dir_security(&opts.workspace, Some(&opts.cortex_home), current_euid())
        .map_err(UpgradeError::PolicyTamper)?;
    let existing = load_manifest_nofollow(&opts.workspace).map_err(|e| match e {
        ManifestError::TamperedOrMalformed(msg) => UpgradeError::PolicyTamper(msg),
        ManifestError::Io(msg) => UpgradeError::UsageOrIo(msg),
    })?;
    let current_ver = opts.effective_target_version();
    for &(hook_rel, _) in CANONICAL_MANAGED_GIT_HOOKS {
        if let Err(e) = inspect_local_git_hook_nofollow(&opts.workspace, hook_rel) {
            return Err(if e.kind() == std::io::ErrorKind::PermissionDenied {
                UpgradeError::PolicyTamper(e.to_string())
            } else {
                UpgradeError::UsageOrIo(format!("failed inspecting git hook `{hook_rel}`: {e}"))
            });
        }
    }
    let (resolved_boot_opts, resolved_profile) = resolve_effective_bootstrap_options(
        &opts.workspace,
        Some(&opts.cortex_home),
        existing.as_ref(),
        &opts.bootstrap_options,
        &opts.profile_overrides,
    )
    .map_err(UpgradeError::PolicyTamper)?;
    let catalog = resolve_catalog(opts, existing.as_ref(), &resolved_boot_opts);
    let mut manifest = ManagedLockManifest::new(&current_ver);
    manifest.bootstrap_profile = Some(resolved_profile);
    let mut adopted_entries = Vec::new();

    for (rel, tpl) in &catalog {
        if is_explicit_user_data_path(rel) || is_workstation_local_git_hook_path(rel) {
            continue;
        }
        let Some((_, on_disk_hash)) = read_on_disk_template_hash(&opts.workspace, rel, tpl.mode)?
        else {
            continue;
        };

        let (managed_version, recorded_hash, status) =
            if tpl.mode == ManagedMode::KeyManagedConstitution {
                (
                    current_ver.clone(),
                    on_disk_hash,
                    "adopted_key_managed_constitution".to_string(),
                )
            } else if constant_time_eq(on_disk_hash.as_bytes(), tpl.template_hash.as_bytes()) {
                (
                    current_ver.clone(),
                    tpl.template_hash.clone(),
                    "adopted_current_pristine".to_string(),
                )
            } else if let Some((hist_ver, _)) =
                match_historical_template(rel, &on_disk_hash, &opts.extra_historical_bases)
            {
                (
                    hist_ver.clone(),
                    on_disk_hash,
                    format!("adopted_historical_pristine({hist_ver})"),
                )
            } else {
                // Locally customized file: anchor expected hash to v3.5.0 (if known) or current
                // canonical template so `cortex upgrade` always preserves the customization.
                let anchor_hash =
                    historical_v350_hash_for(rel).unwrap_or_else(|| tpl.template_hash.clone());
                let anchor_ver = if historical_v350_hash_for(rel).is_some() {
                    "3.5.0".to_string()
                } else {
                    current_ver.clone()
                };
                (
                    anchor_ver,
                    anchor_hash,
                    "adopted_customized_needs_merge".to_string(),
                )
            };

        manifest.entries.insert(
            rel.clone(),
            ManagedEntry {
                managed_version: managed_version.clone(),
                template_hash: recorded_hash,
                mode: tpl.mode,
                customization: None,
            },
        );
        adopted_entries.push(AdoptEntryReport {
            path: rel.clone(),
            managed_version,
            mode: tpl.mode,
            status,
        });
    }

    let preserved_user_data = discover_user_data_paths(&opts.workspace);
    let manifest_path = opts.workspace.join(MANIFEST_REL_PATH);
    let report = AdoptReport {
        dry_run: true,
        cortex_version: current_ver,
        manifest_path,
        adopted_entries,
        preserved_user_data,
        git_commit_guidance: None,
    };
    Ok((manifest, report))
}

/// Write `.cortex/managed.lock.json` via `--adopt` after human approval.
pub fn adopt_workspace_verified(
    opts: &UpgradeOptions,
    _approval: HumanApproval,
) -> Result<AdoptReport, UpgradeError> {
    let (manifest, mut report) = adopt_workspace_plan(opts)?;
    if let Some(ref pin_override) = opts.profile_overrides.pin_bin {
        write_local_prefs_nofollow(&opts.workspace, &opts.cortex_home, pin_override.as_deref())
            .map_err(UpgradeError::PolicyTamper)?;
    }
    let manifest_path = write_manifest_nofollow(&opts.workspace, &manifest)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed writing manifest: {e}")))?;
    report.dry_run = false;
    report.manifest_path = manifest_path;
    let guidance = format_git_commit_guidance(
        &[MANIFEST_REL_PATH.to_string()],
        &manifest.min_managed_version(),
        &manifest.cortex_version,
    );
    report.git_commit_guidance = Some(guidance);
    Ok(report)
}

/// Verify backup manifest SHA-256 digests and atomically roll back files + SQLite DBs.
pub fn rollback_upgrade_verified(
    opts: &UpgradeOptions,
    backup_id: Option<&str>,
    _approval: HumanApproval,
) -> Result<RollbackReport, UpgradeError> {
    ensure_daemon_socket_not_listening(&opts.effective_socket_path())?;
    let report = restore_verified_backup(
        &opts.workspace,
        &opts.cortex_home,
        backup_id,
        opts.db_override.as_deref(),
    )
    .map_err(|msg| {
        if msg.contains("POLICY_TAMPER_DETECTED") {
            UpgradeError::PolicyTamper(msg)
        } else if msg.contains("CHECKSUM_MISMATCH") {
            UpgradeError::ChecksumMismatch(msg)
        } else {
            UpgradeError::UsageOrIo(msg)
        }
    })?;
    if let Ok(Some(mut journal)) = load_journal_nofollow(&opts.workspace, &opts.cortex_home) {
        journal.transition(JournalState::RolledBack);
        let _ = save_journal_nofollow(&opts.workspace, &opts.cortex_home, &journal);
        cleanup_staged_payload(&opts.workspace, &opts.cortex_home);
    }
    Ok(report)
}
