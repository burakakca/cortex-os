//! Strictly read-only `cortex upgrade --dry-run` planner and on-disk template digest helpers
//! (`ADR-0001`, `ADR-0018`). Writes ZERO files.

#![forbid(unsafe_code)]

use crate::harnesses::BootstrapOptions;
use crate::harnesses::git_hooks::{
    CANONICAL_MANAGED_GIT_HOOKS, LocalGitHookState, inspect_local_git_hook_nofollow,
    resolve_git_hook_path_nofollow,
};
use crate::ipc::{constant_time_eq, current_euid};
use crate::upgrade::backup::{
    verify_backups_dir_security, verify_policy_lock_for_upgrade_or_resume,
};
use crate::upgrade::catalog::{
    CanonicalTemplate, build_workspace_template_catalog, discover_user_data_paths,
    is_explicit_user_data_path, match_historical_template,
};
use crate::upgrade::journal::compute_upgrade_id_with_profile;
use crate::upgrade::local_prefs::resolve_effective_bootstrap_options;
use crate::upgrade::manifest::{
    ManagedLockManifest, ManagedMode, ManifestError, SemverDelta, classify_semver_delta,
    is_workstation_local_git_hook_path, load_manifest_nofollow,
};
use crate::upgrade::merge::{
    ConstitutionMergeResult, constitution_managed_keys_hash, merge_constitution_yaml_keys,
};
use crate::upgrade::preflight::inspect_pending_db_migrations_readonly;
use crate::upgrade::read_regular_bytes_nofollow;
use crate::upgrade::retire::evaluate_deprecated_managed_paths;
use crate::upgrade::types::{PlanEntry, UpgradeClass, UpgradeError, UpgradeOptions, UpgradePlan};
use crate::upgrade::validators::{
    audit_manifest_customizations_nofollow, is_policy_lock_sealed_path_norm,
    validate_customized_managed_bytes,
};
use cortex_core::{UpgradePolicyLockState, sha256_hex};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub(super) const MAX_MANAGED_READ_BYTES: u64 = 8 * 1024 * 1024;

pub(super) fn resolve_catalog(
    opts: &UpgradeOptions,
    manifest: Option<&ManagedLockManifest>,
    resolved_boot_opts: &BootstrapOptions,
) -> BTreeMap<String, CanonicalTemplate> {
    if let Some(ref custom) = opts.catalog_override {
        return custom.clone();
    }
    build_workspace_template_catalog(&opts.workspace, manifest, resolved_boot_opts)
}

/// Resolve the verified on-disk path for a managed relative path, transparently routing
/// workstation-local `.git/hooks/*` paths through [`resolve_git_hook_path_nofollow`] so linked
/// `git worktree` checkouts resolve the common hooks directory symlink-free (`ADR-0023` §4).
pub(super) fn resolve_managed_disk_path_nofollow(
    workspace_root: &Path,
    rel_path: &str,
) -> Result<Option<PathBuf>, UpgradeError> {
    if is_workstation_local_git_hook_path(rel_path) {
        return resolve_git_hook_path_nofollow(workspace_root, rel_path).map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                UpgradeError::PolicyTamper(e.to_string())
            } else {
                UpgradeError::UsageOrIo(format!("failed resolving git hook `{rel_path}`: {e}"))
            }
        });
    }
    Ok(Some(workspace_root.join(rel_path)))
}

pub(super) fn read_on_disk_template_hash(
    workspace_root: &Path,
    rel_path: &str,
    mode: ManagedMode,
) -> Result<Option<(Vec<u8>, String)>, UpgradeError> {
    let Some(full) = resolve_managed_disk_path_nofollow(workspace_root, rel_path)? else {
        return Ok(None);
    };
    match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(UpgradeError::UsageOrIo(format!(
                "failed stating `{rel_path}`: {e}"
            )));
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Err(UpgradeError::PolicyTamper(format!(
                "POLICY_TAMPER_DETECTED: managed path `{rel_path}` must be a regular non-symlink file"
            )));
        }
        Ok(_) => {}
    }
    let bytes = read_regular_bytes_nofollow(&full, MAX_MANAGED_READ_BYTES).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            UpgradeError::PolicyTamper(format!("POLICY_TAMPER_DETECTED: {e}"))
        } else {
            UpgradeError::UsageOrIo(format!("failed reading `{rel_path}`: {e}"))
        }
    })?;
    let digest = match mode {
        ManagedMode::FullTemplate => sha256_hex(&bytes),
        ManagedMode::KeyManagedConstitution => {
            let text = String::from_utf8_lossy(&bytes);
            match constitution_managed_keys_hash(&text) {
                Ok(h) => h,
                Err(_) => sha256_hex(&bytes),
            }
        }
    };
    Ok(Some((bytes, digest)))
}

fn plan_local_git_hook_entry(
    workspace: &Path,
    rel: &str,
    template_hash: &str,
    entries: &mut Vec<PlanEntry>,
    up_to_date_managed_files: &mut usize,
) -> Result<(), UpgradeError> {
    match inspect_local_git_hook_nofollow(workspace, rel) {
        Ok(LocalGitHookState::Absent) => {}
        Ok(LocalGitHookState::Foreign { .. }) => {
            entries.push(PlanEntry {
                path: rel.to_string(),
                classification: UpgradeClass::UserDataPreserved,
                detail: "foreign custom git hook lacks `# CORTEX-OS MANAGED HOOK` marker; preserved untouched (pass `--force-git-hooks` with `cortex init --target <harness> --git-hooks` in /dev/tty to replace)".to_string(),
                mode: None,
            });
        }
        Ok(LocalGitHookState::Managed { bytes, .. }) => {
            let on_disk_hash = sha256_hex(&bytes);
            if constant_time_eq(on_disk_hash.as_bytes(), template_hash.as_bytes()) {
                *up_to_date_managed_files += 1;
            } else {
                entries.push(PlanEntry {
                    path: rel.to_string(),
                    classification: UpgradeClass::SafeTemplateUpdate,
                    detail: "workstation-local managed git hook will be upgraded in-place (not recorded in .cortex/managed.lock.json)".to_string(),
                    mode: Some(ManagedMode::FullTemplate),
                });
            }
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(UpgradeError::PolicyTamper(e.to_string()));
        }
        Err(e) => {
            return Err(UpgradeError::UsageOrIo(format!(
                "failed inspecting git hook `{rel}`: {e}"
            )));
        }
    }
    Ok(())
}

fn plan_constitution_entry(
    rel: &str,
    bytes: &[u8],
    target_content: &[u8],
    to_version: &str,
    entries: &mut Vec<PlanEntry>,
    up_to_date_managed_files: &mut usize,
) {
    let text = String::from_utf8_lossy(bytes);
    let target_text = String::from_utf8_lossy(target_content);
    match merge_constitution_yaml_keys(&text, &target_text, to_version) {
        ConstitutionMergeResult::Merged { changed: false, .. } => {
            *up_to_date_managed_files += 1;
            entries.push(PlanEntry {
                path: rel.to_string(),
                classification: UpgradeClass::UserDataPreserved,
                detail: "constitution user axioms preserved; managed keys up to date".to_string(),
                mode: Some(ManagedMode::KeyManagedConstitution),
            });
        }
        ConstitutionMergeResult::Merged { changed: true, .. } => {
            entries.push(PlanEntry {
                path: rel.to_string(),
                classification: UpgradeClass::SafeTemplateUpdate,
                detail: "key-level constitution schema update (user axioms preserved verbatim)"
                    .to_string(),
                mode: Some(ManagedMode::KeyManagedConstitution),
            });
        }
        ConstitutionMergeResult::Conflict { reason, .. } => {
            entries.push(PlanEntry {
                path: rel.to_string(),
                classification: UpgradeClass::ConflictNeedsMerge,
                detail: format!("constitution requires manual merge: {reason}"),
                mode: Some(ManagedMode::KeyManagedConstitution),
            });
        }
    }
}

fn plan_legacy_git_hook_prunes<'a>(
    workspace: &Path,
    manifest_keys: impl Iterator<Item = &'a String>,
    entries: &mut Vec<PlanEntry>,
) -> Result<(), UpgradeError> {
    for rel in manifest_keys {
        if !is_workstation_local_git_hook_path(rel) {
            continue;
        }
        if let Err(e) = inspect_local_git_hook_nofollow(workspace, rel) {
            return Err(if e.kind() == io::ErrorKind::PermissionDenied {
                UpgradeError::PolicyTamper(e.to_string())
            } else {
                UpgradeError::UsageOrIo(format!("failed inspecting legacy git hook `{rel}`: {e}"))
            });
        }
        if !entries.iter().any(|e| e.path == *rel) {
            entries.push(PlanEntry {
                path: rel.clone(),
                classification: UpgradeClass::AdditiveSchemaMigration,
                detail: "legacy workstation-local git hook entry will be pruned from .cortex/managed.lock.json (ADR-0023; on-disk hooks untouched)".to_string(),
                mode: None,
            });
        }
    }
    Ok(())
}

/// Strictly read-only upgrade planner (`cortex upgrade --dry-run`). Writes ZERO files.
pub fn plan_upgrade(opts: &UpgradeOptions) -> Result<UpgradePlan, UpgradeError> {
    let manifest_opt = load_manifest_nofollow(&opts.workspace).map_err(|e| match e {
        ManifestError::TamperedOrMalformed(msg) => UpgradeError::PolicyTamper(msg),
        ManifestError::Io(msg) => UpgradeError::UsageOrIo(msg),
    })?;
    verify_backups_dir_security(&opts.workspace, Some(&opts.cortex_home), current_euid())
        .map_err(UpgradeError::PolicyTamper)?;

    let to_version = opts.effective_target_version();
    let (resolved_boot_opts, resolved_profile) = resolve_effective_bootstrap_options(
        &opts.workspace,
        Some(&opts.cortex_home),
        manifest_opt.as_ref(),
        &opts.bootstrap_options,
        &opts.profile_overrides,
    )
    .map_err(UpgradeError::PolicyTamper)?;
    // Fail-closed symlink/tamper verification on workstation-local Git hooks (`ADR-0023` §4),
    // even when `.git/hooks/*` is not present in `.cortex/managed.lock.json` or the active catalog.
    for &(hook_rel, _) in CANONICAL_MANAGED_GIT_HOOKS {
        if let Err(e) = inspect_local_git_hook_nofollow(&opts.workspace, hook_rel) {
            return Err(if e.kind() == io::ErrorKind::PermissionDenied {
                UpgradeError::PolicyTamper(e.to_string())
            } else {
                UpgradeError::UsageOrIo(format!("failed inspecting git hook `{hook_rel}`: {e}"))
            });
        }
    }

    let catalog = resolve_catalog(opts, manifest_opt.as_ref(), &resolved_boot_opts);

    let (from_version, manifest_hash, manifest_present) = match manifest_opt.as_ref() {
        Some(m) => (m.min_managed_version(), m.canonical_sha256(), true),
        None => {
            let mut detected: Option<String> = None;
            for (rel, tpl) in &catalog {
                if let Some((_, on_disk_hash)) =
                    read_on_disk_template_hash(&opts.workspace, rel, tpl.mode)?
                    && let Some((hist_ver, _)) =
                        match_historical_template(rel, &on_disk_hash, &opts.extra_historical_bases)
                {
                    detected = Some(hist_ver);
                    break;
                }
            }
            (
                detected.unwrap_or_else(|| "0.0.0".to_string()),
                sha256_hex(b"unmanaged"),
                false,
            )
        }
    };

    let semver_delta = if let Some(ref m) = manifest_opt {
        let max_v = m.max_managed_version();
        if classify_semver_delta(&max_v, &to_version) == Some(SemverDelta::Downgrade) {
            SemverDelta::Downgrade
        } else {
            classify_semver_delta(&from_version, &to_version).unwrap_or(SemverDelta::UpToDate)
        }
    } else if from_version == "0.0.0" {
        SemverDelta::Minor
    } else {
        classify_semver_delta(&from_version, &to_version).unwrap_or(SemverDelta::Minor)
    };

    let mut entries = Vec::new();
    let mut up_to_date_managed_files = 0usize;

    for (rel, tpl) in &catalog {
        if is_explicit_user_data_path(rel) {
            entries.push(PlanEntry {
                path: rel.clone(),
                classification: UpgradeClass::UserDataPreserved,
                detail: "explicit user data boundary (never overwritten)".to_string(),
                mode: None,
            });
            continue;
        }

        if is_workstation_local_git_hook_path(rel) {
            plan_local_git_hook_entry(
                &opts.workspace,
                rel,
                &tpl.template_hash,
                &mut entries,
                &mut up_to_date_managed_files,
            )?;
            continue;
        }

        let recorded_entry = manifest_opt.as_ref().and_then(|m| m.entries.get(rel));
        let on_disk_opt = read_on_disk_template_hash(&opts.workspace, rel, tpl.mode)?;

        match (on_disk_opt, recorded_entry) {
            (None, _) => {
                entries.push(PlanEntry {
                    path: rel.clone(),
                    classification: UpgradeClass::SafeTemplateUpdate,
                    detail: "missing managed template will be materialized".to_string(),
                    mode: Some(tpl.mode),
                });
            }
            (Some((bytes, on_disk_hash)), recorded) => {
                if tpl.mode == ManagedMode::KeyManagedConstitution {
                    plan_constitution_entry(
                        rel,
                        &bytes,
                        &tpl.content,
                        &to_version,
                        &mut entries,
                        &mut up_to_date_managed_files,
                    );
                    continue;
                }

                if constant_time_eq(on_disk_hash.as_bytes(), tpl.template_hash.as_bytes()) {
                    up_to_date_managed_files += 1;
                    continue;
                }

                // Reconciled local customization (`ADR-0018` §3): validate in-memory buffer and
                // avoid regenerating `.cortex-merge` when upstream template did not change.
                if let Some(rec) = recorded
                    && let Some(ref cust) = rec.customization
                    && constant_time_eq(on_disk_hash.as_bytes(), cust.local_hash.as_bytes())
                {
                    if let Err(verr) = validate_customized_managed_bytes(
                        rel,
                        &bytes,
                        Some(&opts.workspace),
                        Some(&opts.cortex_home),
                    ) {
                        return Err(UpgradeError::PolicyTamper(format!(
                            "customized managed file `{rel}` failed security audit: {}",
                            verr.into_message()
                        )));
                    }
                    if constant_time_eq(tpl.template_hash.as_bytes(), rec.template_hash.as_bytes())
                    {
                        up_to_date_managed_files += 1;
                        entries.push(PlanEntry {
                            path: rel.clone(),
                            classification: UpgradeClass::UserDataPreserved,
                            detail: "reconciled local customization preserved (upstream template unchanged)"
                                .to_string(),
                            mode: Some(tpl.mode),
                        });
                    } else {
                        entries.push(PlanEntry {
                            path: rel.clone(),
                            classification: UpgradeClass::ConflictNeedsMerge,
                            detail: format!(
                                "upstream template changed for customized file; 3-way merge preview will be written to `{rel}.cortex-merge` (original preserved)"
                            ),
                            mode: Some(tpl.mode),
                        });
                    }
                    continue;
                }

                let matches_recorded = recorded.is_some_and(|e| {
                    constant_time_eq(on_disk_hash.as_bytes(), e.template_hash.as_bytes())
                });
                let matches_historical = match_historical_template(
                    rel,
                    &on_disk_hash,
                    &opts.extra_historical_bases,
                )
                .is_some();

                if matches_recorded || matches_historical {
                    entries.push(PlanEntry {
                        path: rel.clone(),
                        classification: UpgradeClass::SafeTemplateUpdate,
                        detail: "on-disk file matches pristine recorded/historical template hash"
                            .to_string(),
                        mode: Some(tpl.mode),
                    });
                } else {
                    entries.push(PlanEntry {
                        path: rel.clone(),
                        classification: UpgradeClass::ConflictNeedsMerge,
                        detail: format!(
                            "local edits detected; 3-way merge preview will be written to `{rel}.cortex-merge` (original preserved)"
                        ),
                        mode: Some(tpl.mode),
                    });
                }
            }
        }
    }

    // Plan idempotent pruning of any legacy `.git/hooks/*` entries still present in
    // `.cortex/managed.lock.json` without installing or overwriting local hooks (`ADR-0023` §3.2).
    if let Some(ref m) = manifest_opt {
        plan_legacy_git_hook_prunes(&opts.workspace, m.entries.keys(), &mut entries)?;
    }

    // Evaluate deprecated managed paths (`DEPRECATED_MANAGED_PATHS` pristine-only retirement).
    let retired_decisions = evaluate_deprecated_managed_paths(
        &opts.workspace,
        manifest_opt.as_ref(),
        &catalog,
        &opts.extra_historical_bases,
        opts.deprecated_paths_override.as_deref(),
    )?;
    for decision in &retired_decisions {
        entries.push(decision.to_plan_entry());
    }

    // Audit EVERY customized entry in `managed.lock.json`, including any entry outside the active
    // template catalog (`ADR-0018` §3 defense-in-depth).
    if let Some(ref m) = manifest_opt {
        audit_manifest_customizations_nofollow(&opts.workspace, Some(&opts.cortex_home), m, None)
            .map_err(UpgradeError::PolicyTamper)?;
    }

    // Explicitly surface discovered User Data paths as `USER_DATA_PRESERVED`.
    for user_rel in discover_user_data_paths(&opts.workspace) {
        if !entries.iter().any(|e| e.path == user_rel) {
            entries.push(PlanEntry {
                path: user_rel,
                classification: UpgradeClass::UserDataPreserved,
                detail: "user-owned governance/ADR/rule data (never overwritten)".to_string(),
                mode: None,
            });
        }
    }

    // Inspect `policy.lock.json` (`H10`, `ADR-0011`).
    let (lock_state_opt, needs_resume_reseal) =
        verify_policy_lock_for_upgrade_or_resume(&opts.workspace, &opts.cortex_home)
            .map_err(UpgradeError::PolicyTamper)?;
    match lock_state_opt {
        Some(UpgradePolicyLockState::LegacyV1(_)) => {
            entries.push(PlanEntry {
                path: cortex_core::POLICY_LOCK_FILENAME.to_string(),
                classification: UpgradeClass::AdditiveSchemaMigration,
                detail: format!(
                    "legacy policy.lock.json schema_version 1.0 -> {} upgrade (adds maintainers_blake3 + packs_blake3; effective_controls preserved verbatim)",
                    cortex_core::POLICY_LOCK_SCHEMA_VERSION
                ),
                mode: None,
            });
        }
        Some(UpgradePolicyLockState::CurrentV1_1(existing)) => {
            let will_modify_sealed = needs_resume_reseal
                || entries.iter().any(|e| {
                    e.classification == UpgradeClass::SafeTemplateUpdate
                        && is_policy_lock_sealed_path_norm(&e.path)
                });
            if will_modify_sealed {
                let detail = if existing.schema_version.trim() != cortex_core::POLICY_LOCK_SCHEMA_VERSION {
                    format!(
                        "policy.lock.json v{} -> v{} schema upgrade & re-seal after managed policy artifact update (effective_controls, hierarchy, and parent_controls_floor preserved monotonically with fail-closed v1.3 defaults)",
                        existing.schema_version,
                        cortex_core::POLICY_LOCK_SCHEMA_VERSION
                    )
                } else {
                    format!(
                        "policy.lock.json v{} -> v{} re-seal after managed policy artifact update (effective_controls, hierarchy, and parent_controls_floor preserved monotonically)",
                        existing.schema_version,
                        cortex_core::POLICY_LOCK_SCHEMA_VERSION
                    )
                };
                entries.push(PlanEntry {
                    path: cortex_core::POLICY_LOCK_FILENAME.to_string(),
                    classification: UpgradeClass::AdditiveSchemaMigration,
                    detail,
                    mode: None,
                });
            }
        }
        None => {}
    }

    // Inspect pending additive SQLite migrations (strictly read-only).
    let pending_migs = if opts.skip_db {
        Vec::new()
    } else {
        inspect_pending_db_migrations_readonly(&opts.effective_db_path())?
    };
    if !pending_migs.is_empty() {
        let names: Vec<String> = pending_migs
            .iter()
            .map(|m| format!("{:03}_{}", m.version, m.name))
            .collect();
        entries.push(PlanEntry {
            path: opts.effective_db_path().to_string_lossy().to_string(),
            classification: UpgradeClass::AdditiveSchemaMigration,
            detail: format!("pending additive SQLite migrations: {}", names.join(", ")),
            mode: None,
        });
    } else if opts.effective_db_path().is_file() {
        entries.push(PlanEntry {
            path: opts.effective_db_path().to_string_lossy().to_string(),
            classification: UpgradeClass::UserDataPreserved,
            detail: "SQLite user memory preserved; schema migrations up to date".to_string(),
            mode: None,
        });
    }

    let upgrade_id = compute_upgrade_id_with_profile(
        &from_version,
        &to_version,
        &manifest_hash,
        Some(resolved_profile),
    );
    let requires_major_confirmation = semver_delta == SemverDelta::Major;
    let recommendation = if semver_delta == SemverDelta::Downgrade {
        format!(
            "Workspace is managed by newer Cortex v{from_version} (running binary is v{to_version}); upgrade your binary before running `cortex upgrade`."
        )
    } else if !manifest_present {
        "Workspace lacks `.cortex/managed.lock.json`; run `cortex upgrade --adopt` first (or `cortex upgrade --adopt --dry-run` to preview).".to_string()
    } else if requires_major_confirmation {
        format!(
            "Major upgrade ({from_version} -> {to_version}) requires explicit confirmation (`--confirm-major {to_version}` or interactive target version input)."
        )
    } else if entries.iter().any(|e| {
        matches!(
            e.classification,
            UpgradeClass::SafeTemplateUpdate
                | UpgradeClass::AdditiveSchemaMigration
                | UpgradeClass::ConflictNeedsMerge
        )
    }) {
        "Run `cortex upgrade` from an interactive human terminal to apply updates with verified backup and rollback support.".to_string()
    } else if matches!(
        semver_delta,
        SemverDelta::Patch | SemverDelta::Minor | SemverDelta::Major
    ) {
        format!(
            "All managed templates already match v{to_version}; run `cortex upgrade` from an interactive human terminal to converge `.cortex/managed.lock.json` (`{from_version} -> {to_version}`) so `DOC-10` reports up to date."
        )
    } else {
        "Workspace templates and SQLite schema are up to date.".to_string()
    };

    Ok(UpgradePlan {
        from_version,
        to_version,
        semver_delta,
        manifest_present,
        manifest_hash,
        upgrade_id,
        up_to_date_managed_files,
        entries,
        pending_migrations: pending_migs,
        requires_major_confirmation,
        recommendation,
    })
}
