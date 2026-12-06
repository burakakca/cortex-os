//! Step 3 non-destructive upgrade staging (`stage_upgrade_plan_entries`): stages pristine
//! template updates, runs key-level `constitution.yaml` merges, writes offline 3-way
//! `.cortex-merge` previews for edited files, and prepares the converged manifest (`ADR-0001`,
//! `ADR-0018`).

#![forbid(unsafe_code)]

use crate::harnesses::git_hooks::{LocalGitHookState, inspect_local_git_hook_nofollow};
use crate::ipc::constant_time_eq;
use crate::upgrade::base_cache::{resolve_merge_base_offline, store_canonical_base_nofollow};
use crate::upgrade::catalog::{
    CanonicalTemplate, discover_user_data_paths, is_explicit_user_data_path,
};
use crate::upgrade::journal::UpgradeJournal;
use crate::upgrade::manifest::{
    BootstrapProfileRecord, ManagedEntry, ManagedLockManifest, ManagedMode,
    is_workstation_local_git_hook_path,
};
use crate::upgrade::merge::{
    ConstitutionMergeResult, format_no_base_conflict_preview, merge_constitution_yaml_keys,
    three_way_merge,
};
use crate::upgrade::planner::{MAX_MANAGED_READ_BYTES, read_on_disk_template_hash};
use crate::upgrade::retire::{
    RetiredPathDecision, StagedRemoval, evaluate_deprecated_managed_paths,
};
use crate::upgrade::types::{
    MergeFileWritten, UpgradeClass, UpgradeError, UpgradeOptions, UpgradePlan,
};
use crate::upgrade::{read_regular_bytes_nofollow, write_file_nofollow_mode};
use cortex_core::sha256_hex;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

pub(super) struct StagedWrite {
    pub(super) rel_path: String,
    pub(super) staged_path: PathBuf,
    pub(super) content: Vec<u8>,
    pub(super) file_mode: u32,
    pub(super) target_sha256: String,
}

pub(super) struct StagedUpgradePayload {
    pub(super) staged_writes: Vec<StagedWrite>,
    pub(super) staged_removals: Vec<StagedRemoval>,
    pub(super) merge_files: Vec<MergeFileWritten>,
    pub(super) preserved_user_data: Vec<String>,
    pub(super) next_manifest: ManagedLockManifest,
}

pub(super) fn stage_upgrade_plan_entries(
    opts: &UpgradeOptions,
    plan: &UpgradePlan,
    existing_manifest: Option<&ManagedLockManifest>,
    resolved_profile: BootstrapProfileRecord,
    catalog: &BTreeMap<String, CanonicalTemplate>,
    staging_files_root: &Path,
    journal: &mut UpgradeJournal,
) -> Result<StagedUpgradePayload, UpgradeError> {
    let mut staged_writes: Vec<StagedWrite> = Vec::new();
    let mut merge_files: Vec<MergeFileWritten> = Vec::new();
    let mut preserved_user_data: Vec<String> = discover_user_data_paths(&opts.workspace);
    let mut next_manifest = existing_manifest
        .cloned()
        .unwrap_or_else(|| ManagedLockManifest::new(&plan.to_version));
    next_manifest.cortex_version = plan.to_version.clone();
    next_manifest.bootstrap_profile = Some(resolved_profile);
    // Prune any legacy workstation-local `.git/hooks/*` entries idempotently (`ADR-0023` §3.2).
    next_manifest
        .entries
        .retain(|rel, _| !is_workstation_local_git_hook_path(rel));

    for entry in &plan.entries {
        match entry.classification {
            UpgradeClass::SafeTemplateUpdate => {
                let Some(tpl) = catalog.get(&entry.path) else {
                    continue;
                };
                if tpl.mode == ManagedMode::KeyManagedConstitution {
                    let on_disk_opt =
                        read_on_disk_template_hash(&opts.workspace, &entry.path, tpl.mode)?;
                    let merged_bytes = match on_disk_opt {
                        Some((bytes, _)) => {
                            let existing_str = String::from_utf8_lossy(&bytes);
                            let target_str = String::from_utf8_lossy(&tpl.content);
                            match merge_constitution_yaml_keys(
                                &existing_str,
                                &target_str,
                                &plan.to_version,
                            ) {
                                ConstitutionMergeResult::Merged { content, .. } => {
                                    content.into_bytes()
                                }
                                ConstitutionMergeResult::Conflict { merge_preview, .. } => {
                                    let merge_rel = format!("{}.cortex-merge", entry.path);
                                    write_file_nofollow_mode(
                                        &opts.workspace.join(&merge_rel),
                                        merge_preview.as_bytes(),
                                        0o644,
                                    )
                                    .map_err(|e| {
                                        UpgradeError::UsageOrIo(format!(
                                            "failed writing `{merge_rel}`: {e}"
                                        ))
                                    })?;
                                    merge_files.push(MergeFileWritten {
                                        original_path: entry.path.clone(),
                                        merge_path: merge_rel.clone(),
                                        had_conflict_markers: true,
                                    });
                                    journal.merge_files.push(merge_rel);
                                    continue;
                                }
                            }
                        }
                        None => tpl.content.clone(),
                    };
                    let staged_path = staging_files_root.join(&entry.path);
                    write_file_nofollow_mode(&staged_path, &merged_bytes, tpl.file_mode)
                        .map_err(|e| UpgradeError::UsageOrIo(format!("staging failed: {e}")))?;
                    staged_writes.push(StagedWrite {
                        rel_path: entry.path.clone(),
                        staged_path,
                        target_sha256: sha256_hex(&merged_bytes),
                        content: merged_bytes,
                        file_mode: tpl.file_mode,
                    });
                    next_manifest.entries.insert(
                        entry.path.clone(),
                        ManagedEntry {
                            managed_version: plan.to_version.clone(),
                            template_hash: tpl.template_hash.clone(),
                            mode: ManagedMode::KeyManagedConstitution,
                            customization: None,
                        },
                    );
                } else {
                    let is_local_hook = is_workstation_local_git_hook_path(&entry.path);
                    if is_local_hook {
                        match inspect_local_git_hook_nofollow(&opts.workspace, &entry.path) {
                            Ok(LocalGitHookState::Managed { .. }) => {}
                            Ok(LocalGitHookState::Absent | LocalGitHookState::Foreign { .. }) => {
                                continue;
                            }
                            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                                return Err(UpgradeError::PolicyTamper(e.to_string()));
                            }
                            Err(e) => {
                                return Err(UpgradeError::UsageOrIo(format!(
                                    "failed inspecting git hook `{}`: {e}",
                                    entry.path
                                )));
                            }
                        }
                    }
                    let already_target = read_on_disk_template_hash(
                        &opts.workspace,
                        &entry.path,
                        ManagedMode::FullTemplate,
                    )?
                    .is_some_and(|(_, h)| {
                        constant_time_eq(h.as_bytes(), tpl.template_hash.as_bytes())
                    });

                    if !already_target {
                        let staged_path = staging_files_root.join(&entry.path);
                        write_file_nofollow_mode(&staged_path, &tpl.content, tpl.file_mode)
                            .map_err(|e| UpgradeError::UsageOrIo(format!("staging failed: {e}")))?;
                        staged_writes.push(StagedWrite {
                            rel_path: entry.path.clone(),
                            staged_path,
                            content: tpl.content.clone(),
                            file_mode: tpl.file_mode,
                            target_sha256: tpl.template_hash.clone(),
                        });
                    }
                    if !is_local_hook {
                        let _ = store_canonical_base_nofollow(
                            &opts.cortex_home,
                            &opts.workspace,
                            &tpl.content,
                        );
                        next_manifest.entries.insert(
                            entry.path.clone(),
                            ManagedEntry {
                                managed_version: plan.to_version.clone(),
                                template_hash: tpl.template_hash.clone(),
                                mode: ManagedMode::FullTemplate,
                                customization: None,
                            },
                        );
                    }
                }
            }
            UpgradeClass::ConflictNeedsMerge => {
                // NEVER overwrite user-edited original file; write 3-way merge output to `<file>.cortex-merge`.
                let Some(tpl) = catalog.get(&entry.path) else {
                    continue;
                };
                let on_disk_bytes = read_regular_bytes_nofollow(
                    &opts.workspace.join(&entry.path),
                    MAX_MANAGED_READ_BYTES,
                )
                .map_err(|e| {
                    UpgradeError::UsageOrIo(format!("failed reading `{}`: {e}", entry.path))
                })?;
                let ours = String::from_utf8_lossy(&on_disk_bytes);
                let theirs = String::from_utf8_lossy(&tpl.content);

                let recorded_hash = existing_manifest
                    .and_then(|m| m.entries.get(&entry.path))
                    .map(|e| e.template_hash.as_str());
                let base_opt = match recorded_hash {
                    Some(rh) => resolve_merge_base_offline(
                        &opts.workspace,
                        &opts.cortex_home,
                        &entry.path,
                        rh,
                        &opts.extra_historical_bases,
                    )
                    .map_err(UpgradeError::PolicyTamper)?,
                    None => None,
                };

                let (merge_output, had_conflicts) = match base_opt {
                    Some(base) => {
                        let res = three_way_merge(&base, &ours, &theirs, &plan.to_version);
                        let conflicts = res.has_conflicts();
                        (res.content().to_string(), conflicts)
                    }
                    None => (
                        format_no_base_conflict_preview(&ours, &theirs, &plan.to_version),
                        true,
                    ),
                };

                let merge_rel = format!("{}.cortex-merge", entry.path);
                write_file_nofollow_mode(
                    &opts.workspace.join(&merge_rel),
                    merge_output.as_bytes(),
                    0o644,
                )
                .map_err(|e| UpgradeError::UsageOrIo(format!("failed writing `{merge_rel}`: {e}")))?;
                let _ = store_canonical_base_nofollow(
                    &opts.cortex_home,
                    &opts.workspace,
                    &tpl.content,
                );

                merge_files.push(MergeFileWritten {
                    original_path: entry.path.clone(),
                    merge_path: merge_rel.clone(),
                    had_conflict_markers: had_conflicts,
                });
                journal.merge_files.push(merge_rel);
            }
            UpgradeClass::UserDataPreserved => {
                if !preserved_user_data.contains(&entry.path) {
                    preserved_user_data.push(entry.path.clone());
                }
                if entry.mode == Some(ManagedMode::KeyManagedConstitution)
                    && let Some(tpl) = catalog.get(&entry.path)
                {
                    next_manifest.entries.insert(
                        entry.path.clone(),
                        ManagedEntry {
                            managed_version: plan.to_version.clone(),
                            template_hash: tpl.template_hash.clone(),
                            mode: ManagedMode::KeyManagedConstitution,
                            customization: None,
                        },
                    );
                } else if entry.mode == Some(ManagedMode::FullTemplate)
                    && let Some(tpl) = catalog.get(&entry.path)
                    && let Some(prev_entry) =
                        existing_manifest.and_then(|m| m.entries.get(&entry.path))
                    && prev_entry.customization.is_some()
                    && constant_time_eq(
                        tpl.template_hash.as_bytes(),
                        prev_entry.template_hash.as_bytes(),
                    )
                {
                    let _ = store_canonical_base_nofollow(
                        &opts.cortex_home,
                        &opts.workspace,
                        &tpl.content,
                    );
                    next_manifest.entries.insert(
                        entry.path.clone(),
                        ManagedEntry {
                            managed_version: plan.to_version.clone(),
                            template_hash: tpl.template_hash.clone(),
                            mode: ManagedMode::FullTemplate,
                            customization: prev_entry.customization.clone(),
                        },
                    );
                }
            }
            UpgradeClass::AdditiveSchemaMigration => {}
        }
    }

    // Converge EVERY Git-trackable catalog entry whose on-disk hash already equals `tpl.template_hash`.
    for (rel, tpl) in catalog {
        if is_explicit_user_data_path(rel)
            || is_workstation_local_git_hook_path(rel)
            || merge_files.iter().any(|m| m.original_path == *rel)
        {
            continue;
        }
        if read_on_disk_template_hash(&opts.workspace, rel, tpl.mode)?
            .is_some_and(|(_, h)| constant_time_eq(h.as_bytes(), tpl.template_hash.as_bytes()))
        {
            if tpl.mode == ManagedMode::FullTemplate {
                let _ = store_canonical_base_nofollow(
                    &opts.cortex_home,
                    &opts.workspace,
                    &tpl.content,
                );
            }
            next_manifest.entries.insert(
                rel.clone(),
                ManagedEntry {
                    managed_version: plan.to_version.clone(),
                    template_hash: tpl.template_hash.clone(),
                    mode: tpl.mode,
                    customization: None,
                },
            );
        }
    }

    // Stage pristine-only retirement of deprecated managed paths (`retire.rs`).
    let mut staged_removals: Vec<StagedRemoval> = Vec::new();
    let retired_decisions = evaluate_deprecated_managed_paths(
        &opts.workspace,
        existing_manifest,
        catalog,
        &opts.extra_historical_bases,
        opts.deprecated_paths_override.as_deref(),
    )?;
    for decision in retired_decisions {
        match decision {
            RetiredPathDecision::DeleteAndUntrack {
                rel_path,
                on_disk_sha256,
            } => {
                next_manifest.entries.remove(&rel_path);
                staged_removals.push(StagedRemoval {
                    rel_path,
                    expected_on_disk_sha256: on_disk_sha256,
                });
            }
            RetiredPathDecision::UntrackMissing { rel_path } => {
                next_manifest.entries.remove(&rel_path);
            }
            RetiredPathDecision::DetachModified { rel_path } => {
                next_manifest.entries.remove(&rel_path);
                if !preserved_user_data.contains(&rel_path) {
                    preserved_user_data.push(rel_path);
                }
            }
        }
    }

    next_manifest
        .entries
        .retain(|rel, _| !is_workstation_local_git_hook_path(rel));

    Ok(StagedUpgradePayload {
        staged_writes,
        staged_removals,
        merge_files,
        preserved_user_data,
        next_manifest,
    })
}
