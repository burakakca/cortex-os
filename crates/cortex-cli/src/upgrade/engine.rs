//! AX-001 6-step transactional `cortex upgrade` apply orchestrator (`ADR-0001`, `ADR-0018`).
//!
//! Data structures live in [`crate::upgrade::types`], read-only preflight helpers in
//! [`crate::upgrade::preflight`], planning in [`crate::upgrade::planner`], Step 4b policy-lock
//! re-seal in [`crate::upgrade::policy_reseal`], and `--adopt`/`--rollback` in
//! [`crate::upgrade::adopt`]. All public symbols are re-exported here for backwards compatibility.

#![forbid(unsafe_code)]

pub use crate::upgrade::adopt::{
    adopt_workspace_plan, adopt_workspace_verified, rollback_upgrade_verified,
};
pub use crate::upgrade::drift::{
    WorkspaceDriftStatus, quick_drift_notice_line, summarize_workspace_drift,
    summarize_workspace_drift_with_cortex_home,
};
pub use crate::upgrade::planner::plan_upgrade;
pub(super) use crate::upgrade::planner::{
    read_on_disk_template_hash, resolve_catalog, resolve_managed_disk_path_nofollow,
};
pub use crate::upgrade::preflight::{
    ensure_daemon_socket_not_listening, format_git_commit_guidance,
    scan_pending_provisional_adrs_nofollow,
};
pub use crate::upgrade::types::{
    AdoptEntryReport, AdoptReport, HumanApproval, MergeFileWritten, PendingProvisionalAdr,
    PlanEntry, UpgradeApplyReport, UpgradeClass, UpgradeError, UpgradeOptions, UpgradePlan,
};

use crate::upgrade::backup::{
    BackupManifest, create_verified_backup, resolve_backup_dir, verify_backup_dir,
    verify_policy_lock_for_upgrade_or_resume,
};
use crate::upgrade::base_cache::gc_base_cache_safe;
use crate::upgrade::journal::{
    JournalState, UpgradeJournal, cleanup_staged_payload, load_journal_nofollow,
    save_journal_nofollow,
};
use crate::upgrade::local_prefs::{resolve_effective_bootstrap_options, write_local_prefs_nofollow};
use crate::upgrade::manifest::{
    MANIFEST_REL_PATH, ManifestError, SemverDelta, is_workstation_local_git_hook_path,
    load_manifest_nofollow, write_manifest_nofollow,
};
use crate::upgrade::policy_reseal::apply_policy_lock_reseal_step4b;
use crate::upgrade::preflight::inspect_pending_db_migrations_readonly;
use crate::upgrade::retention::{MAX_RETAINED_BACKUPS, prune_out_of_tree_backups_safe};
use crate::upgrade::retire::{
    deprecated_paths_for_backup, evaluate_deprecated_managed_paths,
    remove_pristine_retired_file_nofollow,
};
use crate::upgrade::stage::{StagedUpgradePayload, stage_upgrade_plan_entries};
use crate::upgrade::{
    UPGRADE_STAGING_SUBDIR, ensure_strict_private_dir, ensure_upgrade_state_dir_nofollow,
    resolve_upgrade_backups_dir, write_file_nofollow_mode,
};
use cortex_core::db::migrations::{apply_pending_migrations, pending_migrations};
use cortex_core::is_ci_protected_tamper_path;
use rusqlite::{Connection, OpenFlags};
use std::fs;
use std::io;
use std::path::PathBuf;

/// Execute the full AX-001 6-step non-destructive upgrade apply pipeline with a verified
/// [`HumanApproval`] token.
pub fn apply_upgrade_verified(
    opts: &UpgradeOptions,
    _approval: HumanApproval,
) -> Result<UpgradeApplyReport, UpgradeError> {
    // 0. Refuse apply while `cortex serve` UDS socket is actively listening.
    ensure_daemon_socket_not_listening(&opts.effective_socket_path())?;

    let plan = plan_upgrade(opts)?;
    if plan.semver_delta == SemverDelta::Downgrade {
        return Err(UpgradeError::BinaryOlderThanWorkspace(format!(
            "workspace managed_version `{}` is newer than running binary `{}`; upgrade your binary instead of downgrading",
            plan.from_version, plan.to_version
        )));
    }
    if plan.requires_major_confirmation
        && opts.confirm_major.as_deref() != Some(plan.to_version.as_str())
    {
        return Err(UpgradeError::MajorConfirmationRequired(format!(
            "major upgrade ({} -> {}) requires explicit confirmation `--confirm-major {}`",
            plan.from_version, plan.to_version, plan.to_version
        )));
    }

    let existing_manifest = load_manifest_nofollow(&opts.workspace).map_err(|e| match e {
        ManifestError::TamperedOrMalformed(msg) => UpgradeError::PolicyTamper(msg),
        ManifestError::Io(msg) => UpgradeError::UsageOrIo(msg),
    })?;
    let (resolved_boot_opts, resolved_profile) = resolve_effective_bootstrap_options(
        &opts.workspace,
        Some(&opts.cortex_home),
        existing_manifest.as_ref(),
        &opts.bootstrap_options,
        &opts.profile_overrides,
    )
    .map_err(UpgradeError::PolicyTamper)?;
    let catalog = resolve_catalog(opts, existing_manifest.as_ref(), &resolved_boot_opts);

    // Check existing staging journal for crash-safe idempotent replay vs conflicting in-flight run.
    let existing_journal = load_journal_nofollow(&opts.workspace, &opts.cortex_home).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            UpgradeError::PolicyTamper(e.to_string())
        } else {
            UpgradeError::UsageOrIo(format!("failed loading upgrade journal: {e}"))
        }
    })?;

    let mut resumed_from_journal = false;
    let (backup_dir, backup_id, mut journal) = match existing_journal {
        Some(prev)
            if prev.state != JournalState::Completed
                && prev.state != JournalState::RolledBack =>
        {
            if prev.upgrade_id != plan.upgrade_id {
                return Err(UpgradeError::JournalConflict(format!(
                    "an incomplete upgrade journal (upgrade_id={}, backup_id={}) is already active; run `cortex upgrade --rollback {}` first",
                    &prev.upgrade_id[..12.min(prev.upgrade_id.len())],
                    prev.backup_id,
                    prev.backup_id
                )));
            }
            resumed_from_journal = true;
            let bdir = resolve_backup_dir(&opts.workspace, &opts.cortex_home, &prev.backup_id)
                .unwrap_or_else(|_| {
                    resolve_upgrade_backups_dir(&opts.cortex_home, &opts.workspace)
                        .join(&prev.backup_id)
                });
            let bid = prev.backup_id.clone();
            (bdir, bid, prev)
        }
        _ => {
            // Step (1): Verified atomic backup out-of-tree under
            // `<cortex_home>/upgrades/<ws_stem>/backups/<from>-to-<to>-<ts>/` (`0700`).
            // In linked `git worktree` checkouts `<ws>/.git` is a regular gitfile (not a dir),
            // so exclude workstation-local `.git/hooks/*` from `<ws>`-relative backup joins.
            let standard_dot_git = fs::symlink_metadata(opts.workspace.join(".git"))
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
            let mut managed_paths: Vec<String> = catalog
                .keys()
                .filter(|rel| !is_workstation_local_git_hook_path(rel) || standard_dot_git)
                .cloned()
                .collect();
            let retired_decisions = evaluate_deprecated_managed_paths(
                &opts.workspace,
                existing_manifest.as_ref(),
                &catalog,
                &opts.extra_historical_bases,
                opts.deprecated_paths_override.as_deref(),
            )?;
            for dep_rel in deprecated_paths_for_backup(&retired_decisions) {
                if !managed_paths.contains(&dep_rel) {
                    managed_paths.push(dep_rel);
                }
            }
            if fs::symlink_metadata(opts.workspace.join(cortex_core::POLICY_LOCK_FILENAME)).is_ok()
            {
                managed_paths.push(cortex_core::POLICY_LOCK_FILENAME.to_string());
            }
            let mut db_sources: Vec<(&str, PathBuf)> = Vec::new();
            let should_backup_db =
                !opts.skip_db && (!plan.pending_migrations.is_empty() || opts.force_backup_db);
            if should_backup_db {
                let main_db = opts.effective_db_path();
                if main_db.is_file() {
                    db_sources.push(("cortex.sqlite", main_db));
                }
                let code_db = opts.effective_code_db_path();
                if code_db.is_file() {
                    db_sources.push(("cortex_code.sqlite", code_db));
                }
            }
            let db_backed_up = !db_sources.is_empty();
            let (bdir, bmanifest): (PathBuf, BackupManifest) = create_verified_backup(
                &opts.workspace,
                &opts.cortex_home,
                &plan.from_version,
                &plan.to_version,
                &managed_paths,
                &db_sources,
            )
            .map_err(|e| {
                if e.kind() == io::ErrorKind::PermissionDenied {
                    UpgradeError::PolicyTamper(e.to_string())
                } else {
                    UpgradeError::UsageOrIo(format!("verified backup failed: {e}"))
                }
            })?;

            // Step (2): Initialize `<cortex_home>/upgrades/<ws_stem>/staging/journal.json`.
            let j = UpgradeJournal::new_with_id(
                &plan.from_version,
                &plan.to_version,
                &plan.manifest_hash,
                &bmanifest.backup_id,
                Some(plan.upgrade_id.clone()),
                db_backed_up,
            );
            save_journal_nofollow(&opts.workspace, &opts.cortex_home, &j)
                .map_err(|e| UpgradeError::UsageOrIo(format!("failed saving upgrade journal: {e}")))?;
            (bdir, bmanifest.backup_id, j)
        }
    };

    // Step (3): Stage updates + key-level merge for constitution + 3-way merge for edited templates.
    let state_dir = ensure_upgrade_state_dir_nofollow(&opts.cortex_home, &opts.workspace).map_err(
        |e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                UpgradeError::PolicyTamper(e.to_string())
            } else {
                UpgradeError::UsageOrIo(format!("failed preparing upgrade state dir: {e}"))
            }
        },
    )?;
    let staging_dir = state_dir.join(UPGRADE_STAGING_SUBDIR);
    ensure_strict_private_dir(&staging_dir).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            UpgradeError::PolicyTamper(e.to_string())
        } else {
            UpgradeError::UsageOrIo(format!("failed preparing staging dir: {e}"))
        }
    })?;
    let staging_files_root = staging_dir.join("files");
    ensure_strict_private_dir(&staging_files_root).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            UpgradeError::PolicyTamper(e.to_string())
        } else {
            UpgradeError::UsageOrIo(format!("failed creating staging files dir: {e}"))
        }
    })?;

    let StagedUpgradePayload {
        staged_writes,
        staged_removals,
        merge_files,
        preserved_user_data,
        next_manifest,
    } = stage_upgrade_plan_entries(
        opts,
        &plan,
        existing_manifest.as_ref(),
        resolved_profile,
        &catalog,
        &staging_files_root,
        &mut journal,
    )?;

    journal.transition(JournalState::Staged);
    save_journal_nofollow(&opts.workspace, &opts.cortex_home, &journal)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed saving staged journal: {e}")))?;

    let (pre_upgrade_policy_lock, resumed_pre_4b_lock) =
        verify_policy_lock_for_upgrade_or_resume(&opts.workspace, &opts.cortex_home)
            .map_err(UpgradeError::PolicyTamper)?;

    // Step (4): Atomic rename of staged files into workspace targets (`O_NOFOLLOW`),
    // routing workstation-local `.git/hooks/*` through worktree-safe resolution (`ADR-0023` §4).
    let mut updated_files = Vec::new();
    for sw in &staged_writes {
        let dest = resolve_managed_disk_path_nofollow(&opts.workspace, &sw.rel_path)?
            .ok_or_else(|| {
                UpgradeError::UsageOrIo(format!(
                    "failed applying `{}`: repository git hooks directory unavailable",
                    sw.rel_path
                ))
            })?;
        // Write atomically via sibling temp + rename to guarantee same-filesystem atomicity and
        // `O_NOFOLLOW` ancestor validation, then remove staging copy.
        write_file_nofollow_mode(&dest, &sw.content, sw.file_mode).map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                UpgradeError::PolicyTamper(e.to_string())
            } else {
                UpgradeError::UsageOrIo(format!("failed applying `{}`: {e}", sw.rel_path))
            }
        })?;
        let _ = fs::remove_file(&sw.staged_path);
        journal
            .applied_files
            .insert(sw.rel_path.clone(), sw.target_sha256.clone());
        updated_files.push(sw.rel_path.clone());
    }
    let mut retired_files = Vec::new();
    for rem in &staged_removals {
        if remove_pristine_retired_file_nofollow(&opts.workspace, rem)? {
            retired_files.push(rem.rel_path.clone());
            updated_files.push(rem.rel_path.clone());
        }
    }
    // Step (4b): Non-destructive `policy.lock.json` upgrade/re-seal (`H10`, `ADR-0003`):
    apply_policy_lock_reseal_step4b(
        &opts.workspace,
        pre_upgrade_policy_lock,
        resumed_pre_4b_lock,
        &mut updated_files,
        &mut journal,
    )?;

    journal.transition(JournalState::FilesApplied);
    save_journal_nofollow(&opts.workspace, &opts.cortex_home, &journal)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed updating journal after file apply: {e}")))?;

    // Step (5): Two-stage read-only-first conditional SQLite migrations (`ADR-0018` §5).
    // Never opens `cortex.sqlite` in `READ_WRITE` mode when zero migrations are pending, and
    // fails closed if migrations are pending without a verified DB backup.
    let mut applied_migrations = Vec::new();
    if !opts.skip_db && !journal.db_migrated {
        let db_path = opts.effective_db_path();
        let pending_now = inspect_pending_db_migrations_readonly(&db_path)?;
        if !pending_now.is_empty() {
            let mut has_verified_db_backup = journal.db_backed_up;
            if !has_verified_db_backup
                && resumed_from_journal
                && let Ok(bm) = verify_backup_dir(&backup_dir)
                && bm.databases.contains_key("cortex.sqlite")
            {
                has_verified_db_backup = true;
            }
            if !has_verified_db_backup {
                return Err(UpgradeError::JournalConflict(format!(
                    "refusing to apply {} pending SQLite migration(s) without a verified DB backup (`journal.db_backed_up=false`); roll back `{}` or re-run with `--backup-db`",
                    pending_now.len(),
                    journal.backup_id
                )));
            }
            let conn = Connection::open_with_flags(
                &db_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| {
                UpgradeError::UsageOrIo(format!(
                    "failed opening `{}` for additive migrations: {e}",
                    db_path.display()
                ))
            })?;
            let recheck = pending_migrations(&conn).map_err(|e| {
                UpgradeError::UsageOrIo(format!("failed re-checking SQLite migrations: {e}"))
            })?;
            if !recheck.is_empty() {
                applied_migrations = apply_pending_migrations(&conn).map_err(|e| {
                    UpgradeError::UsageOrIo(format!("additive SQLite migration failed: {e}"))
                })?;
            }
        }
        journal.db_migrated = true;
        journal.transition(JournalState::DbMigrated);
        save_journal_nofollow(&opts.workspace, &opts.cortex_home, &journal)
            .map_err(|e| UpgradeError::UsageOrIo(format!("failed updating journal after DB migrate: {e}")))?;
    }

    // Persist explicit workstation-scoped `pin_bin` override out-of-tree (`ADR-0018` §2).
    if let Some(ref pin_override) = opts.profile_overrides.pin_bin {
        write_local_prefs_nofollow(&opts.workspace, &opts.cortex_home, pin_override.as_deref())
            .map_err(UpgradeError::PolicyTamper)?;
    }

    // Step (6): Rewrite `.cortex/managed.lock.json` LAST (skipping rewrite when unchanged so
    // workstation-local hook-only upgrades and idempotent re-runs leave Git status clean),
    // mark journal Completed, clean staging.
    let manifest_changed = existing_manifest.as_ref() != Some(&next_manifest);
    let manifest_path = if manifest_changed {
        write_manifest_nofollow(&opts.workspace, &next_manifest)
            .map_err(|e| UpgradeError::UsageOrIo(format!("failed writing manifest: {e}")))?
    } else {
        opts.workspace.join(MANIFEST_REL_PATH)
    };

    journal.transition(JournalState::Completed);
    save_journal_nofollow(&opts.workspace, &opts.cortex_home, &journal)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed finalizing journal: {e}")))?;
    cleanup_staged_payload(&opts.workspace, &opts.cortex_home);
    let retention = prune_out_of_tree_backups_safe(
        &opts.workspace,
        &opts.cortex_home,
        Some(&backup_id),
        MAX_RETAINED_BACKUPS,
    )
    .map_err(|msg| {
        if msg.contains("POLICY_TAMPER_DETECTED") {
            UpgradeError::PolicyTamper(msg)
        } else {
            UpgradeError::UsageOrIo(msg)
        }
    })?;
    gc_base_cache_safe(&opts.workspace, &opts.cortex_home, &next_manifest);

    let mut modified_protected_paths: Vec<String> = updated_files
        .iter()
        .filter(|p| is_ci_protected_tamper_path(p) && !is_workstation_local_git_hook_path(p))
        .cloned()
        .collect();
    if manifest_changed {
        modified_protected_paths.push(MANIFEST_REL_PATH.to_string());
    }
    modified_protected_paths.sort();
    modified_protected_paths.dedup();
    let git_commit_guidance =
        format_git_commit_guidance(&modified_protected_paths, &plan.from_version, &plan.to_version);

    Ok(UpgradeApplyReport {
        upgrade_id: journal.upgrade_id,
        from_version: plan.from_version,
        to_version: plan.to_version,
        semver_delta: plan.semver_delta,
        backup_id,
        backup_dir,
        updated_files,
        retired_files,
        merge_files,
        preserved_user_data,
        applied_migrations,
        manifest_path,
        resumed_from_journal,
        modified_protected_paths,
        git_commit_guidance,
        pruned_backups: retention.pruned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade::catalog::CanonicalTemplate;
    use crate::upgrade::manifest::{ManagedEntry, ManagedLockManifest, ManagedMode};
    use crate::upgrade::merge::constitution_managed_keys_hash;
    use cortex_core::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template, sha256_hex,
        verify_policy_lock_nofollow,
    };
    use serde::Serialize;
    use std::collections::BTreeMap;
    use std::path::Path;

    #[derive(Serialize)]
    struct TestLegacyV1Payload<'a> {
        schema_version: &'a str,
        effective_controls: &'a PolicyControls,
        hierarchy: &'a [String],
        constitution_blake3: &'a Option<String>,
        rules_blake3: &'a BTreeMap<String, String>,
    }

    fn write_legacy_v1_policy_lock(
        ws: &Path,
        controls: &PolicyControls,
        hierarchy: &[String],
        constitution_bytes: &[u8],
    ) -> String {
        let mut legacy_controls = controls.clone();
        legacy_controls.external_host_policy = None;
        legacy_controls.git_local_write_policy = None;
        let constitution_blake3 = Some(blake3::hash(constitution_bytes).to_hex().to_string());
        let rules_blake3: BTreeMap<String, String> = BTreeMap::new();
        let canonical = serde_json::to_vec(&TestLegacyV1Payload {
            schema_version: "1.0",
            effective_controls: &legacy_controls,
            hierarchy,
            constitution_blake3: &constitution_blake3,
            rules_blake3: &rules_blake3,
        })
        .expect("serialize canonical v1 payload");
        let lock_blake3 = blake3::hash(&canonical).to_hex().to_string();
        let lock_json = serde_json::json!({
            "schema_version": "1.0",
            "effective_controls": &legacy_controls,
            "hierarchy": hierarchy,
            "constitution_blake3": constitution_blake3,
            "rules_blake3": rules_blake3,
            "lock_blake3": lock_blake3,
        });
        let raw = format!(
            "{}\n",
            serde_json::to_string_pretty(&lock_json).expect("pretty json")
        );
        fs::write(ws.join(cortex_core::POLICY_LOCK_FILENAME), &raw).expect("write v1 lock");
        raw
    }

    #[test]
    fn legacy_policy_lock_v1_plan_apply_and_rollback_preserves_controls() {
        let root = std::env::temp_dir().join(format!(
            "cx-upgrade-v1-lock-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("ws");
        let ch = root.join("ch");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(ws.join(".cortex")).unwrap();
        fs::create_dir_all(ws.join(".cortex-pack")).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let constitution =
            build_constitution_from_template(PolicyTemplateKind::Strict, Some("team/payments"));
        constitution.write_to_workspace_nofollow(&ws).unwrap();
        let constitution_bytes = fs::read(ws.join("_genesis/constitution.yaml")).unwrap();
        fs::write(ws.join("_genesis/maintainers.toml"), "quorum_one_way_door = 2\n").unwrap();
        fs::write(
            ws.join(".cortex-pack/custom.pack"),
            "{\"id\":\"custom\"}\n",
        )
        .unwrap();

        // Seed a minimal managed manifest at 3.7.0 so `plan_upgrade` and `apply_upgrade_verified`
        // run cleanly against a single synthetic catalog entry + legacy v1.0 policy.lock.json.
        let mut manifest = ManagedLockManifest::new("3.7.0");
        let tpl_old = b"managed-v1\n";
        let tpl_new = b"managed-v2\n";
        fs::write(ws.join("AGENTS.md"), tpl_old).unwrap();
        manifest.entries.insert(
            "AGENTS.md".to_string(),
            ManagedEntry {
                managed_version: "3.7.0".to_string(),
                template_hash: sha256_hex(tpl_old),
                mode: ManagedMode::FullTemplate,
                customization: None,
            },
        );
        write_manifest_nofollow(&ws, &manifest).unwrap();

        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        controls.protected_paths_tier2a.clear();
        let hierarchy = vec!["org:balanced".to_string(), "repo:strict".to_string()];
        let v1_raw = write_legacy_v1_policy_lock(&ws, &controls, &hierarchy, &constitution_bytes);

        let mut catalog = BTreeMap::new();
        catalog.insert(
            "AGENTS.md".to_string(),
            CanonicalTemplate {
                rel_path: "AGENTS.md".to_string(),
                mode: ManagedMode::FullTemplate,
                file_mode: 0o644,
                content: tpl_new.to_vec(),
                template_hash: sha256_hex(tpl_new),
            },
        );

        let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
        opts.skip_db = true;
        opts.target_version_override = Some("3.7.1".to_string());
        opts.catalog_override = Some(catalog);
        opts.socket_override = Some(root.join("missing.sock"));

        // 1. `plan_upgrade` surfaces legacy policy.lock.json as `AdditiveSchemaMigration`.
        let plan = plan_upgrade(&opts).expect("plan_upgrade v1 lock");
        let lock_entry = plan
            .entries
            .iter()
            .find(|e| e.path == cortex_core::POLICY_LOCK_FILENAME)
            .expect("policy.lock.json plan entry");
        assert_eq!(lock_entry.classification, UpgradeClass::AdditiveSchemaMigration);
        assert_eq!(
            lock_entry.detail,
            "legacy policy.lock.json schema_version 1.0 -> 1.3 upgrade (adds maintainers_blake3 + packs_blake3; effective_controls preserved verbatim)"
        );
        assert_eq!(lock_entry.mode, None);

        // 2. `apply_upgrade_verified` upgrades policy.lock.json to v1.1, preserves controls/hierarchy,
        //    and surfaces `policy.lock.json` in `updated_files`, `modified_protected_paths`, and `git_commit_guidance`.
        let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("unit-test"))
            .expect("apply_upgrade_verified");
        assert!(
            report
                .updated_files
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert!(
            report
                .modified_protected_paths
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert!(report.git_commit_guidance.contains(cortex_core::POLICY_LOCK_FILENAME));

        let verified = verify_policy_lock_nofollow(&ws)
            .expect("verify upgraded v1.3 policy.lock.json")
            .expect("lock present");
        assert_eq!(verified.schema_version, "1.3");
        assert_eq!(verified.effective_controls, controls);
        assert_eq!(verified.hierarchy, hierarchy);
        assert!(verified.maintainers_blake3.is_some());
        assert!(verified.packs_blake3.contains_key("custom.pack"));

        // 3. Re-planning after upgrade does NOT re-emit a policy.lock.json migration entry.
        let post_plan = plan_upgrade(&opts).expect("post-upgrade plan");
        assert!(
            !post_plan
                .entries
                .iter()
                .any(|e| e.path == cortex_core::POLICY_LOCK_FILENAME)
        );

        // 4. Verified rollback restores the exact original v1.0 `policy.lock.json`.
        let _rb = rollback_upgrade_verified(
            &opts,
            Some(&report.backup_id),
            HumanApproval::verified_tty("unit-test"),
        )
        .expect("rollback restores v1.0 lock");
        assert_eq!(
            fs::read_to_string(ws.join(cortex_core::POLICY_LOCK_FILENAME)).unwrap(),
            v1_raw
        );

        // 5. Tampered legacy v1.0 `policy.lock.json` fails closed in `plan_upgrade`.
        fs::write(
            ws.join(cortex_core::POLICY_LOCK_FILENAME),
            v1_raw.replace("\"repo:strict\"", "\"repo:relaxed\""),
        )
        .unwrap();
        let err = plan_upgrade(&opts).expect_err("tampered v1.0 lock must fail closed");
        assert!(matches!(err, UpgradeError::PolicyTamper(_)));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h10_v1_1_policy_lock_reseals_on_constitution_merge_passes_doc13_and_rolls_back_byte_identically() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-upgrade-h10-v11-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("ws");
        let ch = root.join("ch");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(ws.join(".cortex")).unwrap();
        fs::create_dir_all(ws.join(".cortex-pack")).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let mut constitution =
            build_constitution_from_template(PolicyTemplateKind::Strict, Some("team/payments"));
        constitution.axioms.push(cortex_core::ConstitutionAxiom {
            id: "AX-CUSTOM-99".to_string(),
            statement: "Never relax cryptographic sealing during workspace upgrades.".to_string(),
            reversibility: cortex_core::Reversibility::OneWayDoor,
            weight: 0.99,
            review_horizon_days: 90,
        });
        constitution.write_to_workspace_nofollow(&ws).unwrap();
        let pre_constitution_bytes = fs::read(ws.join("_genesis/constitution.yaml")).unwrap();

        // Seed valid maintainers.toml + .cortex-pack so DOC-13 validates everything end-to-end.
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            "version = \"1\"\nquorum_one_way_door = 2\nquorum_two_way_door = 1\n",
        )
        .unwrap();
        fs::write(ws.join(".cortex-pack/custom.pack"), "{\"id\":\"custom\"}\n").unwrap();

        let controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        let parent_floor = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let hierarchy = vec!["org:balanced".to_string(), "repo:strict".to_string()];
        let initial_lock = cortex_core::compute_policy_lock_with_parent_floor(
            &ws,
            &controls,
            &hierarchy,
            Some(&parent_floor),
        )
        .expect("compute initial v1.2 lock with parent_controls_floor");
        cortex_core::write_policy_lock_nofollow(&ws, &initial_lock)
            .expect("write initial v1.2 lock");
        let pre_lock_bytes = fs::read(ws.join(cortex_core::POLICY_LOCK_FILENAME)).unwrap();
        let pre_constitution_blake3 = initial_lock.constitution_blake3.clone();

        // Seed `.cortex/managed.lock.json` at v3.7.0 tracking `_genesis/constitution.yaml` & `AGENTS.md`.
        let tpl_old = b"agents-v1\n";
        let tpl_new = b"agents-v2\n";
        fs::write(ws.join("AGENTS.md"), tpl_old).unwrap();
        let mut manifest = ManagedLockManifest::new("3.7.0");
        manifest.entries.insert(
            "AGENTS.md".to_string(),
            ManagedEntry {
                managed_version: "3.7.0".to_string(),
                template_hash: sha256_hex(tpl_old),
                mode: ManagedMode::FullTemplate,
                customization: None,
            },
        );
        manifest.entries.insert(
            "_genesis/constitution.yaml".to_string(),
            ManagedEntry {
                managed_version: "3.7.0".to_string(),
                template_hash: constitution_managed_keys_hash(
                    &String::from_utf8_lossy(&pre_constitution_bytes),
                )
                .unwrap(),
                mode: ManagedMode::KeyManagedConstitution,
                customization: None,
            },
        );
        write_manifest_nofollow(&ws, &manifest).unwrap();

        // Target catalog bumps `_genesis/constitution.yaml` schema `version` to `"3.4"` and adds a new key.
        let target_constitution = "\
version: \"3.4\"
identity:
  profile: \"Default\"
  primary_language: \"en\"
  preserve_english_terms: true
schema_feature_flag: \"enabled\"
axioms: []
";
        let mut catalog = BTreeMap::new();
        catalog.insert(
            "AGENTS.md".to_string(),
            CanonicalTemplate {
                rel_path: "AGENTS.md".to_string(),
                mode: ManagedMode::FullTemplate,
                file_mode: 0o644,
                content: tpl_new.to_vec(),
                template_hash: sha256_hex(tpl_new),
            },
        );
        catalog.insert(
            "_genesis/constitution.yaml".to_string(),
            CanonicalTemplate {
                rel_path: "_genesis/constitution.yaml".to_string(),
                mode: ManagedMode::KeyManagedConstitution,
                file_mode: 0o644,
                content: target_constitution.as_bytes().to_vec(),
                template_hash: constitution_managed_keys_hash(target_constitution).unwrap(),
            },
        );

        let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
        opts.skip_db = true;
        opts.target_version_override = Some("3.8.0".to_string());
        opts.catalog_override = Some(catalog);
        opts.socket_override = Some(root.join("missing.sock"));

        // 1. `plan_upgrade` classifies `_genesis/constitution.yaml` as SafeTemplateUpdate AND
        //    `policy.lock.json` as AdditiveSchemaMigration (v1.1 re-seal).
        let plan = plan_upgrade(&opts).expect("plan v1.1 constitution upgrade");
        assert!(plan.entries.iter().any(|e| {
            e.path == "_genesis/constitution.yaml"
                && e.classification == UpgradeClass::SafeTemplateUpdate
        }));
        assert!(plan.entries.iter().any(|e| {
            e.path == cortex_core::POLICY_LOCK_FILENAME
                && e.classification == UpgradeClass::AdditiveSchemaMigration
        }));

        // 2. `apply_upgrade_verified` merges constitution preserving user axioms, backs up pre-upgrade
        //    `policy.lock.json` out-of-tree, and re-seals `policy.lock.json` as v1.1 monotonically.
        let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("unit-test"))
            .expect("apply v1.1 upgrade");
        assert!(report.updated_files.iter().any(|p| p == "_genesis/constitution.yaml"));
        assert!(
            report
                .updated_files
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert!(
            report
                .modified_protected_paths
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert!(report.git_commit_guidance.contains(cortex_core::POLICY_LOCK_FILENAME));
        assert!(report.backup_dir.join("files").join(cortex_core::POLICY_LOCK_FILENAME).is_file());
        assert!(report.backup_dir.join("files/_genesis/constitution.yaml").is_file());

        let merged_const_raw = fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap();
        assert!(merged_const_raw.contains("3.4"));
        assert!(merged_const_raw.contains("schema_feature_flag"));
        assert!(merged_const_raw.contains("AX-CUSTOM-99"));
        assert!(merged_const_raw.contains("team/payments"));

        let journal = load_journal_nofollow(&ws, &ch)
            .expect("load journal")
            .expect("journal exists");
        assert!(journal.applied_files.contains_key(cortex_core::POLICY_LOCK_FILENAME));

        // 3. `verify_policy_lock_nofollow` and `DOC-13` BOTH PASS with preserved controls, parent floor & new digest!
        let resealed = verify_policy_lock_nofollow(&ws)
            .expect("verify resealed v1.3 policy.lock.json")
            .expect("lock present");
        assert_eq!(resealed.schema_version, "1.3");
        assert_eq!(resealed.effective_controls, controls);
        assert_eq!(resealed.hierarchy, hierarchy);
        assert_eq!(resealed.parent_controls_floor.as_ref(), Some(&parent_floor));
        assert_ne!(resealed.constitution_blake3, pre_constitution_blake3);
        assert_eq!(resealed.maintainers_blake3, initial_lock.maintainers_blake3);
        assert_eq!(resealed.packs_blake3, initial_lock.packs_blake3);

        let doc_report = crate::doctor::execute_doctor_checks(&crate::doctor::DoctorOptions {
            workspace: ws.clone(),
            cortex_home: ch.clone(),
            socket_override: Some(root.join("missing.sock")),
            heavy_inits: 0,
        });
        let doc13 = doc_report
            .checks
            .iter()
            .find(|c| c.id == "DOC-13")
            .expect("DOC-13 check present");
        assert_eq!(doc13.status, "ok", "DOC-13 failed after v1.1 reseal: {doc13:?}");

        // 4. Re-planning after upgrade emits NO policy.lock.json migration entry.
        let post_plan = plan_upgrade(&opts).expect("post-upgrade plan");
        assert!(
            !post_plan
                .entries
                .iter()
                .any(|e| e.path == cortex_core::POLICY_LOCK_FILENAME)
        );

        // 5. `--rollback` restores BYTE-IDENTICAL pre-upgrade `_genesis/constitution.yaml` & `policy.lock.json`.
        let rb = rollback_upgrade_verified(
            &opts,
            Some(&report.backup_id),
            HumanApproval::verified_tty("unit-test"),
        )
        .expect("rollback v1.1 upgrade");
        assert!(rb.restored_files.iter().any(|p| p == "_genesis/constitution.yaml"));
        assert!(
            rb.restored_files
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert_eq!(
            fs::read(ws.join("_genesis/constitution.yaml")).unwrap(),
            pre_constitution_bytes
        );
        assert_eq!(
            fs::read(ws.join(cortex_core::POLICY_LOCK_FILENAME)).unwrap(),
            pre_lock_bytes
        );
        let rolled_back_lock = verify_policy_lock_nofollow(&ws)
            .expect("verify rolled-back v1.1 policy.lock.json")
            .expect("lock present");
        assert_eq!(rolled_back_lock, initial_lock);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h10_v1_1_policy_lock_untouched_when_only_non_sealed_template_updates() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-upgrade-h10-noop-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("ws");
        let ch = root.join("ch");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let constitution =
            build_constitution_from_template(PolicyTemplateKind::Balanced, Some("team/core"));
        constitution.write_to_workspace_nofollow(&ws).unwrap();
        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let lock = cortex_core::compute_policy_lock(&ws, &controls, &["repo:balanced".to_string()])
            .unwrap();
        cortex_core::write_policy_lock_nofollow(&ws, &lock).unwrap();
        let pre_lock_bytes = fs::read(ws.join(cortex_core::POLICY_LOCK_FILENAME)).unwrap();

        let tpl_old = b"agents-old\n";
        let tpl_new = b"agents-new\n";
        fs::write(ws.join("AGENTS.md"), tpl_old).unwrap();
        let mut manifest = ManagedLockManifest::new("3.7.0");
        manifest.entries.insert(
            "AGENTS.md".to_string(),
            ManagedEntry {
                managed_version: "3.7.0".to_string(),
                template_hash: sha256_hex(tpl_old),
                mode: ManagedMode::FullTemplate,
                customization: None,
            },
        );
        write_manifest_nofollow(&ws, &manifest).unwrap();

        let mut catalog = BTreeMap::new();
        catalog.insert(
            "AGENTS.md".to_string(),
            CanonicalTemplate {
                rel_path: "AGENTS.md".to_string(),
                mode: ManagedMode::FullTemplate,
                file_mode: 0o644,
                content: tpl_new.to_vec(),
                template_hash: sha256_hex(tpl_new),
            },
        );

        let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
        opts.skip_db = true;
        opts.target_version_override = Some("3.7.1".to_string());
        opts.catalog_override = Some(catalog);
        opts.socket_override = Some(root.join("missing.sock"));

        let plan = plan_upgrade(&opts).expect("plan non-sealed update");
        assert!(
            !plan
                .entries
                .iter()
                .any(|e| e.path == cortex_core::POLICY_LOCK_FILENAME)
        );
        let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("unit-test"))
            .expect("apply non-sealed update");
        assert!(
            !report
                .updated_files
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert_eq!(
            fs::read(ws.join(cortex_core::POLICY_LOCK_FILENAME)).unwrap(),
            pre_lock_bytes
        );
        assert!(verify_policy_lock_nofollow(&ws).unwrap().is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wave6_h10_crash_resume_between_step4_and_step4b_reseals_policy_lock() {
        use cortex_core::{
            PolicyControls, PolicyTemplateKind, build_constitution_from_template,
            compute_policy_lock, verify_policy_lock_nofollow, write_policy_lock_nofollow,
        };

        let root = std::env::temp_dir().join(format!("cx-upg-h10-resume-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("ws");
        let ch = root.join("cortex_home");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(ws.join(".cortex")).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let old_const = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("h10"));
        old_const.write_to_workspace_nofollow(&ws).unwrap();
        let old_const_yaml = fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap();
        let lock = compute_policy_lock(
            &ws,
            &PolicyControls::from_template(PolicyTemplateKind::Balanced),
            &[],
        )
        .unwrap();
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        let mut new_const = old_const.clone();
        new_const.version = "3.8".to_string();
        let new_const_yaml = new_const.to_yaml_string();

        let mut manifest = ManagedLockManifest::new("3.7.0");
        manifest.entries.insert(
            "_genesis/constitution.yaml".to_string(),
            ManagedEntry {
                managed_version: "3.7.0".to_string(),
                template_hash: constitution_managed_keys_hash(&old_const_yaml).unwrap(),
                mode: ManagedMode::KeyManagedConstitution,
                customization: None,
            },
        );
        write_manifest_nofollow(&ws, &manifest).unwrap();

        let mut catalog = BTreeMap::new();
        catalog.insert(
            "_genesis/constitution.yaml".to_string(),
            CanonicalTemplate {
                rel_path: "_genesis/constitution.yaml".to_string(),
                mode: ManagedMode::KeyManagedConstitution,
                file_mode: 0o644,
                content: new_const_yaml.as_bytes().to_vec(),
                template_hash: constitution_managed_keys_hash(&new_const_yaml).unwrap(),
            },
        );

        let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
        opts.skip_db = true;
        opts.target_version_override = Some("3.8.0".to_string());
        opts.catalog_override = Some(catalog);
        opts.socket_override = Some(root.join("missing.sock"));

        // Simulate Step (1)-(2) backup + Staged journal, then Step (4) writing new constitution
        // followed by a crash BEFORE Step (4b) re-seals `policy.lock.json`!
        let plan_before = plan_upgrade(&opts).expect("plan pre-crash");
        let managed = vec![
            "_genesis/constitution.yaml".to_string(),
            cortex_core::POLICY_LOCK_FILENAME.to_string(),
        ];
        let (_bdir, bman) =
            create_verified_backup(&ws, &ch, &plan_before.from_version, &plan_before.to_version, &managed, &[])
                .expect("backup");
        let mut j = UpgradeJournal::new(
            &plan_before.from_version,
            &plan_before.to_version,
            &plan_before.manifest_hash,
            &bman.backup_id,
        );
        j.transition(JournalState::Staged);
        save_journal_nofollow(&ws, &ch, &j).expect("save staged journal");

        // Crash site: constitution updated on disk, policy.lock.json still has pre-Step-4 digest!
        fs::write(ws.join("_genesis/constitution.yaml"), &new_const_yaml).unwrap();
        assert!(
            verify_policy_lock_nofollow(&ws).is_err(),
            "sanity: pre-Step-4b lock is drifted against updated constitution"
        );

        // Resume MUST succeed cleanly and re-seal `policy.lock.json`!
        let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("resume-test"))
            .expect("H10 crash-resume between Step 4 and Step 4b must succeed");
        assert!(report.resumed_from_journal);
        assert!(
            verify_policy_lock_nofollow(&ws).unwrap().is_some(),
            "policy.lock.json must be cleanly re-sealed after crash-resume"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
