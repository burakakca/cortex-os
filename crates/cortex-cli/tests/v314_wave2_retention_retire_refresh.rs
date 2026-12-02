//! Wave 2 Phase 5 Red-Team Integration Suite (`RT-08`):
//! 1. 7-upgrade retention keeping newest 5 out-of-tree backups + active incomplete journal pin,
//!    never touching legacy `<workspace>/.cortex/backups/`, across 1-migration + 0-migration runs,
//!    plus deprecated pristine path removal with byte-identical `--rollback` AND deprecated
//!    customized path detachment (`UserDataPreserved`, never deleted).
//! 2. `remove_tree_nofollow`, `list_backup_ids` (`backup.rs` `O_NOFOLLOW`), and `retire.rs`
//!    fail-closed `POLICY_TAMPER_DETECTED` (`EXIT 78`) refusal on symlinked dirs/files and
//!    historical pristine digest retirement.
//! 3. `--refresh-service-unit` CLI pairing (`EXIT 64`), pre-PIN guard when no OS service is
//!    installed, strict `resolve_service_bin` hygiene (`/tmp`, relative, symlink, non-exec,
//!    world-writable rejected; valid binary accepted), and `write_refreshed_service_units_nofollow`
//!    atomic rewrite on macOS `launchd` + Linux `systemd --user` with symlink refusal.

#![forbid(unsafe_code)]

use cortex_cli::commands::service_cmd::{
    ServicePlatform, build_service_units, inspect_installed_service_bin,
};
use cortex_cli::commands::upgrade_restart::{
    inspect_upgrade_restart_plan_with_refresh, resolve_service_bin,
    validate_upgrade_restart_pre_pin, write_refreshed_service_units_nofollow,
};
use cortex_cli::ipc::current_euid;
use cortex_cli::upgrade::{
    BACKUP_MANIFEST_FILENAME, BackupManifest, CanonicalTemplate, ExtraHistoricalBases,
    HISTORICAL_V350_HASHES, HumanApproval, JournalState, MAX_RETAINED_BACKUPS,
    ManagedEntry, ManagedLockManifest, ManagedMode, RetiredPathDecision, StagedRemoval,
    UpgradeClass, UpgradeError, UpgradeJournal, UpgradeOptions, apply_upgrade_verified,
    evaluate_deprecated_managed_paths, list_backup_ids, load_manifest_nofollow, plan_upgrade,
    prune_out_of_tree_backups_safe, remove_pristine_retired_file_nofollow, remove_tree_nofollow,
    resolve_upgrade_backups_dir, rollback_upgrade_verified, save_journal_nofollow,
    verify_backup_dir, write_manifest_nofollow,
};
use cortex_core::{CORTEX_SQLITE_DDL, apply_connection_init_hook, sha256_hex};
use rusqlite::Connection;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

fn cortex_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn fresh_workspace_tmp(tag: &str) -> PathBuf {
    let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf();
    let root = workspace_root
        .join("target/tmp")
        .join(format!("cx-rt08-{tag}-{}-{}", std::process::id(), &nonce[..8]));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create rt08 test root");
    root
}

fn make_agents_catalog(content: &[u8]) -> BTreeMap<String, CanonicalTemplate> {
    let mut cat = BTreeMap::new();
    cat.insert(
        "AGENTS.md".to_string(),
        CanonicalTemplate {
            rel_path: "AGENTS.md".to_string(),
            mode: ManagedMode::FullTemplate,
            file_mode: 0o644,
            content: content.to_vec(),
            template_hash: sha256_hex(content),
        },
    );
    cat
}

fn create_synthetic_out_of_tree_backup(
    backups_root: &Path,
    backup_id: &str,
    created_at: &str,
) -> PathBuf {
    let bdir = backups_root.join(backup_id);
    fs::create_dir_all(&bdir).expect("mkdir synthetic backup");
    fs::set_permissions(&bdir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 backup dir");
    let manifest = BackupManifest {
        backup_schema: 1,
        backup_id: backup_id.to_string(),
        created_at: created_at.to_string(),
        from_version: "3.13.0".to_string(),
        to_version: "3.14.0".to_string(),
        files: BTreeMap::new(),
        databases: BTreeMap::new(),
    };
    let raw = serde_json::to_string_pretty(&manifest).expect("serialize synthetic manifest");
    fs::write(bdir.join(BACKUP_MANIFEST_FILENAME), raw).expect("write synthetic manifest");
    bdir
}

// ============================================================================
// RT-08a: 7 Upgrades, 1-Migration + 0-Migration, Retirement + Rollback,
//         Out-of-Tree Retention (N=5 + Active Journal Pin), Legacy Untouched
// ============================================================================

#[test]
fn rt08_seven_upgrades_retention_journal_pin_legacy_untouched_and_retirement_rollback() {
    let root = fresh_workspace_tmp("retention-retire");
    let ws = root.join("ws");
    let ch = root.join("ch");
    fs::create_dir_all(ws.join("scripts")).unwrap();
    fs::create_dir_all(&ch).unwrap();
    fs::set_permissions(&ch, fs::Permissions::from_mode(0o700)).unwrap();

    // 1. Plant legacy `<workspace>/.cortex/backups/legacy-keep/` (0700 parent) that MUST NEVER be touched.
    let legacy_root = ws.join(".cortex/backups");
    let legacy_keep = legacy_root.join("legacy-keep");
    fs::create_dir_all(&legacy_keep).unwrap();
    fs::set_permissions(&legacy_root, fs::Permissions::from_mode(0o700)).unwrap();
    let legacy_sentinel = legacy_keep.join("sentinel.txt");
    fs::write(&legacy_sentinel, b"legacy backup must remain untouched\n").unwrap();

    // 2. Seed an unmigrated SQLite DB so Upgrade #1 executes a real pending migration + DB backup,
    //    while Upgrades #2..#7 run 0-migration paths without DB backups.
    let db_path = ch.join("cortex.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
        apply_connection_init_hook(&conn).unwrap();
        conn.execute_batch(CORTEX_SQLITE_DDL).unwrap();
    }

    // 3. Seed `AGENTS.md` + 1 pristine deprecated file + 1 locally modified deprecated file.
    let agents_v0 = b"# Rules v0\n";
    let dep_pristine_rel = "scripts/deprecated-pristine.sh";
    let dep_pristine_bytes = b"#!/bin/sh\necho pristine-deprecated-v313\n";
    let dep_custom_rel = "scripts/deprecated-custom.sh";
    let dep_custom_orig = b"#!/bin/sh\necho upstream-deprecated-v313\n";
    let dep_custom_local = b"#!/bin/sh\necho user-local-customization-must-survive\n";

    fs::write(ws.join("AGENTS.md"), agents_v0).unwrap();
    let dep_pristine_full = ws.join(dep_pristine_rel);
    fs::write(&dep_pristine_full, dep_pristine_bytes).unwrap();
    fs::set_permissions(&dep_pristine_full, fs::Permissions::from_mode(0o755)).unwrap();
    let dep_custom_full = ws.join(dep_custom_rel);
    fs::write(&dep_custom_full, dep_custom_local).unwrap();

    let mut manifest = ManagedLockManifest::new("3.13.0");
    manifest.entries.insert(
        "AGENTS.md".to_string(),
        ManagedEntry {
            managed_version: "3.13.0".to_string(),
            template_hash: sha256_hex(agents_v0),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    manifest.entries.insert(
        dep_pristine_rel.to_string(),
        ManagedEntry {
            managed_version: "3.13.0".to_string(),
            template_hash: sha256_hex(dep_pristine_bytes),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    manifest.entries.insert(
        dep_custom_rel.to_string(),
        ManagedEntry {
            managed_version: "3.13.0".to_string(),
            template_hash: sha256_hex(dep_custom_orig),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &manifest).unwrap();

    // 4. Upgrade #1 (1-migration + deprecated pristine retirement + deprecated custom detachment).
    let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
    opts.skip_db = false;
    opts.db_override = Some(db_path.clone());
    opts.socket_override = Some(root.join("missing.sock"));
    opts.target_version_override = Some("3.14.0".to_string());
    opts.catalog_override = Some(make_agents_catalog(b"# Rules v1\n"));
    opts.deprecated_paths_override = Some(vec![
        dep_pristine_rel.to_string(),
        dep_custom_rel.to_string(),
    ]);

    let plan1 = plan_upgrade(&opts).expect("plan upgrade #1");
    assert!(
        !plan1.pending_migrations.is_empty(),
        "upgrade #1 must detect real pending SQLite migration(s)"
    );
    let pristine_plan_entry = plan1
        .entries
        .iter()
        .find(|e| e.path == dep_pristine_rel)
        .expect("pristine deprecated plan entry");
    assert_eq!(pristine_plan_entry.classification, UpgradeClass::SafeTemplateUpdate);
    let custom_plan_entry = plan1
        .entries
        .iter()
        .find(|e| e.path == dep_custom_rel)
        .expect("customized deprecated plan entry");
    assert_eq!(custom_plan_entry.classification, UpgradeClass::UserDataPreserved);

    let rep1 = apply_upgrade_verified(&opts, HumanApproval::verified_tty("rt08-u1"))
        .expect("apply upgrade #1");
    assert!(!rep1.applied_migrations.is_empty(), "upgrade #1 must apply pending migration(s)");
    assert_eq!(rep1.retired_files, vec![dep_pristine_rel.to_string()]);
    assert!(
        !dep_pristine_full.exists(),
        "pristine deprecated file must be removed on upgrade"
    );
    assert_eq!(
        fs::read(&dep_custom_full).expect("customized deprecated file must remain on disk"),
        dep_custom_local,
        "customized deprecated file must NEVER be deleted or overwritten"
    );
    assert!(
        rep1.preserved_user_data.iter().any(|p| p == dep_custom_rel),
        "customized deprecated file must be surfaced in preserved_user_data"
    );

    let after_u1_manifest = load_manifest_nofollow(&ws).unwrap().unwrap();
    assert!(!after_u1_manifest.entries.contains_key(dep_pristine_rel));
    assert!(!after_u1_manifest.entries.contains_key(dep_custom_rel));

    let bman1 = verify_backup_dir(&rep1.backup_dir).expect("verify backup #1");
    assert!(
        bman1.files.contains_key(dep_pristine_rel),
        "pristine deprecated file must be backed up BEFORE removal"
    );
    assert!(
        bman1.databases.contains_key("cortex.sqlite"),
        "1-migration upgrade #1 must include verified SQLite backup"
    );

    // 5. Rollback Upgrade #1 -> pristine deprecated file restored BYTE-IDENTICALLY + re-tracked!
    let rb = rollback_upgrade_verified(&opts, Some(&rep1.backup_id), HumanApproval::verified_tty("rt08-rb"))
        .expect("rollback upgrade #1");
    assert!(rb.restored_files.iter().any(|p| p == dep_pristine_rel));
    assert_eq!(
        fs::read(&dep_pristine_full).expect("restored pristine deprecated file"),
        dep_pristine_bytes
    );
    assert_eq!(
        fs::metadata(&dep_pristine_full).unwrap().permissions().mode() & 0o777,
        0o755,
        "rollback must preserve original executable mode on retired script"
    );
    assert_eq!(fs::read(&dep_custom_full).unwrap(), dep_custom_local);
    let restored_manifest = load_manifest_nofollow(&ws).unwrap().unwrap();
    assert!(restored_manifest.entries.contains_key(dep_pristine_rel));
    assert!(restored_manifest.entries.contains_key(dep_custom_rel));

    // 6. Now run 7 consecutive upgrades (upgrade 1 re-applies migration + retirement; upgrades 2..7 are 0-migration).
    let mut created_backup_ids = vec![rep1.backup_id.clone()];
    for step in 1..=7usize {
        let ver = format!("3.14.{step}");
        let content = format!("# Rules step {step}\n");
        opts.target_version_override = Some(ver);
        opts.catalog_override = Some(make_agents_catalog(content.as_bytes()));
        let rep = apply_upgrade_verified(&opts, HumanApproval::verified_tty("rt08-loop"))
            .unwrap_or_else(|e| panic!("upgrade step {step} failed: {e}"));
        if step >= 2 {
            assert!(rep.applied_migrations.is_empty(), "step {step} should have 0 pending migrations");
            let bm = verify_backup_dir(&rep.backup_dir).expect("verify 0-migration backup");
            assert!(bm.databases.is_empty(), "0-migration step {step} should skip DB backup");
        }
        created_backup_ids.push(rep.backup_id);
    }

    // 7. Verify out-of-tree retention kept ONLY the newest 5 backups (`MAX_RETAINED_BACKUPS = 5`)!
    let backups_root = resolve_upgrade_backups_dir(&ch, &ws);
    let remaining_dirs: BTreeSet<String> = fs::read_dir(&backups_root)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    let expected_newest_5: BTreeSet<String> = created_backup_ids
        .iter()
        .rev()
        .take(MAX_RETAINED_BACKUPS)
        .cloned()
        .collect();
    assert_eq!(
        remaining_dirs, expected_newest_5,
        "retention must keep strictly the newest {MAX_RETAINED_BACKUPS} out-of-tree backups"
    );
    for old_id in &created_backup_ids[..created_backup_ids.len() - MAX_RETAINED_BACKUPS] {
        assert!(
            !backups_root.join(old_id).exists(),
            "pruned backup `{old_id}` must be deleted from disk"
        );
    }

    // Legacy in-repo `.cortex/backups/legacy-keep/` MUST remain untouched!
    assert_eq!(
        fs::read(&legacy_sentinel).expect("legacy backup sentinel must survive all 7 upgrades"),
        b"legacy backup must remain untouched\n"
    );

    // 8. Active incomplete `journal.backup_id` pin: plant two older backups (`older-pinned` and
    //    `older-unpinned`), point an active `JournalState::Staged` journal at `older-pinned`, and
    //    verify `prune_out_of_tree_backups_safe` retains newest 5 + `older-pinned` (6 total) while
    //    pruning `older-unpinned`.
    let older_pinned = "3.12.0-to-3.13.0-20250102T000000Z";
    let older_unpinned = "3.11.0-to-3.12.0-20240101T000000Z";
    create_synthetic_out_of_tree_backup(&backups_root, older_pinned, "2025-01-02T00:00:00Z");
    create_synthetic_out_of_tree_backup(&backups_root, older_unpinned, "2024-01-01T00:00:00Z");

    let mut active_journal = UpgradeJournal::new(
        "3.12.0",
        "3.13.0",
        "a".repeat(64),
        older_pinned,
    );
    active_journal.transition(JournalState::Staged);
    save_journal_nofollow(&ws, &ch, &active_journal).expect("save active incomplete journal");

    let newest_id = created_backup_ids.last().unwrap().as_str();
    let ret = prune_out_of_tree_backups_safe(&ws, &ch, Some(newest_id), MAX_RETAINED_BACKUPS)
        .expect("prune with active journal pin");
    assert_eq!(
        ret.retained.len(),
        MAX_RETAINED_BACKUPS + 1,
        "must retain newest {MAX_RETAINED_BACKUPS} PLUS active incomplete journal backup"
    );
    assert!(ret.retained.iter().any(|id| id == older_pinned));
    assert_eq!(ret.pruned, vec![older_unpinned.to_string()]);
    assert!(backups_root.join(older_pinned).is_dir());
    assert!(!backups_root.join(older_unpinned).exists());

    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// RT-08b: `remove_tree_nofollow`, `backup.rs` (`O_NOFOLLOW`), & `retire.rs`
//         Symlink Refusal (`POLICY_TAMPER_DETECTED` / `EXIT 78`) + Historical Pristine
// ============================================================================

#[test]
fn rt08_remove_tree_nofollow_and_retire_and_backup_symlink_refusal() {
    let root = fresh_workspace_tmp("symlink-refusal");
    let euid = current_euid();

    // External victim dir + file that MUST NEVER be deleted through any symlink!
    let victim_dir = root.join("victim-dir");
    fs::create_dir_all(&victim_dir).unwrap();
    let victim_file = victim_dir.join("keep.txt");
    fs::write(&victim_file, b"do not delete\n").unwrap();

    // 1. `remove_tree_nofollow` refuses symlinked directory inside backup tree.
    let tree_with_dir_link = root.join("tree-dir-link");
    fs::create_dir_all(&tree_with_dir_link).unwrap();
    symlink(&victim_dir, tree_with_dir_link.join("nested-link")).unwrap();
    let err_dir = remove_tree_nofollow(&tree_with_dir_link, euid)
        .expect_err("remove_tree_nofollow must reject symlinked subdir");
    assert!(err_dir.contains("POLICY_TAMPER_DETECTED"), "got: {err_dir}");
    assert!(victim_file.is_file(), "victim file must survive symlinked dir refusal");

    // 2. `remove_tree_nofollow` refuses symlinked file inside backup tree.
    let tree_with_file_link = root.join("tree-file-link");
    fs::create_dir_all(&tree_with_file_link).unwrap();
    symlink(&victim_file, tree_with_file_link.join("file-link.txt")).unwrap();
    let err_file = remove_tree_nofollow(&tree_with_file_link, euid)
        .expect_err("remove_tree_nofollow must reject symlinked file");
    assert!(err_file.contains("POLICY_TAMPER_DETECTED"), "got: {err_file}");
    assert!(victim_file.is_file(), "victim file must survive symlinked file refusal");

    // 3. `remove_tree_nofollow` refuses direct symlink root, `.`, `..`, foreign EUID, and excessive depth.
    let root_symlink = root.join("root-link");
    symlink(&victim_dir, &root_symlink).unwrap();
    let err_root = remove_tree_nofollow(&root_symlink, euid)
        .expect_err("remove_tree_nofollow must reject symlinked root");
    assert!(err_root.contains("POLICY_TAMPER_DETECTED"), "got: {err_root}");
    assert!(victim_file.is_file());

    for bad_path in [Path::new("."), Path::new("/tmp/../foo")] {
        let err_bad = remove_tree_nofollow(bad_path, euid)
            .expect_err("remove_tree_nofollow must reject dot/traversal path");
        assert!(err_bad.contains("POLICY_TAMPER_DETECTED"), "got: {err_bad}");
    }

    let foreign_dir = root.join("foreign-euid-dir");
    fs::create_dir_all(&foreign_dir).unwrap();
    let err_euid = remove_tree_nofollow(&foreign_dir, euid.wrapping_add(1))
        .expect_err("remove_tree_nofollow must reject foreign EUID");
    assert!(err_euid.contains("POLICY_TAMPER_DETECTED"), "got: {err_euid}");
    assert!(foreign_dir.is_dir());

    let mut deep_dir = root.join("too-deep");
    for i in 0..18 {
        deep_dir = deep_dir.join(format!("d{i}"));
    }
    fs::create_dir_all(&deep_dir).unwrap();
    let err_depth = remove_tree_nofollow(&root.join("too-deep"), euid)
        .expect_err("remove_tree_nofollow must reject depth > 16");
    assert!(err_depth.contains("POLICY_TAMPER_DETECTED"), "got: {err_depth}");

    // 4. `backup.rs` `list_backup_ids` (`O_NOFOLLOW` fix) refuses to follow a symlinked
    //    `backup-manifest.json`, and `verify_backup_dir` rejects it with `POLICY_TAMPER_DETECTED`.
    let ws = root.join("ws");
    let ch = root.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();
    fs::set_permissions(&ch, fs::Permissions::from_mode(0o700)).unwrap();
    let backups_root = resolve_upgrade_backups_dir(&ch, &ws);
    fs::create_dir_all(&backups_root).unwrap();
    for dir in [
        ch.join("upgrades"),
        backups_root.parent().unwrap().to_path_buf(),
        backups_root.clone(),
    ] {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let poisoned_manifest_src = root.join("external-manifest.json");
    fs::write(
        &poisoned_manifest_src,
        r#"{"backup_schema":1,"backup_id":"3.12.0-to-3.13.0-20250101T000000Z","created_at":"2099-01-01T00:00:00Z","from_version":"3.12.0","to_version":"3.13.0","files":{},"databases":{}}"#,
    )
    .unwrap();
    let b_real = create_synthetic_out_of_tree_backup(
        &backups_root,
        "3.13.0-to-3.14.0-20260101T000000Z",
        "2026-01-01T00:00:00Z",
    );
    let b_symlinked = backups_root.join("3.12.0-to-3.13.0-20250101T000000Z");
    fs::create_dir_all(&b_symlinked).unwrap();
    fs::set_permissions(&b_symlinked, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&poisoned_manifest_src, b_symlinked.join(BACKUP_MANIFEST_FILENAME)).unwrap();

    // Because `list_backup_ids` reads manifests with `O_NOFOLLOW`, a symlinked `backup-manifest.json`
    // MUST fail closed with `POLICY_TAMPER_DETECTED` (zero symlink following), and removing the
    // symlinked dir leaves `list_backup_ids` returning the real backup cleanly.
    let list_err = list_backup_ids(&ws, &ch)
        .expect_err("list_backup_ids must fail closed on symlinked backup-manifest.json");
    assert_eq!(list_err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        list_err.to_string().contains("POLICY_TAMPER_DETECTED"),
        "got: {list_err}"
    );
    let verify_err = verify_backup_dir(&b_symlinked)
        .expect_err("verify_backup_dir must reject symlinked backup-manifest.json");
    assert!(
        verify_err.contains("POLICY_TAMPER_DETECTED") || verify_err.contains("symlink"),
        "got: {verify_err}"
    );
    assert!(b_real.is_dir());
    let _ = fs::remove_dir_all(&b_symlinked);
    let ids = list_backup_ids(&ws, &ch).expect("list_backup_ids succeeds once tamper removed");
    assert_eq!(ids, vec!["3.13.0-to-3.14.0-20260101T000000Z".to_string()]);

    // 4b. Symlinked `staging/journal.json` MUST fail closed in `prune_out_of_tree_backups_safe`
    //     rather than silently swallowing the tamper error and pruning backups (B-3).
    let staging_dir = backups_root.parent().unwrap().join("staging");
    fs::create_dir_all(&staging_dir).unwrap();
    fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&victim_file, staging_dir.join("journal.json")).unwrap();
    let err_journal = prune_out_of_tree_backups_safe(&ws, &ch, None, MAX_RETAINED_BACKUPS)
        .expect_err("prune must fail closed on symlinked journal.json");
    assert!(
        err_journal.contains("POLICY_TAMPER_DETECTED"),
        "got: {err_journal}"
    );
    let _ = fs::remove_file(staging_dir.join("journal.json"));

    // 5. `retire.rs` refuses symlinked deprecated managed file (`UpgradeError::PolicyTamper`),
    //    AND accepts a historical pristine digest even when `recorded.template_hash` differs.
    let dep_link_rel = "scripts/old-link.sh";
    fs::create_dir_all(ws.join("scripts")).unwrap();
    symlink(&victim_file, ws.join(dep_link_rel)).unwrap();
    let mut m = ManagedLockManifest::new("3.13.0");
    m.entries.insert(
        dep_link_rel.to_string(),
        ManagedEntry {
            managed_version: "3.13.0".to_string(),
            template_hash: sha256_hex(b"dummy"),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    let err_eval = evaluate_deprecated_managed_paths(
        &ws,
        Some(&m),
        &BTreeMap::new(),
        &ExtraHistoricalBases::default(),
        Some(&[dep_link_rel.to_string()]),
    )
    .expect_err("symlinked deprecated file must fail closed");
    assert!(matches!(err_eval, UpgradeError::PolicyTamper(_)));

    let err_rm = remove_pristine_retired_file_nofollow(
        &ws,
        &StagedRemoval {
            rel_path: dep_link_rel.to_string(),
            expected_on_disk_sha256: sha256_hex(b"do not delete\n"),
        },
    )
    .expect_err("remove_pristine_retired_file_nofollow must reject symlink");
    assert!(matches!(err_rm, UpgradeError::PolicyTamper(_)));
    assert!(victim_file.is_file(), "victim file must survive retire symlink refusal");

    // Historical pristine digest match (both via `ExtraHistoricalBases` AND real `HISTORICAL_V350_HASHES`),
    // plus `UntrackMissing`, explicit `customization: Some(...)` detachment, and Step 3 -> Step 4 TOCTOU tamper!
    let (v350_rel, v350_sha) = HISTORICAL_V350_HASHES[0];
    assert_eq!(v350_sha.len(), 64);
    let hist_bytes = b"historical pristine bytes\n";
    let hist_sha = sha256_hex(hist_bytes);
    let hist_rel = "scripts/old-historical-pristine.sh";
    let missing_rel = "scripts/old-already-missing.sh";
    let explicit_custom_rel = "scripts/old-explicit-custom.sh";
    let explicit_custom_bytes = b"customized-content\n";
    fs::write(ws.join(hist_rel), hist_bytes).unwrap();
    fs::write(ws.join(explicit_custom_rel), explicit_custom_bytes).unwrap();
    let mut m_hist = ManagedLockManifest::new("3.13.0");
    m_hist.entries.insert(
        hist_rel.to_string(),
        ManagedEntry {
            managed_version: "3.13.0".to_string(),
            template_hash: sha256_hex(b"different-recorded-hash"),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    m_hist.entries.insert(
        missing_rel.to_string(),
        ManagedEntry {
            managed_version: "3.13.0".to_string(),
            template_hash: sha256_hex(b"missing"),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    m_hist.entries.insert(
        explicit_custom_rel.to_string(),
        ManagedEntry {
            managed_version: "3.13.0".to_string(),
            template_hash: sha256_hex(explicit_custom_bytes),
            mode: ManagedMode::FullTemplate,
            customization: Some(cortex_cli::upgrade::CustomizationRecord {
                local_hash: sha256_hex(explicit_custom_bytes),
                acknowledged_version: "3.13.0".to_string(),
            }),
        },
    );
    let mut extra = ExtraHistoricalBases::default();
    extra.insert(
        hist_rel.to_string(),
        vec![("3.5.0".to_string(), hist_sha.clone(), None)],
    );
    let decisions = evaluate_deprecated_managed_paths(
        &ws,
        Some(&m_hist),
        &BTreeMap::new(),
        &extra,
        Some(&[
            hist_rel.to_string(),
            missing_rel.to_string(),
            explicit_custom_rel.to_string(),
        ]),
    )
    .expect("historical pristine + missing + explicit custom evaluation");
    assert!(decisions.contains(&RetiredPathDecision::DeleteAndUntrack {
        rel_path: hist_rel.to_string(),
        on_disk_sha256: hist_sha.clone(),
    }));
    assert!(decisions.contains(&RetiredPathDecision::UntrackMissing {
        rel_path: missing_rel.to_string(),
    }));
    assert!(decisions.contains(&RetiredPathDecision::DetachModified {
        rel_path: explicit_custom_rel.to_string(),
    }));

    // Step 3 -> Step 4 TOCTOU tamper: mutate file after staging -> `remove_pristine_retired_file_nofollow`
    // MUST refuse deletion with `PolicyTamper` and leave the mutated file intact!
    fs::write(ws.join(hist_rel), b"mutated-before-unlink\n").unwrap();
    let err_toctou = remove_pristine_retired_file_nofollow(
        &ws,
        &StagedRemoval {
            rel_path: hist_rel.to_string(),
            expected_on_disk_sha256: hist_sha,
        },
    )
    .expect_err("TOCTOU digest mismatch must refuse unlink");
    assert!(matches!(err_toctou, UpgradeError::PolicyTamper(_)));
    assert_eq!(fs::read(ws.join(hist_rel)).unwrap(), b"mutated-before-unlink\n");
    assert!(!v350_rel.is_empty());

    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// RT-08c: `--refresh-service-unit` CLI Pairing, Binary Hygiene & Atomic Rewrite
// ============================================================================

#[test]
fn rt08_refresh_service_unit_cli_pairing_binary_hygiene_and_atomic_rewrite() {
    let root = fresh_workspace_tmp("refresh-unit");
    let ws = root.join("ws");
    let ch = root.join("ch");
    let fake_home = root.join("home");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();
    fs::create_dir_all(&fake_home).unwrap();
    fs::set_permissions(&ch, fs::Permissions::from_mode(0o700)).unwrap();

    // 1. CLI flag pairing validation (`EXIT 64`):
    //    a) `--refresh-service-unit` without `--restart-service`
    //    b) `--adopt --restart-service --refresh-service-unit`
    //    c) `--resolve AGENTS.md --accept-template --restart-service --refresh-service-unit`
    for (label, extra_args) in [
        ("unpaired", vec!["--dry-run", "--refresh-service-unit"]),
        (
            "with --adopt",
            vec!["--adopt", "--restart-service", "--refresh-service-unit"],
        ),
        (
            "with --resolve",
            vec![
                "--resolve",
                "AGENTS.md",
                "--accept-template",
                "--restart-service",
                "--refresh-service-unit",
            ],
        ),
    ] {
        let out = Command::new(cortex_bin())
            .arg("upgrade")
            .args(&extra_args)
            .arg("--workspace")
            .arg(&ws)
            .arg("--cortex-home")
            .arg(&ch)
            .env("HOME", &fake_home)
            .env("CORTEX_HOME", &ch)
            .env_remove("CORTEX_ORIGIN_TRACE_ID")
            .output()
            .expect("spawn cortex upgrade pairing check");
        assert_eq!(
            out.status.code(),
            Some(64),
            "`--refresh-service-unit` ({label}) must exit 64, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Pre-PIN guard refuses `--refresh-service-unit` when NO OS service is installed.
    let sock = ch.join("daemon.sock");
    let no_svc_plan = inspect_upgrade_restart_plan_with_refresh(
        ServicePlatform::MacOsLaunchd,
        &fake_home,
        &ch,
        &sock,
        &ws,
        false,
        Some(&cortex_bin()),
        true,
    )
    .expect("inspect plan with no service installed");
    assert!(!no_svc_plan.service_installed);
    assert!(no_svc_plan.refresh_service_unit);
    let err_pre_pin = validate_upgrade_restart_pre_pin(&no_svc_plan, &sock)
        .expect_err("must refuse --refresh-service-unit when service is not installed");
    assert!(matches!(err_pre_pin, UpgradeError::UsageOrIo(_)));

    // 3. `resolve_service_bin` strict hygiene checks (`O_NOFOLLOW`, regular executable, non-`/tmp`).
    let err_rel = resolve_service_bin(Some(PathBuf::from("relative/cortex")))
        .expect_err("must reject relative binary path");
    assert!(err_rel.contains("POLICY_TAMPER_DETECTED"), "got: {err_rel}");

    let err_tmp = resolve_service_bin(Some(PathBuf::from("/tmp/fake-cortex-bin")))
        .expect_err("must reject /tmp binary path");
    assert!(err_tmp.contains("POLICY_TAMPER_DETECTED"), "got: {err_tmp}");

    for (label, bad_bin) in [
        ("parent-dir", "/opt/cortex/../bin/cortex"),
        ("newline-injection", "/opt/cortex\nExecStart=/bin/sh"),
        ("quote-injection", "/opt/cortex\"bad"),
        ("systemd-specifier", "/opt/cortex/%n"),
    ] {
        let err_syn = resolve_service_bin(Some(PathBuf::from(bad_bin)))
            .expect_err(&format!("must reject `{label}` service bin syntax"));
        assert!(err_syn.contains("POLICY_TAMPER_DETECTED"), "got: {err_syn}");
    }

    let non_exec = root.join("non-exec-cortex");
    fs::write(&non_exec, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();
    let err_non_exec = resolve_service_bin(Some(non_exec.clone()))
        .expect_err("must reject non-executable binary");
    assert!(err_non_exec.contains("POLICY_TAMPER_DETECTED"), "got: {err_non_exec}");

    let world_writable = root.join("ww-cortex");
    fs::write(&world_writable, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o777)).unwrap();
    let err_ww = resolve_service_bin(Some(world_writable))
        .expect_err("must reject world-writable binary");
    assert!(err_ww.contains("POLICY_TAMPER_DETECTED"), "got: {err_ww}");

    let symlink_bin = root.join("symlink-cortex");
    symlink(cortex_bin(), &symlink_bin).unwrap();
    let err_sym = resolve_service_bin(Some(symlink_bin))
        .expect_err("must reject symlinked binary");
    assert!(err_sym.contains("POLICY_TAMPER_DETECTED"), "got: {err_sym}");

    let verified = resolve_service_bin(Some(cortex_bin())).expect("valid compiled cortex bin");
    assert_eq!(verified, fs::canonicalize(cortex_bin()).unwrap());

    // 4. Atomic unit rewrite (`write_refreshed_service_units_nofollow`) on BOTH macOS launchd
    //    and Linux systemd --user + fail-closed symlink refusal on unit targets.
    let stale_bin = PathBuf::from("/opt/old-cortex/bin/cortex");
    for platform in [ServicePlatform::MacOsLaunchd, ServicePlatform::LinuxSystemd] {
        let plat_home = root.join(format!("home-{}", platform.as_str()));
        fs::create_dir_all(&plat_home).unwrap();
        let initial_units = build_service_units(platform, &plat_home, &stale_bin, &ch, &sock);
        let unit_paths: Vec<PathBuf> = initial_units.iter().map(|u| u.path.clone()).collect();
        for u in &initial_units {
            fs::create_dir_all(u.path.parent().unwrap()).unwrap();
            fs::write(&u.path, &u.content).unwrap();
        }

        // Preflight detects stale binary mismatch and schedules atomic refresh step.
        let plan = inspect_upgrade_restart_plan_with_refresh(
            platform,
            &plat_home,
            &ch,
            &sock,
            &ws,
            false,
            Some(&cortex_bin()),
            true,
        )
        .expect("inspect installed service with refresh");
        assert!(plan.service_installed);
        assert!(plan.unit_bin_mismatch);
        assert!(
            plan.planned_steps
                .iter()
                .any(|s| s.contains("refresh installed cortex service unit")),
            "planned_steps must include refresh step: {:?}",
            plan.planned_steps
        );
        validate_upgrade_restart_pre_pin(&plan, &sock).expect("pre-PIN guard passes");

        // Atomically rewrite units to verified current `cortex` binary.
        let (written_bin, written_paths) = write_refreshed_service_units_nofollow(
            platform,
            &plat_home,
            Some(cortex_bin()),
            &ch,
            &sock,
            &unit_paths,
        )
        .expect("refresh service units atomically");
        assert_eq!(written_bin, verified);
        assert_eq!(written_paths, unit_paths);

        let inspected_after = inspect_installed_service_bin(platform, &unit_paths)
            .expect("inspect refreshed unit")
            .expect("service bin present");
        assert_eq!(
            inspected_after, verified,
            "{}: refreshed unit must point to verified binary",
            platform.as_str()
        );

        // Symlinked unit file MUST fail closed with `POLICY_TAMPER_DETECTED` and never clobber target!
        let victim = root.join(format!("victim-{}.txt", platform.as_str()));
        fs::write(&victim, b"untouched\n").unwrap();
        fs::remove_file(&unit_paths[0]).unwrap();
        symlink(&victim, &unit_paths[0]).unwrap();
        let err_unit_sym = write_refreshed_service_units_nofollow(
            platform,
            &plat_home,
            Some(cortex_bin()),
            &ch,
            &sock,
            &unit_paths,
        )
        .expect_err("must reject symlinked service unit file");
        assert!(
            err_unit_sym.contains("POLICY_TAMPER_DETECTED"),
            "got: {err_unit_sym}"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"untouched\n");
    }

    let _ = fs::remove_dir_all(&root);
}
