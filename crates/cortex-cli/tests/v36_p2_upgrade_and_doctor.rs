//! Phase 2 v3.6.0 integration tests:
//! - Workspace ownership manifest (`.cortex/managed.lock.json`) & `cortex upgrade`
//!   (`--dry-run`, `--adopt`, AX-001 apply, 3-way merge, key-level constitution merge,
//!   additive SQLite migrations, verified `0700` backup, journal replay, `--rollback`,
//!   major confirmation, N-1 downgrade guard, active daemon refusal, subagent/TTY gates)
//! - `DOC-10` (Workspace Template Version & Drift) & `DOC-11` (`PATH` Binary Shadowing)
//! - `cortex status` & `mcp-stdio` offline daemon hints
//! - `PreInvocation` once-per-session HMAC-deduplicated passive drift notice
//! - `cortex service install|uninstall|status` (macOS launchd & Linux systemd renderers + gates)

#![deny(unsafe_op_in_unsafe_fn)]

#[path = "common/pty_helper.rs"]
mod pty_helper;

use cortex_cli::cli::{Cli, Commands};
use cortex_cli::commands::service_cmd::{
    ServicePlatform, build_service_units, inspect_service_status, render_linux_systemd_units,
    render_macos_launchd_plist,
};
use cortex_cli::doctor::{
    DoctorOptions, execute_doctor_checks, run_doc10_template_drift_check,
    run_doc11_path_shadowing_check, run_doc11_path_shadowing_check_with_timeout,
};
use cortex_cli::exit_codes::{CORTEX_ERR_CHECKSUM_MISMATCH, EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_cli::harnesses::stateless_fallback::format_drift_notice_once_for_workspace;
use cortex_cli::mcp_stdio::{McpBridgeConfig, handle_mcp_request};
use cortex_cli::runtime_init::{CommandInitPolicy, build_tokio_runtime};
use cortex_cli::upgrade::{
    BACKUPS_REL_DIR, CanonicalTemplate, HISTORICAL_V370_HASHES, HumanApproval, JOURNAL_REL_PATH,
    JournalState, MANIFEST_REL_PATH, ManagedEntry, ManagedLockManifest, ManagedMode,
    STAGING_REL_DIR, SemverDelta, UpgradeClass, UpgradeError, UpgradeOptions,
    adopt_workspace_plan, adopt_workspace_verified, apply_upgrade_verified,
    constitution_managed_keys_hash, list_backup_ids, load_journal_nofollow,
    load_manifest_nofollow, match_historical_template, plan_upgrade, resolve_upgrade_backups_dir,
    resolve_upgrade_journal_path, resolve_upgrade_state_dir, rollback_upgrade_verified,
    save_journal_nofollow, verify_backups_dir_security, write_manifest_nofollow,
};
use clap::Parser;
use cortex_core::db::apply_connection_init_hook;
use cortex_core::db::migrations::{
    MIGRATION_001_HITL_APPROVALS_DDL, SCHEMA_MIGRATIONS_DDL, list_applied_migrations,
    pending_migrations,
};
use cortex_core::schema::CORTEX_SQLITE_DDL;
use cortex_core::sha256_hex;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn fresh_temp_dir(label: &str) -> PathBuf {
    let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let dir = std::env::temp_dir().join(format!(
        "cx-v36-p2-{label}-{}-{}",
        std::process::id(),
        &nonce[..12]
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn cortex_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn create_legacy_v1_cortex_db(db_path: &Path) {
    let conn = Connection::open(db_path).expect("open legacy sqlite");
    apply_connection_init_hook(&conn).expect("pragmas");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cortex_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            schema_version TEXT NOT NULL,
            model_id TEXT NOT NULL,
            next_wal_seq INTEGER NOT NULL DEFAULT 1,
            snapshot_epoch INTEGER NOT NULL DEFAULT 0
        );
        INSERT OR IGNORE INTO cortex_meta (id, schema_version, model_id, next_wal_seq, snapshot_epoch)
        VALUES (1, '3.3.0-FINAL', 'test-model', 1, 0);",
    )
    .expect("cortex_meta");
    conn.execute_batch(CORTEX_SQLITE_DDL).expect("base ddl");
    conn.execute_batch(SCHEMA_MIGRATIONS_DDL).expect("schema_migrations");
    conn.execute_batch(MIGRATION_001_HITL_APPROVALS_DDL).expect("mig 1");
    conn.execute(
        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, 'hitl_approvals', '2026-11-01T00:00:00Z')",
        [],
    )
    .expect("mark v1");
    // Insert a PROVISIONAL user memory node to prove user data survives migration + rollback.
    conn.execute(
        "INSERT INTO nodes (
            uid, namespace, node_type, title, body, reversibility,
            epistemic_status, stage_status, sensitivity, model_id,
            valid_from, created_at, updated_at, wal_seq
         ) VALUES (
            'USER-MEM-1', 'ws:test', 'DECISION', 'Preserve user data',
            'User decision must survive upgrade and rollback.', 'two_way_door',
            'PROVISIONAL', 'ACTIVE', 'local_only', 'test-model',
            '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', 1
         )",
        [],
    )
    .expect("insert user node");
}

fn seed_user_data(ws: &Path) {
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::write(ws.join("_cortex/decisions/001-user.md"), "# User Decision\nKeep forever.\n").unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::write(ws.join("docs/adr/ADR-0099-user.md"), "# User ADR\nKeep forever.\n").unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::write(ws.join(".cortex/rules/custom-rule.yml"), "id: user-rule\n").unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::write(ws.join("_genesis/maintainers.toml"), "quorum_one_way_door = 1\n").unwrap();
    fs::write(
        ws.join("_genesis/constitution.yaml"),
        "\
version: \"3.3\"
project_id: \"acme/exocortex\"
identity:
  profile: \"User Custom Profile\"
  primary_language: \"en\"
  preserve_english_terms: true
expertise_map:
  mastery: []
  active_growth: []
  guardian_watch: []
axioms:
  - id: \"AX-USER-42\"
    statement: \"Never overwrite user axioms during upgrade.\"
    reversibility: \"one_way_door\"
    weight: 0.99
    review_horizon_days: 90
",
    )
    .unwrap();
}

#[test]
fn cli_parses_upgrade_and_service_flags_with_stateless_policy() {
    let upg = Cli::try_parse_from([
        "cortex",
        "upgrade",
        "--workspace",
        "/tmp/ws",
        "--db",
        "/tmp/cortex.sqlite",
        "--cortex-home",
        "/tmp/ch",
        "--dry-run",
        "--confirm-major",
        "4.0.0",
        "--skip-db",
        "--json",
    ])
    .expect("parse upgrade");
    assert_eq!(
        upg.command.as_ref().unwrap().init_policy(),
        CommandInitPolicy::SqliteOnlyZeroModel
    );
    if let Some(Commands::Upgrade(a)) = upg.command {
        assert!(a.dry_run);
        assert!(a.skip_db);
        assert!(a.json);
        assert_eq!(a.confirm_major.as_deref(), Some("4.0.0"));
        assert!(a.rollback.is_none());
    } else {
        panic!("expected Upgrade");
    }

    // `--rollback` without value defaults to `"latest"`; with value captures explicit ID.
    let rb_latest = Cli::try_parse_from(["cortex", "upgrade", "--rollback"]).expect("rollback latest");
    if let Some(Commands::Upgrade(a)) = rb_latest.command {
        assert_eq!(a.rollback.as_deref(), Some("latest"));
    }
    let rb_named = Cli::try_parse_from(["cortex", "upgrade", "--rollback", "3.5.0-to-3.6.0-1"])
        .expect("rollback named");
    if let Some(Commands::Upgrade(a)) = rb_named.command {
        assert_eq!(a.rollback.as_deref(), Some("3.5.0-to-3.6.0-1"));
    }

    for svc_cmd in [
        &["cortex", "service", "install", "--dry-run", "--json"][..],
        &["cortex", "service", "uninstall", "--dry-run"][..],
        &["cortex", "service", "status", "--json"][..],
        &["cortex", "service", "start", "--dry-run", "--json"][..],
        &["cortex", "service", "stop", "--dry-run", "--json"][..],
        &["cortex", "service", "restart", "--dry-run", "--json"][..],
    ] {
        let parsed = Cli::try_parse_from(svc_cmd).expect("parse service cmd");
        assert_eq!(
            parsed.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroDb
        );
    }
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn upgrade_dry_run_adopt_apply_merge_migrate_journal_and_rollback_end_to_end() {
    let root = fresh_temp_dir("e2e");
    let ws = root.join("ws");
    let cortex_home = root.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&cortex_home).unwrap();
    let db_path = cortex_home.join("cortex.sqlite");
    create_legacy_v1_cortex_db(&db_path);
    seed_user_data(&ws);

    // Seed two managed templates at synthetic v3.5.0 base:
    // 1. `scripts/cortex-scip-linux-sandbox.sh`: pristine v3.5.0 -> SAFE_TEMPLATE_UPDATE (mode 0755)
    // 2. `profiles/custom-edited.txt`: user-edited vs v3.5.0 base -> CONFLICT_NEEDS_MERGE (.cortex-merge)
    let base_script = "#!/bin/sh\n# v3.5.0 script\necho old\n";
    let new_script = "#!/bin/sh\n# v3.6.0 script\necho new\n";
    let base_conf = "line-a\nline-b\nline-c\n";
    let user_conf = "line-a-user-edit\nline-b\nline-c\n";
    let new_conf = "line-a-template-edit\nline-b\nline-c-new\n";

    fs::create_dir_all(ws.join("scripts")).unwrap();
    fs::write(ws.join("scripts/cortex-scip-linux-sandbox.sh"), base_script).unwrap();
    fs::set_permissions(
        ws.join("scripts/cortex-scip-linux-sandbox.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::create_dir_all(ws.join("profiles")).unwrap();
    fs::write(ws.join("profiles/custom-edited.txt"), user_conf).unwrap();

    // Target constitution template bumps version to 3.4 and adds a new default key.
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
        "scripts/cortex-scip-linux-sandbox.sh".to_string(),
        CanonicalTemplate {
            rel_path: "scripts/cortex-scip-linux-sandbox.sh".to_string(),
            mode: ManagedMode::FullTemplate,
            file_mode: 0o755,
            content: new_script.as_bytes().to_vec(),
            template_hash: sha256_hex(new_script.as_bytes()),
        },
    );
    catalog.insert(
        "profiles/custom-edited.txt".to_string(),
        CanonicalTemplate {
            rel_path: "profiles/custom-edited.txt".to_string(),
            mode: ManagedMode::FullTemplate,
            file_mode: 0o644,
            content: new_conf.as_bytes().to_vec(),
            template_hash: sha256_hex(new_conf.as_bytes()),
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

    let mut opts = UpgradeOptions::new(ws.clone(), cortex_home.clone());
    opts.db_override = Some(db_path.clone());
    opts.target_version_override = Some("3.6.0".to_string());
    opts.catalog_override = Some(catalog.clone());
    opts.extra_historical_bases.insert(
        "scripts/cortex-scip-linux-sandbox.sh".to_string(),
        vec![(
            "3.5.0".to_string(),
            sha256_hex(base_script.as_bytes()),
            Some(base_script.to_string()),
        )],
    );
    opts.extra_historical_bases.insert(
        "profiles/custom-edited.txt".to_string(),
        vec![(
            "3.5.0".to_string(),
            sha256_hex(base_conf.as_bytes()),
            Some(base_conf.to_string()),
        )],
    );

    // 1. `--adopt --dry-run` writes ZERO files.
    let (_adopt_manifest, adopt_preview) = adopt_workspace_plan(&opts).expect("adopt dry-run");
    assert!(!ws.join(MANIFEST_REL_PATH).exists());
    assert_eq!(adopt_preview.adopted_entries.len(), 3);

    // 2. Write a v3.5.0 manifest (as if previously managed at v3.5.0).
    let mut initial_manifest = ManagedLockManifest::new("3.5.0");
    initial_manifest.entries.insert(
        "scripts/cortex-scip-linux-sandbox.sh".to_string(),
        ManagedEntry {
            managed_version: "3.5.0".to_string(),
            template_hash: sha256_hex(base_script.as_bytes()),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    initial_manifest.entries.insert(
        "profiles/custom-edited.txt".to_string(),
        ManagedEntry {
            managed_version: "3.5.0".to_string(),
            template_hash: sha256_hex(base_conf.as_bytes()),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    initial_manifest.entries.insert(
        "_genesis/constitution.yaml".to_string(),
        ManagedEntry {
            managed_version: "3.5.0".to_string(),
            template_hash: constitution_managed_keys_hash(
                &fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap(),
            )
            .unwrap(),
            mode: ManagedMode::KeyManagedConstitution,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &initial_manifest).expect("write v3.5.0 manifest");

    // 3. `--dry-run` classifies all 4 UpgradeClass categories and writes ZERO files.
    let plan = plan_upgrade(&opts).expect("plan upgrade");
    assert_eq!(plan.from_version, "3.5.0");
    assert_eq!(plan.to_version, "3.6.0");
    assert_eq!(plan.semver_delta, SemverDelta::Minor);
    assert!(!ws.join(BACKUPS_REL_DIR).exists());
    assert!(plan.entries.iter().any(|e| {
        e.path == "scripts/cortex-scip-linux-sandbox.sh"
            && e.classification == UpgradeClass::SafeTemplateUpdate
    }));
    assert!(plan.entries.iter().any(|e| {
        e.path == "_genesis/constitution.yaml"
            && e.classification == UpgradeClass::SafeTemplateUpdate
    }));
    assert!(plan.entries.iter().any(|e| {
        e.path == "profiles/custom-edited.txt"
            && e.classification == UpgradeClass::ConflictNeedsMerge
    }));
    assert!(plan.entries.iter().any(|e| {
        e.path == "_cortex/decisions/001-user.md"
            && e.classification == UpgradeClass::UserDataPreserved
    }));
    assert!(plan.entries.iter().any(|e| {
        e.path == "docs/adr/ADR-0099-user.md"
            && e.classification == UpgradeClass::UserDataPreserved
    }));
    assert!(plan.entries.iter().any(|e| {
        e.path == ".cortex/rules/custom-rule.yml"
            && e.classification == UpgradeClass::UserDataPreserved
    }));
    assert!(plan.entries.iter().any(|e| {
        e.path == "_genesis/maintainers.toml"
            && e.classification == UpgradeClass::UserDataPreserved
    }));
    assert!(plan
        .entries
        .iter()
        .any(|e| e.classification == UpgradeClass::AdditiveSchemaMigration));
    assert_eq!(plan.pending_migrations.len(), 5);

    // 4. Apply upgrade via verified human approval token.
    let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("tty_pin_verified"))
        .expect("apply upgrade");
    assert_eq!(report.from_version, "3.5.0");
    assert_eq!(report.to_version, "3.6.0");
    assert_eq!(report.semver_delta, SemverDelta::Minor);
    assert!(!report.resumed_from_journal);
    assert_eq!(report.applied_migrations.len(), 5);

    // Verify pristine template updated atomically + kept 0755 mode.
    assert_eq!(
        fs::read_to_string(ws.join("scripts/cortex-scip-linux-sandbox.sh")).unwrap(),
        new_script
    );
    let script_mode = fs::symlink_metadata(ws.join("scripts/cortex-scip-linux-sandbox.sh"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(script_mode, 0o755);

    // Verify user-edited template was NEVER overwritten and `.cortex-merge` has 3-way conflict markers!
    assert_eq!(
        fs::read_to_string(ws.join("profiles/custom-edited.txt")).unwrap(),
        user_conf
    );
    let merge_preview =
        fs::read_to_string(ws.join("profiles/custom-edited.txt.cortex-merge")).unwrap();
    assert!(merge_preview.contains("<<<<<<< local (user)"));
    assert!(merge_preview.contains("line-a-user-edit"));
    assert!(merge_preview.contains("line-a-template-edit"));
    assert!(merge_preview.contains("line-c-new"));

    // Verify constitution key-level merge updated managed keys AND preserved user axiom verbatim!
    let merged_const = fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap();
    assert!(merged_const.contains("AX-USER-42"));
    assert!(merged_const.contains("Never overwrite user axioms during upgrade."));
    assert!(merged_const.contains("acme/exocortex"));
    assert!(merged_const.contains("schema_feature_flag"));
    assert!(merged_const.contains("3.4"));

    // Verify ALL explicit user data files are untouched.
    assert_eq!(
        fs::read_to_string(ws.join("_cortex/decisions/001-user.md")).unwrap(),
        "# User Decision\nKeep forever.\n"
    );
    assert_eq!(
        fs::read_to_string(ws.join("docs/adr/ADR-0099-user.md")).unwrap(),
        "# User ADR\nKeep forever.\n"
    );
    assert_eq!(
        fs::read_to_string(ws.join(".cortex/rules/custom-rule.yml")).unwrap(),
        "id: user-rule\n"
    );
    assert_eq!(
        fs::read_to_string(ws.join("_genesis/maintainers.toml")).unwrap(),
        "quorum_one_way_door = 1\n"
    );

    // Verify SQLite migrations 2, 3, 4, 5, & 6 applied AND user node row preserved.
    {
        let conn = Connection::open(&db_path).unwrap();
        assert_eq!(list_applied_migrations(&conn).unwrap().len(), 6);
        assert!(pending_migrations(&conn).unwrap().is_empty());
        let title: String = conn
            .query_row("SELECT title FROM nodes WHERE uid = 'USER-MEM-1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(title, "Preserve user data");
    }

    // Verify backup directory is out-of-tree under `$CORTEX_HOME/upgrades/<ws>/backups/` with mode `0700`,
    // ZERO `.cortex/backups` or `.cortex/upgrade-staging` inside the repo, and git guidance covers protected paths.
    assert!(report.backup_dir.starts_with(resolve_upgrade_backups_dir(&cortex_home, &ws)));
    assert!(!ws.join(BACKUPS_REL_DIR).exists());
    assert!(!ws.join(STAGING_REL_DIR).exists());
    let backup_mode = fs::symlink_metadata(&report.backup_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(backup_mode, 0o700);
    assert!(report.git_commit_guidance.contains("git add"));
    assert!(report.git_commit_guidance.contains(".cortex/managed.lock.json"));
    assert!(report.git_commit_guidance.contains("git commit -m"));

    // Verify manifest was rewritten with v3.6.0.
    let updated_manifest = load_manifest_nofollow(&ws).unwrap().unwrap();
    assert_eq!(updated_manifest.cortex_version, "3.6.0");

    // Verify journal reached Completed state under `$CORTEX_HOME/upgrades/<ws>/staging/journal.json`.
    let journal = load_journal_nofollow(&ws, &cortex_home).unwrap().unwrap();
    assert_eq!(journal.state, JournalState::Completed);

    // 5. Simulate tampered backup file -> rollback MUST fail closed with ChecksumMismatch (EXIT 74)
    //    and leave workspace files untouched!
    let backed_script = report
        .backup_dir
        .join("files/scripts/cortex-scip-linux-sandbox.sh");
    let orig_backed_bytes = fs::read(&backed_script).unwrap();
    fs::write(&backed_script, b"TAMPERED BACKUP").unwrap();
    let tamper_err = rollback_upgrade_verified(
        &opts,
        Some(&report.backup_id),
        HumanApproval::verified_tty("tty_pin_verified"),
    )
    .expect_err("tampered backup must fail closed");
    assert_eq!(tamper_err.exit_code().code(), CORTEX_ERR_CHECKSUM_MISMATCH);
    assert_eq!(
        fs::read_to_string(ws.join("scripts/cortex-scip-linux-sandbox.sh")).unwrap(),
        new_script
    );
    // Restore valid backup bytes and perform real rollback.
    fs::write(&backed_script, &orig_backed_bytes).unwrap();

    // 6. Verified rollback restores original v3.5.0 files, manifest, AND pre-migration SQLite DB!
    let rb = rollback_upgrade_verified(
        &opts,
        None,
        HumanApproval::verified_tty("tty_pin_verified"),
    )
    .expect("rollback must succeed");
    assert_eq!(rb.backup_id, report.backup_id);
    assert_eq!(
        fs::read_to_string(ws.join("scripts/cortex-scip-linux-sandbox.sh")).unwrap(),
        base_script
    );
    let restored_manifest = load_manifest_nofollow(&ws).unwrap().unwrap();
    assert_eq!(restored_manifest.cortex_version, "3.5.0");
    {
        let conn = Connection::open(&db_path).unwrap();
        assert_eq!(list_applied_migrations(&conn).unwrap().len(), 1);
        let title: String = conn
            .query_row("SELECT title FROM nodes WHERE uid = 'USER-MEM-1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(title, "Preserve user data");
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn upgrade_enforces_major_confirmation_downgrade_guard_journal_replay_and_active_daemon_lock() {
    let root = fresh_temp_dir("guards");
    let ws = root.join("ws");
    let ch = root.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();

    fs::create_dir_all(ws.join("profiles")).unwrap();
    fs::write(ws.join("profiles/a.txt"), "v1\n").unwrap();
    let mut m = ManagedLockManifest::new("3.5.0");
    m.entries.insert(
        "profiles/a.txt".to_string(),
        ManagedEntry {
            managed_version: "3.5.0".to_string(),
            template_hash: sha256_hex(b"v1\n"),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &m).unwrap();

    let mut cat = BTreeMap::new();
    cat.insert(
        "profiles/a.txt".to_string(),
        CanonicalTemplate {
            rel_path: "profiles/a.txt".to_string(),
            mode: ManagedMode::FullTemplate,
            file_mode: 0o644,
            content: b"v2\n".to_vec(),
            template_hash: sha256_hex(b"v2\n"),
        },
    );

    // 1. N-1 downgrade guard: binary 3.4.0 on workspace 3.5.0 refuses with "upgrade your binary".
    let mut down_opts = UpgradeOptions::new(ws.clone(), ch.clone());
    down_opts.target_version_override = Some("3.4.0".to_string());
    down_opts.catalog_override = Some(cat.clone());
    down_opts.skip_db = true;
    let down_plan = plan_upgrade(&down_opts).unwrap();
    assert_eq!(down_plan.semver_delta, SemverDelta::Downgrade);
    let down_err = apply_upgrade_verified(&down_opts, HumanApproval::verified_tty("tty"))
        .expect_err("downgrade must fail");
    assert!(matches!(down_err, UpgradeError::BinaryOlderThanWorkspace(_)));
    assert!(down_err.to_string().contains("upgrade your binary"));

    // 2. Active daemon UDS socket guard: refuse apply while listener is active.
    let sock_path = ch.join("daemon.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind test uds socket");
    let mut sock_opts = UpgradeOptions::new(ws.clone(), ch.clone());
    sock_opts.socket_override = Some(sock_path.clone());
    sock_opts.target_version_override = Some("3.6.0".to_string());
    sock_opts.catalog_override = Some(cat.clone());
    sock_opts.skip_db = true;
    let daemon_err = apply_upgrade_verified(&sock_opts, HumanApproval::verified_tty("tty"))
        .expect_err("active daemon must block upgrade");
    assert!(matches!(daemon_err, UpgradeError::DaemonActive(_)));
    drop(listener);
    let _ = fs::remove_file(&sock_path);

    // 3. Major upgrade (3.5.0 -> 4.0.0) refuses without `--confirm-major 4.0.0`, succeeds with it.
    let mut maj_opts = UpgradeOptions::new(ws.clone(), ch.clone());
    maj_opts.target_version_override = Some("4.0.0".to_string());
    maj_opts.catalog_override = Some(cat.clone());
    maj_opts.skip_db = true;
    let maj_err = apply_upgrade_verified(&maj_opts, HumanApproval::verified_tty("tty"))
        .expect_err("major without confirmation must fail");
    assert!(matches!(maj_err, UpgradeError::MajorConfirmationRequired(_)));

    // 4. Crash-safe journal replay: seed an incomplete journal with the matching `upgrade_id`
    //    and verify apply resumes cleanly without failing!
    let preview = plan_upgrade(&maj_opts).unwrap();
    let mut partial = cortex_cli::upgrade::UpgradeJournal::new(
        &preview.from_version,
        &preview.to_version,
        &preview.manifest_hash,
        "manual-backup-id",
    );
    partial.transition(JournalState::FilesApplied);
    save_journal_nofollow(&ws, &ch, &partial).unwrap();
    assert!(resolve_upgrade_journal_path(&ch, &ws).is_file());
    assert!(!ws.join(JOURNAL_REL_PATH).exists());

    maj_opts.confirm_major = Some("4.0.0".to_string());
    let resumed = apply_upgrade_verified(&maj_opts, HumanApproval::verified_tty("tty"))
        .expect("idempotent resume must succeed");
    assert!(resumed.resumed_from_journal);
    assert_eq!(fs::read_to_string(ws.join("profiles/a.txt")).unwrap(), "v2\n");
    assert_eq!(load_manifest_nofollow(&ws).unwrap().unwrap().cortex_version, "4.0.0");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn upgrade_and_service_cli_enforce_subagent_quarantine_and_tty_gates() {
    let root = fresh_temp_dir("cli-gates");
    let ws = root.join("ws");
    let ch = root.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();

    // 1. Subagent `CORTEX_ORIGIN_TRACE_ID` blocks `cortex upgrade --dry-run` with EXIT 78!
    let sub_dry = Command::new(cortex_bin())
        .args(["upgrade", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .arg("--dry-run")
        .env("CORTEX_ORIGIN_TRACE_ID", "agent-sub-99")
        .output()
        .expect("run upgrade --dry-run");
    assert_eq!(sub_dry.status.code(), Some(POLICY_TAMPER_DETECTED as i32));

    // 2. Non-subagent `cortex upgrade --dry-run --json` succeeds with EXIT 0 and writes 0 files.
    let ok_dry = Command::new(cortex_bin())
        .args(["upgrade", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .args(["--dry-run", "--json"])
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("run upgrade --dry-run --json");
    assert_eq!(ok_dry.status.code(), Some(EXIT_OK as i32));
    let parsed: Value = serde_json::from_slice(&ok_dry.stdout).expect("valid dry-run json");
    assert_eq!(parsed["manifest_present"], false);
    assert!(!ws.join(MANIFEST_REL_PATH).exists());

    // 3. `cortex service install --dry-run` works from human shell without writing, and is blocked
    //    with EXIT 78 from subagent shells!
    let svc_sub = Command::new(cortex_bin())
        .args(["service", "install", "--dry-run"])
        .env("CORTEX_ORIGIN_TRACE_ID", "agent-sub-99")
        .output()
        .expect("run service subagent");
    assert_eq!(svc_sub.status.code(), Some(POLICY_TAMPER_DETECTED as i32));

    let fake_home = root.join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let svc_dry = Command::new(cortex_bin())
        .args(["service", "install", "--dry-run", "--cortex-home"])
        .arg(&ch)
        .env("HOME", &fake_home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("run service install --dry-run");
    assert_eq!(svc_dry.status.code(), Some(EXIT_OK as i32));
    let stdout = String::from_utf8_lossy(&svc_dry.stdout);
    if cfg!(target_os = "macos") {
        assert!(stdout.contains("com.cortex.serve"));
        assert!(stdout.contains("--socket"));
        assert!(stdout.contains("<key>KeepAlive</key>"));
        assert!(!stdout.contains("<key>Sockets</key>"));
    } else {
        assert!(stdout.contains("--systemd-notify"));
        assert!(stdout.contains("SocketMode=0600"));
    }
    assert!(!fake_home.join("Library/LaunchAgents/com.cortex.serve.plist").exists());
    assert!(!fake_home.join(".config/systemd/user/cortex-serve.service").exists());

    // 4. Both macOS (user-owned LaunchAgent) and Linux (systemd socket activation) unit renderers match specs.
    let plist = render_macos_launchd_plist(
        Path::new("/usr/local/bin/cortex"),
        Path::new("/Users/dev/.cortex"),
        Path::new("/Users/dev/.cortex/run/daemon.sock"),
    );
    assert!(plist.contains("<string>com.cortex.serve</string>"));
    assert!(plist.contains("<string>--socket</string>"));
    assert!(plist.contains("<string>/Users/dev/.cortex/run/daemon.sock</string>"));
    assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));
    assert!(plist.contains("<key>ProcessType</key>\n    <string>Interactive</string>"));
    assert!(plist.contains("<key>Umask</key>\n    <integer>63</integer>"));
    assert!(
        !plist.contains("<key>Sockets</key>"),
        "macOS LaunchAgent must bind UDS under user UID, not launchd PID 1 UID 0"
    );

    let (sock_unit, svc_unit) = render_linux_systemd_units(
        Path::new("/usr/local/bin/cortex"),
        Path::new("/home/dev/.cortex"),
        Path::new("/home/dev/.cortex/run/daemon.sock"),
    );
    assert!(sock_unit.contains("ListenStream=/home/dev/.cortex/run/daemon.sock"));
    assert!(sock_unit.contains("SocketMode=0600"));
    assert!(svc_unit.contains("Type=notify"));
    assert!(svc_unit.contains("--systemd-notify"));

    let units = build_service_units(
        ServicePlatform::MacOsLaunchd,
        &fake_home,
        Path::new("/usr/local/bin/cortex"),
        &ch,
        &ch.join("run/daemon.sock"),
    );
    assert_eq!(units.len(), 1);
    let status_rep = inspect_service_status(
        ServicePlatform::MacOsLaunchd,
        &fake_home,
        &ch,
        &ch.join("run/daemon.sock"),
    );
    assert!(!status_rep.installed);
    assert!(!status_rep.daemon_listening);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn doc10_template_drift_and_doc11_path_shadowing_cover_ok_warn_and_tamper() {
    let root = fresh_temp_dir("doc10-doc11");
    let ws = root.join("ws");
    let ch = root.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();

    // --- DOC-10 ---
    // 1. Legacy workspace lacking `managed.lock.json` -> `warn`, exit code stays `0`!
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::write(ws.join("_genesis/constitution.yaml"), "version: \"3.3\"\n").unwrap();
    let mut fail = None;
    let legacy = run_doc10_template_drift_check(&ws, Some("3.6.0"), &mut fail);
    assert_eq!(legacy.check.id, "DOC-10");
    assert_eq!(legacy.check.status, "warn");
    assert!(fail.is_none());
    assert!(legacy.check.remediation.as_deref().unwrap().contains("--adopt --dry-run"));

    // 2. Valid up-to-date manifest -> `ok`.
    fs::create_dir_all(ws.join("profiles")).unwrap();
    fs::write(ws.join("profiles/t.txt"), "clean\n").unwrap();
    let mut m = ManagedLockManifest::new("3.6.0");
    m.entries.insert(
        "profiles/t.txt".to_string(),
        ManagedEntry {
            managed_version: "3.6.0".to_string(),
            template_hash: sha256_hex(b"clean\n"),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &m).unwrap();
    let mut fail = None;
    let ok_res = run_doc10_template_drift_check(&ws, Some("3.6.0"), &mut fail);
    assert_eq!(ok_res.check.status, "ok");
    assert!(fail.is_none());

    // 3. Minor update available (3.6.0 -> 3.7.0) -> `warn`, exit code stays `0`!
    let mut fail = None;
    let minor_res = run_doc10_template_drift_check(&ws, Some("3.7.0"), &mut fail);
    assert_eq!(minor_res.check.status, "warn");
    assert!(minor_res.check.detail.contains("minor"));
    assert!(fail.is_none());

    // 4. Older binary (N-1: binary 3.5.0 < managed 3.6.0) -> `warn`, exit code stays `0`!
    let mut fail = None;
    let n1_res = run_doc10_template_drift_check(&ws, Some("3.5.0"), &mut fail);
    assert_eq!(n1_res.check.status, "warn");
    assert!(n1_res.check.detail.contains("downgrade"));
    assert!(n1_res.check.remediation.as_deref().unwrap().contains("upgrade your binary"));
    assert!(fail.is_none());

    // 5. Hash drift -> `warn`, exit code stays `0`!
    fs::write(ws.join("profiles/t.txt"), "edited\n").unwrap();
    let mut fail = None;
    let drift_res = run_doc10_template_drift_check(&ws, Some("3.6.0"), &mut fail);
    assert_eq!(drift_res.check.status, "warn");
    assert!(drift_res.check.detail.contains("profiles/t.txt"));
    assert!(fail.is_none());

    // 6. Malformed or symlinked `managed.lock.json` -> `failed` (`EXIT 78`)!
    fs::write(ws.join(MANIFEST_REL_PATH), "{broken").unwrap();
    let mut fail = None;
    let malformed = run_doc10_template_drift_check(&ws, Some("3.6.0"), &mut fail);
    assert_eq!(malformed.check.status, "failed");
    assert_eq!(fail.unwrap().0.code(), POLICY_TAMPER_DETECTED);

    let outside = root.join("outside.json");
    fs::write(&outside, "{}").unwrap();
    fs::remove_file(ws.join(MANIFEST_REL_PATH)).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join(MANIFEST_REL_PATH)).unwrap();
    let doc_report = execute_doctor_checks(&DoctorOptions {
        workspace: ws.clone(),
        cortex_home: ch.clone(),
        socket_override: None,
        heavy_inits: 0,
    });
    assert_eq!(doc_report.exit_code, POLICY_TAMPER_DETECTED);
    assert_eq!(doc_report.heavy_inits, 0);
    assert!(doc_report.checks.iter().any(|c| c.id == "DOC-10" && c.status == "failed"));
    assert!(doc_report.checks.iter().any(|c| c.id == "DOC-11"));

    // --- DOC-11 (`PATH` Binary Shadowing) ---
    let bin_a = root.join("bin_a");
    let bin_b = root.join("bin_b");
    let bin_link = root.join("bin_link");
    let bin_slow = root.join("bin_slow");
    for d in [&bin_a, &bin_b, &bin_link, &bin_slow] {
        fs::create_dir_all(d).unwrap();
    }
    let write_fake_bin = |path: &Path, body: &str| {
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    write_fake_bin(&bin_a.join("cortex"), "#!/bin/sh\necho 'cortex 3.5.0'\n");
    write_fake_bin(&bin_b.join("cortex"), "#!/bin/sh\necho 'cortex 3.6.0'\n");
    std::os::unix::fs::symlink(bin_a.join("cortex"), bin_link.join("cortex")).unwrap();
    write_fake_bin(&bin_slow.join("cortex"), "#!/bin/sh\nexec sleep 10\n");

    // Duplicate PATH entries + symlink pointing to the SAME canonical binary MUST be `ok`!
    let same_path = std::env::join_paths([&bin_a, &bin_a, &bin_link]).unwrap();
    let ok_doc11 = run_doc11_path_shadowing_check(Some(same_path.as_os_str()));
    assert_eq!(ok_doc11.check.id, "DOC-11");
    assert_eq!(ok_doc11.check.status, "ok");
    assert_eq!(ok_doc11.binaries.len(), 1);
    assert_eq!(ok_doc11.binaries[0].version_output, "cortex 3.5.0");

    // Two distinct binaries -> `warn` (with both paths, versions, and remediation).
    let shadow_path = std::env::join_paths([&bin_a, &bin_b]).unwrap();
    let warn_doc11 = run_doc11_path_shadowing_check(Some(shadow_path.as_os_str()));
    assert_eq!(warn_doc11.check.status, "warn");
    assert_eq!(warn_doc11.binaries.len(), 2);
    assert!(warn_doc11.check.detail.contains("cortex 3.5.0"));
    assert!(warn_doc11.check.detail.contains("cortex 3.6.0"));
    assert!(warn_doc11.check.remediation.is_some());

    // Bounded timeout on hanging `--version` binary (deterministic 500ms probe).
    let start = Instant::now();
    let slow_path = OsString::from(bin_slow.as_os_str());
    let slow_doc11 = run_doc11_path_shadowing_check_with_timeout(
        Some(slow_path.as_os_str()),
        Duration::from_millis(500),
    );
    assert!(start.elapsed() < Duration::from_secs(4));
    assert!(slow_doc11.binaries[0].version_output.contains("timeout"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn status_and_mcp_stdio_offline_hints_and_pre_invocation_drift_dedup() {
    let root = fresh_temp_dir("hints-dedup");
    let ws = root.join("ws");
    let ch = root.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();

    // 1. `cortex status` offline error suggests `cortex serve` or `cortex service install`.
    let status_out = Command::new(cortex_bin())
        .args(["status", "--workspace"])
        .arg(&ws)
        .args(["--socket"])
        .arg(ch.join("missing.sock"))
        .output()
        .expect("run status offline");
    assert_ne!(status_out.status.code(), Some(EXIT_OK as i32));
    let status_err = String::from_utf8_lossy(&status_out.stderr);
    assert!(status_err.contains("cortex serve"));
    assert!(status_err.contains("cortex service install"));

    // 2. `mcp-stdio` offline `tools/call` hints `cortex serve` or `cortex service install`.
    let rt = build_tokio_runtime(1).expect("tokio rt");
    let mcp_cfg = McpBridgeConfig {
        socket_path: ch.join("missing.sock"),
        workspace_dir: ws.clone(),
        env_egress_mode: None,
        local_endpoint_verified: false,
        env_origin_trace_id: None,
        rpc_timeout: Duration::from_secs(1),
    };
    let reply = rt
        .block_on(handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "recall_context",
                    "arguments": { "query": "architecture" }
                }
            }),
            &mcp_cfg,
        ))
        .expect("mcp reply");
    let err_msg = reply["error"]["message"].as_str().unwrap_or("");
    assert!(err_msg.contains("cortex serve"));
    assert!(err_msg.contains("cortex service install"));

    // 3. `PreInvocation` passive once-per-session drift notice (HMAC-authenticated `0700` dedup).
    fs::create_dir_all(ws.join("profiles")).unwrap();
    fs::write(ws.join("profiles/a.txt"), "drifted\n").unwrap();
    let mut m = ManagedLockManifest::new("3.4.0");
    m.entries.insert(
        "profiles/a.txt".to_string(),
        ManagedEntry {
            managed_version: "3.4.0".to_string(),
            template_hash: sha256_hex(b"original\n"),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &m).unwrap();

    // First call for session A emits notice suggesting `cortex upgrade --dry-run`.
    let first = format_drift_notice_once_for_workspace(&ws, Some("sess-drift-A"));
    assert!(first.as_deref().is_some_and(|s| s.contains("cortex upgrade --dry-run")));
    // Second call for same session A is deduplicated (`None`).
    let second = format_drift_notice_once_for_workspace(&ws, Some("sess-drift-A"));
    assert!(second.is_none());
    // Distinct session B emits once.
    let other_sess = format_drift_notice_once_for_workspace(&ws, Some("sess-drift-B"));
    assert!(other_sess.as_deref().is_some_and(|s| s.contains("cortex upgrade --dry-run")));

    // Also test adopting a real v3.5.0 template file (`profiles/.srt-settings.json` hash match).
    let adopt_ws = root.join("adopt-ws");
    fs::create_dir_all(adopt_ws.join("profiles")).unwrap();
    fs::write(
        adopt_ws.join("profiles/.srt-settings.json"),
        cortex_cli::orchestrate::CANONICAL_SRT_SETTINGS_JSON,
    )
    .unwrap();
    let mut adopt_opts = UpgradeOptions::new(adopt_ws.clone(), ch.clone());
    adopt_opts.skip_db = true;
    let adopted = adopt_workspace_verified(&adopt_opts, HumanApproval::verified_tty("tty"))
        .expect("adopt canonical");
    assert_eq!(adopted.adopted_entries.len(), 1);
    assert_eq!(adopted.adopted_entries[0].status, "adopted_current_pristine");
    // Once up-to-date, drift notice returns `None`.
    assert!(format_drift_notice_once_for_workspace(&adopt_ws, Some("sess-clean")).is_none());

    // 4. End-to-end `cortex hook-agy pre-invocation` subprocess emits drift notice once on stderr
    //    without blocking (`EXIT 0`) and suppresses on the second turn of the same session.
    let hook_payload = json!({
        "cwd": ws.to_string_lossy(),
        "conversationId": "agy-sess-drift-1",
        "lastUserInput": "check drift notice"
    })
    .to_string();
    let run_hook = |payload: &str| {
        let mut child = Command::new(cortex_bin())
            .args(["hook-agy", "pre-invocation", "--socket"])
            .arg(ch.join("missing.sock"))
            .env("CORTEX_HOME", &ch)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn hook-agy");
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(payload.as_bytes()).unwrap();
        }
        child.wait_with_output().expect("wait hook-agy")
    };
    let h1 = run_hook(&hook_payload);
    assert_eq!(h1.status.code(), Some(EXIT_OK as i32));
    assert!(
        String::from_utf8_lossy(&h1.stderr).contains("cortex upgrade --dry-run"),
        "expected passive drift notice on stderr, got: {}",
        String::from_utf8_lossy(&h1.stderr)
    );
    let h2 = run_hook(&hook_payload);
    assert_eq!(h2.status.code(), Some(EXIT_OK as i32));
    assert!(
        !String::from_utf8_lossy(&h2.stderr).contains("cortex upgrade --dry-run"),
        "expected second turn of same session to be deduplicated, got: {}",
        String::from_utf8_lossy(&h2.stderr)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn upgrade_conflicting_journal_clean_3way_merge_and_no_tty_fail_closed() {
    let root = fresh_temp_dir("journal-3way-tty");
    let ws = root.join("ws");
    let ch = root.join("ch");
    fs::create_dir_all(ws.join("profiles")).unwrap();
    fs::create_dir_all(&ch).unwrap();

    // Non-overlapping 3-way merge: user edited line 1, template updated line 4.
    let base = "line1\nline2\nline3\nline4\n";
    let user = "line1-custom\nline2\nline3\nline4\n";
    let next = "line1\nline2\nline3\nline4-v36\n";
    fs::write(ws.join("profiles/clean.txt"), user).unwrap();

    let mut m = ManagedLockManifest::new("3.5.0");
    m.entries.insert(
        "profiles/clean.txt".to_string(),
        ManagedEntry {
            managed_version: "3.5.0".to_string(),
            template_hash: sha256_hex(base.as_bytes()),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &m).unwrap();

    let mut cat = BTreeMap::new();
    cat.insert(
        "profiles/clean.txt".to_string(),
        CanonicalTemplate {
            rel_path: "profiles/clean.txt".to_string(),
            mode: ManagedMode::FullTemplate,
            file_mode: 0o644,
            content: next.as_bytes().to_vec(),
            template_hash: sha256_hex(next.as_bytes()),
        },
    );

    let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
    opts.target_version_override = Some("3.6.0".to_string());
    opts.catalog_override = Some(cat);
    opts.skip_db = true;
    opts.extra_historical_bases.insert(
        "profiles/clean.txt".to_string(),
        vec![(
            "3.5.0".to_string(),
            sha256_hex(base.as_bytes()),
            Some(base.to_string()),
        )],
    );

    // 1. Conflicting incomplete journal (different upgrade_id) refuses with JournalConflict.
    let conflicting = cortex_cli::upgrade::UpgradeJournal::new(
        "3.4.0",
        "3.5.0",
        sha256_hex(b"other-manifest"),
        "old-backup-id",
    );
    save_journal_nofollow(&ws, &ch, &conflicting).unwrap();
    let j_err = apply_upgrade_verified(&opts, HumanApproval::verified_tty("tty"))
        .expect_err("conflicting incomplete journal must block apply");
    assert!(matches!(j_err, UpgradeError::JournalConflict(_)));
    let _ = fs::remove_file(resolve_upgrade_journal_path(&ch, &ws));

    // 2. Clean 3-way merge writes `.cortex-merge` with zero conflict markers and keeps original intact!
    let rep = apply_upgrade_verified(&opts, HumanApproval::verified_tty("tty")).expect("apply");
    assert_eq!(rep.merge_files.len(), 1);
    assert!(!rep.merge_files[0].had_conflict_markers);
    assert_eq!(fs::read_to_string(ws.join("profiles/clean.txt")).unwrap(), user);
    assert_eq!(
        fs::read_to_string(ws.join("profiles/clean.txt.cortex-merge")).unwrap(),
        "line1-custom\nline2\nline3\nline4-v36\n"
    );

    // 3. Mutating CLI `cortex upgrade` / `--adopt` / `--rollback` and `cortex service install`
    //    without a controlling `/dev/tty` MUST fail closed (`EXIT 78`).
    for args in [
        vec!["upgrade", "--workspace"],
        vec!["upgrade", "--adopt", "--workspace"],
        vec!["upgrade", "--rollback", "--workspace"],
    ] {
        let mut cmd = Command::new(cortex_bin());
        cmd.args(&args)
            .arg(&ws)
            .args(["--cortex-home"])
            .arg(&ch)
            .env_remove("CORTEX_ORIGIN_TRACE_ID");
        let out = pty_helper::run_headless_no_tty(&mut cmd);
        assert_eq!(
            out.status.code(),
            Some(POLICY_TAMPER_DETECTED as i32),
            "expected EXIT 78 without TTY for {args:?}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let mut svc_cmd = Command::new(cortex_bin());
    svc_cmd
        .args(["service", "install", "--cortex-home"])
        .arg(&ch)
        .env_remove("CORTEX_ORIGIN_TRACE_ID");
    let svc_out = pty_helper::run_headless_no_tty(&mut svc_cmd);
    assert_eq!(
        svc_out.status.code(),
        Some(POLICY_TAMPER_DETECTED as i32),
        "expected EXIT 78 without TTY for cortex service install, stderr={}",
        String::from_utf8_lossy(&svc_out.stderr)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn provisional_adr_scan_surfaces_unsealed_adrs_in_doctor_and_status_without_failing_ci() {
    let root = fresh_temp_dir("provisional-adrs");
    let ws = root.join("ws");
    let ch = root.join("ch");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::create_dir_all(&ch).unwrap();

    // 1. Unsealed PROVISIONAL ADR -> MUST be flagged.
    fs::write(
        ws.join("docs/adr/ADR-0001-draft.md"),
        "---\nuid: \"ADR-0001\"\ntitle: \"Draft Upgrade\"\nepistemic_status: \"PROVISIONAL\"\n---\n\n# Draft\n",
    )
    .unwrap();

    // 2. Properly stamped HUMAN_VERIFIED ADR -> MUST NOT be flagged.
    fs::write(
        ws.join("docs/adr/ADR-0002-sealed.md"),
        "---\nuid: \"ADR-0002\"\ntitle: \"Sealed Decision\"\nepistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n---\n\n# Sealed\n",
    )
    .unwrap();

    // 3. HUMAN_VERIFIED ADR missing stamped_blake3/body_blake3 in `_cortex/decisions/` -> MUST be flagged.
    fs::write(
        ws.join("_cortex/decisions/003-unstamped.md"),
        "---\nuid: \"DEC-003\"\ntitle: \"Unstamped Decision\"\nepistemic_status: \"HUMAN_VERIFIED\"\n---\n\n# Missing stamp\n",
    )
    .unwrap();

    // 4. Symlinked `.md` file -> MUST be safely skipped by `O_NOFOLLOW` without crashing or following.
    let outside = root.join("outside-secret.md");
    fs::write(&outside, "---\nepistemic_status: PROVISIONAL\n---\nsecret\n").unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("docs/adr/ADR-9999-symlink.md")).unwrap();

    let found = cortex_cli::upgrade::scan_pending_provisional_adrs_nofollow(&ws);
    let paths: Vec<&str> = found.iter().map(|a| a.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "docs/adr/ADR-0001-draft.md",
            "_cortex/decisions/003-unstamped.md"
        ]
    );
    assert!(!paths.contains(&"docs/adr/ADR-0002-sealed.md"));
    assert!(!paths.contains(&"docs/adr/ADR-9999-symlink.md"));
    assert!(
        found[0]
            .remediation
            .contains("git add docs/adr/ADR-0001-draft.md && cortex adr stamp --staged")
    );

    // 5. `cortex doctor` (`DOC-10`) surfaces pending provisional ADRs passively with exit_code == 0.
    let doc = execute_doctor_checks(&DoctorOptions {
        workspace: ws.clone(),
        cortex_home: ch.clone(),
        socket_override: None,
        heavy_inits: 0,
    });
    assert_eq!(doc.exit_code, EXIT_OK);
    assert_eq!(doc.pending_provisional_adrs.len(), 2);
    let doc10 = doc.checks.iter().find(|c| c.id == "DOC-10").expect("DOC-10");
    assert!(doc10.detail.contains("pending_provisional_adrs=2"));
    assert!(doc10.detail.contains("docs/adr/ADR-0001-draft.md"));
    assert!(
        doc10
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("git add docs/adr/ADR-0001-draft.md && cortex adr stamp --staged")
    );

    // 6. `cortex status` JSON & text helpers include `pending_provisional_adrs` + remediation hint.
    let dummy_st = cortex_cli::ipc::DaemonStatusResponse {
        version: "3.5.0".to_string(),
        build_version: "3.5.0".to_string(),
        git_sha: "ca049acd6a".to_string(),
        protocol_version: "3.3.0-FINAL".to_string(),
        schema_version: "3.3.0-FINAL".to_string(),
        model_id: "test-model".to_string(),
        embedder_mode: None,
        effective_egress_mode: "cloud_llm".to_string(),
        bound_namespace: "ws:test".to_string(),
        active_nodes: 3,
        uptime_secs: 42,
    };
    let drift = cortex_cli::upgrade::summarize_workspace_drift(&ws, None);
    let status_json = cortex_cli::commands::daemon::build_status_json_value(&dummy_st, &drift, &found);
    assert_eq!(
        status_json["pending_provisional_adrs"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        status_json["pending_provisional_adrs"][0]["path"],
        "docs/adr/ADR-0001-draft.md"
    );
    let status_lines = cortex_cli::commands::daemon::format_status_workspace_lines(&drift, &found);
    let rendered_status = status_lines.join("\n");
    assert!(rendered_status.contains("pending_provisional_adrs: 2 unsealed ADR(s)"));
    assert!(
        rendered_status
            .contains("git add docs/adr/ADR-0001-draft.md && cortex adr stamp --staged")
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v360_historical_hashes_cover_changed_templates_and_rules_stay_under_budget() {
    use cortex_cli::harnesses::skills_templates::{
        render_harness_rules_md, render_root_agents_md, ANTIGRAVITY_AGENTS_MD, CLAUDE_RULES_MD,
        CURSOR_RULES_MDC, GEMINI_RULES_MD, SKILL_CORTEX_DIAGNOSTICS_MD, SKILL_CORTEX_WORKFLOW_MD,
    };
    use cortex_cli::harnesses::{BootstrapOptions, HarnessId};
    use cortex_cli::upgrade::{HISTORICAL_V360_HASHES, match_historical_template};

    // 1. All always-loaded rule templates MUST stay strictly <= 2400 bytes (`D4`/`D8`) and include
    //    `grant` in the prohibited CLI list + `cortex_request_access`.
    for lean in [false, true] {
        let opts = BootstrapOptions {
            lean_profile: lean,
            ..BootstrapOptions::default()
        };
        let root_md = render_root_agents_md(&opts);
        assert!(root_md.len() <= 2400, "root AGENTS.md (lean={lean}) len={}", root_md.len());
        assert!(root_md.contains("grant"));
        assert!(root_md.contains("cortex_request_access"));
        for h in [
            HarnessId::Antigravity,
            HarnessId::Claude,
            HarnessId::Cursor,
            HarnessId::OpenCode,
            HarnessId::Pi,
            HarnessId::GeminiLegacy,
        ] {
            let md = render_harness_rules_md(h, &opts);
            assert!(md.len() <= 2400, "{h:?} rules (lean={lean}) len={}", md.len());
            assert!(md.contains("grant"));
            assert!(md.contains("cortex_request_access"));
        }
    }
    for (label, text) in [
        ("ANTIGRAVITY_AGENTS_MD", ANTIGRAVITY_AGENTS_MD),
        ("CLAUDE_RULES_MD", CLAUDE_RULES_MD),
        ("CURSOR_RULES_MDC", CURSOR_RULES_MDC),
        ("GEMINI_RULES_MD", GEMINI_RULES_MD),
    ] {
        assert!(text.len() <= 2400, "{label} len={}", text.len());
        assert!(text.contains("grant"));
        assert!(text.contains("cortex_request_access"));
    }
    assert!(SKILL_CORTEX_WORKFLOW_MD.contains("TIER1_CORTEX_INVARIANT"));
    assert!(SKILL_CORTEX_WORKFLOW_MD.contains("TIER0_MANAGED_TEMPLATE"));
    assert!(SKILL_CORTEX_WORKFLOW_MD.contains("TIER2_GRANTABLE"));
    assert!(SKILL_CORTEX_WORKFLOW_MD.contains("TIER2_SENSITIVE_BREAK_GLASS"));
    assert!(SKILL_CORTEX_DIAGNOSTICS_MD.contains("DOC-12"));

    // 2. All changed v3.6.0 templates MUST resolve via `match_historical_template` to version `3.6.0`.
    let empty_extra = BTreeMap::new();
    for expected_path in [
        ".agents/plugins/cortex-os/plugin.json",
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md",
        ".opencode/plugins/cortex-os.ts",
        ".pi/extensions/cortex-os.ts",
    ] {
        let (_, hash) = HISTORICAL_V360_HASHES
            .iter()
            .find(|(p, _)| *p == expected_path)
            .unwrap_or_else(|| panic!("missing HISTORICAL_V360_HASHES entry for {expected_path}"));
        let matched = match_historical_template(expected_path, hash, &empty_extra)
            .unwrap_or_else(|| panic!("match_historical_template failed for {expected_path}"));
        assert_eq!(matched.0, "3.6.0");
    }
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn v371_out_of_tree_backups_staging_stop_gate_clean_and_legacy_rollback_fallback() {
    use cortex_cli::harnesses::stop_gate::snapshot_working_tree_tier1_violation_details;
    use cortex_cli::upgrade::{
        BACKUP_MANIFEST_FILENAME, BackupFileEntry, BackupManifest, WorkspaceDriftStatus,
        historical_template_records, resolve_upgrade_staging_dir,
        summarize_workspace_drift_with_cortex_home,
    };

    let root = fresh_temp_dir("v371-oot-upgrade");
    let fake_home = root.join("home");
    let ch = fake_home.join(".cortex");
    let ws = root.join("repo");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();

    // Initialize a real git repository so `ws_stem` resolves via common_git_dir and `stop_gate` works.
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&ws)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Cortex Test")
            .env("GIT_AUTHOR_EMAIL", "test@cortex.local")
            .env("GIT_COMMITTER_NAME", "Cortex Test")
            .env("GIT_COMMITTER_EMAIL", "test@cortex.local")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-b", "main"]);

    // Seed verbatim v3.7.0 `plugin.json` plus unchanged `profiles/.srt-settings.json` and `_genesis/constitution.yaml`.
    let v370_plugin_json = concat!(
        "{\n",
        "  \"author\": {\n",
        "    \"name\": \"Matrix Engineering Team\"\n",
        "  },\n",
        "  \"description\": \"Neuro-Symbolic Exocortex, Hybrid Memory Broker & Stateless PR Governance Kernel for Google Antigravity (`agy` CLI, IDE & 2.0).\",\n",
        "  \"displayName\": \"CORTEX-OS Exocortex & Governance\",\n",
        "  \"name\": \"cortex-os\",\n",
        "  \"repository\": \"https://github.com/cortex-os/cortex-os\",\n",
        "  \"suggestedPrompts\": [\n",
        "    \"Recall verified architectural decisions before modifying a core module\",\n",
        "    \"Run cortex_steelman_challenge on a proposed one-way-door schema change\",\n",
        "    \"Explain unfamiliar module invariants with cortex_socratic_explain\"\n",
        "  ],\n",
        "  \"version\": \"3.7.0\"\n",
        "}\n"
    );
    let v370_plugin_sha = sha256_hex(v370_plugin_json.as_bytes());
    assert_eq!(
        HISTORICAL_V370_HASHES
            .iter()
            .find(|(p, _)| *p == ".agents/plugins/cortex-os/plugin.json")
            .map(|(_, h)| *h),
        Some(v370_plugin_sha.as_str()),
        "HISTORICAL_V370_HASHES must match exact v3.7.0 plugin.json SHA-256"
    );
    assert_eq!(
        match_historical_template(
            ".agents/plugins/cortex-os/plugin.json",
            &v370_plugin_sha,
            &BTreeMap::new()
        )
        .map(|(v, _)| v),
        Some("3.7.0".to_string())
    );
    assert!(
        historical_template_records()
            .iter()
            .any(|r| r.rel_path == ".agents/plugins/cortex-os/plugin.json" && r.version == "3.7.0")
    );

    fs::create_dir_all(ws.join(".agents/plugins/cortex-os")).unwrap();
    fs::write(ws.join(".agents/plugins/cortex-os/plugin.json"), v370_plugin_json).unwrap();
    fs::create_dir_all(ws.join("profiles")).unwrap();
    fs::write(
        ws.join("profiles/.srt-settings.json"),
        cortex_cli::orchestrate::CANONICAL_SRT_SETTINGS_JSON,
    )
    .unwrap();
    seed_user_data(&ws);
    // Replace dummy `.cortex/rules/custom-rule.yml` with a valid ast-grep rule so `stop_gate`
    // evaluates the full repository cleanly with zero policy-parse errors.
    fs::write(
        ws.join(".cortex/rules/custom-rule.yml"),
        "id: user-rule\nlanguage: rust\nseverity: error\nmessage: custom\nrule:\n  pattern: forbidden_dummy_call()\n",
    )
    .unwrap();

    // Build a manifest matching the real v3.6.0 -> v3.7.0 friction scenario:
    // unchanged `profiles/.srt-settings.json` was left at 3.6.0, `plugin.json` at 3.7.0.
    let mut m = ManagedLockManifest::new("3.7.0");
    m.entries.insert(
        ".agents/plugins/cortex-os/plugin.json".to_string(),
        ManagedEntry {
            managed_version: "3.7.0".to_string(),
            template_hash: v370_plugin_sha.clone(),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    m.entries.insert(
        "profiles/.srt-settings.json".to_string(),
        ManagedEntry {
            managed_version: "3.6.0".to_string(),
            template_hash: sha256_hex(cortex_cli::orchestrate::CANONICAL_SRT_SETTINGS_JSON.as_bytes()),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    m.entries.insert(
        "_genesis/constitution.yaml".to_string(),
        ManagedEntry {
            managed_version: "3.6.0".to_string(),
            template_hash: constitution_managed_keys_hash(
                &fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap(),
            )
            .unwrap(),
            mode: ManagedMode::KeyManagedConstitution,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &m).unwrap();
    run_git(&["add", "-A"]);
    run_git(&["commit", "-m", "chore: seed v3.7.0 workspace"]);

    // 1. Plan upgrade with live current catalog (no catalog_override): `plugin.json` is SAFE_TEMPLATE_UPDATE.
    let current_ver = env!("CARGO_PKG_VERSION");
    let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
    opts.skip_db = true;
    let plan = plan_upgrade(&opts).expect("plan v3.7.0 -> current");
    assert_eq!(plan.to_version, current_ver);
    assert!(
        plan.entries.iter().any(|e| {
            e.path == ".agents/plugins/cortex-os/plugin.json"
                && e.classification == UpgradeClass::SafeTemplateUpdate
        }),
        "v3.7.0 plugin.json must classify as SAFE_TEMPLATE_UPDATE, entries={:?}",
        plan.entries
    );

    // 2. Apply upgrade: backups & staging MUST live under `$CORTEX_HOME/upgrades/<ws_stem>/`
    //    and ZERO `.cortex/backups` or `.cortex/upgrade-staging` may be created inside the repo.
    let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("tty"))
        .expect("apply upgrade to current version");
    let expected_state_dir = resolve_upgrade_state_dir(&ch, &ws);
    let expected_backups_dir = resolve_upgrade_backups_dir(&ch, &ws);
    let expected_staging_dir = resolve_upgrade_staging_dir(&ch, &ws);
    assert!(report.backup_dir.starts_with(&expected_backups_dir));
    assert!(report.backup_dir.is_dir());
    assert!(resolve_upgrade_journal_path(&ch, &ws).is_file());
    assert!(
        !expected_staging_dir.join("files").exists(),
        "staged payload files must be cleaned once Completed"
    );
    assert!(!ws.join(BACKUPS_REL_DIR).exists());
    assert!(!ws.join(STAGING_REL_DIR).exists());
    assert_eq!(
        fs::symlink_metadata(&expected_state_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(&expected_backups_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // Verify plugin.json upgraded to current `CARGO_PKG_VERSION`.
    let upgraded_plugin = fs::read_to_string(ws.join(".agents/plugins/cortex-os/plugin.json")).unwrap();
    assert!(
        upgraded_plugin.contains(&format!("\"version\": \"{current_ver}\"")),
        "upgraded plugin.json must carry version {current_ver}, got: {upgraded_plugin}"
    );

    // 3. Verify EVERY up-to-date entry (including unchanged `profiles/.srt-settings.json` and
    //    `_genesis/constitution.yaml`) advanced `managed_version` to `current_ver` and DOC-10 is `ok`!
    let next_manifest = load_manifest_nofollow(&ws).unwrap().unwrap();
    assert_eq!(next_manifest.cortex_version, current_ver);
    assert_eq!(next_manifest.min_managed_version(), current_ver);
    for (rel, entry) in &next_manifest.entries {
        assert_eq!(
            entry.managed_version, current_ver,
            "unchanged up-to-date entry `{rel}` must converge to {current_ver}"
        );
    }
    let drift = summarize_workspace_drift_with_cortex_home(&ws, Some(&ch), None);
    assert!(
        matches!(drift, WorkspaceDriftStatus::UpToDate { ref version, .. } if version == current_ver),
        "expected UpToDate({current_ver}), got {drift:?}"
    );
    let mut doc_fail = None;
    let doc10 = cortex_cli::doctor::upgrade_checks::run_doc10_template_drift_check_with_cortex_home(
        &ws,
        Some(&ch),
        None,
        &mut doc_fail,
    );
    assert_eq!(doc10.check.status, "ok");
    assert!(doc10.check.detail.contains("drift=0"));
    assert!(doc_fail.is_none());

    // 4. Commit upgraded files -> `stop_gate` MUST report 0 Tier-1 violations (no untracked `.cortex/**`!).
    run_git(&["add", "-A"]);
    run_git(&["commit", "-m", &format!("chore(cortex): upgrade managed templates to v{current_ver}")]);
    let (violations, details) = snapshot_working_tree_tier1_violation_details(&ws, Some(&fake_home));
    assert_eq!(
        violations, 0,
        "stop_gate must report 0 violations after committing upgraded files, got: {details:?}"
    );

    // 5. Security audit rejects unsafe `0755` permissions on out-of-tree `$CORTEX_HOME/upgrades/<ws>/backups`.
    fs::set_permissions(&expected_backups_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let sec_err = verify_backups_dir_security(&ws, Some(&ch), cortex_cli::ipc::current_euid())
        .expect_err("0755 out-of-tree backups dir must fail closed");
    assert!(sec_err.contains("POLICY_TAMPER_DETECTED"));
    fs::set_permissions(&expected_backups_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 6. Rollback from new out-of-tree `$CORTEX_HOME/upgrades/<ws>/backups/` restores v3.7.0 `plugin.json`.
    let listed = list_backup_ids(&ws, &ch).expect("list out-of-tree backups");
    assert_eq!(listed, vec![report.backup_id.clone()]);
    let rb = rollback_upgrade_verified(&opts, None, HumanApproval::verified_tty("tty"))
        .expect("rollback from out-of-tree backup");
    assert_eq!(rb.backup_id, report.backup_id);
    assert!(rb.backup_dir.starts_with(&expected_backups_dir));
    assert_eq!(
        fs::read_to_string(ws.join(".agents/plugins/cortex-os/plugin.json")).unwrap(),
        v370_plugin_json
    );

    // 7. Backward-compatible read-only rollback fallback to legacy `<workspace>/.cortex/backups/`:
    //    remove out-of-tree backups and seed a verified `0700` legacy backup snapshot.
    fs::remove_dir_all(&expected_backups_dir).unwrap();
    let legacy_id = "3.6.0-to-3.7.0-20261124T100000Z";
    let legacy_root = ws.join(BACKUPS_REL_DIR);
    let legacy_dir = legacy_root.join(legacy_id);
    let legacy_files_dir = legacy_dir.join("files/.agents/plugins/cortex-os");
    fs::create_dir_all(&legacy_files_dir).unwrap();
    let legacy_bytes = b"{\"version\": \"3.6.0-legacy\"}\n";
    fs::write(legacy_files_dir.join("plugin.json"), legacy_bytes).unwrap();
    let mut legacy_files = BTreeMap::new();
    legacy_files.insert(
        ".agents/plugins/cortex-os/plugin.json".to_string(),
        BackupFileEntry {
            sha256: sha256_hex(legacy_bytes),
            mode: 0o644,
        },
    );
    let legacy_manifest = BackupManifest {
        backup_schema: 1,
        backup_id: legacy_id.to_string(),
        from_version: "3.6.0".to_string(),
        to_version: "3.7.0".to_string(),
        created_at: "2026-11-24T10:00:00Z".to_string(),
        files: legacy_files,
        databases: BTreeMap::new(),
    };
    fs::write(
        legacy_dir.join(BACKUP_MANIFEST_FILENAME),
        serde_json::to_string_pretty(&legacy_manifest).unwrap(),
    )
    .unwrap();
    fs::set_permissions(&legacy_root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&legacy_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Unsafe `0755` on legacy `.cortex/backups` must also be rejected by `verify_backups_dir_security`.
    fs::set_permissions(&legacy_root, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        verify_backups_dir_security(&ws, Some(&ch), cortex_cli::ipc::current_euid())
            .is_err()
    );
    fs::set_permissions(&legacy_root, fs::Permissions::from_mode(0o700)).unwrap();

    let legacy_listed = list_backup_ids(&ws, &ch).expect("list legacy fallback backups");
    assert_eq!(legacy_listed, vec![legacy_id.to_string()]);
    let legacy_rb = rollback_upgrade_verified(&opts, None, HumanApproval::verified_tty("tty"))
        .expect("rollback must fall back cleanly to legacy .cortex/backups");
    assert_eq!(legacy_rb.backup_id, legacy_id);
    assert_eq!(legacy_rb.backup_dir, legacy_dir);
    assert_eq!(
        fs::read(ws.join(".agents/plugins/cortex-os/plugin.json")).unwrap(),
        legacy_bytes
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v371_converges_manifest_when_all_templates_match_but_min_managed_version_lags() {
    use cortex_cli::upgrade::{WorkspaceDriftStatus, summarize_workspace_drift_with_cortex_home};

    let root = fresh_temp_dir("v371-converge-only");
    let ch = root.join("ch");
    let ws = root.join("ws");
    fs::create_dir_all(ws.join("profiles")).unwrap();
    fs::create_dir_all(&ch).unwrap();

    // All managed templates on disk ALREADY match canonical 3.7.1 bytes (`drifted_files == 0`),
    // yet `.cortex/managed.lock.json` still has `managed_version = "3.6.0"` from an earlier upgrade.
    fs::write(
        ws.join("profiles/.srt-settings.json"),
        cortex_cli::orchestrate::CANONICAL_SRT_SETTINGS_JSON,
    )
    .unwrap();
    seed_user_data(&ws);
    // Replace dummy `.cortex/rules/custom-rule.yml` with a valid ast-grep rule so `stop_gate`
    // evaluates the full repository cleanly with zero policy-parse errors.
    fs::write(
        ws.join(".cortex/rules/custom-rule.yml"),
        "id: user-rule\nlanguage: rust\nseverity: error\nmessage: custom\nrule:\n  pattern: forbidden_dummy_call()\n",
    )
    .unwrap();

    let mut stale_manifest = ManagedLockManifest::new("3.7.0");
    stale_manifest.entries.insert(
        "profiles/.srt-settings.json".to_string(),
        ManagedEntry {
            managed_version: "3.6.0".to_string(),
            template_hash: sha256_hex(cortex_cli::orchestrate::CANONICAL_SRT_SETTINGS_JSON.as_bytes()),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    stale_manifest.entries.insert(
        "_genesis/constitution.yaml".to_string(),
        ManagedEntry {
            managed_version: "3.6.0".to_string(),
            template_hash: constitution_managed_keys_hash(
                &fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap(),
            )
            .unwrap(),
            mode: ManagedMode::KeyManagedConstitution,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &stale_manifest).unwrap();

    // Before upgrade: DOC-10 warns `minor (3.6.0 -> 3.7.1); drifted_files=0`.
    let before = summarize_workspace_drift_with_cortex_home(&ws, Some(&ch), Some("3.7.1"));
    assert!(matches!(
        before,
        WorkspaceDriftStatus::Drifted {
            ref from_version,
            ref to_version,
            semver_delta: SemverDelta::Minor,
            ref drifted_files,
            ..
        } if from_version == "3.6.0" && to_version == "3.7.1" && drifted_files.is_empty()
    ));

    let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
    opts.skip_db = true;
    opts.target_version_override = Some("3.7.1".to_string());

    let plan = plan_upgrade(&opts).expect("plan convergence");
    assert_eq!(plan.from_version, "3.6.0");
    assert_eq!(plan.to_version, "3.7.1");
    assert_eq!(plan.up_to_date_managed_files, 2);
    assert!(plan.recommendation.contains("converge"));

    // Apply upgrade: converges manifest cleanly with 0 template rewrites and 0 in-repo backup dirs!
    let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("tty"))
        .expect("apply convergence");
    assert!(report.updated_files.is_empty());
    assert!(report.merge_files.is_empty());
    assert!(!ws.join(BACKUPS_REL_DIR).exists());
    assert!(!ws.join(STAGING_REL_DIR).exists());

    let converged = load_manifest_nofollow(&ws).unwrap().unwrap();
    assert_eq!(converged.cortex_version, "3.7.1");
    assert_eq!(converged.min_managed_version(), "3.7.1");
    assert_eq!(converged.entries["profiles/.srt-settings.json"].managed_version, "3.7.1");
    assert_eq!(converged.entries["_genesis/constitution.yaml"].managed_version, "3.7.1");

    // Immediately after apply: DOC-10 reports `UpToDate` (`ok`, `drift=0`)!
    let after = summarize_workspace_drift_with_cortex_home(&ws, Some(&ch), Some("3.7.1"));
    assert!(matches!(
        after,
        WorkspaceDriftStatus::UpToDate { ref version, managed_count: 2, .. } if version == "3.7.1"
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn df11_service_start_stop_restart_dry_run_subagent_and_tty_gates() {
    use cortex_cli::commands::service_cmd::{
        LINUX_SYSTEMD_SERVICE_NAME, LINUX_SYSTEMD_SOCKET_NAME, ServiceLifecycleAction,
        plan_service_lifecycle,
    };
    use cortex_cli::harnesses::patch_shell_scan::detect_forbidden_governance_shell_bypass;

    let root = fresh_temp_dir("df11-service");
    let fake_home = root.join("home");
    let ch = root.join("ch");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&ch).unwrap();
    let custom_sock = ch.join("run/custom.sock");

    for action in ["start", "stop", "restart"] {
        // 1. Subagent shell is blocked with EXIT 78 even on `--dry-run`.
        let sub_out = Command::new(cortex_bin())
            .args(["service", action, "--dry-run", "--cortex-home"])
            .arg(&ch)
            .env("HOME", &fake_home)
            .env("CORTEX_ORIGIN_TRACE_ID", "agent-sub-df11")
            .output()
            .expect("run service lifecycle as subagent");
        assert_eq!(
            sub_out.status.code(),
            Some(POLICY_TAMPER_DETECTED as i32),
            "subagent must be blocked with EXIT 78 for `cortex service {action}`"
        );

        // 2. Human `--dry-run --json` succeeds with planned commands and ZERO OS side effects.
        let dry_out = Command::new(cortex_bin())
            .args(["service", action, "--dry-run", "--json", "--cortex-home"])
            .arg(&ch)
            .args(["--socket"])
            .arg(&custom_sock)
            .env("HOME", &fake_home)
            .env_remove("CORTEX_ORIGIN_TRACE_ID")
            .output()
            .expect("run service lifecycle --dry-run --json");
        assert_eq!(
            dry_out.status.code(),
            Some(EXIT_OK as i32),
            "stderr={}",
            String::from_utf8_lossy(&dry_out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&dry_out.stdout).expect("valid lifecycle json");
        assert_eq!(parsed["action"], action);
        assert_eq!(parsed["dry_run"], true);
        assert_eq!(parsed["installed"], false);
        assert_eq!(parsed["daemon_listening"], false);
        assert_eq!(parsed["socket_path"], custom_sock.to_string_lossy().as_ref());
        let cmds = parsed["planned_commands"]
            .as_array()
            .expect("planned_commands array");
        if cfg!(target_os = "macos") {
            match action {
                "start" => {
                    assert_eq!(cmds.len(), 1);
                    assert!(cmds[0].as_str().unwrap().contains("launchctl bootstrap gui/"));
                    assert!(cmds[0].as_str().unwrap().contains("com.cortex.serve.plist"));
                }
                "stop" => {
                    assert_eq!(cmds.len(), 1);
                    assert!(cmds[0].as_str().unwrap().contains("launchctl bootout gui/"));
                    assert!(cmds[0].as_str().unwrap().contains("com.cortex.serve.plist"));
                }
                "restart" => {
                    assert_eq!(cmds.len(), 1);
                    assert!(cmds[0].as_str().unwrap().contains("launchctl kickstart -kp gui/"));
                    assert!(cmds[0].as_str().unwrap().contains("com.cortex.serve"));
                }
                _ => unreachable!(),
            }
        } else {
            assert_eq!(cmds.len(), 1);
            assert_eq!(
                cmds[0].as_str().unwrap(),
                format!(
                    "systemctl --user {action} {LINUX_SYSTEMD_SOCKET_NAME} {LINUX_SYSTEMD_SERVICE_NAME}"
                )
            );
        }

        // 3. Headless non-`--dry-run` invocation fails closed with EXIT 78 (TTY gate).
        let mut no_tty_cmd = Command::new(cortex_bin());
        no_tty_cmd
            .args(["service", action, "--cortex-home"])
            .arg(&ch)
            .env("HOME", &fake_home)
            .env_remove("CORTEX_ORIGIN_TRACE_ID");
        let no_tty_out = pty_helper::run_headless_no_tty(&mut no_tty_cmd);
        assert_eq!(
            no_tty_out.status.code(),
            Some(POLICY_TAMPER_DETECTED as i32),
            "headless `cortex service {action}` must fail closed with EXIT 78, stderr={}",
            String::from_utf8_lossy(&no_tty_out.stderr)
        );

        // 4. Shell governance bypass detector blocks agent shells from calling `cortex service <action>`.
        assert!(
            detect_forbidden_governance_shell_bypass(&format!("cortex service {action}")).is_some()
        );
    }

    // Verify ZERO files or dirs were created during `--dry-run`.
    assert!(!fake_home.join("Library").exists());
    assert!(!fake_home.join(".config").exists());
    assert!(!ch.join("run").exists());

    // Cross-platform planner check for Linux systemd as well (even on macOS hosts).
    let linux_restart = plan_service_lifecycle(
        ServiceLifecycleAction::Restart,
        ServicePlatform::LinuxSystemd,
        &fake_home,
        &ch,
        &custom_sock,
        1000,
    );
    assert_eq!(
        linux_restart.planned_commands,
        vec![format!(
            "systemctl --user restart {LINUX_SYSTEMD_SOCKET_NAME} {LINUX_SYSTEMD_SERVICE_NAME}"
        )]
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn df12_upgrade_fail_fast_daemon_listening_before_tty_pin() {
    use cortex_cli::commands::upgrade_cmd::preflight_daemon_not_listening_before_tty;
    use cortex_cli::exit_codes::CanonicalExitCode;

    let root = fresh_temp_dir("df12");
    let ws = root.join("w");
    let ch = root.join("c");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();

    let sock = ch.join("d.sock");
    let listener = UnixListener::bind(&sock).expect("bind test uds listener");

    // 1. Direct helper returns DaemonActive with actionable `cortex service stop` remediation.
    let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
    opts.socket_override = Some(sock.clone());
    let helper_err = preflight_daemon_not_listening_before_tty(&opts)
        .expect_err("listening socket must fail fast");
    assert!(matches!(helper_err, UpgradeError::DaemonActive(_)));
    let helper_msg = helper_err.to_string();
    assert!(helper_msg.contains("cortex service stop"), "msg={helper_msg}");
    assert!(helper_msg.contains("cortex upgrade"), "msg={helper_msg}");
    assert!(helper_msg.contains("cortex service start"), "msg={helper_msg}");

    // 2. CLI `cortex upgrade` and `cortex upgrade --rollback` invoked headlessly (no `/dev/tty`)
    //    MUST fail fast with `IpcProtocolError` (NOT `EXIT 78` TTY failure!) BEFORE prompting for PIN.
    for args in [
        vec!["upgrade", "--workspace"],
        vec!["upgrade", "--rollback", "--workspace"],
    ] {
        let mut cmd = Command::new(cortex_bin());
        cmd.args(&args)
            .arg(&ws)
            .args(["--cortex-home"])
            .arg(&ch)
            .args(["--socket"])
            .arg(&sock)
            .env_remove("CORTEX_ORIGIN_TRACE_ID");
        let out = pty_helper::run_headless_no_tty(&mut cmd);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(CanonicalExitCode::IpcProtocolError.code() as i32),
            "expected fail-fast IpcProtocolError BEFORE TTY PIN for {args:?}, stderr={stderr}"
        );
        assert!(stderr.contains("cortex service stop"), "stderr={stderr}");
        assert!(stderr.contains("cortex upgrade"), "stderr={stderr}");
        assert!(stderr.contains("cortex service start"), "stderr={stderr}");
    }

    // 3. `--dry-run` still succeeds read-only even while daemon is listening.
    let dry = Command::new(cortex_bin())
        .args(["upgrade", "--dry-run", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .args(["--socket"])
        .arg(&sock)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("run upgrade --dry-run while daemon listening");
    assert_eq!(dry.status.code(), Some(EXIT_OK as i32));

    // 4. Subagent shell is STILL blocked first with EXIT 78 even when daemon is listening.
    let sub = Command::new(cortex_bin())
        .args(["upgrade", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .args(["--socket"])
        .arg(&sock)
        .env("CORTEX_ORIGIN_TRACE_ID", "agent-sub-df12")
        .output()
        .expect("run upgrade as subagent");
    assert_eq!(sub.status.code(), Some(POLICY_TAMPER_DETECTED as i32));

    drop(listener);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn df13_doc10_detects_same_version_template_updates_and_doctor_prints_doc13_policy_lock() {
    use cortex_cli::upgrade::catalog::HISTORICAL_V371_HASHES;

    const V371_OLD_SKILL_CORTEX_ADR_MD: &str = concat!(
        "---\n",
        "name: cortex-adr-and-decisions\n",
        "description: Workflow for irreversible (one_way_door) architectural decisions, running cortex_steelman_challenge, drafting PROVISIONAL ADRs in docs/adr/, enforcing the hard stop before coding, and preparing human /dev/tty cortex decide and cortex adr stamp commands.\n",
        "---\n\n",
        "# CORTEX-OS ADR & Architectural Decision Workflow\n\n",
        "## 1. Pre-Decision Recall & Steelman Gate\n",
        "1. Call `recall_context` with the subsystem/topic to inspect active `HUMAN_VERIFIED` / `CONSTITUTIONAL` rules and `<revoked_decisions>`.\n",
        "2. For any `one_way_door` decision (schema, auth, cryptography, public API, multi-tenancy), call `cortex_steelman_challenge` FIRST and address every returned blind spot explicitly.\n\n",
        "## 2. Drafting `PROVISIONAL` ADRs Safely & Hard Stop Before Coding (`one_way_door` Gate)\n",
        "- Never write to `_cortex/decisions/**` (protected by `EXIT 78`).\n",
        "- When drafting an ADR file, create `docs/adr/ADR-XXXX-<slug>.md` with `epistemic_status: \"PROVISIONAL\"` in YAML frontmatter.\n",
        "- **Hard Stop Before Coding (`one_way_door` Gate):** After drafting `docs/adr/ADR-XXXX-<slug>.md` (`PROVISIONAL`), **STOP** and obtain explicit human approval before writing implementation code. Unstamped `PROVISIONAL` ADRs are intentionally ignored by stateless recall and `md_sync` until sealed by a human.\n\n",
        "## 3. Git Lifecycle & Human `/dev/tty` Sealing\n",
        "- **Immediate Seal (default):** Provide the exact terminal commands for the human maintainer to record and stamp the decision via `/dev/tty` PIN verification (pass `--db <PATH>` for a custom SQLite path, and `--signer <HANDLE> --sign-key <SSH_KEY>` when `maintainers.toml` SSHSIG signing is active):\n",
        "  ```sh\n",
        "  cortex decide --title \"<TITLE>\" --body \"<SUMMARY>\" --reversibility one_way_door --sensitivity shareable\n",
        "  git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged\n",
        "  git add docs/adr/ADR-XXXX-<slug>.md && git commit -m \"docs(adr): seal ADR-XXXX\"\n",
        "  ```\n",
        "  Note: `cortex adr stamp --staged` only inspects staged ADR files and skips untracked or unstaged files.\n",
        "- **Deferred Seal:** Only commit an unstamped `PROVISIONAL` ADR when the human explicitly approves deferring `/dev/tty` sealing (e.g., until post-release); `cortex doctor` (`DOC-10`) and `cortex status` will passively remind the human about pending `PROVISIONAL` ADRs.\n"
    );

    let root = fresh_temp_dir("df13-same-ver-doc10");
    let ws = root.join("ws");
    let ch = root.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();

    // Initialize a real git repo so CLI `cortex doctor` passes DOC-01 cleanly.
    let git_ok = Command::new("git")
        .current_dir(&ws)
        .args(["init", "-q", "-b", "main"])
        .status()
        .expect("git init");
    assert!(git_ok.success());

    let skill_rel = ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md";
    let old_sha = sha256_hex(V371_OLD_SKILL_CORTEX_ADR_MD.as_bytes());
    assert!(
        HISTORICAL_V371_HASHES
            .iter()
            .any(|(p, h)| *p == skill_rel && *h == old_sha),
        "V371_OLD_SKILL_CORTEX_ADR_MD must match HISTORICAL_V371_HASHES"
    );

    // Seed workspace with old v3.7.1 SKILL.md AND managed.lock.json recording version == "3.7.1"
    // with the exact same hash (so manifest vs on-disk drift == 0, yet binary template changed!).
    let skill_full = ws.join(skill_rel);
    fs::create_dir_all(skill_full.parent().unwrap()).unwrap();
    fs::write(&skill_full, V371_OLD_SKILL_CORTEX_ADR_MD).unwrap();
    let mut m = ManagedLockManifest::new(cortex_cli::CORTEX_CLI_VERSION);
    m.entries.insert(
        skill_rel.to_string(),
        ManagedEntry {
            managed_version: cortex_cli::CORTEX_CLI_VERSION.to_string(),
            template_hash: old_sha,
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &m).unwrap();

    // 1. Before upgrade: DOC-10 MUST warn about same-version safe template updates (NOT `ok` / `drift=0`)!
    let mut fail = None;
    let before_doc10 = cortex_cli::doctor::upgrade_checks::run_doc10_template_drift_check_with_cortex_home(
        &ws,
        Some(&ch),
        None,
        &mut fail,
    );
    assert!(fail.is_none(), "warn must not fail doctor exit code");
    assert_eq!(before_doc10.check.status, "warn", "detail={}", before_doc10.check.detail);
    assert_eq!(before_doc10.summary_label, "warn_template_updates");
    assert!(
        !before_doc10.check.detail.contains("up to date"),
        "must never emit misleading `up to date`: {}",
        before_doc10.check.detail
    );
    assert!(
        !before_doc10.check.detail.contains("drift=0"),
        "must never emit misleading `drift=0`: {}",
        before_doc10.check.detail
    );
    assert!(
        before_doc10.check.detail.contains("safe_template_updates="),
        "detail={}",
        before_doc10.check.detail
    );
    assert!(
        before_doc10
            .check
            .remediation
            .as_deref()
            .unwrap_or("")
            .contains("cortex upgrade --dry-run && cortex upgrade"),
        "remediation={:?}",
        before_doc10.check.remediation
    );

    // 2. Apply upgrade -> canonical templates + manifest converge -> DOC-10 becomes `ok`!
    let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
    opts.skip_db = true;
    apply_upgrade_verified(&opts, HumanApproval::verified_tty("tty"))
        .expect("apply same-version template upgrade");

    let mut fail_after = None;
    let after_doc10 = cortex_cli::doctor::upgrade_checks::run_doc10_template_drift_check_with_cortex_home(
        &ws,
        Some(&ch),
        None,
        &mut fail_after,
    );
    assert!(fail_after.is_none());
    assert_eq!(after_doc10.check.status, "ok", "detail={}", after_doc10.check.detail);
    assert_eq!(after_doc10.summary_label, "ok");
    assert!(after_doc10.check.detail.contains("up to date"));
    assert!(after_doc10.check.detail.contains("drift=0"));

    // 3. CLI `cortex doctor` (text & JSON) includes `doc13_policy_lock=ok` in the final OK summary!
    let doc_text = Command::new(cortex_bin())
        .args(["doctor", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .output()
        .expect("run cortex doctor text");
    assert_eq!(
        doc_text.status.code(),
        Some(EXIT_OK as i32),
        "stderr={}",
        String::from_utf8_lossy(&doc_text.stderr)
    );
    let stdout_text = String::from_utf8_lossy(&doc_text.stdout);
    assert!(
        stdout_text.contains("cortex doctor: OK ("),
        "stdout={stdout_text}"
    );
    assert!(
        stdout_text.contains("doc10_template_drift=ok"),
        "stdout={stdout_text}"
    );
    assert!(
        stdout_text.contains("doc12_access_grants=ok"),
        "stdout={stdout_text}"
    );
    assert!(
        stdout_text.contains("doc13_policy_lock=ok"),
        "missing doc13_policy_lock=ok in summary: {stdout_text}"
    );
    assert!(
        stdout_text.contains("doc14_adr_health=ok"),
        "missing doc14_adr_health=ok in summary: {stdout_text}"
    );

    let doc_json_out = Command::new(cortex_bin())
        .args(["doctor", "--workspace"])
        .arg(&ws)
        .args(["--cortex-home"])
        .arg(&ch)
        .arg("--json")
        .output()
        .expect("run cortex doctor --json");
    assert_eq!(doc_json_out.status.code(), Some(EXIT_OK as i32));
    let doc_json: Value = serde_json::from_slice(&doc_json_out.stdout).expect("doctor json");
    assert_eq!(doc_json["doc10_template_drift"], "ok");
    assert_eq!(doc_json["doc13_policy_lock"], "ok");
    assert_eq!(doc_json["doc14_adr_health"], "ok");

    let _ = fs::remove_dir_all(&root);
}
