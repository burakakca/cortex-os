//! End-to-end CLI, reseal/upgrade materialization, `ci-check` ratchet downgrade, `cortex init`
//! posture flag, and `cortex doctor` (`DOC-13`) acceptance tests for `PolicyControls` v1.3
//! (`ADR-0020` §3 & `ADR-0021` §3).

#![forbid(unsafe_code)]

use cortex_cli::ci_check::{CiCheckOptions, execute_ci_check};
use cortex_cli::cli::{
    ExternalHostPolicyArg, GitLocalWritePolicyArg, InitArgs, PolicyArgs, PolicyListOp,
    PolicySubcommand,
};
use cortex_cli::commands::init_cmd::run_init_with_template;
use cortex_cli::commands::policy_cmd::run_policy_cli_with_tty_gate;
use cortex_cli::doctor::{DoctorOptions, execute_doctor_checks};
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_cli::upgrade::{
    CanonicalTemplate, HumanApproval, ManagedEntry, ManagedLockManifest, ManagedMode,
    UpgradeClass, UpgradeOptions, apply_upgrade_verified, constitution_managed_keys_hash,
    plan_upgrade, write_manifest_nofollow,
};
use cortex_core::{
    ExternalHostPolicy, GitLocalWritePolicy, POLICY_LOCK_FILENAME,
    POLICY_LOCK_V1_2_SCHEMA_VERSION, PolicyControls, PolicyTemplateKind,
    build_constitution_from_template, compute_policy_lock, compute_policy_lock_with_parent_floor,
    verify_policy_lock_nofollow, write_policy_lock_nofollow,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cortex-adr20-21-cli-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn is_empty_set_ref(set: &&BTreeSet<String>) -> bool {
    set.is_empty()
}

fn is_false_bool(b: &bool) -> bool {
    !*b
}

#[derive(Serialize)]
struct FrozenControls13<'a> {
    max_fanout_files: usize,
    min_ast_nodes: usize,
    min_normalized_tokens: usize,
    quorum_two_way_door: usize,
    quorum_one_way_door: usize,
    allow_inline_suppressions: bool,
    egress_mode: &'a str,
    rule_severities: &'a BTreeMap<String, String>,
    required_axiom_ids: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_set_ref")]
    protected_paths_tier1: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_set_ref")]
    protected_paths_tier2a: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_set_ref")]
    relaxed_default_tier2a_paths: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_false_bool")]
    ci_block_custom_tier2a: bool,
}

impl<'a> From<&'a PolicyControls> for FrozenControls13<'a> {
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

fn write_legacy_v1_2_lock(
    ws: &Path,
    controls: &PolicyControls,
    hierarchy: &[String],
    parent_floor: Option<&PolicyControls>,
) {
    let const_path = ws.join("_genesis/constitution.yaml");
    let constitution_blake3 = if const_path.is_file() {
        let raw = fs::read(&const_path).unwrap();
        Some(blake3::hash(&raw).to_hex().to_string())
    } else {
        None
    };

    #[derive(Serialize)]
    struct P<'a> {
        schema_version: &'a str,
        effective_controls: FrozenControls13<'a>,
        hierarchy: &'a [String],
        constitution_blake3: &'a Option<String>,
        rules_blake3: BTreeMap<String, String>,
        maintainers_blake3: Option<String>,
        packs_blake3: BTreeMap<String, String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        parent_controls_floor: Option<FrozenControls13<'a>>,
    }
    let bytes = serde_json::to_vec(&P {
        schema_version: POLICY_LOCK_V1_2_SCHEMA_VERSION,
        effective_controls: FrozenControls13::from(controls),
        hierarchy,
        constitution_blake3: &constitution_blake3,
        rules_blake3: BTreeMap::new(),
        maintainers_blake3: None,
        packs_blake3: BTreeMap::new(),
        parent_controls_floor: parent_floor.map(FrozenControls13::from),
    })
    .unwrap();
    let lock_blake3 = blake3::hash(&bytes).to_hex().to_string();
    let mut doc = json!({
        "schema_version": POLICY_LOCK_V1_2_SCHEMA_VERSION,
        "effective_controls": FrozenControls13::from(controls),
        "hierarchy": hierarchy,
        "constitution_blake3": constitution_blake3,
        "rules_blake3": {},
        "maintainers_blake3": Value::Null,
        "packs_blake3": {},
        "lock_blake3": lock_blake3,
    });
    if let Some(floor) = parent_floor {
        doc["parent_controls_floor"] = serde_json::to_value(FrozenControls13::from(floor)).unwrap();
    }
    fs::write(
        ws.join(POLICY_LOCK_FILENAME),
        format!("{}\n", serde_json::to_string_pretty(&doc).unwrap()),
    )
    .unwrap();
}

fn run_git(ws: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(ws)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn init_git_repo(ws: &Path) {
    fs::create_dir_all(ws).unwrap();
    run_git(ws, &["init", "-q"]);
    run_git(ws, &["config", "user.name", "Test User"]);
    run_git(ws, &["config", "user.email", "test@example.com"]);
}

#[test]
fn policy_cli_external_host_and_git_local_write_enforce_pin_and_floor_monotonicity() {
    let tmp = TempDirGuard::new("policy_cli_v13");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    // 1. Subagent isolation (`CORTEX_ORIGIN_TRACE_ID`) rejects both new subcommands with EXIT 78.
    let bin = env!("CARGO_BIN_EXE_cortex");
    for args in [
        &["policy", "external-host", "hands-off", "--workspace"][..],
        &["policy", "git-local-write", "workspace-allowed", "--workspace"][..],
    ] {
        let out = Command::new(bin)
            .args(args)
            .arg(&ws)
            .env("CORTEX_ORIGIN_TRACE_ID", "subagent-trace-v13")
            .output()
            .expect("spawn cortex policy");
        assert_eq!(
            out.status.code(),
            Some(i32::from(POLICY_TAMPER_DETECTED)),
            "subagent `{args:?}` must exit 78: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. First mutation on unlocked repo creates v1.3 lock with zero PIN prompts (`HandsOff -> ReadonlyAllowed`).
    let rc_ro = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::ExternalHost {
                mode: ExternalHostPolicyArg::ReadonlyAllowed,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| panic!("strengthening must not prompt PIN"),
    );
    assert_eq!(rc_ro, ExitCode::from(EXIT_OK));
    let lock = verify_policy_lock_nofollow(&ws).unwrap().unwrap();
    assert_eq!(lock.schema_version, "1.3");
    assert_eq!(
        lock.effective_controls.external_host_policy,
        Some(ExternalHostPolicy::ReadonlyAllowed)
    );
    assert_eq!(
        lock.effective_controls.git_local_write_policy,
        Some(GitLocalWritePolicy::WorkspaceAllowed)
    );

    // 3. Strengthening (`ReadonlyAllowed -> StrictGrantRequired`, `WorkspaceAllowed -> GrantRequired`): zero PIN.
    let rc_strict_host = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::ExternalHost {
                mode: ExternalHostPolicyArg::StrictGrantRequired,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| panic!("strengthening external-host must not prompt PIN"),
    );
    assert_eq!(rc_strict_host, ExitCode::from(EXIT_OK));

    let rc_lock_git = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::GitLocalWrite {
                mode: GitLocalWritePolicyArg::GrantRequired,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| panic!("strengthening git-local-write must not prompt PIN"),
    );
    assert_eq!(rc_lock_git, ExitCode::from(EXIT_OK));

    // 4. Weakening MUST invoke 4-digit PIN gate; denied PIN exits 78 and leaves lockfile untouched!
    let rc_host_denied = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::ExternalHost {
                mode: ExternalHostPolicyArg::HandsOff,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |action, _| {
            assert_eq!(action, "cortex policy external-host");
            Err("PIN mismatch".to_string())
        },
    );
    assert_eq!(
        rc_host_denied,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
    assert_eq!(
        verify_policy_lock_nofollow(&ws)
            .unwrap()
            .unwrap()
            .effective_controls
            .external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );

    let rc_git_denied = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::GitLocalWrite {
                mode: GitLocalWritePolicyArg::WorkspaceAllowed,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |action, _| {
            assert_eq!(action, "cortex policy git-local-write");
            Err("PIN mismatch".to_string())
        },
    );
    assert_eq!(
        rc_git_denied,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
    assert_eq!(
        verify_policy_lock_nofollow(&ws)
            .unwrap()
            .unwrap()
            .effective_controls
            .git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );

    // 5. Approved PIN allows weakening when no floor forbids it.
    let pin_calls = Cell::new(0usize);
    let rc_host_ok = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::ExternalHost {
                mode: ExternalHostPolicyArg::HandsOff,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| {
            pin_calls.set(pin_calls.get() + 1);
            Ok(())
        },
    );
    assert_eq!(rc_host_ok, ExitCode::from(EXIT_OK));
    assert_eq!(pin_calls.get(), 1);

    let rc_git_ok = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::GitLocalWrite {
                mode: GitLocalWritePolicyArg::WorkspaceAllowed,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| {
            pin_calls.set(pin_calls.get() + 1);
            Ok(())
        },
    );
    assert_eq!(rc_git_ok, ExitCode::from(EXIT_OK));
    assert_eq!(pin_calls.get(), 2);

    // 6. Recorded `parent_controls_floor` (`ReadonlyAllowed` + `GrantRequired`) blocks relaxing below floor!
    let mut floor = PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1);
    floor.external_host_policy = Some(ExternalHostPolicy::ReadonlyAllowed);
    floor.git_local_write_policy = Some(GitLocalWritePolicy::GrantRequired);
    let mut strict_cur = floor.clone();
    strict_cur.external_host_policy = Some(ExternalHostPolicy::StrictGrantRequired);
    let floored_lock = compute_policy_lock_with_parent_floor(
        &ws,
        &strict_cur,
        &["parent:org.yaml".to_string()],
        Some(&floor),
    )
    .unwrap();
    write_policy_lock_nofollow(&ws, &floored_lock).unwrap();

    // Relaxing `StrictGrantRequired -> HandsOff` below `ReadonlyAllowed` floor MUST FAIL (EXIT 78)!
    let rc_floor_host_fail = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::ExternalHost {
                mode: ExternalHostPolicyArg::HandsOff,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| Ok(()),
    );
    assert_eq!(
        rc_floor_host_fail,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );

    // Relaxing `GrantRequired -> WorkspaceAllowed` below `GrantRequired` floor MUST FAIL (EXIT 78)!
    let rc_floor_git_fail = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::GitLocalWrite {
                mode: GitLocalWritePolicyArg::WorkspaceAllowed,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| Ok(()),
    );
    assert_eq!(
        rc_floor_git_fail,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );

    // Relaxing `StrictGrantRequired -> ReadonlyAllowed` stays >= floor and succeeds WITH PIN!
    let rc_floor_host_ok = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::ExternalHost {
                mode: ExternalHostPolicyArg::ReadonlyAllowed,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| {
            pin_calls.set(pin_calls.get() + 1);
            Ok(())
        },
    );
    assert_eq!(rc_floor_host_ok, ExitCode::from(EXIT_OK));
    assert_eq!(pin_calls.get(), 3);

    // 7. Legacy `--parent-policy` YAML omitting v1.3 keys resolves fail-closed (`StrictGrantRequired` / `GrantRequired`)
    //    and blocks relaxing via `cortex policy external-host hands-off` / `git-local-write workspace-allowed`!
    let legacy_parent = tmp.path().join("legacy-parent.yaml");
    fs::write(&legacy_parent, "max_fanout_files: 500\negress_mode: cloud_llm\n").unwrap();
    let ws_legacy_p = tmp.path().join("ws-legacy-parent");
    fs::create_dir_all(&ws_legacy_p).unwrap();
    let rc_lp_host = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::ExternalHost {
                mode: ExternalHostPolicyArg::HandsOff,
                parent_policy: Some(legacy_parent.clone()),
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws_legacy_p.clone()),
                json: true,
            },
        },
        |_, _| Ok(()),
    );
    assert_eq!(
        rc_lp_host,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
    let rc_lp_git = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::GitLocalWrite {
                mode: GitLocalWritePolicyArg::WorkspaceAllowed,
                parent_policy: Some(legacy_parent),
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws_legacy_p),
                json: true,
            },
        },
        |_, _| Ok(()),
    );
    assert_eq!(
        rc_lp_git,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
}

#[test]
fn reseal_mutation_init_preserve_and_upgrade_materialize_v1_3_defaults_in_controls_and_floor() {
    let tmp = TempDirGuard::new("materialize_all_4");
    let constitution = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("demo"));
    let v12_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let v12_floor = PolicyControls::from_template(PolicyTemplateKind::Balanced);

    // Path A: `cortex policy reseal` on legacy v1.2 lockfile.
    let ws_a = tmp.path().join("ws-reseal");
    constitution.write_to_workspace_nofollow(&ws_a).unwrap();
    write_legacy_v1_2_lock(&ws_a, &v12_controls, &["org:v12".to_string()], Some(&v12_floor));
    let rc_a = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Reseal {
                parent_policy: None,
                workspace: Some(ws_a.clone()),
                json: true,
            },
        },
        |_, _| panic!("reseal must not prompt PIN"),
    );
    assert_eq!(rc_a, ExitCode::from(EXIT_OK));
    let lock_a = verify_policy_lock_nofollow(&ws_a).unwrap().unwrap();
    assert_eq!(lock_a.schema_version, "1.3");
    assert_eq!(
        lock_a.effective_controls.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        lock_a.effective_controls.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );
    let floor_a = lock_a.parent_controls_floor.as_ref().expect("floor preserved");
    assert_eq!(
        floor_a.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        floor_a.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );

    // Path B: `cortex policy protect add` (`load_or_init_controls_for_mutation`) on legacy v1.2 lockfile.
    let ws_b = tmp.path().join("ws-mutate");
    constitution.write_to_workspace_nofollow(&ws_b).unwrap();
    write_legacy_v1_2_lock(&ws_b, &v12_controls, &["org:v12".to_string()], Some(&v12_floor));
    let rc_b = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Protect {
                action: PolicyListOp::Add,
                pattern: "migrations/**".to_string(),
                tier: "2a".to_string(),
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws_b.clone()),
                json: true,
            },
        },
        |_, _| panic!("protect add must not prompt PIN"),
    );
    assert_eq!(rc_b, ExitCode::from(EXIT_OK));
    let lock_b = verify_policy_lock_nofollow(&ws_b).unwrap().unwrap();
    assert_eq!(lock_b.schema_version, "1.3");
    assert_eq!(
        lock_b.effective_controls.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        lock_b.effective_controls.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );
    let floor_b = lock_b.parent_controls_floor.as_ref().expect("floor preserved");
    assert_eq!(
        floor_b.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        floor_b.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );

    // Path C: `cortex init --write-policy-lock` preserving legacy v1.2 lockfile.
    let ws_c = tmp.path().join("ws-init-preserve");
    constitution.write_to_workspace_nofollow(&ws_c).unwrap();
    write_legacy_v1_2_lock(&ws_c, &v12_controls, &["org:v12".to_string()], Some(&v12_floor));
    let profile = tmp.path().join("profile.yaml");
    fs::write(&profile, "version: \"3.3\"\n").unwrap();
    let db_c = tmp.path().join("db-c.sqlite");
    let rc_c = run_init_with_template(
        InitArgs {
            workspace: Some(ws_c.clone()),
            db: Some(db_c),
            write_policy_lock: true,
            json: true,
            ..InitArgs::default()
        },
        None,
        None,
        true,
        None,
        Some(&profile),
    );
    assert_eq!(rc_c, ExitCode::from(EXIT_OK));
    let lock_c = verify_policy_lock_nofollow(&ws_c).unwrap().unwrap();
    assert_eq!(lock_c.schema_version, "1.3");
    assert_eq!(
        lock_c.effective_controls.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        lock_c.effective_controls.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );
    let floor_c = lock_c.parent_controls_floor.as_ref().expect("floor preserved");
    assert_eq!(
        floor_c.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        floor_c.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );

    // Path D: `cortex upgrade` Step 4b on legacy v1.2 lockfile when `_genesis/constitution.yaml` updates.
    let ws_d = tmp.path().join("ws-upgrade");
    let ch_d = tmp.path().join("ch-upgrade");
    fs::create_dir_all(&ch_d).unwrap();
    constitution.write_to_workspace_nofollow(&ws_d).unwrap();
    let pre_const = fs::read_to_string(ws_d.join("_genesis/constitution.yaml")).unwrap();
    write_legacy_v1_2_lock(&ws_d, &v12_controls, &["org:v12".to_string()], Some(&v12_floor));

    let mut manifest = ManagedLockManifest::new("3.14.0");
    manifest.entries.insert(
        "_genesis/constitution.yaml".to_string(),
        ManagedEntry {
            managed_version: "3.14.0".to_string(),
            template_hash: constitution_managed_keys_hash(&pre_const).unwrap(),
            mode: ManagedMode::KeyManagedConstitution,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws_d, &manifest).unwrap();

    let target_const = "\
version: \"3.5\"
identity:
  profile: \"Default\"
  primary_language: \"en\"
  preserve_english_terms: true
v13_upgrade_probe: \"enabled\"
axioms: []
";
    let mut catalog = BTreeMap::new();
    catalog.insert(
        "_genesis/constitution.yaml".to_string(),
        CanonicalTemplate {
            rel_path: "_genesis/constitution.yaml".to_string(),
            mode: ManagedMode::KeyManagedConstitution,
            file_mode: 0o644,
            content: target_const.as_bytes().to_vec(),
            template_hash: constitution_managed_keys_hash(target_const).unwrap(),
        },
    );
    let mut opts = UpgradeOptions::new(ws_d.clone(), ch_d.clone());
    opts.skip_db = true;
    opts.target_version_override = Some("3.15.0".to_string());
    opts.catalog_override = Some(catalog);
    opts.socket_override = Some(tmp.path().join("missing.sock"));

    let plan = plan_upgrade(&opts).expect("plan v1.2 -> v1.3 upgrade");
    let lock_plan = plan
        .entries
        .iter()
        .find(|e| e.path == POLICY_LOCK_FILENAME)
        .expect("policy.lock.json migration entry");
    assert_eq!(lock_plan.classification, UpgradeClass::AdditiveSchemaMigration);
    assert!(
        lock_plan.detail.contains("v1.2 -> v1.3"),
        "expected v1.2 -> v1.3 detail, got: {}",
        lock_plan.detail
    );

    let _rep = apply_upgrade_verified(&opts, HumanApproval::verified_tty("v13-test"))
        .expect("apply v1.2 -> v1.3 upgrade");
    let lock_d = verify_policy_lock_nofollow(&ws_d).unwrap().unwrap();
    assert_eq!(lock_d.schema_version, "1.3");
    assert_eq!(
        lock_d.effective_controls.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        lock_d.effective_controls.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );
    let floor_d = lock_d.parent_controls_floor.as_ref().expect("floor preserved");
    assert_eq!(
        floor_d.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        floor_d.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );
}

#[test]
fn init_posture_flags_ci_ratchet_downgrade_and_doctor_doc13_posture_output() {
    let tmp = TempDirGuard::new("init_ci_doc13");
    let profile = tmp.path().join("profile.yaml");
    fs::write(&profile, "version: \"3.3\"\n").unwrap();

    // 1. `cortex init --write-policy-lock --external-host readonly-allowed --git-local-write grant-required`
    let ws = tmp.path().join("ws-init");
    let db = tmp.path().join("db-init.sqlite");
    fs::create_dir_all(&ws).unwrap();
    build_constitution_from_template(PolicyTemplateKind::Balanced, Some("demo"))
        .write_to_workspace_nofollow(&ws)
        .unwrap();

    let rc = run_init_with_template(
        InitArgs {
            workspace: Some(ws.clone()),
            db: Some(db.clone()),
            write_policy_lock: true,
            external_host: Some(ExternalHostPolicyArg::ReadonlyAllowed),
            git_local_write: Some(GitLocalWritePolicyArg::GrantRequired),
            json: true,
            ..InitArgs::default()
        },
        None,
        None,
        true,
        None,
        Some(&profile),
    );
    assert_eq!(rc, ExitCode::from(EXIT_OK));
    let lock = verify_policy_lock_nofollow(&ws).unwrap().unwrap();
    assert_eq!(lock.schema_version, "1.3");
    assert_eq!(
        lock.effective_controls.external_host_policy,
        Some(ExternalHostPolicy::ReadonlyAllowed)
    );
    assert_eq!(
        lock.effective_controls.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );

    // 2. Weakening preserved lock via `cortex init --external-host hands-off` WITHOUT `--force-reset-policy` FAILS (EXIT 78)!
    let rc_weak = run_init_with_template(
        InitArgs {
            workspace: Some(ws.clone()),
            db: Some(db.clone()),
            write_policy_lock: true,
            external_host: Some(ExternalHostPolicyArg::HandsOff),
            json: true,
            ..InitArgs::default()
        },
        None,
        None,
        true,
        None,
        Some(&profile),
    );
    assert_eq!(
        rc_weak,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );

    // 3. With `--force-reset-policy`, resetting to `hands-off` + `workspace-allowed` succeeds.
    let rc_reset = run_init_with_template(
        InitArgs {
            workspace: Some(ws.clone()),
            db: Some(db),
            write_policy_lock: true,
            force_reset_policy: true,
            external_host: Some(ExternalHostPolicyArg::HandsOff),
            git_local_write: Some(GitLocalWritePolicyArg::WorkspaceAllowed),
            json: true,
            ..InitArgs::default()
        },
        None,
        None,
        true,
        None,
        Some(&profile),
    );
    assert_eq!(rc_reset, ExitCode::from(EXIT_OK));
    let reset_lock = verify_policy_lock_nofollow(&ws).unwrap().unwrap();
    assert_eq!(
        reset_lock.effective_controls.external_host_policy,
        Some(ExternalHostPolicy::HandsOff)
    );
    assert_eq!(
        reset_lock.effective_controls.git_local_write_policy,
        Some(GitLocalWritePolicy::WorkspaceAllowed)
    );

    // 3b. `cortex init --write-policy-lock --parent-policy <strict.yaml> --external-host hands-off` FAILS CLOSED (EXIT 78)!
    let strict_parent_path = tmp.path().join("strict-parent.yaml");
    fs::write(
        &strict_parent_path,
        serde_yaml::to_string(&PolicyControls::from_template(PolicyTemplateKind::Strict)).unwrap(),
    )
    .unwrap();
    let ws_p_fail = tmp.path().join("ws-init-parent-fail");
    fs::create_dir_all(&ws_p_fail).unwrap();
    build_constitution_from_template(PolicyTemplateKind::Strict, Some("demo-p"))
        .write_to_workspace_nofollow(&ws_p_fail)
        .unwrap();
    let rc_parent_fail = run_init_with_template(
        InitArgs {
            workspace: Some(ws_p_fail),
            db: Some(tmp.path().join("db-p-fail.sqlite")),
            write_policy_lock: true,
            external_host: Some(ExternalHostPolicyArg::HandsOff),
            json: true,
            ..InitArgs::default()
        },
        Some("strict"),
        Some(&strict_parent_path),
        true,
        None,
        Some(&profile),
    );
    assert_eq!(
        rc_parent_fail,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );

    // 4. `ci-check` catches legacy v1.2 (`None` -> Strict) -> v1.3 (`HandsOff` / `WorkspaceAllowed`) silent weakening!
    let repo = tmp.path().join("repo-ci");
    init_git_repo(&repo);
    build_constitution_from_template(PolicyTemplateKind::Balanced, Some("ci"))
        .write_to_workspace_nofollow(&repo)
        .unwrap();
    let v12_base_ctrl = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    write_legacy_v1_2_lock(&repo, &v12_base_ctrl, &["repo:v12".to_string()], None);
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "base-v12"]);
    let base_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    // Silent weakening to v1.3 `Balanced` (`HandsOff` / `WorkspaceAllowed`) MUST fail with POLICY_RATCHET_DOWNGRADE!
    let weakened = compute_policy_lock(&repo, &v12_base_ctrl, &["repo:v12".to_string()]).unwrap();
    write_policy_lock_nofollow(&repo, &weakened).unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "weak-v13"]);
    let weak_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    let rep_weak = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(base_oid.clone()),
        head: Some(weak_oid),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_weak.exit_code, POLICY_TAMPER_DETECTED, "{rep_weak:?}");
    assert_eq!(
        rep_weak.error_symbol.as_deref(),
        Some("POLICY_RATCHET_DOWNGRADE")
    );

    // Materialized strict v1.3 upgrade from v1.2 has ZERO downgrade: passes with `--policy-approved`
    // and emits ZERO downgrade warnings (whereas a weakening edit fails even with `--policy-approved`
    // in a team repo or emits `SOLO_REPO_RATCHET_DOWNGRADE_APPROVED` in solo mode)!
    let mut strict_v13_ctrl = v12_base_ctrl;
    strict_v13_ctrl.external_host_policy = Some(ExternalHostPolicy::StrictGrantRequired);
    strict_v13_ctrl.git_local_write_policy = Some(GitLocalWritePolicy::GrantRequired);
    let safe_v13 = compute_policy_lock(&repo, &strict_v13_ctrl, &["repo:v12".to_string()]).unwrap();
    write_policy_lock_nofollow(&repo, &safe_v13).unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "safe-v13"]);
    let safe_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    let rep_safe = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(base_oid),
        head: Some(safe_oid),
        policy_approved: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_safe.exit_code, EXIT_OK, "{rep_safe:?}");
    assert!(
        rep_safe.policy_warnings.is_empty(),
        "materialized strict v1.2 -> v1.3 upgrade must not trigger downgrade warnings: {:?}",
        rep_safe.policy_warnings
    );

    // 5. `cortex doctor` (`DOC-13`) reports posture for unlocked, v1.2, and v1.3 workspaces!
    let ch = tmp.path().join("ch-doc");
    fs::create_dir_all(&ch).unwrap();
    let ws_doc = tmp.path().join("ws-doc");
    fs::create_dir_all(&ws_doc).unwrap();
    build_constitution_from_template(PolicyTemplateKind::Balanced, Some("doc"))
        .write_to_workspace_nofollow(&ws_doc)
        .unwrap();
    let doc_opts = DoctorOptions {
        workspace: ws_doc.clone(),
        cortex_home: ch,
        socket_override: Some(tmp.path().join("missing.sock")),
        heavy_inits: 0,
    };

    // 5a. Unlocked (absent policy.lock.json)
    let rep_unlocked = execute_doctor_checks(&doc_opts);
    let doc13_unlocked = rep_unlocked
        .checks
        .iter()
        .find(|c| c.id == "DOC-13")
        .expect("DOC-13 present");
    assert_eq!(doc13_unlocked.status, "ok");
    assert!(
        doc13_unlocked.detail.contains("external_host_policy=hands_off")
            && doc13_unlocked.detail.contains("git_local_write_policy=workspace_allowed")
            && doc13_unlocked.detail.contains("cortex policy"),
        "unexpected unlocked DOC-13 detail: {}",
        doc13_unlocked.detail
    );

    // 5b. Legacy v1.2 lockfile -> reports v1.2 + fail-closed strict posture!
    write_legacy_v1_2_lock(
        &ws_doc,
        &PolicyControls::from_template(PolicyTemplateKind::Balanced),
        &["repo:v12".to_string()],
        None,
    );
    let rep_v12 = execute_doctor_checks(&doc_opts);
    let doc13_v12 = rep_v12
        .checks
        .iter()
        .find(|c| c.id == "DOC-13")
        .expect("DOC-13 present");
    assert_eq!(doc13_v12.status, "ok", "{}", doc13_v12.detail);
    assert!(
        doc13_v12.detail.contains("v1.2")
            && doc13_v12
                .detail
                .contains("external_host_policy=strict_grant_required")
            && doc13_v12
                .detail
                .contains("git_local_write_policy=grant_required"),
        "unexpected v1.2 DOC-13 detail: {}",
        doc13_v12.detail
    );

    // 5c. v1.3 lockfile (`readonly_allowed` + `workspace_allowed`)
    let mut v13_doc_ctrl = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    v13_doc_ctrl.external_host_policy = Some(ExternalHostPolicy::ReadonlyAllowed);
    let v13_doc_lock = compute_policy_lock(&ws_doc, &v13_doc_ctrl, &["repo:v13".to_string()]).unwrap();
    write_policy_lock_nofollow(&ws_doc, &v13_doc_lock).unwrap();
    let rep_v13 = execute_doctor_checks(&doc_opts);
    let doc13_v13 = rep_v13
        .checks
        .iter()
        .find(|c| c.id == "DOC-13")
        .expect("DOC-13 present");
    assert_eq!(doc13_v13.status, "ok", "{}", doc13_v13.detail);
    assert!(
        doc13_v13.detail.contains("v1.3")
            && doc13_v13
                .detail
                .contains("external_host_policy=readonly_allowed")
            && doc13_v13
                .detail
                .contains("git_local_write_policy=workspace_allowed")
            && doc13_v13.detail.contains("cortex policy"),
        "unexpected v1.3 DOC-13 detail: {}",
        doc13_v13.detail
    );

    // 6. `cortex policy show --json` reports active Tier 1-3 & Git posture cleanly.
    let bin = env!("CARGO_BIN_EXE_cortex");
    let show_out = Command::new(bin)
        .args(["policy", "show", "--workspace"])
        .arg(&ws_doc)
        .arg("--json")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("run cortex policy show --json");
    assert_eq!(show_out.status.code(), Some(i32::from(EXIT_OK)));
    let show_json: Value = serde_json::from_slice(&show_out.stdout).expect("parse show json");
    assert_eq!(show_json["present"], json!(true));
    assert_eq!(show_json["external_host_policy"], json!("readonly_allowed"));
    assert_eq!(show_json["git_local_write_policy"], json!("workspace_allowed"));
}
