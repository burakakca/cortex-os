//! `ADR-0024` Integration & End-to-End Verification Suite:
//! 1. Orthogonal `--template strict|balanced|startup` × `--preset web-saas|systems-security|library-sdk|data-ml|minimal`
//!    matrix (`15` combinations), `kebab-case` `yaml_lite`/`serde_yaml`/`canonical_blake3` round-trips,
//!    and `cortex init` `--preset` + `policy.lock.json` `hierarchy` + JSON output.
//! 2. Monotonic ratchet enforcement: `Startup(P) <= Balanced(P) <= Strict(P)`, `Minimal(T) <= DomainPreset(T)`,
//!    downgrade-to-minimal rejection (`EXIT 78`), `parent_controls_floor` preservation across `init`,
//!    legacy v1.2 materialization, unconditional `--parent-policy` enforcement under `--force-reset-policy`,
//!    upfront clobber-before-fail guard, and flagless `minimal` lock reconciliation.
//! 3. `Constitution::default_profile().canonical_blake3()` & `cortex upgrade` key-merge byte-stability,
//!    `calibrate --project` preset preservation / `--reset-axioms` clearing, and `cortex policy --init-baseline`
//!    parity on `minimal` and `startup` constitutions.
//! 4. Real-binary `/dev/tty` E2E verification of decoupled `cortex calibrate --personal` (5-question
//!    interactive wizard, non-interactive partial-flag merge, outside-Git execution, `0700`/`0600` +
//!    symlink rejection, full flag-conflict matrix, and zero repository plane mutation).

#![deny(unsafe_op_in_unsafe_fn)]

#[path = "common/pty_helper.rs"]
mod pty_helper;

use cortex_cli::calibrate::{
    CalibrateOptions, default_dilemma_choices, run_calibrate_with_options,
};
use cortex_cli::cli::{
    ConstitutionPresetArg, InitArgs, PolicyArgs, PolicyListOp, PolicySubcommand,
};
use cortex_cli::commands::init_cmd::run_init_with_template;
use cortex_cli::commands::policy_cmd::run_policy_cli_with_tty_gate;
use cortex_cli::exit_codes::{CLI_USAGE_ERROR, CanonicalExitCode, EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_cli::upgrade::merge::{ConstitutionMergeResult, merge_constitution_yaml_keys};
use cortex_core::policy_ratchet::{
    ConstitutionPreset, ExternalHostPolicy, GitLocalWritePolicy, POLICY_LOCK_FILENAME,
    POLICY_LOCK_V1_2_SCHEMA_VERSION, PersonalProfile, PolicyControls, PolicyLockfile,
    PolicyTemplateKind, build_constitution_from_template,
    build_constitution_from_template_and_preset, check_required_axioms, merge_policy_ratchet,
    verify_policy_lock_nofollow, write_policy_lock_nofollow,
};
use cortex_core::{Constitution, Sensitivity};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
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
        let path =
            std::env::temp_dir().join(format!("cortex-adr0024-{tag}-{}-{id}", std::process::id()));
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

fn cortex_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cortex")
}

fn is_empty_set_ref(set: &&BTreeSet<String>) -> bool {
    set.is_empty()
}

fn is_false_bool(b: &bool) -> bool {
    !*b
}

#[derive(Serialize)]
struct FrozenControlsV12<'a> {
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

impl<'a> From<&'a PolicyControls> for FrozenControlsV12<'a> {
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
struct FrozenLockV12<'a> {
    schema_version: &'a str,
    effective_controls: FrozenControlsV12<'a>,
    hierarchy: &'a [String],
    constitution_blake3: &'a Option<String>,
    rules_blake3: &'a BTreeMap<String, String>,
    maintainers_blake3: &'a Option<String>,
    packs_blake3: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_controls_floor: Option<FrozenControlsV12<'a>>,
}

fn write_verified_v1_2_lockfile(
    ws: &Path,
    controls: &PolicyControls,
    hierarchy: &[String],
    parent_floor: Option<&PolicyControls>,
) {
    let mut v12_controls = controls.clone();
    v12_controls.external_host_policy = None;
    v12_controls.git_local_write_policy = None;
    let v12_floor = parent_floor.map(|f| {
        let mut fc = f.clone();
        fc.external_host_policy = None;
        fc.git_local_write_policy = None;
        fc
    });
    let const_bytes = fs::read(ws.join("_genesis/constitution.yaml")).expect("read constitution");
    let const_hash = Some(blake3::hash(&const_bytes).to_hex().to_string());
    let empty_map: BTreeMap<String, String> = BTreeMap::new();
    let payload = serde_json::to_vec(&FrozenLockV12 {
        schema_version: POLICY_LOCK_V1_2_SCHEMA_VERSION,
        effective_controls: FrozenControlsV12::from(&v12_controls),
        hierarchy,
        constitution_blake3: &const_hash,
        rules_blake3: &empty_map,
        maintainers_blake3: &None,
        packs_blake3: &empty_map,
        parent_controls_floor: v12_floor.as_ref().map(FrozenControlsV12::from),
    })
    .expect("serialize v1.2 payload");
    let lock_blake3 = blake3::hash(&payload).to_hex().to_string();
    let lock = PolicyLockfile {
        schema_version: POLICY_LOCK_V1_2_SCHEMA_VERSION.to_string(),
        effective_controls: v12_controls,
        hierarchy: hierarchy.to_vec(),
        constitution_blake3: const_hash,
        rules_blake3: BTreeMap::new(),
        maintainers_blake3: None,
        packs_blake3: BTreeMap::new(),
        parent_controls_floor: v12_floor,
        lock_blake3,
    };
    write_policy_lock_nofollow(ws, &lock).expect("write v1.2 lock");
}

#[test]
fn adr0024_all_fifteen_combinations_init_lock_and_kebab_roundtrip() {
    let tmp = TempDirGuard::new("matrix15");
    let ch = tmp.path().join("cortex-home");
    fs::create_dir_all(&ch).unwrap();
    fs::write(ch.join("profile.yaml"), "version: \"3.3\"\n").unwrap();
    let db = tmp.path().join("cortex.sqlite");

    let pairs: [(PolicyTemplateKind, &str); 3] = [
        (PolicyTemplateKind::Startup, "startup"),
        (PolicyTemplateKind::Balanced, "balanced"),
        (PolicyTemplateKind::Strict, "strict"),
    ];
    let preset_args = [
        (ConstitutionPreset::WebSaas, ConstitutionPresetArg::WebSaas),
        (
            ConstitutionPreset::SystemsSecurity,
            ConstitutionPresetArg::SystemsSecurity,
        ),
        (
            ConstitutionPreset::LibrarySdk,
            ConstitutionPresetArg::LibrarySdk,
        ),
        (ConstitutionPreset::DataMl, ConstitutionPresetArg::DataMl),
        (ConstitutionPreset::Minimal, ConstitutionPresetArg::Minimal),
    ];

    for (tpl_kind, tpl_str) in pairs {
        for (preset, _preset_arg) in preset_args {
            let ws = tmp.path().join(format!("ws-{tpl_str}-{}", preset.as_str()));
            fs::create_dir_all(&ws).unwrap();

            let out = Command::new(cortex_bin())
                .args([
                    "init",
                    "--template",
                    tpl_str,
                    "--preset",
                    preset.as_str(),
                    "--write-policy-lock",
                    "--workspace",
                    ws.to_str().unwrap(),
                    "--db",
                    db.to_str().unwrap(),
                    "--json",
                ])
                .env("CORTEX_HOME", &ch)
                .env("CORTEX_EMBEDDER", "deterministic")
                .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
                .env_remove("CORTEX_ORIGIN_TRACE_ID")
                .output()
                .expect("run cortex init matrix combination");
            assert_eq!(
                out.status.code(),
                Some(i32::from(EXIT_OK)),
                "init ({tpl_str}, {}) must succeed; stderr={}",
                preset.as_str(),
                String::from_utf8_lossy(&out.stderr)
            );
            let parsed_combo: Value = serde_json::from_slice(&out.stdout).expect("valid json");
            assert_eq!(parsed_combo["template"].as_str(), Some(tpl_str));
            assert_eq!(parsed_combo["preset"].as_str(), Some(preset.as_str()));

            let lock = verify_policy_lock_nofollow(&ws)
                .expect("verify lock")
                .expect("lock written");
            assert_eq!(lock.schema_version, "1.3");
            assert!(
                lock.hierarchy.contains(&format!("template:{tpl_str}")),
                "missing template tag in {:?}",
                lock.hierarchy
            );
            assert!(
                lock.hierarchy
                    .contains(&format!("preset:{}", preset.as_str())),
                "missing preset tag in {:?}",
                lock.hierarchy
            );
            assert!(lock.effective_controls.rule_severities.is_empty());
            assert!(lock.effective_controls.protected_paths_tier1.is_empty());

            let (loaded, existed) = Constitution::load_from_workspace(&ws).expect("load const");
            assert!(existed);
            assert_eq!(loaded.preset, Some(preset));
            assert!(loaded.expertise_map.mastery.is_empty());
            assert!(loaded.expertise_map.active_growth.is_empty());
            assert!(check_required_axioms(&lock.effective_controls, &loaded).is_empty());

            let expected = build_constitution_from_template_and_preset(tpl_kind, preset, None);
            assert_eq!(loaded.canonical_blake3(), expected.canonical_blake3());
        }
    }

    // `--preset` supplied alone defaults `--template` to `balanced` and emits JSON `"preset"`.
    let solo_ws = tmp.path().join("ws-preset-alone");
    let solo_ch = tmp.path().join("ch-preset-alone");
    fs::create_dir_all(&solo_ws).unwrap();
    fs::create_dir_all(&solo_ch).unwrap();
    let out = Command::new(cortex_bin())
        .args([
            "init",
            "--preset",
            "library-sdk",
            "--write-policy-lock",
            "--workspace",
            solo_ws.to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
            "--json",
        ])
        .env("CORTEX_HOME", &solo_ch)
        .env("CORTEX_EMBEDDER", "deterministic")
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("run cortex init --preset alone");
    assert_eq!(
        out.status.code(),
        Some(i32::from(EXIT_OK)),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(parsed["template"].as_str(), Some("balanced"));
    assert_eq!(parsed["preset"].as_str(), Some("library-sdk"));
    let solo_lock = verify_policy_lock_nofollow(&solo_ws).unwrap().unwrap();
    assert!(
        solo_lock
            .hierarchy
            .contains(&"template:balanced".to_string())
    );
    assert!(
        solo_lock
            .hierarchy
            .contains(&"preset:library-sdk".to_string())
    );
}

#[test]
fn adr0024_ratchet_guards_floor_preservation_clobber_guard_and_v12_materialization() {
    let tmp = TempDirGuard::new("ratchet");
    let profile = tmp.path().join("profile.yaml");
    fs::write(&profile, "version: \"3.3\"\n").unwrap();
    let db = tmp.path().join("cortex.sqlite");

    // 1. Seed a workspace with Balanced parent floor + Balanced web-saas lockfile.
    let ws = tmp.path().join("ws-ratchet");
    fs::create_dir_all(&ws).unwrap();
    let parent_path = tmp.path().join("balanced-parent.yaml");
    let balanced_parent = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    fs::write(
        &parent_path,
        serde_yaml::to_string(&balanced_parent).unwrap(),
    )
    .unwrap();

    assert_eq!(
        run_init_with_template(
            InitArgs {
                workspace: Some(ws.clone()),
                db: Some(db.clone()),
                preset: Some(ConstitutionPresetArg::WebSaas),
                write_policy_lock: true,
                ..InitArgs::default()
            },
            Some("balanced"),
            Some(&parent_path),
            true,
            None,
            Some(&profile),
        ),
        ExitCode::from(EXIT_OK)
    );
    let orig_const = fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap();

    // 2. Downgrading existing lockfile to `minimal` WITHOUT `--force-reset-policy` FAILS (EXIT 78)
    //    and leaves `_genesis/constitution.yaml` untouched!
    assert_eq!(
        run_init_with_template(
            InitArgs {
                workspace: Some(ws.clone()),
                db: Some(db.clone()),
                preset: Some(ConstitutionPresetArg::Minimal),
                write_policy_lock: true,
                ..InitArgs::default()
            },
            Some("balanced"),
            None,
            true,
            None,
            Some(&profile),
        ),
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
    assert_eq!(
        fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap(),
        orig_const
    );

    // 3. Upfront clobber-before-fail guard: `--template`/`--preset` WITHOUT `--write-policy-lock`
    //    when `policy.lock.json` exists refuses BEFORE mutating `_genesis/constitution.yaml`,
    //    EVEN when `--force-reset-policy` is set!
    assert_eq!(
        run_init_with_template(
            InitArgs {
                workspace: Some(ws.clone()),
                db: Some(db.clone()),
                preset: Some(ConstitutionPresetArg::SystemsSecurity),
                force_reset_policy: true,
                ..InitArgs::default()
            },
            Some("strict"),
            None,
            false,
            None,
            Some(&profile),
        ),
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
    assert_eq!(
        fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap(),
        orig_const
    );

    // 4. Explicit `--parent-policy` CANNOT be bypassed even with `--force-reset-policy`!
    assert_eq!(
        run_init_with_template(
            InitArgs {
                workspace: Some(ws.clone()),
                db: Some(db.clone()),
                preset: Some(ConstitutionPresetArg::Minimal),
                write_policy_lock: true,
                force_reset_policy: true,
                ..InitArgs::default()
            },
            Some("balanced"),
            Some(&parent_path),
            true,
            None,
            Some(&profile),
        ),
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
    assert_eq!(
        fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap(),
        orig_const
    );

    // 5. Monotonic tightening (`Balanced -> Strict` + `systems-security`) PRESERVES `parent_controls_floor`!
    assert_eq!(
        run_init_with_template(
            InitArgs {
                workspace: Some(ws.clone()),
                db: Some(db.clone()),
                preset: Some(ConstitutionPresetArg::SystemsSecurity),
                write_policy_lock: true,
                ..InitArgs::default()
            },
            Some("strict"),
            None,
            true,
            None,
            Some(&profile),
        ),
        ExitCode::from(EXIT_OK)
    );
    let tightened = verify_policy_lock_nofollow(&ws).unwrap().unwrap();
    assert_eq!(
        tightened.parent_controls_floor.as_ref(),
        Some(&balanced_parent)
    );
    assert_eq!(tightened.effective_controls.egress_mode, "strictly_local");

    // 6. Legacy v1.2 lockfile (`None` posture -> materialized StrictGrantRequired/GrantRequired)
    //    rejects weakening via `init --template balanced --write-policy-lock`!
    let ws_v12 = tmp.path().join("ws-v12");
    fs::create_dir_all(&ws_v12).unwrap();
    build_constitution_from_template(PolicyTemplateKind::Balanced, None)
        .write_to_workspace_nofollow(&ws_v12)
        .unwrap();
    write_verified_v1_2_lockfile(
        &ws_v12,
        &PolicyControls::from_template(PolicyTemplateKind::Balanced),
        &["template:balanced".to_string()],
        None,
    );
    assert_eq!(
        run_init_with_template(
            InitArgs {
                workspace: Some(ws_v12.clone()),
                db: Some(db.clone()),
                preset: Some(ConstitutionPresetArg::SystemsSecurity),
                write_policy_lock: true,
                ..InitArgs::default()
            },
            Some("balanced"),
            None,
            true,
            None,
            Some(&profile),
        ),
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
        "legacy v1.2 lock must materialize StrictGrantRequired/GrantRequired and block Balanced relaxation"
    );
    // Tightening legacy v1.2 to `strict` succeeds and upgrades to v1.3!
    assert_eq!(
        run_init_with_template(
            InitArgs {
                workspace: Some(ws_v12.clone()),
                db: Some(db.clone()),
                preset: Some(ConstitutionPresetArg::SystemsSecurity),
                write_policy_lock: true,
                ..InitArgs::default()
            },
            Some("strict"),
            None,
            true,
            None,
            Some(&profile),
        ),
        ExitCode::from(EXIT_OK)
    );
    let upgraded = verify_policy_lock_nofollow(&ws_v12).unwrap().unwrap();
    assert_eq!(upgraded.schema_version, "1.3");
    assert_eq!(
        upgraded.effective_controls.external_host_policy,
        Some(ExternalHostPolicy::StrictGrantRequired)
    );
    assert_eq!(
        upgraded.effective_controls.git_local_write_policy,
        Some(GitLocalWritePolicy::GrantRequired)
    );

    // 7. Flagless `init --write-policy-lock` on an unlocked `minimal` workspace reconciles cleanly!
    let ws_min = tmp.path().join("ws-flagless-min");
    fs::create_dir_all(&ws_min).unwrap();
    build_constitution_from_template_and_preset(
        PolicyTemplateKind::Balanced,
        ConstitutionPreset::Minimal,
        None,
    )
    .write_to_workspace_nofollow(&ws_min)
    .unwrap();
    assert_eq!(
        run_init_with_template(
            InitArgs {
                workspace: Some(ws_min.clone()),
                db: Some(db),
                write_policy_lock: true,
                ..InitArgs::default()
            },
            None,
            None,
            true,
            None,
            Some(&profile),
        ),
        ExitCode::from(EXIT_OK)
    );
    let min_lock = verify_policy_lock_nofollow(&ws_min).unwrap().unwrap();
    assert!(min_lock.effective_controls.required_axiom_ids.is_empty());
}

#[test]
fn adr0024_default_profile_upgrade_stability_calibrate_project_and_policy_baseline_parity() {
    let tmp = TempDirGuard::new("parity");

    // 1. `Constitution::default_profile()` omits `preset:` so `upgrade` key-merge never injects `preset:`.
    let def = Constitution::default_profile();
    assert_eq!(def.preset, None);
    let def_yaml = def.to_yaml_string();
    assert!(!def_yaml.contains("\npreset:"));
    let merged = merge_constitution_yaml_keys(&def_yaml, &def_yaml, "v3.15.0");
    assert_eq!(
        merged,
        ConstitutionMergeResult::Merged {
            content: def_yaml.clone(),
            changed: false
        }
    );

    // 2. `calibrate --project` preserves `minimal`'s empty axioms/guardians + `project_id` + `scip_sensitivity`,
    //    and clears `preset` on `--reset-axioms`.
    let ws_cal = tmp.path().join("ws-cal");
    fs::create_dir_all(&ws_cal).unwrap();
    let mut min_doc = build_constitution_from_template_and_preset(
        PolicyTemplateKind::Strict,
        ConstitutionPreset::Minimal,
        Some("org/min-repo".to_string()),
    );
    min_doc.scip_sensitivity = Some(Sensitivity::Shareable);
    min_doc.write_to_workspace_nofollow(&ws_cal).unwrap();

    run_calibrate_with_options(
        &ws_cal,
        &default_dilemma_choices(),
        &CalibrateOptions {
            project: true,
            force: true,
            reset_axioms: false,
            ..CalibrateOptions::default()
        },
    )
    .expect("calibrate preserving minimal");
    let (kept, _) = Constitution::load_from_workspace(&ws_cal).unwrap();
    assert_eq!(kept.preset, Some(ConstitutionPreset::Minimal));
    assert_eq!(kept.project_id.as_deref(), Some("org/min-repo"));
    assert_eq!(kept.scip_sensitivity, Some(Sensitivity::Shareable));
    assert!(kept.axioms.is_empty());
    assert!(kept.expertise_map.guardian_watch.is_empty());

    run_calibrate_with_options(
        &ws_cal,
        &default_dilemma_choices(),
        &CalibrateOptions {
            project: true,
            force: true,
            reset_axioms: true,
            ..CalibrateOptions::default()
        },
    )
    .expect("calibrate --reset-axioms");
    let (reset, _) = Constitution::load_from_workspace(&ws_cal).unwrap();
    assert_eq!(reset.preset, None);
    assert_eq!(reset.project_id.as_deref(), Some("org/min-repo"));
    assert_eq!(reset.scip_sensitivity, Some(Sensitivity::Shareable));
    assert_eq!(reset.axioms.len(), 3);

    // 3. `cortex policy --init-baseline strict` on a `minimal` constitution succeeds cleanly.
    let ws_pol_min = tmp.path().join("ws-pol-min");
    fs::create_dir_all(&ws_pol_min).unwrap();
    build_constitution_from_template_and_preset(
        PolicyTemplateKind::Strict,
        ConstitutionPreset::Minimal,
        None,
    )
    .write_to_workspace_nofollow(&ws_pol_min)
    .unwrap();
    let rc_pol_min = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Protect {
                action: PolicyListOp::Add,
                pattern: "infra/**".to_string(),
                tier: "2a".to_string(),
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: Some("strict".to_string()),
                workspace: Some(ws_pol_min.clone()),
                json: true,
            },
        },
        |_, _| Ok(()),
    );
    assert_eq!(rc_pol_min, ExitCode::from(EXIT_OK));
    let lock_min = verify_policy_lock_nofollow(&ws_pol_min).unwrap().unwrap();
    assert!(lock_min.effective_controls.required_axiom_ids.is_empty());
    assert!(
        lock_min
            .effective_controls
            .protected_paths_tier2a
            .contains("infra/**")
    );
    assert!(
        lock_min
            .effective_controls
            .protected_paths_tier2a
            .contains("scripts/**")
    );

    // 4. `cortex policy` default (`--init-baseline minimal`) on a `startup` constitution only
    //    locks `OneWayDoor` axioms (`AX-001`), never failing `POLICY_AXIOM_REVERSIBILITY_DOWNGRADED`.
    let ws_pol_startup = tmp.path().join("ws-pol-startup");
    fs::create_dir_all(&ws_pol_startup).unwrap();
    build_constitution_from_template(PolicyTemplateKind::Startup, None)
        .write_to_workspace_nofollow(&ws_pol_startup)
        .unwrap();
    let rc_pol_startup = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Protect {
                action: PolicyListOp::Add,
                pattern: "migrations/**".to_string(),
                tier: "2a".to_string(),
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws_pol_startup.clone()),
                json: true,
            },
        },
        |_, _| Ok(()),
    );
    assert_eq!(rc_pol_startup, ExitCode::from(EXIT_OK));
    let lock_startup = verify_policy_lock_nofollow(&ws_pol_startup)
        .unwrap()
        .unwrap();
    assert_eq!(
        lock_startup.effective_controls.required_axiom_ids,
        BTreeSet::from(["AX-001".to_string()])
    );

    // 5. `cortex policy --init-baseline strict` on a non-minimal constitution missing `AX-004`
    //    fails closed (`EXIT 78`) BEFORE creating `policy.lock.json`.
    let ws_pol_bad = tmp.path().join("ws-pol-bad");
    fs::create_dir_all(&ws_pol_bad).unwrap();
    build_constitution_from_template(PolicyTemplateKind::Balanced, None)
        .write_to_workspace_nofollow(&ws_pol_bad)
        .unwrap();
    let rc_pol_bad = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Protect {
                action: PolicyListOp::Add,
                pattern: "infra/**".to_string(),
                tier: "2a".to_string(),
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: Some("strict".to_string()),
                workspace: Some(ws_pol_bad.clone()),
                json: true,
            },
        },
        |_, _| Ok(()),
    );
    assert_eq!(
        rc_pol_bad,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
    assert!(!ws_pol_bad.join(POLICY_LOCK_FILENAME).exists());
}

#[test]
fn adr0024_e2e_personal_calibrate_interactive_non_interactive_conflicts_and_isolation() {
    let tmp = TempDirGuard::new("personal-e2e");
    // Empty non-Git directory used as `cwd` to prove zero Git/workspace coupling.
    let non_git_cwd = tmp.path().join("not-a-repo");
    fs::create_dir_all(&non_git_cwd).unwrap();
    let cortex_home = tmp.path().join("my-cortex-home");

    // 1. Interactive 5-question wizard over real controlling PTY outside any Git repo.
    let mut wiz_cmd = Command::new(cortex_bin());
    wiz_cmd
        .current_dir(&non_git_cwd)
        .args([
            "calibrate",
            "--personal",
            "--cortex-home",
            cortex_home.to_str().unwrap(),
        ])
        .env_remove("CORTEX_ORIGIN_TRACE_ID");
    let wiz_stdin = b"Systems Security Engineer\nen-US\ny\nRust Kernel:STAFF, SQLite\nFormal Verification:ARCHITECT\n";
    let wiz_out = pty_helper::run_with_pty_pin_and_stdin(&mut wiz_cmd, Some(wiz_stdin));
    assert_eq!(
        wiz_out.status.code(),
        Some(i32::from(EXIT_OK)),
        "interactive --personal failed; stdout={} stderr={}",
        String::from_utf8_lossy(&wiz_out.stdout),
        String::from_utf8_lossy(&wiz_out.stderr)
    );
    let wiz_stdout = String::from_utf8_lossy(&wiz_out.stdout);
    assert!(wiz_stdout.contains("[1/5]") && wiz_stdout.contains("[5/5]"));
    assert!(!wiz_stdout.contains("DIL-01"));

    let profile_path = cortex_home.join("profile.yaml");
    assert_eq!(
        fs::symlink_metadata(&cortex_home).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(&profile_path).unwrap().mode() & 0o777,
        0o600
    );
    assert!(!non_git_cwd.join("_genesis").exists());
    assert!(!non_git_cwd.join(".cortex").exists());
    assert!(!non_git_cwd.join(POLICY_LOCK_FILENAME).exists());

    let loaded = PersonalProfile::load_for_cortex_home_nofollow(&cortex_home)
        .expect("load verified profile")
        .expect("profile exists");
    assert_eq!(
        loaded.identity.as_ref().unwrap().profile,
        "Systems Security Engineer"
    );
    assert_eq!(loaded.identity.as_ref().unwrap().primary_language, "en-US");
    assert!(loaded.identity.as_ref().unwrap().preserve_english_terms);
    assert_eq!(loaded.expertise_map.as_ref().unwrap().mastery.len(), 2);
    assert_eq!(
        loaded.expertise_map.as_ref().unwrap().mastery[1].level,
        "SENIOR_PLUS"
    );
    assert_eq!(
        loaded.expertise_map.as_ref().unwrap().active_growth.len(),
        1
    );

    // 2. Non-interactive partial flag update (`--lang tr`) preserves prior profile, mastery, and growth!
    let mut partial_cmd = Command::new(cortex_bin());
    partial_cmd
        .current_dir(&non_git_cwd)
        .args([
            "calibrate",
            "--personal",
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--lang",
            "tr",
        ])
        .env_remove("CORTEX_ORIGIN_TRACE_ID");
    let partial_out = pty_helper::run_with_pty_pin(&mut partial_cmd);
    assert_eq!(
        partial_out.status.code(),
        Some(i32::from(EXIT_OK)),
        "partial --personal --lang failed; stderr={}",
        String::from_utf8_lossy(&partial_out.stderr)
    );
    let after_partial = PersonalProfile::load_for_cortex_home_nofollow(&cortex_home)
        .unwrap()
        .unwrap();
    assert_eq!(
        after_partial.identity.as_ref().unwrap().profile,
        "Systems Security Engineer"
    );
    assert_eq!(
        after_partial.identity.as_ref().unwrap().primary_language,
        "tr"
    );
    assert_eq!(
        after_partial.expertise_map.as_ref().unwrap().mastery.len(),
        2
    );
    assert_eq!(
        after_partial
            .expertise_map
            .as_ref()
            .unwrap()
            .active_growth
            .len(),
        1
    );

    // 3. `PersonalProfile` `deny_unknown_fields` strictly rejects normative keys including `preset`.
    for bad_key in [
        "preset: \"minimal\"\n",
        "project_id: \"evil\"\n",
        "scip_sensitivity: \"public\"\n",
        "axioms: []\n",
    ] {
        let bad_yaml = format!("version: \"3.3\"\n{bad_key}");
        assert!(
            PersonalProfile::from_yaml_str(&bad_yaml).is_err(),
            "PersonalProfile must reject `{bad_key}`"
        );
    }

    // 4. Symlinked `--cortex-home` fails closed (`EXIT 78`).
    let sym_home = tmp.path().join("sym-home");
    symlink(&cortex_home, &sym_home).unwrap();
    let mut sym_cmd = Command::new(cortex_bin());
    sym_cmd
        .current_dir(&non_git_cwd)
        .args([
            "calibrate",
            "--personal",
            "--cortex-home",
            sym_home.to_str().unwrap(),
            "--lang",
            "en",
        ])
        .env_remove("CORTEX_ORIGIN_TRACE_ID");
    let sym_out = pty_helper::run_with_pty_pin(&mut sym_cmd);
    assert_eq!(
        sym_out.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED))
    );

    // 5. Flag-conflict matrix enforced as `CLI_USAGE_ERROR` (exit code 64).
    for bad_args in [
        vec!["calibrate", "--personal", "--project"],
        vec!["calibrate", "--personal", "--force"],
        vec!["calibrate", "--personal", "--reset-axioms"],
        vec!["calibrate", "--personal", "--db", "/tmp/x.sqlite"],
        vec!["calibrate", "--lang", "tr"],
        vec!["calibrate", "--profile", "Staff"],
        vec!["calibrate", "--no-preserve-english-terms"],
        vec!["calibrate", "--mastery", "Rust"],
        vec!["calibrate", "--growth", "eBPF"],
        vec!["calibrate", "--personal", "--defaults", "--lang", "tr"],
        vec![
            "calibrate",
            "--personal",
            "--answers",
            "AAAAAAAAAAAA",
            "--mastery",
            "Rust",
        ],
    ] {
        let out = Command::new(cortex_bin())
            .current_dir(&non_git_cwd)
            .args(&bad_args)
            .env_remove("CORTEX_ORIGIN_TRACE_ID")
            .output()
            .expect("run conflict matrix command");
        assert_eq!(
            out.status.code(),
            Some(i32::from(CLI_USAGE_ERROR)),
            "expected CLI_USAGE_ERROR (64) for {bad_args:?}; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 6. Legacy `cortex calibrate --personal --defaults` backward compatibility still works.
    let compat_home = tmp.path().join("compat-home");
    let mut def_cmd = Command::new(cortex_bin());
    def_cmd
        .current_dir(&non_git_cwd)
        .args([
            "calibrate",
            "--personal",
            "--defaults",
            "--cortex-home",
            compat_home.to_str().unwrap(),
        ])
        .env_remove("CORTEX_ORIGIN_TRACE_ID");
    let def_out = pty_helper::run_with_pty_pin(&mut def_cmd);
    assert_eq!(
        def_out.status.code(),
        Some(i32::from(EXIT_OK)),
        "legacy --personal --defaults failed; stderr={}",
        String::from_utf8_lossy(&def_out.stderr)
    );
    let compat_loaded = PersonalProfile::load_for_cortex_home_nofollow(&compat_home)
        .unwrap()
        .unwrap();
    assert_eq!(
        compat_loaded.expertise_map.as_ref().unwrap().mastery.len(),
        2
    );

    // 7. Monotonicity check (`Minimal(T) <= DomainPreset(T)` & `Startup(P) <= Balanced(P) <= Strict(P)`).
    let s_min = PolicyControls::from_template_and_preset(
        PolicyTemplateKind::Startup,
        Some(ConstitutionPreset::Minimal),
    );
    let t_sec = PolicyControls::from_template_and_preset(
        PolicyTemplateKind::Strict,
        Some(ConstitutionPreset::SystemsSecurity),
    );
    assert!(merge_policy_ratchet(&s_min, &t_sec).is_ok());
    assert!(merge_policy_ratchet(&t_sec, &s_min).is_err());
}
