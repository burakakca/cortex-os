//! End-to-end integration tests for Release 3B Wave 2B (`ADR-0011`):
//! - `ci-check` v1.2 `--policy-dir` fallback, SARIF `note` (`CORTEX-CUSTOM-TIER2A-AUDIT`) vs
//!   `ci_block_custom_tier2a: true` (`EXIT 78`), unrelaxed workflow precedence, 2-step
//!   `parent_controls_floor` defense, and solo (`Missing`) vs team (`maintainers.toml` present/corrupt/symlink)
//!   ratchet downgrades.
//! - `orchestrate` subagent quarantine (`barrier.rs` `EXIT 78` on custom Tier-2A & relaxed `.github/**`
//!   plus dynamic SRT `denyWrite` injection).
//! - `commands/common.rs` `validate_safe_cli_output_path` verified policy wiring.
//! - Human-only `/dev/tty` `cortex policy` CLI (`show`, `verify`, `reseal`, `protect`, `relax-default`,
//!   `ci-block-tier2a`, `sign`, agent isolation, solo-safe baseline, 4-digit PIN gate on weakening ops)
//!   and `cortex init --write-policy-lock` preservation vs `--force-reset-policy`.

#![forbid(unsafe_code)]

use cortex_cli::ci_check::{CiCheckOptions, execute_ci_check};
use cortex_cli::cli::{
    InitArgs, PolicyArgs, PolicyListOp, PolicySubcommand, PolicyToggleOp,
};
use cortex_cli::commands::common::validate_safe_cli_output_path;
use cortex_cli::commands::init_cmd::run_init_with_template;
use cortex_cli::commands::policy_cmd::run_policy_cli_with_tty_gate;
use cortex_cli::exit_codes::{
    CanonicalExitCode, EXIT_OK, POLICY_TAMPER_DETECTED,
};
use cortex_cli::orchestrate::sandbox_srt::{
    CANONICAL_SRT_SETTINGS_JSON, inject_custom_policy_deny_write,
    load_trusted_srt_settings_bytes_with_policy,
};
use cortex_cli::orchestrate::{OrchestrateOptions, execute_orchestrate};
use cortex_core::{
    CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID, Constitution, POLICY_LOCK_FILENAME, PolicyControls,
    RepoPathPolicy, compute_policy_lock, compute_policy_lock_with_parent_floor,
    verify_policy_lock_nofollow, write_policy_lock_nofollow,
};
use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn in_tmp(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cortex-v310-w2b-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("mkdir tmp");
        Self { path }
    }

    fn in_target(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(500);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let target_dir = fs::canonicalize(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"),
        )
        .expect("canonicalize target dir");
        let root = target_dir.join(format!("v310-w2b-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("mkdir target scratch");
        Self { path: root }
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

fn bset(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_git_repo(repo: &Path) {
    fs::create_dir_all(repo).expect("mkdir repo");
    run_git(repo, &["init", "-q"]);
    run_git(repo, &["config", "user.email", "v310@cortex.local"]);
    run_git(repo, &["config", "user.name", "Cortex V310"]);
}

fn gen_ed25519_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let kp = dir.join(format!("{name}_ed25519"));
    let _ = fs::remove_file(&kp);
    let _ = fs::remove_file(kp.with_extension("pub"));
    let st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&kp)
        .status()
        .expect("spawn ssh-keygen");
    assert!(st.success(), "ssh-keygen failed");
    let pubkey = fs::read_to_string(kp.with_extension("pub"))
        .expect("read pub")
        .trim()
        .to_string();
    (kp, pubkey)
}

// ============================================================================
// 1. `ci-check` v1.2: `--policy-dir` fallback, SARIF audit, workflow precedence
// ============================================================================

#[test]
fn ci_check_v12_policy_dir_fallback_sarif_audit_and_unrelaxed_workflow_precedence() {
    let tmp = TempDirGuard::in_tmp("ci_v12");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("infra/prod")).unwrap();
    fs::create_dir_all(repo.join("migrations")).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::create_dir_all(repo.join(".cortex/rules")).unwrap();

    fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(repo.join("infra/prod/main.tf"), "resource \"null\" \"a\" {}\n").unwrap();
    fs::write(repo.join("migrations/001.sql"), "CREATE TABLE t(id INT);\n").unwrap();
    fs::write(repo.join(".github/workflows/dev-ci.yml"), "name: dev\n").unwrap();
    fs::write(repo.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    fs::write(repo.join(".github/workflows/cortex-ci.yml"), "name: cortex\n").unwrap();

    let controls = PolicyControls {
        protected_paths_tier1: bset(&["infra/prod/**"]),
        protected_paths_tier2a: bset(&["migrations/**", ".github/workflows/deploy.yml"]),
        relaxed_default_tier2a_paths: bset(&[".github/workflows/dev-*.yml"]),
        ci_block_custom_tier2a: false,
        ..PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1)
    };
    let lock = compute_policy_lock(&repo, &controls, &["repo:minimal".to_string()]).unwrap();
    write_policy_lock_nofollow(&repo, &lock).unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "base"]);
    let base_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    // A. Custom Tier-2A touch with `ci_block_custom_tier2a = false` -> EXIT 0 + SARIF `note`.
    fs::write(repo.join("migrations/001.sql"), "CREATE TABLE t(id BIGINT);\n").unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "mig"]);
    let mig_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    let sarif_path = tmp.path().join("tier1.sarif");
    let rep_mig = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(base_oid.clone()),
        head: Some(mig_oid.clone()),
        sarif_out: Some(sarif_path.clone()),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_mig.exit_code, EXIT_OK, "{rep_mig:?}");
    assert_eq!(rep_mig.custom_tier2a_audit_paths, vec!["migrations/001.sql"]);
    let sarif_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sarif_path).unwrap()).unwrap();
    let results = sarif_json["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| {
        r["ruleId"].as_str() == Some(CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID)
            && r["level"].as_str() == Some("note")
            && r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].as_str()
                == Some("migrations/001.sql")
    }));

    // B. `--policy-dir` without `policy.lock.json` falls back to `base:policy.lock.json`.
    let rules_only_dir = tmp.path().join("rules_only");
    fs::create_dir_all(&rules_only_dir).unwrap();
    let rep_fallback = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(base_oid.clone()),
        head: Some(mig_oid.clone()),
        policy_dir: Some(rules_only_dir),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_fallback.exit_code, EXIT_OK, "{rep_fallback:?}");
    assert_eq!(rep_fallback.custom_tier2a_audit_paths, vec!["migrations/001.sql"]);

    // C. `--policy-dir` WITH `ci_block_custom_tier2a = true` promotes `migrations/001.sql` to EXIT 78.
    let strict_pdir = tmp.path().join("strict_pdir");
    fs::create_dir_all(&strict_pdir).unwrap();
    let mut block_controls = controls.clone();
    block_controls.ci_block_custom_tier2a = true;
    let block_lock = compute_policy_lock(&repo, &block_controls, &["pdir".to_string()]).unwrap();
    write_policy_lock_nofollow(&strict_pdir, &block_lock).unwrap();
    let rep_pdir_block = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(base_oid.clone()),
        head: Some(mig_oid),
        policy_dir: Some(strict_pdir),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_pdir_block.exit_code, POLICY_TAMPER_DETECTED, "{rep_pdir_block:?}");
    assert!(rep_pdir_block.tampered_paths.iter().any(|p| p == "migrations/001.sql"));

    // D. Custom Tier-1 (`infra/prod/main.tf`) -> EXIT 78.
    run_git(&repo, &["checkout", "-q", "--force", &base_oid]);
    fs::write(repo.join("infra/prod/main.tf"), "# changed\n").unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "t1"]);
    let t1_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    let rep_t1 = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(base_oid.clone()),
        head: Some(t1_oid),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_t1.exit_code, POLICY_TAMPER_DETECTED);
    assert!(rep_t1.tampered_paths.iter().any(|p| p == "infra/prod/main.tf"));

    // E. Relaxed workflow `.github/workflows/dev-ci.yml` -> EXIT 0.
    run_git(&repo, &["checkout", "-q", "--force", &base_oid]);
    fs::write(repo.join(".github/workflows/dev-ci.yml"), "name: dev-v2\n").unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "dev-wf"]);
    let dev_wf_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    let rep_dev = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(base_oid.clone()),
        head: Some(dev_wf_oid),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_dev.exit_code, EXIT_OK, "{rep_dev:?}");

    // F. Unrelaxed workflow ALSO in `protected_paths_tier2a` (`.github/workflows/deploy.yml`)
    //    MUST stay HardTamper EXIT 78 (never downgraded to SARIF note!).
    run_git(&repo, &["checkout", "-q", "--force", &base_oid]);
    fs::write(repo.join(".github/workflows/deploy.yml"), "name: deploy-v2\n").unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "deploy-wf"]);
    let dep_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    let rep_dep = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(base_oid.clone()),
        head: Some(dep_oid),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_dep.exit_code, POLICY_TAMPER_DETECTED, "{rep_dep:?}");
    assert!(rep_dep.tampered_paths.iter().any(|p| p == ".github/workflows/deploy.yml"));

    // G. `.github/workflows/cortex-ci.yml` -> ALWAYS HardTamper EXIT 78.
    run_git(&repo, &["checkout", "-q", "--force", &base_oid]);
    fs::write(repo.join(".github/workflows/cortex-ci.yml"), "name: hacked\n").unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "cortex-wf"]);
    let cx_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    let rep_cx = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(base_oid),
        head: Some(cx_oid),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_cx.exit_code, POLICY_TAMPER_DETECTED);
}

// ============================================================================
// 2. 2-Step `parent_controls_floor` Defense & Solo vs Team Ratchet Downgrades
// ============================================================================

#[test]
fn ci_check_parent_controls_floor_defense_and_solo_vs_team_ratchet_downgrades() {
    let tmp = TempDirGuard::in_tmp("ci_floor_solo_team");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    let floor = PolicyControls {
        protected_paths_tier1: bset(&["infra/prod/**"]),
        ..PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1)
    };
    let mut base_controls = floor.clone();
    base_controls.protected_paths_tier2a = bset(&["migrations/**"]);
    let base_lock = compute_policy_lock_with_parent_floor(
        &repo,
        &base_controls,
        &["parent:org.yaml".to_string()],
        Some(&floor),
    )
    .unwrap();
    write_policy_lock_nofollow(&repo, &base_lock).unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "base-solo"]);
    let solo_base_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    // 1. Dropping `parent_controls_floor` (even with unchanged `effective_controls`) -> EXIT 78 without `--policy-approved`.
    let dropped_floor_lock =
        compute_policy_lock(&repo, &base_controls, &["parent:org.yaml".to_string()]).unwrap();
    write_policy_lock_nofollow(&repo, &dropped_floor_lock).unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "drop-floor"]);
    let drop_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    let rep_no_approve = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(solo_base_oid.clone()),
        head: Some(drop_oid.clone()),
        policy_approved: false,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_no_approve.exit_code, POLICY_TAMPER_DETECTED);
    assert_eq!(rep_no_approve.error_symbol.as_deref(), Some("POLICY_RATCHET_DOWNGRADE"));

    // 2. Solo repo (`_genesis/maintainers.toml` Missing) WITH `--policy-approved` -> EXIT 0 + loud warning!
    let rep_solo_ok = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(solo_base_oid.clone()),
        head: Some(drop_oid.clone()),
        policy_approved: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_solo_ok.exit_code, EXIT_OK, "{rep_solo_ok:?}");
    assert!(
        rep_solo_ok
            .policy_warnings
            .iter()
            .any(|w| w.contains("SOLO_REPO_RATCHET_DOWNGRADE_APPROVED")),
        "missing solo warning: {:?}",
        rep_solo_ok.policy_warnings
    );

    // 3. Symlinked `_genesis/maintainers.toml` in `--policy-dir` NEVER enters solo mode -> EXIT 78 even with `--policy-approved`!
    let bad_pdir = tmp.path().join("bad_pdir");
    fs::create_dir_all(bad_pdir.join("_genesis")).unwrap();
    let decoy = tmp.path().join("decoy.toml");
    fs::write(&decoy, "version = \"1\"\n").unwrap();
    symlink(&decoy, bad_pdir.join("_genesis/maintainers.toml")).unwrap();
    let rep_sym_maint = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(solo_base_oid),
        head: Some(drop_oid),
        policy_dir: Some(bad_pdir),
        policy_approved: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_sym_maint.exit_code, POLICY_TAMPER_DETECTED, "{rep_sym_maint:?}");

    // 4. Team repo (`_genesis/maintainers.toml` quorum=2): `--policy-approved` alone MUST FAIL (`POLICY_RATCHET_DOWNGRADE`);
    //    co-signing with `cortex policy sign` (alice + bob) PASSES!
    let (k_alice, pub_alice) = gen_ed25519_key(tmp.path(), "alice");
    let (k_bob, pub_bob) = gen_ed25519_key(tmp.path(), "bob");
    fs::create_dir_all(repo.join("_genesis")).unwrap();
    fs::write(
        repo.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
             [[maintainers]]\nid = \"alice\"\npubkey = \"{pub_alice}\"\n\
             [[maintainers]]\nid = \"bob\"\npubkey = \"{pub_bob}\"\n"
        ),
    )
    .unwrap();
    let mut team_base_controls = base_controls.clone();
    team_base_controls.quorum_one_way_door = 2;
    let team_base_lock = compute_policy_lock_with_parent_floor(
        &repo,
        &team_base_controls,
        &["repo:team".to_string()],
        Some(&floor),
    )
    .unwrap();
    write_policy_lock_nofollow(&repo, &team_base_lock).unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "base-team"]);
    let team_base_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    // Downgrade: remove `migrations/**` via `cortex policy protect remove` (with mock TTY gate).
    let rc_rm = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Protect {
                action: PolicyListOp::Remove,
                pattern: "migrations/**".to_string(),
                tier: "2a".to_string(),
                parent_policy: None,
                sign_key: Some(k_alice.clone()),
                base: Some(team_base_oid.clone()),
                init_baseline: None,
                workspace: Some(repo.clone()),
                json: true,
            },
        },
        |_, _| Ok(()),
    );
    assert_eq!(rc_rm, ExitCode::from(EXIT_OK));

    // Only 1 signature (alice) -> team quorum=2 still rejects even with `--policy-approved`!
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "downgrade-1sig"]);
    let sig1_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    let rep_1sig = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(team_base_oid.clone()),
        head: Some(sig1_oid),
        policy_approved: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_1sig.exit_code, POLICY_TAMPER_DETECTED, "{rep_1sig:?}");
    assert_eq!(rep_1sig.error_symbol.as_deref(), Some("POLICY_RATCHET_DOWNGRADE"));

    // Second maintainer co-signs via `cortex policy sign --base <team_base_oid> --sign-key <bob>`
    // (and re-signing with alice deduplicates cleanly!).
    let rc_bob = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Sign {
                base: team_base_oid.clone(),
                sign_key: k_bob,
                workspace: Some(repo.clone()),
                json: true,
            },
        },
        |_, _| panic!("sign must not require weakening PIN"),
    );
    assert_eq!(rc_bob, ExitCode::from(EXIT_OK));
    let rc_alice_dup = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Sign {
                base: team_base_oid.clone(),
                sign_key: k_alice,
                workspace: Some(repo.clone()),
                json: true,
            },
        },
        |_, _| panic!("sign must not require weakening PIN"),
    );
    assert_eq!(rc_alice_dup, ExitCode::from(EXIT_OK));

    let sigs_raw = fs::read_to_string(repo.join("policy.lock.json.sigs")).unwrap();
    assert_eq!(
        sigs_raw.matches("-----BEGIN SSH SIGNATURE-----").count(),
        2,
        "duplicate co-signature must be deduplicated"
    );

    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "downgrade-2sigs"]);
    let sig2_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    let rep_2sig = execute_ci_check(&CiCheckOptions {
        workspace: repo.clone(),
        base: Some(team_base_oid),
        head: Some(sig2_oid),
        policy_approved: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(rep_2sig.exit_code, EXIT_OK, "{rep_2sig:?}");
}

// ============================================================================
// 3. `orchestrate` Subagent Quarantine & SRT Dynamic `denyWrite`
// ============================================================================

#[test]
fn orchestrate_quarantines_custom_tier2a_and_relaxed_github_and_injects_srt_deny_write() {
    let tmp = TempDirGuard::in_target("orch_quarantine");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex_home");
    fs::create_dir_all(&cortex_home).unwrap();
    init_git_repo(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("infra/prod")).unwrap();
    fs::create_dir_all(repo.join("migrations")).unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::write(repo.join("src/app.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(repo.join("infra/prod/main.tf"), "# prod\n").unwrap();
    fs::write(repo.join("migrations/001.sql"), "SELECT 1;\n").unwrap();
    fs::write(repo.join(".github/workflows/dev-ci.yml"), "name: dev\n").unwrap();

    let controls = PolicyControls {
        protected_paths_tier1: bset(&["infra/prod/**"]),
        protected_paths_tier2a: bset(&["migrations/**"]),
        relaxed_default_tier2a_paths: bset(&[".github/workflows/dev-*.yml"]),
        ci_block_custom_tier2a: false,
        ..PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1)
    };
    let lock = compute_policy_lock(&repo, &controls, &["repo:minimal".to_string()]).unwrap();
    write_policy_lock_nofollow(&repo, &lock).unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "base"]);
    let base_oid = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    // 1. Dynamic SRT `denyWrite` injection includes custom Tier-1 & Tier-2A globs + root dirs.
    let policy = RepoPathPolicy::from_controls(&controls).unwrap();
    let injected = inject_custom_policy_deny_write(CANONICAL_SRT_SETTINGS_JSON, &policy).unwrap();
    let srt_val: serde_json::Value = serde_json::from_str(&injected).unwrap();
    let dw = srt_val["filesystem"]["denyWrite"].as_array().unwrap();
    for expected in ["infra/prod/**", "infra/prod", "migrations/**", "migrations"] {
        assert!(
            dw.iter().any(|v| v.as_str() == Some(expected)),
            "missing `{expected}` in dynamic SRT denyWrite"
        );
    }
    let staged_bytes = load_trusted_srt_settings_bytes_with_policy(
        &repo,
        &base_oid,
        None,
        &cortex_home,
        &policy,
    )
    .expect("load_trusted_srt_settings_bytes_with_policy");
    let staged_str = String::from_utf8(staged_bytes).unwrap();
    assert!(staged_str.contains("migrations/**") && staged_str.contains("infra/prod/**"));

    let mock_srt = tmp.path().join("mock-srt-passthrough");
    fs::write(
        &mock_srt,
        "#!/bin/sh\nset -eu\n[ \"$1\" = \"--settings\" ]\ngrep -Fq '\"migrations/**\"' \"$2\"\ngrep -Fq '\"infra/prod/**\"' \"$2\"\nshift 2\nexec \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&mock_srt, fs::Permissions::from_mode(0o755)).unwrap();

    let make_orch_opts = |cmd: &str| OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "srt".to_string(),
        agent: None,
        cmd: cmd.to_string(),
        base: Some(base_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 0,
        test_cmd: None,
        srt_bin: Some(mock_srt.clone()),
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: false,
    };

    // 2. Subagent editing `migrations/001.sql` (`ci_block_custom_tier2a == false`) -> barrier ABORTS EXIT 78!
    let rep_mig = execute_orchestrate(&make_orch_opts("echo '-- subagent' >> migrations/001.sql"));
    assert_eq!(rep_mig.exit_code, POLICY_TAMPER_DETECTED, "{rep_mig:?}");
    assert!(rep_mig.tampered_paths.iter().any(|p| p == "migrations/001.sql"));
    run_git(&repo, &["checkout", "-q", "--", "migrations/001.sql"]);

    // 3. Subagent editing relaxed `.github/workflows/dev-ci.yml` -> barrier ABORTS EXIT 78 (never relaxed for subagents)!
    let rep_wf =
        execute_orchestrate(&make_orch_opts("echo '# subagent' >> .github/workflows/dev-ci.yml"));
    assert_eq!(rep_wf.exit_code, POLICY_TAMPER_DETECTED, "{rep_wf:?}");
    assert!(rep_wf.tampered_paths.iter().any(|p| p == ".github/workflows/dev-ci.yml"));
    run_git(&repo, &["checkout", "-q", "--", ".github/workflows/dev-ci.yml"]);

    // 4. Subagent editing normal `src/app.rs` -> EXIT 0!
    let rep_ok = execute_orchestrate(&make_orch_opts("echo '// safe' >> src/app.rs"));
    assert_eq!(rep_ok.exit_code, EXIT_OK, "{rep_ok:?}");
}

// ============================================================================
// 4. `commands/common.rs` `validate_safe_cli_output_path` Policy Guard
// ============================================================================

#[test]
fn common_output_guard_honors_verified_repo_path_policy() {
    let tmp = TempDirGuard::in_tmp("common_out");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("infra/prod")).unwrap();
    fs::create_dir_all(ws.join("migrations")).unwrap();
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    let controls = PolicyControls {
        protected_paths_tier1: bset(&["infra/prod/**"]),
        protected_paths_tier2a: bset(&["migrations/**"]),
        relaxed_default_tier2a_paths: bset(&[".github/workflows/dev-*.yml"]),
        ci_block_custom_tier2a: false,
        ..PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1)
    };
    let lock = compute_policy_lock(&ws, &controls, &["repo:minimal".to_string()]).unwrap();
    write_policy_lock_nofollow(&ws, &lock).unwrap();

    assert!(validate_safe_cli_output_path(&ws.join("infra/prod/out.tf"), Some(&ws)).is_err());
    assert!(validate_safe_cli_output_path(&ws.join("migrations/002.sql"), Some(&ws)).is_err());
    assert!(
        validate_safe_cli_output_path(&ws.join(".github/workflows/cortex-ci.yml"), Some(&ws))
            .is_err()
    );
    assert!(
        validate_safe_cli_output_path(&ws.join(".github/workflows/release.yml"), Some(&ws))
            .is_err()
    );
    assert!(
        validate_safe_cli_output_path(&ws.join(".github/workflows/dev-ci.yml"), Some(&ws)).is_ok()
    );
    assert!(validate_safe_cli_output_path(&ws.join("src/out.json"), Some(&ws)).is_ok());

    // Tampered `policy.lock.json` fails closed even on normal output paths.
    fs::write(ws.join(POLICY_LOCK_FILENAME), "{\"schema_version\":\"1.2\"}\n").unwrap();
    assert!(validate_safe_cli_output_path(&ws.join("src/out.json"), Some(&ws)).is_err());
}

// ============================================================================
// 5. `cortex policy` CLI (Agent Isolation, Solo Baseline, PIN Gate, Reseal) & `cortex init`
// ============================================================================

#[test]
#[allow(clippy::cognitive_complexity)]
fn cortex_policy_cli_agent_isolation_solo_baseline_pin_gate_reseal_and_init_preservation() {
    let tmp = TempDirGuard::in_tmp("policy_cli");
    let ws = tmp.path().join("ws");
    init_git_repo(&ws);
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();

    // 1. Agent isolation (`CORTEX_ORIGIN_TRACE_ID` set) rejects even read-only `cortex policy show|verify` with EXIT 78.
    let bin = env!("CARGO_BIN_EXE_cortex");
    for sub in ["show", "verify"] {
        let out = Command::new(bin)
            .args(["policy", sub, "--workspace"])
            .arg(&ws)
            .env("CORTEX_ORIGIN_TRACE_ID", "agent-trace-isolation-test")
            .output()
            .expect("spawn cortex policy");
        assert_eq!(
            out.status.code(),
            Some(POLICY_TAMPER_DETECTED as i32),
            "subagent `cortex policy {sub}` must exit 78: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Solo-safe baseline (`constitution_on_disk == false` -> empty `required_axiom_ids`, `quorum_one_way_door == 1`).
    let pin_calls = Cell::new(0usize);
    let rc_add = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Protect {
                action: PolicyListOp::Add,
                pattern: "migrations/**".to_string(),
                tier: "2a".to_string(),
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
    assert_eq!(rc_add, ExitCode::from(EXIT_OK));
    assert_eq!(pin_calls.get(), 0, "strengthening `protect add` must not prompt weakening PIN");

    let lock = verify_policy_lock_nofollow(&ws).unwrap().unwrap();
    assert_eq!(lock.schema_version, "1.3");
    assert_eq!(
        lock.effective_controls.external_host_policy,
        Some(cortex_core::ExternalHostPolicy::HandsOff)
    );
    assert_eq!(
        lock.effective_controls.git_local_write_policy,
        Some(cortex_core::GitLocalWritePolicy::WorkspaceAllowed)
    );
    assert!(lock.effective_controls.required_axiom_ids.is_empty());
    assert!(lock.effective_controls.rule_severities.is_empty());
    assert_eq!(lock.effective_controls.quorum_one_way_door, 1);
    assert!(!lock.effective_controls.allow_inline_suppressions);
    assert!(lock.effective_controls.protected_paths_tier2a.contains("migrations/**"));

    // 3. Reject relaxing `cortex-ci.yml` (`EXIT 64`).
    let rc_bad_relax = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::RelaxDefault {
                action: PolicyListOp::Add,
                pattern: ".github/workflows/cortex-ci.yml".to_string(),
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
    assert_eq!(rc_bad_relax, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));

    // 4. Weakening ops (`protect remove`, `relax-default add`, `ci-block-tier2a off`) MUST invoke 4-digit PIN gate!
    let rc_rm_denied = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Protect {
                action: PolicyListOp::Remove,
                pattern: "migrations/**".to_string(),
                tier: "2a".to_string(),
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |action, _| {
            assert_eq!(action, "cortex policy protect remove");
            Err("PIN mismatch".to_string())
        },
    );
    assert_eq!(rc_rm_denied, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert!(
        verify_policy_lock_nofollow(&ws)
            .unwrap()
            .unwrap()
            .effective_controls
            .protected_paths_tier2a
            .contains("migrations/**"),
        "denied PIN must leave policy.lock.json untouched"
    );

    let rc_relax_ok = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::RelaxDefault {
                action: PolicyListOp::Add,
                pattern: ".github/workflows/dev-*.yml".to_string(),
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |action, _| {
            assert_eq!(action, "cortex policy relax-default add");
            pin_calls.set(pin_calls.get() + 1);
            Ok(())
        },
    );
    assert_eq!(rc_relax_ok, ExitCode::from(EXIT_OK));
    assert_eq!(pin_calls.get(), 1);

    // Enable `ci-block-tier2a on` (strengthening -> no PIN) then `off` (weakening -> PIN).
    let rc_on = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::CiBlockTier2a {
                action: PolicyToggleOp::On,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| panic!("`ci-block-tier2a on` must not invoke weakening PIN"),
    );
    assert_eq!(rc_on, ExitCode::from(EXIT_OK));

    let rc_off = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::CiBlockTier2a {
                action: PolicyToggleOp::Off,
                parent_policy: None,
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |action, _| {
            assert_eq!(action, "cortex policy ci-block-tier2a off");
            pin_calls.set(pin_calls.get() + 1);
            Ok(())
        },
    );
    assert_eq!(rc_off, ExitCode::from(EXIT_OK));
    assert_eq!(pin_calls.get(), 2);

    // 5. `reseal` preserves `effective_controls` + `parent_controls_floor` after legitimate rule edits.
    let parent_file = tmp.path().join("org-parent.yaml");
    let parent_ctrl = PolicyControls {
        protected_paths_tier1: bset(&["infra/prod/**"]),
        relaxed_default_tier2a_paths: bset(&[".github/workflows/**"]),
        ..PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1)
    };
    fs::write(&parent_file, serde_yaml::to_string(&parent_ctrl).unwrap()).unwrap();
    let rc_t1_parent = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Protect {
                action: PolicyListOp::Add,
                pattern: "infra/prod/**".to_string(),
                tier: "1".to_string(),
                parent_policy: Some(parent_file),
                sign_key: None,
                base: None,
                init_baseline: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| panic!("strengthening add must not prompt PIN"),
    );
    assert_eq!(rc_t1_parent, ExitCode::from(EXIT_OK));
    let before_reseal = verify_policy_lock_nofollow(&ws).unwrap().unwrap();
    assert!(before_reseal.parent_controls_floor.is_some());

    // Edit `.cortex/rules/r1.yml` -> `verify` fails (drift), `reseal` updates digest & preserves controls + floor!
    fs::write(
        ws.join(".cortex/rules/r1.yml"),
        "id: demo-rule\nlanguage: Rust\nseverity: warn\nrule:\n  pattern: todo!()\n",
    )
    .unwrap();
    let rc_verify_drift = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Verify {
                parent_policy: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| Ok(()),
    );
    assert_eq!(rc_verify_drift, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

    let rc_reseal = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Reseal {
                parent_policy: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| panic!("reseal must not prompt PIN"),
    );
    assert_eq!(rc_reseal, ExitCode::from(EXIT_OK));
    let after_reseal = verify_policy_lock_nofollow(&ws).unwrap().unwrap();
    assert_eq!(after_reseal.effective_controls, before_reseal.effective_controls);
    assert_eq!(after_reseal.parent_controls_floor, before_reseal.parent_controls_floor);
    assert!(after_reseal.rules_blake3.contains_key("r1.yml"));

    // 6. `cortex init --write-policy-lock` preserves controls + `parent_controls_floor`;
    //    `--force-reset-policy` explicitly resets them!
    let db_path = tmp.path().join("cortex.sqlite");
    let profile = tmp.path().join("profile.yaml");
    fs::write(&profile, "version: \"3.3\"\n").unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::write(
        ws.join("_genesis/constitution.yaml"),
        Constitution::default_profile().to_yaml_string(),
    )
    .unwrap();
    // Reseal after adding constitution so existing lock is verified intact before `cortex init`.
    let rc_reseal2 = run_policy_cli_with_tty_gate(
        PolicyArgs {
            action: PolicySubcommand::Reseal {
                parent_policy: None,
                workspace: Some(ws.clone()),
                json: true,
            },
        },
        |_, _| Ok(()),
    );
    assert_eq!(rc_reseal2, ExitCode::from(EXIT_OK));

    let rc_init_preserve = run_init_with_template(
        InitArgs {
            workspace: Some(ws.clone()),
            db: Some(db_path.clone()),
            write_policy_lock: true,
            force_reset_policy: false,
            json: true,
            ..InitArgs::default()
        },
        None,
        None,
        true,
        None,
        Some(&profile),
    );
    assert_eq!(rc_init_preserve, ExitCode::from(EXIT_OK));
    let preserved = verify_policy_lock_nofollow(&ws).unwrap().unwrap();
    assert!(preserved.effective_controls.protected_paths_tier1.contains("infra/prod/**"));
    assert!(preserved.effective_controls.protected_paths_tier2a.contains("migrations/**"));
    assert!(
        preserved
            .effective_controls
            .relaxed_default_tier2a_paths
            .contains(".github/workflows/dev-*.yml")
    );
    assert!(preserved.parent_controls_floor.is_some());

    let rc_init_reset = run_init_with_template(
        InitArgs {
            workspace: Some(ws.clone()),
            db: Some(db_path),
            write_policy_lock: true,
            force_reset_policy: true,
            json: true,
            ..InitArgs::default()
        },
        None,
        None,
        true,
        None,
        Some(&profile),
    );
    assert_eq!(rc_init_reset, ExitCode::from(EXIT_OK));
    let reset = verify_policy_lock_nofollow(&ws).unwrap().unwrap();
    assert!(reset.effective_controls.protected_paths_tier1.is_empty());
    assert!(reset.effective_controls.protected_paths_tier2a.is_empty());
    assert!(reset.parent_controls_floor.is_none());
}
