//! Unit tests for `scip_runner` (`#34`, `#70`, singleflight/debounce, ci-ephemeral gate).

#![forbid(unsafe_code)]

use super::*;
use crate::exit_codes::CanonicalExitCode;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cx-scip-unit-{tag}-{}-{}",
        std::process::id(),
        crate::xml_envelope::generate_csprng_nonce_128()
            .unwrap_or_else(|_| "00000000".to_string())
            .chars()
            .take(8)
            .collect::<String>()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn ci_ephemeral_gate_enforces_ci_and_offline_fail_closed() {
    let err_workstation = enforce_ci_ephemeral_gate(true, true, false).unwrap_err();
    assert_eq!(err_workstation.0, CanonicalExitCode::SandboxUnavailable);
    assert_eq!(err_workstation.0.code(), 77);

    let err_online = enforce_ci_ephemeral_gate(true, false, true).unwrap_err();
    assert_eq!(err_online.0, CanonicalExitCode::SandboxUnavailable);
    assert_eq!(err_online.0.code(), 77);

    assert!(enforce_ci_ephemeral_gate(true, true, true).is_ok());
    assert!(enforce_ci_ephemeral_gate(false, false, false).is_ok());
}

#[test]
fn singleflight_and_debounce_coalesce_concurrent_and_rapid_calls() {
    let coord = Arc::new(WorkspaceScipCoordinator::<usize>::new(Duration::from_secs(10)));
    let runs = Arc::new(AtomicUsize::new(0));
    let ws = PathBuf::from("/tmp/cx3-singleflight-ws");

    let mut handles = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&coord);
        let r = Arc::clone(&runs);
        let w = ws.clone();
        handles.push(thread::spawn(move || {
            c.execute_or_coalesce(&w, false, |_| true, move || {
                thread::sleep(Duration::from_millis(60));
                Ok(r.fetch_add(1, Ordering::SeqCst) + 1)
            })
            .unwrap()
        }));
    }

    let mut leader_count = 0usize;
    let mut coalesced_count = 0usize;
    for h in handles {
        let (val, res) = h.join().unwrap();
        assert_eq!(val, 1);
        match res {
            FlightResolution::ExecutedLeader => leader_count += 1,
            FlightResolution::DeduplicatedSingleflight | FlightResolution::DebouncedCached => {
                coalesced_count += 1
            }
        }
    }
    assert_eq!(leader_count, 1);
    assert_eq!(coalesced_count, 3);
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    let (val2, res2) = coord
        .execute_or_coalesce(&ws, false, |_| true, || Ok(99))
        .unwrap();
    assert_eq!(val2, 1);
    assert_eq!(res2, FlightResolution::DebouncedCached);

    let (val3, res3) = coord
        .execute_or_coalesce(&ws, true, |_| true, || {
            Ok(runs.fetch_add(1, Ordering::SeqCst) + 1)
        })
        .unwrap();
    assert_eq!(val3, 2);
    assert_eq!(res3, FlightResolution::ExecutedLeader);
}

#[test]
fn embedded_profiles_enforce_env_clear_harness_denies_and_symlink_output_guard() {
    // macOS Seatbelt (#34): denies ~/.config/opencode, ~/.pi, and custom CORTEX_HOME
    assert!(EMBEDDED_MACOS_SEATBELT_PROFILE.contains("/.config/opencode"));
    assert!(EMBEDDED_MACOS_SEATBELT_PROFILE.contains("/.pi"));
    assert!(EMBEDDED_MACOS_SEATBELT_PROFILE.contains("(subpath (param \"CORTEX_HOME\"))"));
    assert!(
        EMBEDDED_MACOS_SEATBELT_PROFILE
            .contains("(subpath (string-append (param \"CORTEX_HOME\") \"/toolchains\"))")
    );

    // Linux bwrap (#34 & #70): --clearenv, custom CORTEX_HOME/opencode/pi masks, non-deref cp -P guard
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("--clearenv"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("${CORTEX_HOME:-}"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("${HOME}/.config/opencode"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("${HOME}/.pi"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("if [ -L \"${OUT_DIR}/index.scip\" ]"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("cp -P \"${OUT_DIR}/index.scip\" \"${SCIP_OUT_ABS}\""));
}

#[test]
fn shadow_worktree_prunes_stale_files_and_fails_closed_on_0000_scrub_error() {
    let root = temp_test_dir("shadow-prune");
    let ws = root.join("ws");
    let wt = root.join("wt");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("node_modules/pkg")).unwrap();
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(ws.join("node_modules/pkg/index.js"), "module.exports = 1;\n").unwrap();
    fs::write(ws.join("Cargo.lock"), "version = 3\n").unwrap();

    // First stage succeeds and writes lockfile stamp.
    stage_shadow_worktree(&ws, &wt).expect("initial stage");
    assert!(wt.join("src/lib.rs").is_file());

    // Simulate a prior sandbox run planting a stale file + stale symlink inside shadow worktree.
    fs::write(wt.join("prior_run_leftover.rs"), "// stale").unwrap();
    symlink("/etc/hosts", wt.join("prior_run_link")).unwrap();
    stage_shadow_worktree(&ws, &wt).expect("second stage prunes stale files");
    assert!(!wt.join("prior_run_leftover.rs").exists());
    assert!(fs::symlink_metadata(wt.join("prior_run_link")).is_err());

    // Simulate a prior sandbox run chmod'ing a subdir in cached node_modules to 0000 to hide a symlink (#70).
    let locked_dir = wt.join("node_modules/locked_dir");
    fs::create_dir_all(&locked_dir).unwrap();
    symlink("/etc/hosts", locked_dir.join("escape")).unwrap();
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();

    let err = stage_shadow_worktree(&ws, &wt)
        .expect_err("0000 unreadable dir during symlink scrub MUST fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

    // Restore permissions for clean teardown.
    let _ = fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn lockfile_digest_ignores_symlinked_lockfile_via_nofollow() {
    let root = temp_test_dir("lock-nofollow");
    let secret = root.join("secret.txt");
    fs::write(&secret, "TOP_SECRET_DATA").unwrap();
    let ws1 = root.join("ws1");
    let ws2 = root.join("ws2");
    fs::create_dir_all(&ws1).unwrap();
    fs::create_dir_all(&ws2).unwrap();
    symlink(&secret, ws1.join("Cargo.lock")).unwrap();

    // Because `Cargo.lock` in `ws1` is a symlink, `O_NOFOLLOW` refuses it -> digest matches empty `ws2`!
    assert_eq!(
        compute_workspace_lockfile_digest(&ws1),
        compute_workspace_lockfile_digest(&ws2)
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn embedded_linux_sandbox_mounts_only_cargo_registry_and_git_never_credentials() {
    // Negative static assertions: never overlay/copy root `${CARGO_HOME_RO}` into `/home/cortex/.cargo`.
    assert!(
        !EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("--overlay-src \"${CARGO_HOME_RO}\""),
        "must never overlay root CARGO_HOME_RO"
    );
    assert!(
        !EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("lowerdir=${CARGO_HOME_RO},"),
        "must never fuse-overlay root CARGO_HOME_RO"
    );
    assert!(
        !EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("cp -a \"${CARGO_HOME_RO}\""),
        "must never cp -a root CARGO_HOME_RO"
    );
    // Positive static assertions: only `registry` and `git` subdirs are mounted/copied.
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("${CARGO_HOME_RO}/registry"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("${CARGO_HOME_RO}/git"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("add_tmpfs_mask_if_external \"${CARGO_HOME_RO:-}\""));

    // Dynamic argv-capture test with stub `bwrap` verifying credentials.toml is never mounted.
    let root = temp_test_dir("linux-cargo-creds");
    let fake_bin = root.join("bin");
    let cargo_home = root.join("cargo-home");
    let ws = root.join("ws");
    let scip_out = root.join("out/index.scip");
    let log_file = root.join("bwrap-argv.log");
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(cargo_home.join("registry")).unwrap();
    fs::create_dir_all(cargo_home.join("git")).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(cargo_home.join("credentials.toml"), "token = \"SECRET_CARGO_TOKEN\"\n").unwrap();
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();

    let script_path = root.join("cortex-scip-linux-sandbox.sh");
    fs::write(&script_path, EMBEDDED_LINUX_SANDBOX_SCRIPT).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700)).unwrap();

    let stub_bwrap = fake_bin.join("bwrap");
    let stub_body = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\nout_dir=''\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = '--bind' ] && [ \"$3\" = '/out' ]; then\n    out_dir=\"$2\"\n  fi\n  shift\ndone\nif [ -n \"$out_dir\" ]; then\n  printf 'OK_SCIP' > \"$out_dir/index.scip\"\nfi\nexit 0\n",
        log_file.display()
    );
    fs::write(&stub_bwrap, stub_body).unwrap();
    fs::set_permissions(&stub_bwrap, fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!("{}:/usr/bin:/bin", fake_bin.display());
    let output = std::process::Command::new("/bin/bash")
        .arg(&script_path)
        .arg("--worktree")
        .arg(&ws)
        .arg("--cargo-home")
        .arg(&cargo_home)
        .arg("--scip-out")
        .arg(&scip_out)
        .arg("--cmd")
        .arg("true")
        .env("PATH", path_env)
        .output()
        .expect("run materialized linux sandbox script");
    assert!(
        output.status.success(),
        "linux sandbox script failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let argv_lines: Vec<String> = fs::read_to_string(&log_file)
        .expect("read bwrap argv log")
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    let cargo_str = cargo_home.to_string_lossy().to_string();
    let reg_str = format!("{cargo_str}/registry");
    let git_str = format!("{cargo_str}/git");
    // Positive: registry & git subdirs were passed to --overlay-src.
    assert!(argv_lines.iter().any(|l| l == &reg_str), "missing registry overlay: {argv_lines:?}");
    assert!(argv_lines.iter().any(|l| l == &git_str), "missing git overlay: {argv_lines:?}");
    // Negative: root cargo_home is NEVER passed as --overlay-src!
    let root_overlay = argv_lines
        .windows(2)
        .any(|w| w[0] == "--overlay-src" && w[1] == cargo_str);
    assert!(!root_overlay, "root CARGO_HOME must never be passed as --overlay-src: {argv_lines:?}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn embedded_macos_seatbelt_uses_deny_default_blocks_dev_tty_and_secrets() {
    // Negative checks: no `(allow default)` and no `/dev/tty` write allow.
    assert!(
        !EMBEDDED_MACOS_SEATBELT_PROFILE.contains("(allow default)"),
        "Seatbelt profile must not use (allow default)"
    );
    assert!(
        EMBEDDED_MACOS_SEATBELT_PROFILE.contains("(deny default)"),
        "Seatbelt profile must enforce (deny default)"
    );
    assert!(
        EMBEDDED_MACOS_SEATBELT_PROFILE.contains("(deny file-write*\n  (literal \"/dev/tty\"))"),
        "Seatbelt profile must explicitly deny /dev/tty write"
    );
    // Ensure `/dev/tty` is never inside an `(allow file-write* ...)` block.
    for block in EMBEDDED_MACOS_SEATBELT_PROFILE.split("(allow file-write*") .skip(1) {
        let end = block.find("))").unwrap_or(block.len());
        assert!(
            !block[..end].contains("/dev/tty"),
            "Seatbelt profile must not allow file-write* to /dev/tty"
        );
    }

    // Positive checks: secret/credential/history/workspace denies & safe toolchain/SCIP re-opens.
    for required in [
        "/.cargo/credentials.toml",
        "/.cargo/credentials",
        "CARGO_HOME_DIR",
        "/.zsh_history",
        "ORIG_WORKSPACE_DIR",
        "\\.[eE][nN][vV]",
        "\\.[gG][iI][tT]/[cC][oO][rR][tT][eE][xX]",
        "\\.[cC][oO][rR][tT][eE][xX]",
        "\\.[aA][gG][eE][nN][tT][sS]",
        "(subpath (param \"SCIP_WORKTREE_DIR\"))",
        "(subpath (param \"SCIP_TARGET_DIR\"))",
        "(subpath (param \"SCIP_TMP_DIR\"))",
        "(subpath (string-append (param \"CORTEX_HOME\") \"/toolchains\"))",
    ] {
        assert!(
            EMBEDDED_MACOS_SEATBELT_PROFILE.contains(required),
            "Seatbelt profile missing required rule `{required}`"
        );
    }
}

#[test]
fn shadow_worktree_excludes_case_insensitive_apfs_secrets_and_governance_dirs_m13() {
    let root = temp_test_dir("apfs-case-filter");
    let ws = root.join("ws");
    let wt = root.join("wt");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join(".CORTEX")).unwrap();
    fs::create_dir_all(ws.join(".AGENTS")).unwrap();
    fs::create_dir_all(ws.join(".GIT/cortex")).unwrap();
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(ws.join(".ENV"), "SECRET=1\n").unwrap();
    fs::write(ws.join(".Env.Production"), "SECRET=2\n").unwrap();
    fs::write(ws.join("src/.ENV.local"), "SECRET=3\n").unwrap();
    fs::write(ws.join(".CORTEX/secret.yml"), "rule: x\n").unwrap();
    fs::write(ws.join(".AGENTS/hook.sh"), "echo hi\n").unwrap();
    fs::write(ws.join(".GIT/cortex/ws_cap.token"), "a".repeat(64)).unwrap();

    stage_shadow_worktree(&ws, &wt).expect("stage shadow worktree");
    assert!(wt.join("src/lib.rs").is_file());
    assert!(!wt.join(".ENV").exists(), "uppercase .ENV must be excluded");
    assert!(
        !wt.join(".Env.Production").exists(),
        "mixed-case .Env.Production must be excluded"
    );
    assert!(
        !wt.join("src/.ENV.local").exists(),
        "nested .ENV.local must be excluded"
    );
    assert!(!wt.join(".CORTEX").exists(), "uppercase .CORTEX must be excluded");
    assert!(!wt.join(".AGENTS").exists(), "uppercase .AGENTS must be excluded");
    assert!(!wt.join(".GIT").exists(), "uppercase .GIT must be excluded");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn embedded_linux_bwrap_h4_drops_root_ro_bind_enables_new_session_and_disambiguates_indexer_exit() {
    // 1. Static H4 assertions: no `--ro-bind / /`, requires `--new-session` & `--die-with-parent`,
    //    masks `ORIG_WORKSPACE_ABS`, and uses `.sandbox_entered` sentinel.
    assert!(
        !EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("--ro-bind / /"),
        "H4: Linux bwrap script must NEVER mount `--ro-bind / /`"
    );
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("--new-session"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("--die-with-parent"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("--ro-bind \"${WORKTREE_ABS}\" /workspace"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("-v \"${WORKTREE_ABS}:/workspace:ro\""));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("add_tmpfs_mask_if_external \"${ORIG_WORKSPACE_ABS:-}\""));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("/out/.sandbox_entered"));

    // 2. Dynamic stub-bwrap test: when sandbox enters and indexer exits 42, script MUST exit 42
    //    (NOT 77 SandboxUnavailable and NOT fall through to fuse-overlayfs/docker).
    let root = temp_test_dir("linux-h4-sentinel");
    let fake_bin = root.join("bin");
    let ws = root.join("ws");
    let scip_out = root.join("out/index.scip");
    let log_file = root.join("bwrap-argv.log");
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();

    let script_path = root.join("cortex-scip-linux-sandbox.sh");
    fs::write(&script_path, EMBEDDED_LINUX_SANDBOX_SCRIPT).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700)).unwrap();

    // Stub bwrap: succeeds on probe (`/bin/true`), enters sandbox and fails with exit 42 on real run.
    let stub_bwrap = fake_bin.join("bwrap");
    let stub_body = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\nout_dir=''\nis_probe=0\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = '--bind' ] && [ \"$3\" = '/out' ]; then\n    out_dir=\"$2\"\n  fi\n  if [ \"$1\" = '/bin/true' ]; then\n    is_probe=1\n  fi\n  shift\ndone\nif [ \"$is_probe\" -eq 1 ]; then\n  exit 0\nfi\nif [ -n \"$out_dir\" ]; then\n  printf 'entered\\n' > \"$out_dir/.sandbox_entered\"\nfi\nexit 42\n",
        log_file.display()
    );
    fs::write(&stub_bwrap, stub_body).unwrap();
    fs::set_permissions(&stub_bwrap, fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!("{}:/usr/bin:/bin", fake_bin.display());
    let output = std::process::Command::new("/bin/bash")
        .arg(&script_path)
        .arg("--worktree")
        .arg(&ws)
        .arg("--orig-workspace")
        .arg(&ws)
        .arg("--scip-out")
        .arg(&scip_out)
        .arg("--cmd")
        .arg("false")
        .env("PATH", &path_env)
        .env("CI", "true")
        .output()
        .expect("run stub bwrap indexer failure test");
    assert_eq!(
        output.status.code(),
        Some(42),
        "indexer failure inside active sandbox must exit 42, not 77; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("CORTEX_SCIP_INDEXER_FAILED"), "stderr={stderr}");
    assert!(!stderr.contains("CORTEX_ERR_SANDBOX_UNAVAILABLE"), "stderr={stderr}");

    let argv_lines: Vec<String> = fs::read_to_string(&log_file)
        .expect("read bwrap argv log")
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    assert!(argv_lines.iter().any(|l| l == "--new-session"), "missing --new-session: {argv_lines:?}");
    assert!(argv_lines.iter().any(|l| l == "--die-with-parent"), "missing --die-with-parent: {argv_lines:?}");
    assert!(
        !argv_lines.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/" && w[2] == "/"),
        "must never emit --ro-bind / /: {argv_lines:?}"
    );

    // 3. When bwrap itself fails BEFORE entering sandbox (no `.sandbox_entered`), must exit 77.
    let fail_bwrap = "#!/bin/sh\nexit 1\n";
    fs::write(&stub_bwrap, fail_bwrap).unwrap();
    let fail_out = std::process::Command::new("/bin/bash")
        .arg(&script_path)
        .arg("--worktree")
        .arg(&ws)
        .arg("--scip-out")
        .arg(&scip_out)
        .arg("--cmd")
        .arg("true")
        .env("PATH", &path_env)
        .output()
        .expect("run stub bwrap setup failure test");
    assert_eq!(fail_out.status.code(), Some(77));
    assert!(String::from_utf8_lossy(&fail_out.stderr).contains("CORTEX_ERR_SANDBOX_UNAVAILABLE"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn repo_on_disk_linux_sandbox_script_matches_embedded_constant() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root");
    let on_disk = fs::read_to_string(repo_root.join("scripts/cortex-scip-linux-sandbox.sh"))
        .expect("read scripts/cortex-scip-linux-sandbox.sh");
    assert_eq!(
        on_disk, EMBEDDED_LINUX_SANDBOX_SCRIPT,
        "scripts/cortex-scip-linux-sandbox.sh drifted from EMBEDDED_LINUX_SANDBOX_SCRIPT (apply Patch 3 in target/plan/tier1-operator-patches.md)"
    );
}

#[test]
fn repo_on_disk_macos_seatbelt_profile_matches_embedded_constant() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root");
    let on_disk = fs::read_to_string(repo_root.join("profiles/scip-macos-seatbelt.sb"))
        .expect("read profiles/scip-macos-seatbelt.sb");
    assert_eq!(
        on_disk, EMBEDDED_MACOS_SEATBELT_PROFILE,
        "profiles/scip-macos-seatbelt.sb drifted from EMBEDDED_MACOS_SEATBELT_PROFILE (apply Patch 2 in target/plan/tier1-operator-patches.md)"
    );
}
