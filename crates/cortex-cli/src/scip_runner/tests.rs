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
    // macOS Seatbelt (#34, ADR-0012): denies ~/.config/opencode, ~/.pi, custom CORTEX_HOME,
    // removes legacy .cortex/toolchains RO allow, and allows ecosystem indexer prefixes RO.
    assert!(EMBEDDED_MACOS_SEATBELT_PROFILE.contains("/.config/opencode"));
    assert!(EMBEDDED_MACOS_SEATBELT_PROFILE.contains("/.pi"));
    assert!(EMBEDDED_MACOS_SEATBELT_PROFILE.contains("(subpath (param \"CORTEX_HOME\"))"));
    assert!(!EMBEDDED_MACOS_SEATBELT_PROFILE.contains("/.cortex/toolchains"));
    assert!(
        !EMBEDDED_MACOS_SEATBELT_PROFILE
            .contains("(subpath (string-append (param \"CORTEX_HOME\") \"/toolchains\"))")
    );
    for prefix in [
        "/go/bin",
        "/Library/pnpm",
        "/.npm-global",
        "/.local/bin",
        "/.local/share/pipx",
        "/.volta",
        "/.fnm",
    ] {
        assert!(
            EMBEDDED_MACOS_SEATBELT_PROFILE
                .contains(&format!("(subpath (string-append (param \"HOME\") \"{prefix}\"))")),
            "macOS Seatbelt profile missing ecosystem RO prefix `{prefix}`"
        );
    }

    // Linux bwrap (#34, #70, ADR-0012): --clearenv, custom CORTEX_HOME/opencode/pi masks,
    // non-deref cp -P guard, no legacy .cortex/toolchains, GOCACHE + /opt/cortex-* mounts.
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("--clearenv"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("${CORTEX_HOME:-}"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("${HOME}/.config/opencode"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("${HOME}/.pi"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("if [ -L \"${OUT_DIR}/index.scip\" ]"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("cp -P \"${OUT_DIR}/index.scip\" \"${SCIP_OUT_ABS}\""));
    assert!(!EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("/.cortex/toolchains"));
    assert!(!EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("/opt/cortex-toolchains"));
    assert!(!EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("TOOLCHAINS_RO"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("/opt/cortex-go-bin"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("/opt/cortex-local-bin"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("/opt/cortex-gomodcache"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("--setenv GOCACHE /tmp/go-build"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("--setenv GOMODCACHE /opt/cortex-gomodcache"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("/usr/local/go/bin"));
    assert!(EMBEDDED_LINUX_SANDBOX_SCRIPT.contains("CORTEX_SCIP_IMAGE"));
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

    // Positive checks: secret/credential/history/workspace denies & safe ecosystem/SCIP re-opens.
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
        "(subpath (string-append (param \"HOME\") \"/go/bin\"))",
        "(subpath (string-append (param \"HOME\") \"/.local/bin\"))",
    ] {
        assert!(
            EMBEDDED_MACOS_SEATBELT_PROFILE.contains(required),
            "Seatbelt profile missing required rule `{required}`"
        );
    }
    assert!(
        !EMBEDDED_MACOS_SEATBELT_PROFILE.contains("/toolchains"),
        "Seatbelt profile must not reopen legacy /toolchains directories"
    );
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
fn project_marker_kind_indexer_binary_and_install_hints_roundtrip() {
    let cases = [
        (
            ProjectMarkerKind::Cargo,
            "rust-analyzer",
            "rustup component add rust-analyzer",
        ),
        (
            ProjectMarkerKind::TypeScript,
            "scip-typescript",
            "npm install -g @sourcegraph/scip-typescript",
        ),
        (
            ProjectMarkerKind::Python,
            "scip-python",
            "npm install -g @sourcegraph/scip-python",
        ),
        (
            ProjectMarkerKind::Go,
            "scip-go",
            "go install github.com/sourcegraph/scip-go/cmd/scip-go@latest",
        ),
    ];
    for (kind, bin, hint) in cases {
        assert_eq!(kind.indexer_binary(), bin);
        assert_eq!(kind.ecosystem_install_hint(), hint);
        assert_eq!(ProjectMarkerKind::from_indexer_binary(bin), Some(kind));
    }
    assert_eq!(ProjectMarkerKind::from_indexer_binary("multilingual-e5-small"), None);
    assert_eq!(ProjectMarkerKind::from_indexer_binary(""), None);
}

#[test]
fn sanitize_macos_sandbox_path_strips_relative_empty_and_workspace_segments() {
    let root = temp_test_dir("sanitize-path");
    let ws = root.join("ws");
    let ws_bin = ws.join("node_modules/.bin");
    let wt = root.join("wt");
    let wt_bin = wt.join("bin");
    let sibling = root.join("ws-sibling");
    let symlink_to_ws = root.join("sneaky-link");
    fs::create_dir_all(&ws_bin).unwrap();
    fs::create_dir_all(&wt_bin).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    symlink(&ws_bin, &symlink_to_ws).unwrap();

    let canon_ws = fs::canonicalize(&ws).unwrap();
    let canon_wt = fs::canonicalize(&wt).unwrap();
    let ws_nonexistent = ws.join("future/bin");

    let raw = [
        "",
        ".",
        "./node_modules/.bin",
        "relative/bin",
        "/usr/bin/../sbin",
        &ws.to_string_lossy(),
        &ws_bin.to_string_lossy(),
        &ws_nonexistent.to_string_lossy(),
        &wt.to_string_lossy(),
        &wt_bin.to_string_lossy(),
        &symlink_to_ws.to_string_lossy(),
        "/usr/bin",
        "/opt/homebrew/bin",
        &sibling.to_string_lossy(),
        "",
    ]
    .join(":");

    let sanitized = exec::sanitize_macos_sandbox_path(&raw, &canon_ws, &canon_wt);
    assert_eq!(
        sanitized,
        format!("/usr/bin:/opt/homebrew/bin:{}", sibling.display())
    );

    let all_bad = exec::sanitize_macos_sandbox_path(
        ".::./node_modules/.bin:relative",
        &canon_ws,
        &canon_wt,
    );
    assert!(all_bad.is_empty(), "expected empty sanitized path, got `{all_bad}`");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn attach_missing_indexer_hint_fires_only_for_default_exit_127() {
    let root = temp_test_dir("exit127-hint");
    let fake_home = root.join("home");
    let cortex_home = fake_home.join(".cortex");
    let cases = [
        ("rust", "Cargo.toml", ProjectMarkerKind::Cargo),
        ("ts", "tsconfig.json", ProjectMarkerKind::TypeScript),
        ("py", "pyproject.toml", ProjectMarkerKind::Python),
        ("go", "go.mod", ProjectMarkerKind::Go),
    ];

    for (tag, manifest, expected) in cases {
        let ws = root.join(tag);
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join(manifest), "").unwrap();
        let dirs = CanonicalScipDirs::prepare(&ws, &cortex_home, &fake_home).unwrap();
        let params = SandboxExecParams {
            dirs: dirs.clone(),
            seatbelt_profile_path: root.join("sb.sb"),
            linux_sandbox_script_path: root.join("lx.sh"),
            custom_cmd: None,
            offline: true,
            ci_ephemeral: false,
            ci_env_is_true: false,
            timeout: Duration::from_secs(5),
        };

        let out_127 = exec::attach_missing_indexer_hint(
            SandboxExecOutcome {
                exit_code: 127,
                canonical_error: None,
                stdout: String::new(),
                stderr: format!("/bin/sh: {}: command not found", expected.indexer_binary()),
                node_options: String::new(),
                scip_output_path: dirs.scip_output_path.clone(),
                timed_out: false,
            },
            &params,
        );
        let expected_hint = format!(
            "\nHint: install {} via: {}",
            expected.indexer_binary(),
            expected.ecosystem_install_hint()
        );
        assert!(
            out_127.stderr.ends_with(&expected_hint),
            "expected `{expected_hint}` in stderr=`{}`",
            out_127.stderr
        );

        // Non-127 exit (even with "not found" in stderr) MUST NOT attach hint!
        let out_1 = exec::attach_missing_indexer_hint(
            SandboxExecOutcome {
                exit_code: 1,
                canonical_error: None,
                stdout: String::new(),
                stderr: "error: module not found".to_string(),
                node_options: String::new(),
                scip_output_path: dirs.scip_output_path.clone(),
                timed_out: false,
            },
            &params,
        );
        assert_eq!(out_1.stderr, "error: module not found");

        // Custom command exit 127 MUST NOT attach default ecosystem hint!
        let mut custom_params = params.clone();
        custom_params.custom_cmd = Some("custom-missing-tool".to_string());
        let out_custom = exec::attach_missing_indexer_hint(
            SandboxExecOutcome {
                exit_code: 127,
                canonical_error: None,
                stdout: String::new(),
                stderr: "/bin/sh: custom-missing-tool: command not found".to_string(),
                node_options: String::new(),
                scip_output_path: dirs.scip_output_path.clone(),
                timed_out: false,
            },
            &custom_params,
        );
        assert!(!out_custom.stderr.contains("Hint: install "));
        dirs.cleanup_ephemeral_tmp();
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn embedded_linux_bwrap_mounts_non_symlink_ecosystem_dirs_after_tmpfs_home_and_sets_gocache() {
    let root = temp_test_dir("linux-ecosystem-mounts");
    let fake_bin = root.join("bin");
    let fake_home = root.join("home");
    let ws = root.join("ws");
    let scip_out = root.join("out/index.scip");
    let log_file = root.join("bwrap-argv.log");
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(fake_home.join("go/bin")).unwrap();
    fs::create_dir_all(fake_home.join("go/pkg")).unwrap();
    fs::create_dir_all(fake_home.join(".local/bin")).unwrap();
    fs::create_dir_all(fake_home.join(".cortex/toolchains")).unwrap();
    fs::create_dir_all(fake_home.join(".ssh")).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("go.mod"), "module example.com/demo\n").unwrap();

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
    let out = std::process::Command::new("/bin/bash")
        .arg(&script_path)
        .arg("--worktree")
        .arg(&ws)
        .arg("--scip-out")
        .arg(&scip_out)
        .arg("--cmd")
        .arg("true")
        .env("HOME", &fake_home)
        .env("CORTEX_HOME", fake_home.join(".cortex"))
        .env("PATH", &path_env)
        .output()
        .expect("run linux sandbox script with ecosystem dirs");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let argv: Vec<String> = fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    let tmpfs_home_idx = argv
        .windows(2)
        .rposition(|w| w[0] == "--tmpfs" && w[1] == "/home")
        .expect("--tmpfs /home must be present");
    for target in ["/opt/cortex-go-bin", "/opt/cortex-local-bin", "/opt/cortex-gomodcache"] {
        let idx = argv
            .iter()
            .position(|a| a == target)
            .unwrap_or_else(|| panic!("missing {target} mount in {argv:?}"));
        assert!(
            idx > tmpfs_home_idx,
            "{target} mount ({idx}) must appear after --tmpfs /home ({tmpfs_home_idx})"
        );
    }
    assert!(
        argv.windows(3)
            .any(|w| w[0] == "--setenv" && w[1] == "GOCACHE" && w[2] == "/tmp/go-build"),
        "missing GOCACHE=/tmp/go-build: {argv:?}"
    );
    assert!(
        argv.windows(3)
            .any(|w| w[0] == "--setenv" && w[1] == "GOMODCACHE" && w[2] == "/opt/cortex-gomodcache"),
        "missing GOMODCACHE=/opt/cortex-gomodcache: {argv:?}"
    );
    let path_val = argv
        .windows(3)
        .find(|w| w[0] == "--setenv" && w[1] == "PATH")
        .map(|w| w[2].as_str())
        .expect("missing --setenv PATH");
    assert!(path_val.contains("/opt/cortex-go-bin"), "PATH={path_val}");
    assert!(path_val.contains("/opt/cortex-local-bin"), "PATH={path_val}");
    assert!(
        !argv.iter().any(|a| a.contains("cortex-toolchains")),
        "legacy /opt/cortex-toolchains must not appear: {argv:?}"
    );

    // Replace $HOME/go/bin with a symlink -> MUST be skipped by `[ ! -L ... ]`!
    fs::remove_dir_all(fake_home.join("go/bin")).unwrap();
    symlink(fake_home.join(".ssh"), fake_home.join("go/bin")).unwrap();
    let _ = fs::remove_file(&log_file);

    let sym_out = std::process::Command::new("/bin/bash")
        .arg(&script_path)
        .arg("--worktree")
        .arg(&ws)
        .arg("--scip-out")
        .arg(&scip_out)
        .arg("--cmd")
        .arg("true")
        .env("HOME", &fake_home)
        .env("CORTEX_HOME", fake_home.join(".cortex"))
        .env("PATH", &path_env)
        .output()
        .expect("run linux sandbox script with symlinked go/bin");
    assert!(sym_out.status.success());
    let sym_argv: Vec<String> = fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    assert!(
        !sym_argv.iter().any(|a| a.contains("/opt/cortex-go-bin")),
        "symlinked $HOME/go/bin must never be mounted: {sym_argv:?}"
    );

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
        "scripts/cortex-scip-linux-sandbox.sh drifted from EMBEDDED_LINUX_SANDBOX_SCRIPT"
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
        "profiles/scip-macos-seatbelt.sb drifted from EMBEDDED_MACOS_SEATBELT_PROFILE"
    );
}

#[test]
fn copy_vendor_dir_nofollow_preserves_internal_symlinks_and_blocks_all_escapes() {
    let root = temp_test_dir("vendor-nofollow-symlinks");
    let outside_dir = root.join("outside_victim");
    let outside_secret = outside_dir.join("secret.txt");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(&outside_secret, "TOP_SECRET_OUTSIDE\n").unwrap();

    let src_nm = root.join("ws/node_modules");
    let wt = root.join("wt");
    let dst_nm = wt.join("node_modules");
    fs::create_dir_all(src_nm.join("pkg")).unwrap();
    fs::write(src_nm.join("pkg/index.js"), "module.exports = 1;\n").unwrap();
    fs::create_dir_all(src_nm.join(".bin")).unwrap();
    fs::create_dir_all(src_nm.join(".pnpm/pkg@1.0.0/node_modules/pkg")).unwrap();
    fs::write(
        src_nm.join(".pnpm/pkg@1.0.0/node_modules/pkg/entry.js"),
        "export const ok = true;\n",
    )
    .unwrap();
    fs::create_dir_all(src_nm.join("sub")).unwrap();
    fs::create_dir_all(&wt).unwrap();

    // 1. Valid internal relative symlinks (file, chained alias, and pnpm-style directory symlink).
    symlink(std::path::Path::new("../pkg/index.js"), src_nm.join(".bin/ok-cli")).unwrap();
    symlink(std::path::Path::new("ok-cli"), src_nm.join(".bin/ok-alias")).unwrap();
    symlink(
        std::path::Path::new(".pnpm/pkg@1.0.0/node_modules/pkg"),
        src_nm.join("pnpm-pkg"),
    )
    .unwrap();

    // 2. Escaping relative symlinks.
    symlink(
        std::path::Path::new("../../outside_victim/secret.txt"),
        src_nm.join("evil_rel"),
    )
    .unwrap();
    symlink(
        std::path::Path::new("../../../../../outside_victim"),
        src_nm.join("evil_rel_deep"),
    )
    .unwrap();

    // 3. Escaping absolute symlinks (`/etc/hosts`, temp file outside, temp dir outside).
    symlink(std::path::Path::new("/etc/hosts"), src_nm.join("evil_abs_hosts")).unwrap();
    symlink(&outside_secret, src_nm.join("evil_abs_file")).unwrap();
    symlink(&outside_dir, src_nm.join("evil_abs_dir")).unwrap();

    // 4. Symlink chain escapes (direct chain + multi-hop `..` climb passing per-link lexical check).
    symlink(std::path::Path::new("chain_b"), src_nm.join("chain_a")).unwrap();
    symlink(
        std::path::Path::new("../../../outside_victim/secret.txt"),
        src_nm.join("chain_b"),
    )
    .unwrap();
    symlink(std::path::Path::new(".."), src_nm.join("sub/hop1")).unwrap();
    symlink(std::path::Path::new("hop1/.."), src_nm.join("sub/hop2")).unwrap();
    symlink(std::path::Path::new("hop2/.."), src_nm.join("sub/hop3")).unwrap();
    symlink(
        std::path::Path::new("hop3/outside_victim/secret.txt"),
        src_nm.join("sub/hop_escape"),
    )
    .unwrap();

    // 5. Directory symlink escape + file symlink traversing through it.
    symlink(
        std::path::Path::new("../../outside_victim"),
        src_nm.join("dir_escape"),
    )
    .unwrap();
    symlink(
        std::path::Path::new("dir_escape/secret.txt"),
        src_nm.join("via_dir_escape"),
    )
    .unwrap();

    // 6. Dangling symlinks, symlink loop, and bounce-out-and-back-in symlink.
    symlink(
        std::path::Path::new("./does-not-exist.js"),
        src_nm.join("dangling_internal"),
    )
    .unwrap();
    symlink(
        std::path::Path::new("../../../../does-not-exist"),
        src_nm.join("dangling_escape"),
    )
    .unwrap();
    symlink(std::path::Path::new("loop_b"), src_nm.join("loop_a")).unwrap();
    symlink(std::path::Path::new("loop_a"), src_nm.join("loop_b")).unwrap();
    symlink(
        std::path::Path::new("../../wt/node_modules/pkg/index.js"),
        src_nm.join("bounce_escape"),
    )
    .unwrap();

    // Pre-plant a malicious symlink at `dst_nm -> outside_dir` to verify non-dereference replacement!
    symlink(&outside_dir, &dst_nm).unwrap();

    // Directly exercise the Linux / non-clone fallback copy function even when running on macOS.
    worktree::copy_vendor_dir_nofollow(&src_nm, &dst_nm, &wt)
        .expect("copy_vendor_dir_nofollow must succeed");

    // Pre-existing dst symlink must be replaced with a real directory; outside_dir untouched!
    let dst_meta = fs::symlink_metadata(&dst_nm).unwrap();
    assert!(!dst_meta.file_type().is_symlink() && dst_meta.file_type().is_dir());
    assert!(!outside_dir.join("pkg").exists());
    assert_eq!(
        fs::read_to_string(&outside_secret).unwrap(),
        "TOP_SECRET_OUTSIDE\n"
    );

    // Valid internal relative symlinks MUST be preserved as symlinks and resolve cleanly.
    let ok_cli = dst_nm.join(".bin/ok-cli");
    assert!(
        fs::symlink_metadata(&ok_cli)
            .expect("ok-cli preserved")
            .file_type()
            .is_symlink(),
        "internal relative symlink .bin/ok-cli must remain a symlink"
    );
    assert_eq!(
        fs::read_link(&ok_cli).unwrap(),
        std::path::Path::new("../pkg/index.js")
    );
    assert_eq!(fs::read_to_string(&ok_cli).unwrap(), "module.exports = 1;\n");

    let ok_alias = dst_nm.join(".bin/ok-alias");
    assert!(
        fs::symlink_metadata(&ok_alias)
            .expect("ok-alias preserved")
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_to_string(&ok_alias).unwrap(), "module.exports = 1;\n");

    let pnpm_pkg = dst_nm.join("pnpm-pkg");
    assert!(
        fs::symlink_metadata(&pnpm_pkg)
            .expect("pnpm-pkg preserved")
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(pnpm_pkg.join("entry.js")).unwrap(),
        "export const ok = true;\n"
    );

    // ALL escaping, chained-escaping, directory-escaping, dangling, loop, and bounce symlinks MUST be absent!
    for blocked in [
        "evil_rel",
        "evil_rel_deep",
        "evil_abs_hosts",
        "evil_abs_file",
        "evil_abs_dir",
        "chain_a",
        "chain_b",
        "sub/hop3",
        "sub/hop_escape",
        "dir_escape",
        "via_dir_escape",
        "dangling_internal",
        "dangling_escape",
        "loop_a",
        "loop_b",
        "bounce_escape",
    ] {
        assert!(
            fs::symlink_metadata(dst_nm.join(blocked)).is_err(),
            "unsafe symlink '{blocked}' MUST be blocked/removed in fallback vendor copy"
        );
    }

    // Passing a symlink as `src` to `copy_vendor_dir_nofollow` MUST fail closed with PermissionDenied!
    let sym_src = root.join("ws/sym_nm");
    symlink(&outside_dir, &sym_src).unwrap();
    let err = worktree::copy_vendor_dir_nofollow(&sym_src, &dst_nm, &wt)
        .expect_err("symlink vendor source must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn sanitize_and_build_macos_sandbox_path_strips_mise_shims_and_verifies_fallbacks() {
    let root = temp_test_dir("macos-path-mise");
    let ws = root.join("ws");
    let wt = root.join("wt");
    let fake_home = root.join("home");
    let custom_cargo = root.join("custom-cargo");
    let outside = root.join("outside");
    let real_mise_shims = fake_home.join(".local/share/mise/shims");
    let symlink_to_shims = root.join("shims-alias");
    let mise_node_ver_bin = fake_home.join(".local/share/mise/installs/node/26.13.1/bin");
    let mise_node_latest = fake_home.join(".local/share/mise/installs/node/latest");
    let mise_py_latest = fake_home.join(".local/share/mise/installs/python/latest");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&wt).unwrap();
    fs::create_dir_all(&real_mise_shims).unwrap();
    fs::create_dir_all(fake_home.join(".cargo/bin")).unwrap();
    fs::create_dir_all(fake_home.join(".local/bin")).unwrap();
    fs::create_dir_all(fake_home.join("Library/pnpm")).unwrap();
    fs::create_dir_all(fake_home.join(".npm-global/bin")).unwrap();
    fs::create_dir_all(fake_home.join(".volta/bin")).unwrap();
    fs::create_dir_all(custom_cargo.join("bin")).unwrap();
    fs::create_dir_all(&mise_node_ver_bin).unwrap();
    fs::create_dir_all(outside.join("bin")).unwrap();
    fs::create_dir_all(fake_home.join(".local/share/mise/installs/python")).unwrap();
    symlink(&real_mise_shims, &symlink_to_shims).unwrap();
    symlink(PathBuf::from("26.13.1"), &mise_node_latest).unwrap();
    // Poisoned `python/latest` symlink escaping outside `mise/installs` MUST be rejected!
    symlink(&outside, &mise_py_latest).unwrap();
    // Symlinked `~/go/bin` pointing into workspace MUST be rejected!
    fs::create_dir_all(fake_home.join("go")).unwrap();
    symlink(&ws, fake_home.join("go/bin")).unwrap();

    let canon_ws = fs::canonicalize(&ws).unwrap();
    let canon_wt = fs::canonicalize(&wt).unwrap();
    let canon_home = fs::canonicalize(&fake_home).unwrap();
    let canon_cargo = fs::canonicalize(&custom_cargo).unwrap();
    let canon_node_bin = fs::canonicalize(&mise_node_ver_bin).unwrap();

    let raw_with_shims = [
        real_mise_shims.to_string_lossy().into_owned(),
        format!("{}/", real_mise_shims.display()),
        format!("{}/.local/share/Mise/Shims", canon_home.display()),
        symlink_to_shims.to_string_lossy().into_owned(),
        canon_node_bin.to_string_lossy().into_owned(),
        "/usr/bin".to_string(),
    ]
    .join(":");
    let sanitized = exec::sanitize_macos_sandbox_path(&raw_with_shims, &canon_ws, &canon_wt);
    assert_eq!(sanitized, format!("{}:/usr/bin", canon_node_bin.display()));

    // `launchd`-minimal PATH gets verified fallbacks + safe `mise/installs/node/latest/bin`,
    // never poisoned `python/latest` or symlinked `go/bin -> ws`.
    let built = exec::build_macos_sandbox_path(
        "/usr/bin:/bin",
        &canon_home,
        &canon_cargo,
        &canon_ws,
        &canon_wt,
    );
    let parts: Vec<&str> = built.split(':').collect();
    let canon_cargo_bin = canon_cargo.join("bin").to_string_lossy().into_owned();
    let home_cargo_bin = canon_home.join(".cargo/bin").to_string_lossy().into_owned();
    let home_local_bin = canon_home.join(".local/bin").to_string_lossy().into_owned();
    let home_pnpm_bin = canon_home.join("Library/pnpm").to_string_lossy().into_owned();
    let home_npm_global_bin = canon_home.join(".npm-global/bin").to_string_lossy().into_owned();
    let home_volta_bin = canon_home.join(".volta/bin").to_string_lossy().into_owned();
    let canon_node_str = canon_node_bin.to_string_lossy().into_owned();
    let outside_bin_str = fs::canonicalize(outside.join("bin"))
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(parts.contains(&"/usr/bin"));
    assert!(parts.contains(&canon_cargo_bin.as_str()));
    assert!(parts.contains(&home_cargo_bin.as_str()));
    assert!(parts.contains(&home_local_bin.as_str()));
    assert!(parts.contains(&home_pnpm_bin.as_str()));
    assert!(parts.contains(&home_npm_global_bin.as_str()));
    assert!(parts.contains(&home_volta_bin.as_str()));
    assert!(parts.contains(&canon_node_str.as_str()));
    assert!(!parts.contains(&outside_bin_str.as_str()));
    assert!(!parts.iter().any(|p| p.contains(canon_ws.to_string_lossy().as_ref())));
    assert!(!parts.iter().any(|p| p.to_ascii_lowercase().ends_with("mise/shims")));

    // Symlinked `Library/pnpm`, `.npm-global/bin`, and `.volta/bin` pointing into workspace MUST be rejected!
    let poison_home = root.join("poison-home");
    fs::create_dir_all(poison_home.join("Library")).unwrap();
    fs::create_dir_all(poison_home.join(".npm-global")).unwrap();
    fs::create_dir_all(poison_home.join(".volta")).unwrap();
    symlink(&ws, poison_home.join("Library/pnpm")).unwrap();
    symlink(&ws, poison_home.join(".npm-global/bin")).unwrap();
    symlink(&ws, poison_home.join(".volta/bin")).unwrap();
    let canon_poison_home = fs::canonicalize(&poison_home).unwrap();
    let poison_built = exec::build_macos_sandbox_path(
        "/usr/bin:/bin",
        &canon_poison_home,
        &canon_cargo,
        &canon_ws,
        &canon_wt,
    );
    let poison_parts: Vec<&str> = poison_built.split(':').collect();
    let poison_pnpm = canon_poison_home.join("Library/pnpm").to_string_lossy().into_owned();
    let poison_npm = canon_poison_home.join(".npm-global/bin").to_string_lossy().into_owned();
    let poison_volta = canon_poison_home.join(".volta/bin").to_string_lossy().into_owned();
    assert!(!poison_parts.contains(&poison_pnpm.as_str()));
    assert!(!poison_parts.contains(&poison_npm.as_str()));
    assert!(!poison_parts.contains(&poison_volta.as_str()));
    assert!(!poison_parts.iter().any(|p| p.contains(canon_ws.to_string_lossy().as_ref())));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn attach_missing_indexer_hint_handles_rustup_exit_1_without_false_positives() {
    let root = temp_test_dir("rustup-exit1-hint");
    let fake_home = root.join("home");
    let cortex_home = fake_home.join(".cortex");
    let ws = root.join("rust-ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    let dirs = CanonicalScipDirs::prepare(&ws, &cortex_home, &fake_home).unwrap();
    let params = SandboxExecParams {
        dirs: dirs.clone(),
        seatbelt_profile_path: root.join("sb.sb"),
        linux_sandbox_script_path: root.join("lx.sh"),
        custom_cmd: None,
        offline: true,
        ci_ephemeral: false,
        ci_env_is_true: false,
        timeout: Duration::from_secs(5),
    };

    let rustup_err = exec::attach_missing_indexer_hint(
        SandboxExecOutcome {
            exit_code: 1,
            canonical_error: None,
            stdout: String::new(),
            stderr: "error: Unknown binary 'rust-analyzer' in official toolchain '1.100.0-aarch64-apple-darwin'.".to_string(),
            node_options: String::new(),
            scip_output_path: dirs.scip_output_path.clone(),
            timed_out: false,
        },
        &params,
    );
    assert!(
        rustup_err
            .stderr
            .ends_with("\nHint: install rust-analyzer via: rustup component add rust-analyzer"),
        "stderr={}",
        rustup_err.stderr
    );

    // Calling again does not duplicate existing Hint.
    let dedup = exec::attach_missing_indexer_hint(rustup_err.clone(), &params);
    assert_eq!(dedup.stderr, rustup_err.stderr);

    // Custom command exit 1 with rustup text must not attach default hint.
    let mut custom_params = params.clone();
    custom_params.custom_cmd = Some("custom-cmd".to_string());
    let custom_out = exec::attach_missing_indexer_hint(
        SandboxExecOutcome {
            exit_code: 1,
            canonical_error: None,
            stdout: String::new(),
            stderr: "error: Unknown binary 'rust-analyzer'".to_string(),
            node_options: String::new(),
            scip_output_path: dirs.scip_output_path.clone(),
            timed_out: false,
        },
        &custom_params,
    );
    assert!(!custom_out.stderr.contains("Hint: install "));

    dirs.cleanup_ephemeral_tmp();
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn worktree_preserves_mtime_on_unchanged_files_and_keeps_src_target_module() {
    let root = temp_test_dir("worktree-mtime-target");
    let ws = root.join("ws");
    let wt = root.join("wt");
    fs::create_dir_all(ws.join("src/target")).unwrap();
    fs::create_dir_all(ws.join("target/debug")).unwrap();
    fs::create_dir_all(ws.join("crates/sub/target/debug")).unwrap();
    fs::create_dir_all(ws.join("misc/target")).unwrap();
    fs::write(ws.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/sub\"]\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub mod target;\n").unwrap();
    fs::write(ws.join("src/target/mod.rs"), "pub fn keep() {}\n").unwrap();
    fs::write(ws.join("target/debug/artifact"), "root-build-artifact").unwrap();
    fs::write(ws.join("crates/sub/Cargo.toml"), "[package]\nname = \"sub\"\n").unwrap();
    fs::write(ws.join("crates/sub/target/debug/sub_art"), "sub-artifact").unwrap();
    fs::write(ws.join("misc/target/CACHEDIR.TAG"), "Signature: 8a477f597d28d172789f06886806bc55\n").unwrap();
    fs::write(ws.join("misc/target/cached"), "cached-artifact").unwrap();

    stage_shadow_worktree(&ws, &wt).expect("first stage");
    assert!(wt.join("src/target/mod.rs").is_file(), "nested src/target/ Rust module must be staged");
    assert!(!wt.join("target").exists(), "root target/ build dir must be excluded");
    assert!(!wt.join("crates/sub/target").exists(), "sub-crate target/ must be excluded");
    assert!(!wt.join("misc/target").exists(), "CACHEDIR.TAG target/ must be excluded");

    let lib_dst = wt.join("src/lib.rs");
    let mod_dst = wt.join("src/target/mod.rs");
    let mtime_lib_before = fs::metadata(&lib_dst).unwrap().modified().unwrap();
    let mtime_mod_before = fs::metadata(&mod_dst).unwrap().modified().unwrap();

    // Sleep briefly and change `src/target/mod.rs` with identical byte length while leaving `src/lib.rs` untouched.
    thread::sleep(Duration::from_millis(50));
    fs::write(ws.join("src/target/mod.rs"), "pub fn edit() {}\n").unwrap();
    stage_shadow_worktree(&ws, &wt).expect("second stage");

    let mtime_lib_after = fs::metadata(&lib_dst).unwrap().modified().unwrap();
    assert_eq!(mtime_lib_before, mtime_lib_after, "unchanged file mtime must be preserved");
    assert_eq!(fs::read_to_string(&mod_dst).unwrap(), "pub fn edit() {}\n");
    assert!(fs::metadata(&mod_dst).unwrap().modified().unwrap() >= mtime_mod_before);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn scip_timeout_and_shutdown_cancellation_set_distinct_flags_and_unblock_coordinator() {
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicBool;

    // 1. Real timeout sets `timed_out = true`, exit 77, and actionable `--timeout` hint.
    let mut timeout_cmd = Command::new("/bin/sh");
    timeout_cmd
        .args(["-c", "sleep 8"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let timed = process::run_command_with_timeout(
        timeout_cmd,
        Duration::from_millis(200),
        "--max-old-space-size=4096".to_string(),
        PathBuf::from("/tmp/index.scip"),
        true,
        None,
    );
    assert!(timed.timed_out);
    assert_eq!(timed.exit_code, CanonicalExitCode::SandboxUnavailable.code());
    assert!(timed.stderr.contains("timed out"));
    assert!(timed.stderr.contains("--timeout"));
    assert!(timed.stderr.contains("SCIP_TARGET_DIR"));

    // 2. Shutdown flag cancels child promptly with `timed_out = false`.
    let shutdown = Arc::new(AtomicBool::new(false));
    let sh_trigger = Arc::clone(&shutdown);
    let trigger_handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(120));
        sh_trigger.store(true, Ordering::Release);
    });
    let mut cancel_cmd = Command::new("/bin/sh");
    cancel_cmd
        .args(["-c", "sleep 10"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let started = std::time::Instant::now();
    let cancelled = process::run_command_with_timeout(
        cancel_cmd,
        Duration::from_secs(10),
        "--max-old-space-size=4096".to_string(),
        PathBuf::from("/tmp/index.scip"),
        true,
        Some(shutdown.as_ref()),
    );
    trigger_handle.join().unwrap();
    assert!(!cancelled.timed_out);
    assert!(cancelled.stderr.contains("daemon shutdown"), "stderr={}", cancelled.stderr);
    assert!(started.elapsed() < Duration::from_secs(2));

    // 3. Coordinator follower unblocks on shutdown_flag, and leader panic never wedges `in_flight`.
    let coord = Arc::new(WorkspaceScipCoordinator::<usize>::new(Duration::from_secs(10)));
    let ws = PathBuf::from("/tmp/cx3-coord-shutdown-ws");
    let coord_shutdown = Arc::new(AtomicBool::new(false));
    let leader_entered = Arc::new(AtomicBool::new(false));
    let c_leader = Arc::clone(&coord);
    let ws_leader = ws.clone();
    let entered_flag = Arc::clone(&leader_entered);
    let leader_h = thread::spawn(move || {
        let _ = c_leader.execute_or_coalesce_with_shutdown(
            &ws_leader,
            true,
            None,
            |_| true,
            || {
                entered_flag.store(true, Ordering::Release);
                thread::sleep(Duration::from_millis(250));
                Ok(1)
            },
        );
    });
    while !leader_entered.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(5));
    }
    let sh_flip = Arc::clone(&coord_shutdown);
    let flip_h = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        sh_flip.store(true, Ordering::Release);
    });
    let follower_res = coord.execute_or_coalesce_with_shutdown(
        &ws,
        false,
        Some(coord_shutdown.as_ref()),
        |_| true,
        || Ok(2),
    );
    flip_h.join().unwrap();
    leader_h.join().unwrap();
    assert!(
        follower_res
            .as_ref()
            .is_err_and(|e| e.contains("daemon shutting down")),
        "expected shutdown abort, got {follower_res:?}"
    );

    // Leader panic must clear `in_flight` via RAII guard so subsequent calls succeed.
    let ws_panic = PathBuf::from("/tmp/cx3-coord-panic-ws");
    let c_panic = Arc::clone(&coord);
    let ws_p = ws_panic.clone();
    let panic_h = thread::spawn(move || {
        let _ = c_panic.execute_or_coalesce(&ws_p, true, |_| true, || -> Result<usize, String> {
            panic!("simulated leader panic");
        });
    });
    assert!(panic_h.join().is_err());
    let (after_panic, res) = coord
        .execute_or_coalesce(&ws_panic, true, |_| true, || Ok(42))
        .expect("coordinator must recover after leader panic");
    assert_eq!(after_panic, 42);
    assert_eq!(res, FlightResolution::ExecutedLeader);
}

#[test]
fn pipeline_fails_closed_when_default_indexer_omits_index_scip_but_allows_custom_cmd_probe() {
    let wt = PathBuf::from("/tmp/cx3-wt");
    let tgt = PathBuf::from("/tmp/cx3-target");

    // Default indexer (`custom_cmd = None` or whitespace-only) exiting 0 without `index.scip` MUST fail closed.
    for empty_cmd in [None, Some(""), Some("   ")] {
        let failed = pipeline::missing_scip_output_failure(
            empty_cmd,
            2,
            4096,
            "--max-old-space-size=8192",
            &wt,
            &tgt,
        )
        .expect("default indexer missing index.scip must fail closed");
        assert_eq!(failed.status, "sandbox_failed");
        assert_eq!(failed.exit_code, 1);
        assert!(!failed.timed_out);
        assert_eq!(failed.ingested_symbols, 0);
        assert_eq!(failed.ingested_relations, 0);
        assert_eq!(failed.evicted_cache_entries, 2);
        assert_eq!(failed.cache_bytes_after, 4096);
        assert_eq!(
            failed.message,
            "SCIP indexer exited 0 without producing index.scip"
        );
    }

    // Explicit `custom_cmd` probes without `index.scip` remain allowed (`None` -> caller returns `ok`, `symbols = 0`).
    let probe = pipeline::missing_scip_output_failure(
        Some("echo SEATBELT_OK"),
        0,
        1024,
        "--max-old-space-size=8192",
        &wt,
        &tgt,
    );
    assert!(
        probe.is_none(),
        "custom_cmd probe without index.scip must remain ok"
    );
}
