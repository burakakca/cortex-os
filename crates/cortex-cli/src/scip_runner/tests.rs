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
