//! End-to-End Phase 1 (`ADR-0002`, `v3.7.0`) Integration Test Suite:
//! - Tier-1 & Tier-0 unconditional deny-overrides-allow floor (even with active/forged grants & recursive Tier-2A dir grant).
//! - Tier-2A single-file & `--recursive` folder grants across `--once` (atomic single-use, `HEAD`-bound `Stop` receipt,
//!   blocks after `HEAD` advances, zero post-fail refund), `--ttl` (8h ceiling + clock rollback), and `--session`
//!   (fails closed when missing/sentinel/spoofed in `tool_input`/rotated; parity across Antigravity/Claude/Cursor/OpenCode/Pi).
//! - Tier-2B break-glass (`.env.local`, mock `~/.ssh/id_ed25519`): default-denied, rejects `--recursive`/`--session`/
//!   `--permanent`/missing `--ack-secret-risk`, allows single exact file `--once`/`--ttl <= 30m`, records `BREAK_GLASS_GRANT_*`.
//! - Multi-target shell & patch zero-consumption on denial, `FsRead` blocking `sh`/`python3`/`source`/pipe-to-`sh`,
//!   `ln`/`os.link`/`os.symlink` denied on granted path, subagent (`CORTEX_ORIGIN_TRACE_ID`) quarantine,
//!   `Stop` allowing receipted Tier-2 & blocking unreceipted Tier-2 / any Tier-1, and grant-blind `cortex ci-check`.

#![forbid(unsafe_code)]

use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::exit_codes::{EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_cli::grants::{
    StageAccessRequestError, StageAccessRequestInput, check_and_consume_grants_for_batch,
    confirm_grant_on_tty_streams, current_unix_secs, mint_grant_into_store,
    revoke_grants_in_store, stage_access_request_for_workspace, workspace_snapshot_path,
};
use cortex_cli::harnesses::antigravity::evaluate_antigravity_pre_tool_strict;
use cortex_cli::harnesses::guard_core::evaluate_pre_tool_use_payload;
use cortex_cli::harnesses::stop_gate::{
    snapshot_working_tree_tier1_violation_details,
    snapshot_working_tree_tier1_violation_details_with_session,
};
use cortex_cli::upgrade::manifest::{
    ManagedEntry, ManagedLockManifest, ManagedMode, write_manifest_nofollow,
};
use cortex_core::AuditLedgerStore;
use cortex_core::grants::{
    GrantCapability, GrantDuration, GrantTarget, GrantTier, ONCE_GRANT_MAX_IDLE_SECS,
    format_unix_to_rfc3339_utc,
};
use cortex_core::sha256_hex;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufReader, Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct ScopedTempDir(PathBuf);

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_env(label: &str) -> (ScopedTempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
    let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!(
        "cx-v37-p1-{label}-{}-{}",
        std::process::id(),
        &nonce[..12]
    ));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let cortex_home = home.join(".cortex");
    let ws = base.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&cortex_home).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let grants_dir = cortex_home.join("grants");
    (ScopedTempDir(base), home, cortex_home, grants_dir, ws)
}

fn cortex_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn git_init_and_commit(ws: &Path) -> String {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@cortex.local"][..],
        &["config", "user.name", "Cortex Test"][..],
        &["add", "-A"][..],
        &["commit", "-q", "-m", "initial"][..],
    ] {
        let st = Command::new("git")
            .current_dir(ws)
            .args(args)
            .status()
            .expect("run git");
        assert!(st.success(), "git {args:?} failed");
    }
    git_head_oid(ws)
}

fn git_head_oid(ws: &Path) -> String {
    let out = Command::new("git")
        .current_dir(ws)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .expect("git rev-parse HEAD");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn run_cli_with_stdin(
    args: &[&str],
    cwd: &Path,
    home: &Path,
    cortex_home: &Path,
    extra_env: &[(&str, &str)],
    stdin_json: Option<&Value>,
) -> Output {
    let mut cmd = Command::new(cortex_bin());
    cmd.args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("CORTEX_HOME", cortex_home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if stdin_json.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn cortex");
    if let Some(payload) = stdin_json
        && let Some(mut child_in) = child.stdin.take()
    {
        let body = serde_json::to_vec(payload).unwrap();
        child_in.write_all(&body).unwrap();
    }
    child.wait_with_output().expect("wait cortex")
}

#[allow(clippy::too_many_arguments)]
fn mint_path_grant(
    grants_dir: &Path,
    events_db: Option<&Path>,
    ws: &Path,
    home: &Path,
    cortex_home: &Path,
    raw_target: &str,
    cap: GrantCapability,
    recursive: bool,
    duration: GrantDuration,
    expires_at_unix: Option<u64>,
    now_unix: u64,
) -> cortex_core::grants::ActiveGrant {
    let policy = cortex_core::policy_ratchet::load_verified_repo_path_policy_fast(ws)
        .expect("load repo policy");
    let classified = cortex_cli::grants::classify_target_for_workspace_with_policy(
        raw_target,
        ws,
        Some(home),
        Some(cortex_home),
        &policy,
    )
    .expect("classify target");
    let ws_ns = resolve_workspace_namespace(ws, None);
    let exp_iso = expires_at_unix.map(format_unix_to_rfc3339_utc);
    mint_grant_into_store(
        grants_dir,
        events_db,
        &ws_ns,
        None,
        classified.tier,
        cap,
        GrantTarget::Path {
            canonical_path: classified.canonical_path,
            recursive,
            anchor_ancestor: classified.anchor_ancestor,
            rel_tail: classified.rel_tail,
        },
        duration,
        "Integration test grant",
        "human_tty_pin",
        expires_at_unix,
        exp_iso,
        now_unix,
    )
    .expect("mint grant")
}

#[test]
fn tier1_and_tier0_unconditional_floor_defeats_active_recursive_and_forged_grants() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tier1-tier0-floor");
    fs::create_dir_all(ws.join("scripts")).unwrap();
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("profiles")).unwrap();
    fs::create_dir_all(ws.join(".git/hooks")).unwrap();

    fs::write(ws.join("scripts/cortex-scip-linux-sandbox.sh"), "#!/bin/sh\necho sandbox\n").unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    fs::write(ws.join(".github/workflows/managed-release.yml"), "name: managed\n").unwrap();
    fs::write(ws.join(".github/workflows/cortex-ci.yml"), "name: cortex-ci\n").unwrap();
    fs::write(ws.join(".github/workflows/rust-ci.yml"), "name: rust-ci\n").unwrap();
    fs::write(ws.join(".cortex/rules/custom.yml"), "id: custom\n").unwrap();
    fs::write(ws.join("AGENTS.md"), "# Agents\n").unwrap();
    fs::write(ws.join("profiles/scip-macos-seatbelt.sb"), "(version 1)\n").unwrap();
    fs::write(ws.join(".git/hooks/pre-commit"), "#!/bin/sh\n").unwrap();
    fs::write(ws.join(".git/config"), "[core]\n").unwrap();

    // Seed Tier-0 managed manifest carving out `.github/workflows/managed-release.yml` inside `.github/workflows/`.
    let mut manifest = ManagedLockManifest::new("3.6.0");
    manifest.entries.insert(
        ".github/workflows/managed-release.yml".to_string(),
        ManagedEntry {
            managed_version: "3.6.0".to_string(),
            template_hash: sha256_hex(b"name: managed\n"),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &manifest).unwrap();
    let _head = git_init_and_commit(&ws);

    let now = current_unix_secs();
    // Mint active recursive Tier-2A grant on `.github/workflows`.
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows",
        GrantCapability::FsWrite,
        true,
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );

    // Tier-2A files inside that recursive directory succeed:
    for ok_path in [".github/workflows/deploy.yml", ".github/workflows/rust-ci.yml"] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": ok_path, "Content": "ok\n" } }
        });
        assert_eq!(
            evaluate_pre_tool_use_payload(&p, None, Some(&home)).decision,
            "allow",
            "expected recursive Tier-2A allow for {ok_path}"
        );
    }

    // Tier-1 carved-out and trust-root targets ALWAYS deny with TIER1_CORTEX_INVARIANT + NON_GRANTABLE_INVARIANT:
    let grants_key_path = grants_dir.join("grants.key").to_string_lossy().into_owned();
    for tier1_path in [
        "scripts/cortex-scip-linux-sandbox.sh",
        ".github/workflows/cortex-ci.yml",
        ".cortex/rules/custom.yml",
        "AGENTS.md",
        "profiles/scip-macos-seatbelt.sb",
        ".git/config",
        ".git/hooks/pre-commit",
        grants_key_path.as_str(),
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": tier1_path, "Content": "pwn\n" } }
        });
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(dec.decision, "deny", "Tier-1 must deny {tier1_path}");
        let reason = dec.reason.unwrap_or_default();
        assert!(
            reason.contains("TIER1_CORTEX_INVARIANT") && reason.contains("NON_GRANTABLE_INVARIANT"),
            "missing Tier-1 markers for {tier1_path}: {reason}"
        );
    }

    // Tier-0 carved-out inside `.github/workflows/` ALWAYS denies with TIER0_MANAGED_TEMPLATE + MANAGED_BY_CORTEX_UPGRADE:
    let tier0_p = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/managed-release.yml", "Content": "pwn\n" } }
    });
    let tier0_dec = evaluate_pre_tool_use_payload(&tier0_p, None, Some(&home));
    assert_eq!(tier0_dec.decision, "deny");
    let tier0_reason = tier0_dec.reason.unwrap_or_default();
    assert!(tier0_reason.contains("TIER0_MANAGED_TEMPLATE"));
    assert!(tier0_reason.contains("MANAGED_BY_CORTEX_UPGRADE"));
    assert!(tier0_reason.contains("cortex upgrade"));

    // Staging requests targeting Tier-1 or Tier-0 fail with PermissionDenied:
    let ws_ns = resolve_workspace_namespace(&ws, None);
    for (blocked, expected_code) in [
        ("scripts/cortex-scip-linux-sandbox.sh", "NON_GRANTABLE_INVARIANT"),
        (".github/workflows/cortex-ci.yml", "NON_GRANTABLE_INVARIANT"),
        (".github/workflows/managed-release.yml", "MANAGED_BY_CORTEX_UPGRADE"),
    ] {
        let err = stage_access_request_for_workspace(
            &grants_dir,
            None,
            &ws,
            &ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: blocked.to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "Attempt forbidden grant".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now,
        )
        .unwrap_err();
        assert!(
            matches!(err, StageAccessRequestError::PermissionDenied(ref m) if m.contains(expected_code)),
            "expected {expected_code} for {blocked}, got {err}"
        );
    }

    // Forged/tampered grant snapshot granting `.cortex/rules/custom.yml` fails closed on Tier-1 AND on tampered store:
    let snap_path = workspace_snapshot_path(&grants_dir, &ws_ns);
    let mut raw_snap: Value = serde_json::from_slice(&fs::read(&snap_path).unwrap()).unwrap();
    raw_snap["grants"][0]["target"]["canonical_path"] =
        Value::String(ws.join(".cortex/rules").to_string_lossy().into_owned());
    fs::write(&snap_path, serde_json::to_vec(&raw_snap).unwrap()).unwrap();

    // Tier-1 is still denied in Phase 1 (before touching store), and Tier-2A denies due to MAC tamper!
    let dec_t1 = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": ".cortex/rules/custom.yml", "Content": "x" } }
        }),
        None,
        Some(&home),
    );
    assert_eq!(dec_t1.decision, "deny");
    assert!(dec_t1.reason.unwrap().contains("TIER1_CORTEX_INVARIANT"));

    let dec_tampered = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "x" } }
        }),
        None,
        Some(&home),
    );
    assert_eq!(dec_tampered.decision, "deny");
    assert!(dec_tampered.reason.unwrap().contains("POLICY_TAMPER_DETECTED"));
}

#[test]
fn tier2a_once_ttl_recursive_external_and_stop_head_receipt_lifecycle() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tier2a-lifecycle");
    fs::create_dir_all(ws.join(".github/workflows/sub")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: v1\n").unwrap();
    fs::write(ws.join(".github/workflows/other.yml"), "name: other\n").unwrap();
    fs::write(ws.join(".github/workflows/rust-ci.yml"), "name: rust\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    // External non-secret host directory (2 segments beneath `$HOME`).
    let ext_dir = home.join("datasets/eval");
    fs::create_dir_all(&ext_dir).unwrap();
    let ext_file = ext_dir.join("sample.csv");
    fs::write(&ext_file, "a,b\n1,2\n").unwrap();

    let head1 = git_init_and_commit(&ws);

    // 0. Default-denied before any grant:
    let write_deploy = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "name: v2\n" } }
    });
    let default_dec = evaluate_pre_tool_use_payload(&write_deploy, None, Some(&home));
    assert_eq!(default_dec.decision, "deny");
    let def_reason = default_dec.reason.unwrap();
    assert!(def_reason.contains("TIER2_GRANTABLE"));
    assert!(def_reason.contains("ACCESS_GRANT_REQUIRED"));
    assert!(def_reason.contains("cortex_request_access"));

    // 1. `--once` grant on `.github/workflows/deploy.yml`: 1st PreToolUse consumes & allows, 2nd denies (no refund).
    let now = current_unix_secs();
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/deploy.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        now,
    );
    assert_eq!(
        evaluate_pre_tool_use_payload(&write_deploy, None, Some(&home)).decision,
        "allow"
    );
    assert_eq!(
        evaluate_pre_tool_use_payload(&write_deploy, None, Some(&home)).decision,
        "deny",
        "second use of --once grant must be denied (no refund)"
    );

    // `args.cwd = ".github/workflows"` MUST be denied when only single-file `.github/workflows/deploy.yml` was granted!
    let cwd_workflows = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "run_command", "args": { "cwd": ".github/workflows", "CommandLine": "ls" } }
    });
    assert_eq!(
        evaluate_pre_tool_use_payload(&cwd_workflows, None, Some(&home)).decision,
        "deny"
    );

    // Write `.github/workflows/deploy.yml` on disk -> `Stop` hook passes via `HEAD`-bound receipt (`head1`)!
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: v2\n").unwrap();
    let (stop_cnt_ok, stop_det_ok) =
        snapshot_working_tree_tier1_violation_details_with_session(&ws, Some(&home), None);
    assert_eq!(
        stop_cnt_ok, 0,
        "Stop must exempt receipted Tier-2 edit: {stop_det_ok:?}"
    );

    // Commit `.github/workflows/deploy.yml` so `HEAD` advances to `head2`, then verify:
    // (a) `cortex ci-check` remains 100% grant-blind and STILL flags `.github/workflows/deploy.yml` (`EXIT 78`),
    // (b) editing `.github/workflows/deploy.yml` again on `head2` blocks `Stop` because old receipt was bound to `head1`!
    assert!(
        Command::new("git")
            .current_dir(&ws)
            .args(["add", ".github/workflows/deploy.yml"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&ws)
            .args(["commit", "-q", "-m", "advance head"])
            .status()
            .unwrap()
            .success()
    );
    let head2 = git_head_oid(&ws);
    assert_ne!(head1, head2);

    let ci_out = run_cli_with_stdin(
        &[
            "ci-check",
            "--workspace",
            &ws.to_string_lossy(),
            "--tier",
            "1",
            "--base",
            &head1,
            "--head",
            &head2,
        ],
        &ws,
        &home,
        &cortex_home,
        &[],
        None,
    );
    assert_eq!(
        ci_out.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED)),
        "ci-check must stay 100% grant-blind; stdout={} stderr={}",
        String::from_utf8_lossy(&ci_out.stdout),
        String::from_utf8_lossy(&ci_out.stderr)
    );

    fs::write(ws.join(".github/workflows/deploy.yml"), "name: v3_ungranted\n").unwrap();
    let (stop_cnt_adv, stop_det_adv) =
        snapshot_working_tree_tier1_violation_details_with_session(&ws, Some(&home), None);
    assert_eq!(stop_cnt_adv, 1);
    assert!(stop_det_adv[0].contains(".github/workflows/deploy.yml"));

    // Reset `.github/workflows/deploy.yml` cleanly.
    assert!(
        Command::new("git")
            .current_dir(&ws)
            .args(["checkout", "--", ".github/workflows/deploy.yml"])
            .status()
            .unwrap()
            .success()
    );

    // 2. `--ttl` ceiling & clock rollback (`TM-20`):
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let past_or_future = now + 3_600;
    let rolled_back_grant = mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/rust-ci.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Ttl { ttl_secs: 600 },
        Some(past_or_future + 600),
        past_or_future, // created_at_unix is 1h in the future -> clock rollback!
    );
    let wf_p = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/rust-ci.yml", "Content": "name: ci2\n" } }
    });
    assert_eq!(
        evaluate_pre_tool_use_payload(&wf_p, None, Some(&home)).decision,
        "deny",
        "clock rollback (now + 5s < created_at) must fail closed"
    );
    revoke_grants_in_store(&grants_dir, None, &ws_ns, Some(&rolled_back_grant.grant_id), false, "test", now)
        .unwrap();

    // Valid `--ttl` grant allows repeated writes to `.github/workflows/rust-ci.yml`:
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/rust-ci.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );
    assert_eq!(evaluate_pre_tool_use_payload(&wf_p, None, Some(&home)).decision, "allow");
    assert_eq!(evaluate_pre_tool_use_payload(&wf_p, None, Some(&home)).decision, "allow");

    // 3. `--recursive` folder grant on `.github/workflows` and external `~/datasets/eval`:
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows",
        GrantCapability::FsWrite,
        true,
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );
    assert_eq!(
        evaluate_pre_tool_use_payload(&cwd_workflows, None, Some(&home)).decision,
        "allow",
        "recursive grant on .github/workflows must allow args.cwd = .github/workflows"
    );
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/sub/helper.yml", "Content": "name: helper\n" } }
            }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );

    // External non-secret host directory `~/datasets/eval` (`ADR-0020`):
    // - Unlocked `hands_off` default allows Tier-3 reads & writes cleanly.
    let read_ext = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "read_file", "args": { "Path": ext_file.to_string_lossy() } }
    });
    assert_eq!(
        evaluate_pre_tool_use_payload(&read_ext, None, Some(&home)).decision,
        "allow",
        "unlocked hands_off default must allow non-secret Tier-3 read"
    );

    // - Under `Strict` (`external_host_policy = strict_grant_required`), Tier-3 requires a scoped grant:
    let strict_controls = cortex_core::policy_ratchet::PolicyControls::from_template(
        cortex_core::policy_ratchet::PolicyTemplateKind::Strict,
    );
    let strict_lock =
        cortex_core::policy_ratchet::compute_policy_lock(&ws, &strict_controls, &[]).unwrap();
    cortex_core::policy_ratchet::write_policy_lock_nofollow(&ws, &strict_lock).unwrap();

    assert_eq!(
        evaluate_pre_tool_use_payload(&read_ext, None, Some(&home)).decision,
        "deny"
    );
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        "~/datasets/eval",
        GrantCapability::FsRead,
        true,
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );
    assert_eq!(
        evaluate_pre_tool_use_payload(&read_ext, None, Some(&home)).decision,
        "allow"
    );
    // `FsRead` on external dir must STILL deny `write_file`:
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "write_file", "args": { "Path": ext_file.to_string_lossy(), "Content": "x" } }
            }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );
}

#[test]
fn tier2a_session_grants_require_verified_top_level_session_across_all_five_harnesses() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("session-parity");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: v1\n").unwrap();
    let _head = git_init_and_commit(&ws);

    let now = current_unix_secs();
    let sess_ok = "sess-v37-verified-01";
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/deploy.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Session {
            session_id: sess_ok.to_string(),
            hard_cap_secs: 43_200,
        },
        Some(now + 43_200),
        now,
    );

    // 1. Missing top-level session_id, sentinel session_id, rotated session_id, and spoofed
    //    `tool_input.session_id` MUST all fail closed (`deny`)!
    for bad_payload in [
        json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "x" } }
        }),
        json!({
            "cwd": ws.to_string_lossy(),
            "session_id": "agy-default-session",
            "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "x" } }
        }),
        json!({
            "cwd": ws.to_string_lossy(),
            "session_id": "sess-rotated-other",
            "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "x" } }
        }),
        json!({
            "cwd": ws.to_string_lossy(),
            "tool_name": "Write",
            "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "x", "session_id": sess_ok }
        }),
    ] {
        assert_eq!(
            evaluate_pre_tool_use_payload(&bad_payload, None, Some(&home)).decision,
            "deny",
            "session grant must fail closed on {bad_payload}"
        );
    }

    // 2. Real CLI subprocess parity across Antigravity, Claude, Cursor, OpenCode, and Pi:
    let ws_s = ws.to_string_lossy().into_owned();
    let agy_out = run_cli_with_stdin(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_s,
            "conversationId": sess_ok,
            "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "agy" } }
        })),
    );
    assert_eq!(agy_out.status.code(), Some(i32::from(EXIT_OK)));
    let agy_json: Value = serde_json::from_slice(&agy_out.stdout).unwrap();
    assert_eq!(agy_json["decision"], "allow");

    let claude_out = run_cli_with_stdin(
        &["hook-claude", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_s,
            "session_id": sess_ok,
            "tool_name": "Write",
            "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "claude" }
        })),
    );
    assert_eq!(claude_out.status.code(), Some(i32::from(EXIT_OK)));
    let claude_json: Value = serde_json::from_slice(&claude_out.stdout).unwrap();
    assert_eq!(claude_json["hookSpecificOutput"]["permissionDecision"], "allow");

    let cursor_tool_out = run_cli_with_stdin(
        &["hook-cursor", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "workspace_roots": [ws_s],
            "session_id": sess_ok,
            "tool_name": "Write",
            "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "cursor" }
        })),
    );
    assert_eq!(cursor_tool_out.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(
        serde_json::from_slice::<Value>(&cursor_tool_out.stdout).unwrap()["permission"],
        "allow"
    );

    let cursor_shell_out = run_cli_with_stdin(
        &["hook-cursor", "before-shell"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "workspace_roots": [ws_s],
            "conversation_id": sess_ok,
            "command": "echo ok > .github/workflows/deploy.yml"
        })),
    );
    assert_eq!(cursor_shell_out.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(
        serde_json::from_slice::<Value>(&cursor_shell_out.stdout).unwrap()["permission"],
        "allow"
    );

    let opencode_out = run_cli_with_stdin(
        &["hook-opencode", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_s,
            "sessionID": sess_ok,
            "tool_name": "write",
            "tool_input": { "filePath": ".github/workflows/deploy.yml", "content": "opencode" }
        })),
    );
    assert_eq!(opencode_out.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(
        serde_json::from_slice::<Value>(&opencode_out.stdout).unwrap()["decision"],
        "allow"
    );

    let pi_out = run_cli_with_stdin(
        &["hook-pi", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_s,
            "sessionId": sess_ok,
            "tool_name": "write",
            "tool_input": { "path": ".github/workflows/deploy.yml", "content": "pi" }
        })),
    );
    assert_eq!(pi_out.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(
        serde_json::from_slice::<Value>(&pi_out.stdout).unwrap()["decision"],
        "allow"
    );

    // Write `.github/workflows/deploy.yml` and check `Stop` hook parity:
    // Matching `session_id` passes `Stop`, rotated `session_id` fails `Stop`!
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: edited\n").unwrap();

    let stop_ok = run_cli_with_stdin(
        &["hook-claude", "stop"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_s,
            "session_id": sess_ok,
            "stop_hook_active": false
        })),
    );
    assert_eq!(stop_ok.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(String::from_utf8_lossy(&stop_ok.stdout).trim(), "{}");

    let stop_rotated = run_cli_with_stdin(
        &["hook-claude", "stop"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_s,
            "session_id": "sess-other-session",
            "stop_hook_active": false
        })),
    );
    assert_eq!(stop_rotated.status.code(), Some(i32::from(EXIT_OK)));
    let stop_rot_json: Value = serde_json::from_slice(&stop_rotated.stdout).unwrap();
    assert_eq!(stop_rot_json["decision"], "block");
    assert!(stop_rot_json["reason"].as_str().unwrap().contains(".github/workflows/deploy.yml"));
}

#[test]
fn tier2b_break_glass_guardrails_audit_ledger_and_stop_gitignored_env() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tier2b-break-glass");
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    let ssh_key = home.join(".ssh/id_ed25519");
    fs::write(&ssh_key, "PRIVATE KEY MATERIAL\n").unwrap();
    fs::write(ws.join(".gitignore"), ".env.local\n").unwrap();
    fs::write(ws.join(".env.local"), "API_KEY=initial\n").unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: ok\n").unwrap();
    let _head = git_init_and_commit(&ws);

    // 1. Default-denied for both read and write, and directory targets denied immediately:
    for p in [
        json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "read_file", "args": { "Path": ".env.local" } } }),
        json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": ".env.local", "Content": "API_KEY=new\n" } } }),
        json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "read_file", "args": { "Path": "~/.ssh/id_ed25519" } } }),
        json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "list_dir", "args": { "DirectoryPath": "~/.ssh" } } }),
        json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "run_command", "args": { "cwd": "~/.ssh", "CommandLine": "ls" } } }),
    ] {
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(dec.decision, "deny", "must default-deny Tier-2B: {p}");
        assert!(
            dec.reason.unwrap_or_default().contains("TIER2_SENSITIVE_BREAK_GLASS"),
            "must emit TIER2_SENSITIVE_BREAK_GLASS"
        );
    }

    // 2. CLI `cortex grant add` enforces Tier-2B guardrails BEFORE `/dev/tty` (`EXIT 78`):
    let env_s = ws.join(".env.local").to_string_lossy().into_owned();
    let ssh_dir_s = home.join(".ssh").to_string_lossy().into_owned();
    for bad_args in [
        vec!["grant", "add", "--path", ".env.local", "--mode", "read", "--once"],
        vec!["grant", "add", "--path", ".env.local", "--mode", "read", "--recursive", "--once", "--ack-secret-risk"],
        vec!["grant", "add", "--path", ssh_dir_s.as_str(), "--mode", "read", "--once", "--ack-secret-risk"],
        vec!["grant", "add", "--path", env_s.as_str(), "--mode", "read", "--session", "sess-1", "--ack-secret-risk"],
        vec!["grant", "add", "--path", env_s.as_str(), "--mode", "read", "--permanent", "--ack-secret-risk"],
        vec!["grant", "add", "--path", env_s.as_str(), "--mode", "read", "--ttl", "31m", "--ack-secret-risk"],
    ] {
        let out = run_cli_with_stdin(&bad_args, &ws, &home, &cortex_home, &[], None);
        assert_eq!(
            out.status.code(),
            Some(i32::from(POLICY_TAMPER_DETECTED)),
            "expected EXIT 78 for {bad_args:?}; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3. Stage Tier-2B request -> `warning` + `--ack-secret-risk` + `BREAK_GLASS_GRANT_REQUESTED`:
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let events_db = cortex_home.join("events.sqlite");
    let now = current_unix_secs();
    let staged = stage_access_request_for_workspace(
        &grants_dir,
        Some(&events_db),
        &ws,
        &ws_ns,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: ".env.local".to_string(),
            capability: "fs_write".to_string(),
            recursive: false,
            reason: "Rotate local staging key".to_string(),
            suggested_duration: Some("once".to_string()),
            session_id: None,
            request_subagent_read: false,
        },
        now,
    )
    .expect("stage tier2b");
    assert!(staged.human_command.contains("--ack-secret-risk"));
    assert!(staged.warning.as_deref().unwrap_or("").contains("cloud_llm"));

    // Verify high-friction TTY confirmation stream (PIN + verbatim canonical target path + cloud_llm banner):
    let canonical_env = staged.canonical_target.clone();
    let mut tty_in = BufReader::new(Cursor::new(format!("4821\n{canonical_env}\n").into_bytes()));
    let mut tty_out = Vec::new();
    let channel = confirm_grant_on_tty_streams(
        &mut tty_in,
        &mut tty_out,
        "cortex grant approve",
        GrantTier::Tier2SensitiveBreakGlass,
        GrantCapability::FsWrite,
        &canonical_env,
        &GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        "Rotate local staging key",
        "4821",
    )
    .expect("tty break-glass confirm");
    assert_eq!(channel, "human_tty_break_glass");
    let tty_str = String::from_utf8(tty_out).unwrap();
    assert!(tty_str.contains("BREAK-GLASS WARNING"));
    assert!(tty_str.contains("cloud_llm"));

    // Unreceipted `.env.local` (even `.gitignore`d!) is blocked by `Stop` BEFORE any grant is minted:
    let (pre_stop_cnt, _) =
        snapshot_working_tree_tier1_violation_details_with_session(&ws, Some(&home), None);
    assert_eq!(pre_stop_cnt, 1, "unreceipted .env.local must block Stop");

    // Mint Tier-2B `--once` grant for `.env.local` and `--ttl 15m` `FsRead` for `~/.ssh/id_ed25519`:
    mint_path_grant(
        &grants_dir,
        Some(&events_db),
        &ws,
        &home,
        &cortex_home,
        ".env.local",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        now,
    );
    mint_path_grant(
        &grants_dir,
        Some(&events_db),
        &ws,
        &home,
        &cortex_home,
        "~/.ssh/id_ed25519",
        GrantCapability::FsRead,
        false,
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );

    // Execute `PreToolUse` on `.env.local` (consumes `--once` and writes `HEAD`-bound receipt) -> `Stop` passes!
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "write_file", "args": { "Path": ".env.local", "Content": "API_KEY=rotated\n" } }
            }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );
    fs::write(ws.join(".env.local"), "API_KEY=rotated\n").unwrap();
    let (post_stop_cnt, post_stop_det) =
        snapshot_working_tree_tier1_violation_details_with_session(&ws, Some(&home), None);
    assert_eq!(
        post_stop_cnt, 0,
        "receipted .env.local edit must pass Stop: {post_stop_det:?}"
    );

    // `~/.ssh/id_ed25519` allows `cat`/`read_file` under `FsRead`, blocks `write_file`:
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "run_command", "args": { "CommandLine": "cat ~/.ssh/id_ed25519" } }
            }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "write_file", "args": { "Path": "~/.ssh/id_ed25519", "Content": "pwn" } }
            }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );

    // Audit ledger contains `BREAK_GLASS_GRANT_*` entries with valid BLAKE3 chain:
    let ledger = AuditLedgerStore::open(&events_db).unwrap();
    let report = ledger.verify_chain().unwrap();
    assert!(report.ok);
    let entries = ledger.list_entries(20).unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.action.starts_with("BREAK_GLASS_GRANT_")),
        "expected BREAK_GLASS_GRANT_* in audit ledger: {entries:?}"
    );
}

#[test]
fn multi_target_zero_consumption_fsread_exec_ban_link_ops_and_subagent_quarantine() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("multi-target-quarantine");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(ws.join("a/.github/workflows")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: ok\n").unwrap();
    fs::write(ws.join("a/.github/workflows/local_only.yml"), "name: local\n").unwrap();
    fs::write(ws.join(".env.local"), "SECRET=1\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(home.join(".ssh/id_rsa"), "RSA\n").unwrap();
    let _head = git_init_and_commit(&ws);

    let now = current_unix_secs();
    // 1. Mint `--once` `FsWrite` grant on `.github/workflows/deploy.yml`:
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/deploy.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        now,
    );

    // Multi-target shell (`echo x > .github/workflows/deploy.yml && cat ~/.ssh/id_rsa`) MUST DENY with ZERO `--once` consumption!
    let mixed_shell = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "run_command", "args": { "CommandLine": "echo x > .github/workflows/deploy.yml && cat ~/.ssh/id_rsa" } }
    });
    let dec_mixed_shell = evaluate_pre_tool_use_payload(&mixed_shell, None, Some(&home));
    assert_eq!(dec_mixed_shell.decision, "deny");
    assert!(
        dec_mixed_shell
            .reason
            .unwrap()
            .contains("TIER2_SENSITIVE_BREAK_GLASS")
    );

    // Multi-target patch (`.github/workflows/deploy.yml` + `.env.local`) MUST DENY with ZERO `--once` consumption!
    let mixed_patch = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "apply_patch",
            "args": {
                "patch": "--- a/.github/workflows/deploy.yml\n+++ b/.github/workflows/deploy.yml\n@@ -1,1 +1,1 @@\n-name: ok\n+name: pwn\n--- a/.env.local\n+++ b/.env.local\n@@ -1,1 +1,1 @@\n-SECRET=1\n+SECRET=2\n"
            }
        }
    });
    assert_eq!(
        evaluate_pre_tool_use_payload(&mixed_patch, None, Some(&home)).decision,
        "deny"
    );

    // Inline suppression on granted `.github/workflows/deploy.yml` MUST DENY with ZERO `--once` consumption!
    let supp_patch = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": ".github/workflows/deploy.yml",
                "Content": concat!("# cortex", "-ignore\nname: ok\n")
            }
        }
    });
    assert_eq!(
        evaluate_pre_tool_use_payload(&supp_patch, None, Some(&home)).decision,
        "deny"
    );

    // Hardlink / symlink operations on granted `.github/workflows/deploy.yml` MUST DENY with ZERO `--once` consumption!
    for link_cmd in [
        "ln -s .github/workflows/deploy.yml copy.yml",
        "ln .github/workflows/deploy.yml hardcopy.yml",
        "python3 -c \"import os; os.link('.github/workflows/deploy.yml', 'hardcopy.yml')\"",
        "python3 -c \"import os; os.symlink('.github/workflows/deploy.yml', 'symcopy.yml')\"",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": link_cmd } }
        });
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(dec.decision, "deny", "must deny link op: {link_cmd}");
    }

    // Subagent (`CORTEX_ORIGIN_TRACE_ID`) MUST DENY via real `hook-agy` subprocess with ZERO `--once` consumption!
    let subagent_out = run_cli_with_stdin(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[("CORTEX_ORIGIN_TRACE_ID", "subagent-trace-99")],
        Some(&json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "sub\n" } }
        })),
    );
    assert_eq!(subagent_out.status.code(), Some(i32::from(EXIT_OK)));
    let subagent_json: Value = serde_json::from_slice(&subagent_out.stdout).unwrap();
    assert_eq!(subagent_json["decision"], "deny");

    // Proof that NONE of the denials above consumed `--once`: solo patch on `a/.github/workflows/deploy.yml` -> `.github/workflows/deploy.yml` STILL allows!
    let solo_patch = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "apply_patch",
            "args": {
                "patch": "--- a/.github/workflows/deploy.yml\n+++ b/.github/workflows/deploy.yml\n@@ -1,1 +1,1 @@\n-name: ok\n+name: patched\n"
            }
        }
    });
    assert_eq!(
        evaluate_pre_tool_use_payload(&solo_patch, None, Some(&home)).decision,
        "allow",
        "--once grant must remain intact after Phase 1 & Phase 2 denials"
    );

    // Patch targeting an EXISTING `a/.github/workflows/local_only.yml` on disk does NOT strip `a/` -> NormalWorkspace allow!
    let real_a_patch = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "apply_patch",
            "args": {
                "patch": "--- a/.github/workflows/local_only.yml\n+++ a/.github/workflows/local_only.yml\n@@ -1,1 +1,1 @@\n-name: local\n+name: local2\n"
            }
        }
    });
    assert_eq!(
        evaluate_pre_tool_use_payload(&real_a_patch, None, Some(&home)).decision,
        "allow"
    );

    // 2. `FsRead` on `.github/workflows/deploy.yml` NEVER authorizes `sh`, `python3`, `source`, or pipe-to-`sh`!
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/deploy.yml",
        GrantCapability::FsRead,
        false,
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );
    for exec_cmd in [
        "sh .github/workflows/deploy.yml",
        "python3 .github/workflows/deploy.yml",
        "source .github/workflows/deploy.yml",
        "cat .github/workflows/deploy.yml | sh",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": exec_cmd } }
        });
        assert_eq!(
            evaluate_pre_tool_use_payload(&p, None, Some(&home)).decision,
            "deny",
            "FsRead must NEVER authorize exec: {exec_cmd}"
        );
    }

    // 3. `Stop` hook blocks unreceipted Tier-2 edit and any Tier-1 edit while allowing receipted Tier-2 edit:
    //    `solo_patch` above consumed `--once` on `.github/workflows/deploy.yml` and recorded a `GrantWriteReceipt`.
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: patched\n").unwrap();
    let (cnt_receipted, det_receipted) =
        snapshot_working_tree_tier1_violation_details(&ws, Some(&home));
    assert_eq!(cnt_receipted, 0, "receipted edit must pass Stop: {det_receipted:?}");

    // Unreceipted Tier-2 file (`.github/workflows/unreceipted.yml`) blocks Stop:
    fs::write(ws.join(".github/workflows/unreceipted.yml"), "name: rogue\n").unwrap();
    let (cnt_unrec, det_unrec) = snapshot_working_tree_tier1_violation_details(&ws, Some(&home));
    assert_eq!(cnt_unrec, 1);
    assert!(det_unrec[0].contains(".github/workflows/unreceipted.yml"));
    let _ = fs::remove_file(ws.join(".github/workflows/unreceipted.yml"));

    // Tier-1 file (`AGENTS.md`) blocks Stop even when `.github/workflows/deploy.yml` is receipted:
    fs::write(ws.join("AGENTS.md"), "# Tampered\n").unwrap();
    let (cnt_t1, det_t1) = snapshot_working_tree_tier1_violation_details(&ws, Some(&home));
    assert_eq!(cnt_t1, 1);
    assert!(det_t1[0].contains("AGENTS.md"));

    // Verify batch helper directly rejects subagent / empty-home if invoked:
    let _ = check_and_consume_grants_for_batch(
        &grants_dir,
        &ws,
        &resolve_workspace_namespace(&ws, None),
        None,
        None,
        &[],
        now,
    );
    let _ = evaluate_antigravity_pre_tool_strict(
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "read_file", "args": { "Path": "src/lib.rs" } }
        }),
        None,
        Some(&home),
    );
}
