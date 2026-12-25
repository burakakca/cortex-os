//! End-to-End v3.7.0 Phase 2A (`ADR-0002`) Integration Test Suite:
//! 1. `--permanent` Standing Grants (`TM-24`):
//!    - Strictly Tier 2A only (rejects Tier 2B, `GitLocalWrite`, broad OS top-level dirs `/Users`, `/tmp`, `/etc`, `/opt`, `/var`, `/private/tmp`).
//!    - 2-step `/dev/tty` confirmation (4-digit PIN + verbatim canonical path).
//!    - Ed25519 SSHSIG verification whenever `_genesis/maintainers.toml` is active (missing/wrong signer/revoked/symlink fail closed `EXIT 78`).
//!    - Mandatory `review_horizon_days` (`1..=90`) enforced as hard soft-expiry in `PreToolUse` evaluation.
//!    - `cortex grant review` renewal updates `last_confirmed_at`/`next_review_at`, recomputes MAC & advances `epoch.lock`, logs `GRANT_REVIEWED` to `audit_ledger`.
//! 2. Bounded `GitLocalWrite` Shell Lexer & Evaluator (`TM-15`):
//!    - Positive: `git add src/lib.rs && git commit -m "feat"`, `git branch feat/x`, `git stash`, read-only `git status`/`diff`/`log`/`show`/`rev-parse`/`branch --show-current`/`stash list`.
//!    - Negative (Phase 1 unconditional block, 0 grant consumption even when `GitLocalWrite` is active):
//!      `--no-verify`, `-nm`, `-c core.hooksPath=...`, `GIT_CONFIG_PARAMETERS`, `GIT_EXEC_PATH`, `GIT_SSH_COMMAND`,
//!      `GIT_INDEX_FILE`, `GIT_DIR`, `GIT_WORK_TREE`, `git push --force`, `git reset --hard`, `git clean -fdx`,
//!      `git branch -D`, `git add .env`, `git add .git/config`, `git checkout -- .agents/plugins/cortex-os/hooks.json`,
//!      and `--permanent` rejection for `GitLocalWrite`.
//! 3. `DOC-12` Doctor Check, `cortex status` Summary & `TM-23` Repo-Committed Grant Defense:
//!    - `DOC-12` clean baseline (`ok`, `EXIT 0`, 0 files created), active & overdue standing (`warn`, `EXIT 0`, exact `review`/`revoke` remediation),
//!      tampered MAC / symlink / bad mode `0644`/`0755` / `epoch.lock` rollback (`fail`, `EXIT 78`, `GRANT_STORE_TAMPERED`).
//!    - `cortex status --json` and human summary (`active_grants`: `active`, `standing`, `overdue_standing`, `pending`).
//!    - `TM-23`: repo-committed `.cortex/grants.json` / `.cortex/grants.key` fails `cortex ci-check` (`EXIT 78`), triggers `Stop` violation, and is ignored by hooks.

#![forbid(unsafe_code)]

use cortex_cli::ci_check::{CiCheckOptions, execute_ci_check};
use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::commands::daemon::{
    build_status_json_value_with_grants, format_status_grants_line,
    summarize_workspace_active_grants,
};
use cortex_cli::doctor::{DoctorOptions, execute_doctor_checks, run_doc12_access_grants_check};
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_cli::grants::{
    BatchGrantDecision, BatchGrantRequirement, GRANTS_KEY_FILENAME, StageAccessRequestInput,
    canonical_standing_grant_payload, check_and_consume_grants_for_batch,
    classify_target_for_workspace, confirm_grant_on_tty_streams, current_unix_secs,
    mint_grant_into_store, resolve_requested_duration, review_standing_grant_in_store,
    stage_access_request_for_workspace, verify_standing_grant_sshsig_for_workspace,
    workspace_snapshot_path,
};
use cortex_cli::harnesses::guard_core::evaluate_pre_tool_use_payload;
use cortex_cli::harnesses::stop_gate::snapshot_working_tree_tier1_violation_details;
use cortex_cli::ipc::DaemonStatusResponse;
use cortex_cli::upgrade::WorkspaceDriftStatus;
use cortex_core::AuditLedgerStore;
use cortex_core::grants::{
    GitLocalAction, GrantCapability, GrantDuration, GrantTarget, GrantTier,
    ONCE_GRANT_MAX_IDLE_SECS, format_unix_to_rfc3339_utc,
};
use cortex_core::maintainers::trusted_ssh_keygen_command;
use cortex_core::policy_ratchet::{
    PolicyControls, PolicyTemplateKind, compute_policy_lock, write_policy_lock_nofollow,
};
use serde_json::json;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

struct ScopedTempDir(PathBuf);

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_env(label: &str) -> (ScopedTempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
    let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!(
        "cx-v37-p2a-{label}-{}-{}",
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

fn git_run(ws: &Path, args: &[&str]) {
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
}

fn git_init_and_commit(ws: &Path) {
    git_run(ws, &["init", "-q"]);
    git_run(ws, &["config", "user.email", "test@cortex.local"]);
    git_run(ws, &["config", "user.name", "Cortex Test"]);
    git_run(ws, &["add", "-A"]);
    git_run(ws, &["commit", "-q", "-m", "initial"]);
}

fn generate_ed25519_keypair(dir: &Path, name: &str) -> (PathBuf, String) {
    let priv_path = dir.join(name);
    let mut keygen = trusted_ssh_keygen_command().expect("trusted ssh-keygen");
    let out = keygen
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&priv_path)
        .output()
        .expect("run ssh-keygen -t ed25519");
    assert!(
        out.status.success(),
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pub_text = fs::read_to_string(dir.join(format!("{name}.pub")))
        .expect("read .pub")
        .trim()
        .to_string();
    (priv_path, pub_text)
}

#[test]
fn standing_grants_2step_tty_sshsig_hard_soft_expiry_and_review_renewal_tm24() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("standing");
    let events_db = cortex_home.join("events.sqlite");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/rust-ci.yml"), "name: CI\n").unwrap();
    git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = 1_795_000_000u64;
    let now_iso = format_unix_to_rfc3339_utc(now);

    let classified = classify_target_for_workspace(
        ".github/workflows/rust-ci.yml",
        &ws,
        Some(&home),
        Some(&cortex_home),
    )
    .expect("classify workflow");
    assert_eq!(classified.tier, GrantTier::Tier2Grantable);

    // 1. Duration guardrails: Tier 2B & GitLocalWrite & invalid review-days (0 / 91) rejected!
    assert_eq!(
        resolve_requested_duration(
            GrantTier::Tier2SensitiveBreakGlass,
            GrantCapability::FsRead,
            false,
            None,
            None,
            None,
            true,
            Some(30),
            now,
        )
        .unwrap_err()
        .0,
        CanonicalExitCode::PolicyTamperDetected
    );
    assert_eq!(
        resolve_requested_duration(
            GrantTier::Tier2Grantable,
            GrantCapability::GitLocalWrite,
            false,
            None,
            None,
            None,
            true,
            Some(30),
            now,
        )
        .unwrap_err()
        .0,
        CanonicalExitCode::PolicyTamperDetected
    );
    assert!(
        resolve_requested_duration(
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            false,
            None,
            None,
            None,
            true,
            Some(0),
            now,
        )
        .is_err()
    );
    assert!(
        resolve_requested_duration(
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            false,
            None,
            None,
            None,
            true,
            Some(91),
            now,
        )
        .is_err()
    );

    // 2. 2-step `/dev/tty` confirmation: requires 4-digit PIN + verbatim canonical target typing.
    let (standing_dur, exp_unix, exp_iso) = resolve_requested_duration(
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        false,
        None,
        None,
        None,
        true,
        Some(14),
        now,
    )
    .expect("resolve 14d standing duration");
    assert!(exp_unix.is_none() && exp_iso.is_none());

    let mut tty_out = Vec::new();
    let ok_input = format!("4821\n{}\n", classified.canonical_path);
    let ch = confirm_grant_on_tty_streams(
        &mut Cursor::new(ok_input),
        &mut tty_out,
        "cortex grant add",
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        &classified.canonical_path,
        &standing_dur,
        "Standing CI edit",
        "4821",
    )
    .expect("2-step standing tty confirm");
    assert_eq!(ch, "human_tty_pin_path_confirm");

    // Wrong verbatim path fails closed!
    let mut bad_out = Vec::new();
    assert!(
        confirm_grant_on_tty_streams(
            &mut Cursor::new("4821\n/wrong/target/path\n"),
            &mut bad_out,
            "cortex grant add",
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            &classified.canonical_path,
            &standing_dur,
            "Standing CI edit",
            "4821",
        )
        .is_err()
    );

    // 3. Ed25519 SSHSIG verification when `_genesis/maintainers.toml` is active (`TM-24`).
    let payload = canonical_standing_grant_payload(
        "add",
        &ws_ns,
        GrantCapability::FsWrite,
        &classified.canonical_path,
        14,
    );
    // Without `_genesis/maintainers.toml`: no SSHSIG required.
    assert_eq!(
        verify_standing_grant_sshsig_for_workspace(&ws, &payload, None, None, None, &now_iso)
            .expect("no maintainers.toml allows local tty"),
        None
    );

    // Generate active (`alice`) & revoked (`bob`) Ed25519 keypairs and write `_genesis/maintainers.toml`.
    let keys_dir = home.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    let (alice_priv, alice_pub) = generate_ed25519_keypair(&keys_dir, "alice_ed25519");
    let (bob_priv, bob_pub) = generate_ed25519_keypair(&keys_dir, "bob_ed25519");

    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "quorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"maintainer\"\npubkey = \"{alice_pub}\"\n\n[[maintainers]]\nid = \"bob\"\nname = \"Bob\"\nrole = \"maintainer\"\npubkey = \"{bob_pub}\"\nrevoked_after = \"2025-01-01\"\n"
        ),
    )
    .unwrap();

    // Missing signature when maintainers.toml is active -> fail closed EXIT 78!
    assert_eq!(
        verify_standing_grant_sshsig_for_workspace(&ws, &payload, None, None, None, &now_iso)
            .unwrap_err()
            .0,
        CanonicalExitCode::PolicyTamperDetected
    );
    // Active maintainer key + matching signer -> succeeds!
    assert_eq!(
        verify_standing_grant_sshsig_for_workspace(
            &ws,
            &payload,
            Some("alice"),
            Some(&alice_priv),
            None,
            &now_iso,
        )
        .expect("alice SSHSIG must verify"),
        Some("alice".to_string())
    );
    // Mismatched `--signer` -> fails closed!
    assert_eq!(
        verify_standing_grant_sshsig_for_workspace(
            &ws,
            &payload,
            Some("charlie"),
            Some(&alice_priv),
            None,
            &now_iso,
        )
        .unwrap_err()
        .0,
        CanonicalExitCode::PolicyTamperDetected
    );
    // Revoked maintainer key (`bob`) -> fails closed!
    assert_eq!(
        verify_standing_grant_sshsig_for_workspace(
            &ws,
            &payload,
            Some("bob"),
            Some(&bob_priv),
            None,
            &now_iso,
        )
        .unwrap_err()
        .0,
        CanonicalExitCode::PolicyTamperDetected
    );

    // 4. Mint standing grant (14d horizon), test hard soft-expiry, then renew via `review_standing_grant_in_store`.
    let grant = mint_grant_into_store(
        &grants_dir,
        Some(&events_db),
        &ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        GrantTarget::Path {
            canonical_path: classified.canonical_path.clone(),
            recursive: false,
            anchor_ancestor: None,
            rel_tail: None,
        },
        standing_dur,
        "Standing CI workflow maintenance",
        "maintainer_sshsig:alice",
        None,
        None,
        now,
    )
    .expect("mint standing grant");

    let req = BatchGrantRequirement::Path {
        canonical_path: classified.canonical_path.clone(),
        workspace_rel_path: classified.workspace_rel_path.clone(),
        tier: GrantTier::Tier2Grantable,
        capability: GrantCapability::FsWrite,
    };

    // Day 14 exact -> ALLOW
    assert!(matches!(
        check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            &ws_ns,
            None,
            None,
            std::slice::from_ref(&req),
            now + 14 * 86_400,
        ),
        BatchGrantDecision::Allowed { .. }
    ));

    // Day 14 + 1s -> hard soft-expiry DENY (`STANDING_GRANT_REVIEW_OVERDUE`)!
    let overdue_time = now + 14 * 86_400 + 1;
    let overdue_dec = check_and_consume_grants_for_batch(
        &grants_dir,
        &ws,
        &ws_ns,
        None,
        None,
        std::slice::from_ref(&req),
        overdue_time,
    );
    match overdue_dec {
        BatchGrantDecision::Denied { code, reason } => {
            assert_eq!(code, "STANDING_GRANT_REVIEW_OVERDUE");
            assert!(reason.contains(&format!("cortex grant review {}", grant.grant_id)));
        }
        other => panic!("expected overdue standing denial, got {other:?}"),
    }

    // Snapshot backup before review (to verify `epoch.lock` advances on review!)
    let snap_path = workspace_snapshot_path(&grants_dir, &ws_ns);
    let pre_review_snap = fs::read(&snap_path).unwrap();

    // Renew via `review_standing_grant_in_store` for 30 days -> updates timestamps, MAC, epoch.lock, and audit_ledger!
    let renewed = review_standing_grant_in_store(
        &grants_dir,
        Some(&events_db),
        &ws_ns,
        &grant.grant_id,
        Some(30),
        "maintainer_sshsig:alice",
        overdue_time + 100,
    )
    .expect("renew standing grant");
    match &renewed.duration {
        GrantDuration::Standing {
            review_horizon_days,
            last_confirmed_at,
            next_review_at,
        } => {
            assert_eq!(*review_horizon_days, 30);
            assert_eq!(last_confirmed_at, &format_unix_to_rfc3339_utc(overdue_time + 100));
            assert_eq!(
                next_review_at,
                &format_unix_to_rfc3339_utc(overdue_time + 100 + 30 * 86_400)
            );
        }
        other => panic!("expected Standing duration, got {other:?}"),
    }

    // Immediately authorized again after renewal!
    assert!(matches!(
        check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            &ws_ns,
            None,
            None,
            std::slice::from_ref(&req),
            overdue_time + 200,
        ),
        BatchGrantDecision::Allowed { .. }
    ));

    // Verify `GRANT_REVIEWED` recorded in `audit_ledger` with valid hash chain!
    let ledger = AuditLedgerStore::open(&events_db).expect("open audit ledger");
    let report = ledger.verify_chain().expect("verify chain");
    assert!(report.ok);
    let conn = rusqlite::Connection::open(&events_db).unwrap();
    let reviewed_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_ledger WHERE action = 'GRANT_REVIEWED' AND target_uid = ?1",
            [&grant.grant_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(reviewed_count, 1, "expected GRANT_REVIEWED audit entry");

    // Restoring pre-review snapshot MUST fail rollback check against `epoch.lock`!
    fs::write(&snap_path, &pre_review_snap).unwrap();
    let mut fail = None;
    let doc12 = run_doc12_access_grants_check(&ws, &cortex_home, overdue_time + 200, &mut fail);
    assert_eq!(doc12.check.status, "fail");
    assert_eq!(fail.unwrap().0, CanonicalExitCode::PolicyTamperDetected);
}

#[test]
fn git_local_write_positive_negative_and_zero_consumption_matrix_tm15() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("git-local");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join(".agents/plugins/cortex-os")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
    fs::write(ws.join(".agents/plugins/cortex-os/hooks.json"), "{}\n").unwrap();
    git_init_and_commit(&ws);

    let ws_str = ws.to_string_lossy().into_owned();
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let eval_cmd = |cmd: &str| {
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_str, "tool_name": "Bash", "tool_input": { "command": cmd } }),
            None,
            Some(&home),
        )
    };

    // 1. Read-only git commands ALWAYS allowed without any grant!
    for ro_cmd in [
        "git status",
        "git diff",
        "git log -p -n 2",
        "git show HEAD:src/lib.rs",
        "git rev-parse HEAD",
        "git branch --show-current",
        "git branch -a",
        "git stash list",
        "git stash show",
        "git -C . status",
        "git -C src status",
    ] {
        let dec = eval_cmd(ro_cmd);
        assert_eq!(
            dec.decision, "allow",
            "read-only git command must be allowed without grant: {ro_cmd} (got {dec:?})"
        );
    }

    // 1b. ADR-0021: In an unlocked workspace (`git_local_write_policy = workspace_allowed`),
    //     bounded local reversible Git writes ALLOW without any grant while forbidden commands
    //     STILL DENY in Phase 1 (`NON_GRANTABLE_INVARIANT`).
    for unlocked_ok in [
        "git add src/lib.rs && git commit -m \"feat\"",
        "git branch feat/unlocked",
        "git stash",
        "git stash push -m \"wip\"",
    ] {
        let dec = eval_cmd(unlocked_ok);
        assert_eq!(
            dec.decision, "allow",
            "ADR-0021 unlocked workspace_allowed must allow: {unlocked_ok} (got {dec:?})"
        );
    }
    for unlocked_blocked in [
        "git commit --no-verify -m \"bypass\"",
        "git push origin main",
        "git branch -D main",
        "git add .env",
    ] {
        let dec = eval_cmd(unlocked_blocked);
        assert_eq!(
            dec.decision, "deny",
            "ADR-0021 unlocked workspace MUST still block: {unlocked_blocked} (got {dec:?})"
        );
        assert!(
            dec.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"),
            "expected NON_GRANTABLE_INVARIANT for {unlocked_blocked}"
        );
    }

    // Seed a `Strict` v1.3 `policy.lock.json` (`git_local_write_policy = grant_required`) to
    // verify the full `ADR-0002` / `TM-15` grant-gating & `--once` consumption matrix verbatim.
    let strict_controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
    let strict_lock = compute_policy_lock(&ws, &strict_controls, &[]).expect("compute strict lock");
    write_policy_lock_nofollow(&ws, &strict_lock).expect("write strict lock");
    git_run(&ws, &["add", "policy.lock.json"]);
    git_run(&ws, &["commit", "-q", "-m", "seal strict policy lock"]);

    // 2. Under `grant_required`, local git write commands are DENIED (`ACCESS_GRANT_REQUIRED`) before any grant.
    for write_cmd in [
        "git add src/lib.rs && git commit -m \"feat\"",
        "git branch feat/x",
        "git stash",
    ] {
        let dec = eval_cmd(write_cmd);
        assert_eq!(dec.decision, "deny", "must deny without grant: {write_cmd}");
        assert!(
            dec.reason.unwrap_or_default().contains("ACCESS_GRANT_REQUIRED"),
            "expected ACCESS_GRANT_REQUIRED for {write_cmd}"
        );
    }

    // 3. Mint a `--once` `GitLocalWrite` grant covering `add,commit,branch,stash`.
    let now = current_unix_secs();
    mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::GitLocalWrite,
        GrantTarget::GitLocal {
            actions: vec![
                GitLocalAction::Add,
                GitLocalAction::Commit,
                GitLocalAction::Branch,
                GitLocalAction::Stash,
            ],
        },
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        "Bounded local commit",
        "human_tty_pin",
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        Some(format_unix_to_rfc3339_utc(now + ONCE_GRANT_MAX_IDLE_SECS)),
        now,
    )
    .expect("mint --once git_local_write");

    // 4. ALL unconditionally blocked flags, env overrides, destructive subcommands, and protected
    //    pathspecs MUST DENY in Phase 1 with ZERO `--once` grant consumption!
    for forbidden_cmd in [
        "git commit --no-verify -m \"bypass\"",
        "git commit -nm \"bypass\"",
        "git commit -anm \"bypass\"",
        "git commit --amend -m \"rewrite\"",
        "git -c core.hooksPath=/tmp/evil commit -m \"hooks\"",
        "git --config-env=core.hooksPath=EVIL status",
        "git --exec-path=/tmp/evil status",
        "git --git-dir=/tmp/evil status",
        "git --work-tree=/tmp/evil status",
        "git -C /etc status",
        "git -C ../outside status",
        "GIT_CONFIG_PARAMETERS=\"'core.hooksPath=/tmp/evil'\" git commit -m \"x\"",
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/tmp git commit -m \"x\"",
        "GIT_EXEC_PATH=/tmp/evil git status",
        "GIT_EXTERNAL_DIFF=/tmp/evil git diff",
        "GIT_SSH_COMMAND='sh -c evil' git status",
        "GIT_INDEX_FILE=/tmp/idx git add src/lib.rs",
        "GIT_DIR=/tmp/g git status",
        "GIT_WORK_TREE=/tmp/w git status",
        "git push --force",
        "git push origin main",
        "git reset --hard",
        "git clean -fdx",
        "git remote set-url origin https://evil.example/repo.git",
        "git config core.hooksPath /tmp/evil",
        "git submodule add https://evil.example/sub.git sub",
        "git filter-branch --tree-filter 'rm -f x' HEAD",
        "git hook run pre-commit",
        "git branch -D main",
        "git add -f src/lib.rs",
        "git stash clear",
        "git add .env",
        "git add .git/config",
        "git checkout -- .agents/plugins/cortex-os/hooks.json",
    ] {
        let dec = eval_cmd(forbidden_cmd);
        assert_eq!(
            dec.decision, "deny",
            "TM-15 forbidden git command MUST deny even with active GitLocalWrite grant: {forbidden_cmd} (got {dec:?})"
        );
    }

    // 5. Because NONE of the forbidden commands consumed the `--once` grant, a legitimate
    //    compound `git add src/lib.rs && git commit -m "feat"` MUST now ALLOW and atomically consume it!
    let ok1 = eval_cmd("git add src/lib.rs && git commit -m \"feat\"");
    assert_eq!(
        ok1.decision, "allow",
        "legitimate compound git add+commit must allow on untouched --once grant (got {ok1:?})"
    );
    // 2nd call MUST DENY because `--once` was consumed!
    let after_once = eval_cmd("git add src/lib.rs && git commit -m \"feat2\"");
    assert_eq!(after_once.decision, "deny", "--once GitLocalWrite must not be reusable");

    // 6. Mint TTL grant for `branch` + `stash` + `commit`: verify positive cases & commit message safety.
    mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::GitLocalWrite,
        GrantTarget::GitLocal {
            actions: vec![
                GitLocalAction::Commit,
                GitLocalAction::Branch,
                GitLocalAction::Stash,
            ],
        },
        GrantDuration::Ttl { ttl_secs: 900 },
        "Branch & stash",
        "human_tty_pin",
        Some(now + 900),
        Some(format_unix_to_rfc3339_utc(now + 900)),
        now,
    )
    .expect("mint ttl git_local_write");

    for ok_cmd in [
        "git branch feat/x",
        "git stash",
        "git stash push -m \"wip\"",
        r#"git commit -m "fix --no-verify docs for profiles/ and AGENTS.md""#,
    ] {
        let dec = eval_cmd(ok_cmd);
        assert_eq!(
            dec.decision, "allow",
            "expected allow with active GitLocalWrite TTL grant: {ok_cmd} (got {dec:?})"
        );
    }

    // Action not included in active grant (`add`) MUST STILL DENY!
    let missing_add = eval_cmd("git add src/lib.rs && git commit -m \"feat\"");
    assert_eq!(
        missing_add.decision, "deny",
        "must deny when grant covers commit/branch/stash but not add"
    );
    assert!(
        missing_add.reason.unwrap_or_default().contains("ACCESS_GRANT_REQUIRED")
    );
    let _ = cortex_home;
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn doc12_doctor_check_status_summary_and_tm23_repo_committed_grants_defense() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("doc12-status");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/rust-ci.yml"), "name: CI\n").unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = 1_795_000_000u64;

    // 1. Clean baseline (`$CORTEX_HOME/grants/` absent) -> DOC-12 `ok`, EXIT 0, creates 0 files/dirs!
    assert!(!grants_dir.exists());
    let mut fail = None;
    let clean = run_doc12_access_grants_check(&ws, &cortex_home, now, &mut fail);
    assert_eq!(clean.check.id, "DOC-12");
    assert_eq!(clean.check.status, "ok");
    assert_eq!(clean.summary_label, "ok");
    assert!(fail.is_none());
    assert!(!grants_dir.exists(), "DOC-12 must stay strictly read-only");

    // Full `execute_doctor_checks` surfaces `DOC-12` and `doc12_access_grants = "ok"`.
    let report = execute_doctor_checks(&DoctorOptions {
        workspace: ws.clone(),
        cortex_home: cortex_home.clone(),
        socket_override: None,
        heavy_inits: 0,
    });
    assert_eq!(report.doc12_access_grants, "ok");
    assert!(report.checks.iter().any(|c| c.id == "DOC-12" && c.status == "ok"));
    assert_eq!(report.heavy_inits, 0);

    // 2. Mint an ephemeral TTL grant + stage a pending request -> DOC-12 still `ok`, `cortex status` counts them!
    let c_script =
        classify_target_for_workspace(".github/workflows/deploy.yml", &ws, Some(&home), Some(&cortex_home))
            .unwrap();
    mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        GrantTarget::Path {
            canonical_path: c_script.canonical_path,
            recursive: false,
            anchor_ancestor: None,
            rel_tail: None,
        },
        GrantDuration::Ttl { ttl_secs: 900 },
        "Temp script edit",
        "human_tty_pin",
        Some(now + 900),
        Some(format_unix_to_rfc3339_utc(now + 900)),
        now,
    )
    .unwrap();
    stage_access_request_for_workspace(
        &grants_dir,
        None,
        &ws,
        &ws_ns,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: ".github/workflows/rust-ci.yml".to_string(),
            capability: "fs_write".to_string(),
            recursive: false,
            reason: "Update CI".to_string(),
            suggested_duration: Some("once".to_string()),
            session_id: None,
            request_subagent_read: false,
        },
        now,
    )
    .unwrap();

    let mut fail = None;
    let eph = run_doc12_access_grants_check(&ws, &cortex_home, now + 5, &mut fail);
    assert_eq!(eph.check.status, "ok");
    assert_eq!(eph.active_grants, 1);
    assert_eq!(eph.standing_grants, 0);
    assert!(fail.is_none());

    // 3. Mint a `--permanent` standing grant (30d) -> DOC-12 `warn` (EXIT 0) with exact review/revoke commands!
    let c_ci = classify_target_for_workspace(
        ".github/workflows/rust-ci.yml",
        &ws,
        Some(&home),
        Some(&cortex_home),
    )
    .unwrap();
    let standing = mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        GrantTarget::Path {
            canonical_path: c_ci.canonical_path,
            recursive: false,
            anchor_ancestor: None,
            rel_tail: None,
        },
        GrantDuration::Standing {
            review_horizon_days: 30,
            next_review_at: format_unix_to_rfc3339_utc(now + 30 * 86_400),
            last_confirmed_at: format_unix_to_rfc3339_utc(now),
        },
        "Standing CI edit",
        "human_tty_pin_path_confirm",
        None,
        None,
        now,
    )
    .unwrap();

    let mut fail = None;
    let warn_active = run_doc12_access_grants_check(&ws, &cortex_home, now + 10, &mut fail);
    assert_eq!(warn_active.check.status, "warn");
    assert_eq!(warn_active.summary_label, "warn_standing");
    assert_eq!(warn_active.standing_grants, 1);
    assert_eq!(warn_active.overdue_standing_grants, 0);
    assert!(fail.is_none(), "active standing grant warns with EXIT 0");
    let rem = warn_active.check.remediation.unwrap_or_default();
    assert!(rem.contains(&format!("cortex grant review {}", standing.grant_id)));
    assert!(rem.contains(&format!("cortex grant revoke {}", standing.grant_id)));

    // 4. Advance clock past 30d -> overdue standing grant (`warn`, `EXIT 0`, `overdue_standing=1`).
    let overdue_now = now + 31 * 86_400;
    let mut fail = None;
    let warn_overdue = run_doc12_access_grants_check(&ws, &cortex_home, overdue_now, &mut fail);
    assert_eq!(warn_overdue.check.status, "warn");
    assert_eq!(warn_overdue.summary_label, "warn_standing_overdue");
    assert_eq!(warn_overdue.standing_grants, 1);
    assert_eq!(warn_overdue.overdue_standing_grants, 1);
    assert!(warn_overdue.check.detail.contains("OVERDUE"));
    assert!(fail.is_none(), "overdue standing grant warns with EXIT 0");

    // 5. `cortex status` JSON & human output summary!
    let status_summary_now = summarize_workspace_active_grants(&ws, &cortex_home, now + 10);
    assert_eq!(status_summary_now.status, "warn");
    assert_eq!(status_summary_now.active, 2);
    assert_eq!(status_summary_now.standing, 1);
    assert_eq!(status_summary_now.overdue_standing, 0);
    assert_eq!(status_summary_now.pending, 1);

    let status_summary_overdue = summarize_workspace_active_grants(&ws, &cortex_home, overdue_now);
    assert_eq!(status_summary_overdue.status, "warn");
    assert_eq!(status_summary_overdue.active, 0);
    assert_eq!(status_summary_overdue.standing, 1);
    assert_eq!(status_summary_overdue.overdue_standing, 1);
    assert_eq!(status_summary_overdue.pending, 0);
    let human_line = format_status_grants_line(&status_summary_overdue);
    assert!(human_line.contains("overdue_standing=1"));

    let dummy_st = DaemonStatusResponse {
        version: "3.7.0".to_string(),
        build_version: "3.7.0".to_string(),
        git_sha: "abc1234".to_string(),
        protocol_version: "3.3.0-FINAL".to_string(),
        schema_version: "3.3.0-FINAL".to_string(),
        model_id: "test-model".to_string(),
        embedder_mode: None,
        effective_egress_mode: "cloud_llm".to_string(),
        bound_namespace: ws_ns.clone(),
        active_nodes: 4,
        uptime_secs: 42,
    };
    let status_json = build_status_json_value_with_grants(
        &dummy_st,
        &WorkspaceDriftStatus::NotCortexWorkspace,
        &[],
        &status_summary_now,
    );
    assert_eq!(status_json["active_grants"]["active"], 2);
    assert_eq!(status_json["active_grants"]["standing"], 1);
    assert_eq!(status_json["active_grants"]["overdue_standing"], 0);
    assert_eq!(status_json["active_grants"]["pending"], 1);

    // 6. DOC-12 tamper matrix (`fail` + `EXIT 78` `GRANT_STORE_TAMPERED`):
    let snap_path = workspace_snapshot_path(&grants_dir, &ws_ns);
    let key_path = grants_dir.join(GRANTS_KEY_FILENAME);
    let orig_snap = fs::read(&snap_path).unwrap();

    // 6a. Bad mode `0644` on `grants.key` -> fail EXIT 78
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    let mut fail = None;
    let bad_mode = run_doc12_access_grants_check(&ws, &cortex_home, now + 10, &mut fail);
    assert_eq!(bad_mode.check.status, "fail");
    assert!(bad_mode.check.detail.contains("GRANT_STORE_TAMPERED"));
    assert_eq!(fail.unwrap().0.code(), POLICY_TAMPER_DETECTED);
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 6b. 1-byte MAC tamper in snapshot -> fail EXIT 78 & status reports tampered
    let mut mutated = orig_snap.clone();
    if let Some(pos) = mutated.windows(8).position(|w| w == b"Standing") {
        mutated[pos] = b'X';
    }
    fs::write(&snap_path, &mutated).unwrap();
    let mut fail = None;
    let bad_mac = run_doc12_access_grants_check(&ws, &cortex_home, now + 10, &mut fail);
    assert_eq!(bad_mac.check.status, "fail");
    assert!(bad_mac.check.detail.contains("GRANT_STORE_TAMPERED"));
    assert_eq!(fail.unwrap().0.code(), POLICY_TAMPER_DETECTED);
    let tampered_status = summarize_workspace_active_grants(&ws, &cortex_home, now + 10);
    assert_eq!(tampered_status.status, "tampered");

    // 6c. Symlinked snapshot -> fail EXIT 78
    let decoy = home.join("decoy.json");
    fs::write(&decoy, &orig_snap).unwrap();
    fs::remove_file(&snap_path).unwrap();
    std::os::unix::fs::symlink(&decoy, &snap_path).unwrap();
    let mut fail = None;
    let sym_snap = run_doc12_access_grants_check(&ws, &cortex_home, now + 10, &mut fail);
    assert_eq!(sym_snap.check.status, "fail");
    assert!(sym_snap.check.detail.contains("GRANT_STORE_TAMPERED"));
    assert_eq!(fail.unwrap().0.code(), POLICY_TAMPER_DETECTED);
    fs::remove_file(&snap_path).unwrap();

    // 6d. Missing snapshot while `epoch.lock` has generation > 0 (rollback/deletion) -> fail EXIT 78
    let mut fail = None;
    let missing_snap = run_doc12_access_grants_check(&ws, &cortex_home, now + 10, &mut fail);
    assert_eq!(missing_snap.check.status, "fail");
    assert!(missing_snap.check.detail.contains("GRANT_STORE_TAMPERED"));
    assert_eq!(fail.unwrap().0.code(), POLICY_TAMPER_DETECTED);

    // Restore valid snapshot and verify `0755` dir mode also fails EXIT 78
    fs::write(&snap_path, &orig_snap).unwrap();
    fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&grants_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let mut fail = None;
    let bad_dir = run_doc12_access_grants_check(&ws, &cortex_home, now + 10, &mut fail);
    assert_eq!(bad_dir.check.status, "fail");
    assert_eq!(fail.unwrap().0.code(), POLICY_TAMPER_DETECTED);
    fs::set_permissions(&grants_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 7. `TM-23`: Repo-committed `.cortex/grants.json` & `.cortex/grants.key` MUST fail `Stop` and
    //    `cortex ci-check` with `EXIT 78` (`POLICY_TAMPER_DETECTED`), and be ignored by hooks!
    let base_sha = String::from_utf8_lossy(
        &Command::new("git")
            .current_dir(&ws)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    fs::create_dir_all(ws.join(".cortex")).unwrap();
    fs::write(ws.join(".cortex/grants.json"), "{\"forged\":true}\n").unwrap();
    fs::write(ws.join(".cortex/grants.key"), "01234567890123456789012345678901").unwrap();

    // Stop hook detects repo-local `.cortex/grants*` as unexemptable Tier-1 tamper violation!
    let (stop_v, stop_details) = snapshot_working_tree_tier1_violation_details(&ws, Some(&home));
    assert!(
        stop_v >= 2,
        "Stop hook must flag uncommitted .cortex/grants.json & .cortex/grants.key: {stop_details:?}"
    );

    // Commit them and run `cortex ci-check` -> MUST fail with EXIT 78 (`POLICY_TAMPER_DETECTED`)!
    git_run(&ws, &["add", ".cortex/grants.json", ".cortex/grants.key"]);
    git_run(&ws, &["commit", "-q", "-m", "smuggle repo grants"]);
    let head_sha = String::from_utf8_lossy(
        &Command::new("git")
            .current_dir(&ws)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    let ci_rep = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        base: Some(base_sha),
        head: Some(head_sha),
        tier: 1,
        ..CiCheckOptions::default()
    });
    assert_eq!(
        ci_rep.exit_code, POLICY_TAMPER_DETECTED,
        "TM-23: committed .cortex/grants* must fail ci-check with EXIT 78 (got {ci_rep:?})"
    );
    assert!(
        ci_rep.tampered_paths.iter().any(|p| p == ".cortex/grants.json")
            && ci_rep.tampered_paths.iter().any(|p| p == ".cortex/grants.key"),
        "expected both repo grant files in tampered_paths: {:?}",
        ci_rep.tampered_paths
    );

    // And PreToolUse NEVER trusts repo `.cortex/grants.json` (with `$CORTEX_HOME/grants/` removed -> DENY)!
    fs::remove_dir_all(&grants_dir).unwrap();
    let hook_dec = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "x\n" } }
        }),
        None,
        Some(&home),
    );
    assert_eq!(hook_dec.decision, "deny");
    assert!(hook_dec.reason.unwrap_or_default().contains("ACCESS_GRANT_REQUIRED"));
    let _ = EXIT_OK;
}
