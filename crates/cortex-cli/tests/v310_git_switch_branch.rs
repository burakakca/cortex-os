//! Release 3B (`v3.10.0`, `ADR-0011 §4`, `D1=A`) bounded flag-free `git switch -c`
//! (`GitLocalAction::Branch`) allow/deny matrix and `HEAD`-bound `Stop` receipt preservation tests.

#![forbid(unsafe_code)]

use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::grants::{
    BatchGrantDecision, BatchGrantRequirement, check_and_consume_grants_for_batch,
    classify_target_for_workspace, current_unix_secs, has_valid_stop_receipt_or_grant,
    mint_grant_into_store,
};
use cortex_cli::harnesses::guard_core::evaluate_pre_tool_use_payload;
use cortex_cli::harnesses::patch_shell_scan::git_local::is_safe_git_switch_branch_name;
use cortex_cli::harnesses::stop_gate::snapshot_working_tree_tier1_scan_with_cortex_home;
use cortex_core::grants::{
    GitLocalAction, GrantCapability, GrantDuration, GrantTarget, GrantTier,
    ONCE_GRANT_MAX_IDLE_SECS, format_unix_to_rfc3339_utc,
};
use cortex_core::policy_ratchet::{
    PolicyControls, PolicyTemplateKind, compute_policy_lock, write_policy_lock_nofollow,
};
use serde_json::json;
use std::fs;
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
        "cx-v310-switch-{label}-{}-{}",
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

fn git_run(ws: &Path, args: &[&str]) -> String {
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
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn git_init_and_commit(ws: &Path) -> String {
    git_run(ws, &["init", "-q"]);
    git_run(ws, &["config", "user.email", "test@cortex.local"]);
    git_run(ws, &["config", "user.name", "Cortex Test"]);
    git_run(ws, &["add", "-A"]);
    git_run(ws, &["commit", "-q", "-m", "initial"]);
    git_run(ws, &["rev-parse", "HEAD"])
}

#[test]
fn adr0011_git_switch_branch_name_strict_allowlist() {
    let max_len_ok = "a".repeat(128);
    let over_len_bad = "a".repeat(129);

    for ok in [
        "feat/foo",
        "fix/issue-42_v1.2",
        "release/v3.10.0",
        "0-numeric-start",
        "topic/nested/branch.name",
        "feat/head",
        max_len_ok.as_str(),
    ] {
        assert!(
            is_safe_git_switch_branch_name(ok),
            "expected valid branch name `{ok}` to pass allowlist"
        );
    }

    for bad in [
        "",
        over_len_bad.as_str(),
        "-leading-dash",
        "/leading-slash",
        ".leading-dot",
        "_leading-underscore",
        "feat/trailing-slash/",
        "feat/trailing-dot.",
        "feat/.hidden",
        "feat/seg./sub",
        "feat/a..b",
        "feat//double-slash",
        "feat/a@{0}",
        "feat/foo.lock",
        "feat/foo.LOCK",
        "feat/bar.lock/sub",
        "feat/bar.LoCk/sub",
        "feat/has space",
        "feat/has:colon",
        "feat/has~1",
        "feat/has^2",
        "feat/has\\backslash",
        "feat/$var",
        "feat/*",
        "feat/{a,b}",
        "feat/ünicode",
        "HEAD",
        "head",
        "HeAd",
        "FETCH_HEAD",
        "fetch_head",
        "ORIG_HEAD",
        "MERGE_HEAD",
        "CHERRY_PICK_HEAD",
        "refs",
        "REFS",
        "refs/heads/main",
        "Refs/tags/v1",
        "all",
        "ALL",
    ] {
        assert!(
            !is_safe_git_switch_branch_name(bad),
            "expected unsafe branch name `{bad}` to be rejected"
        );
    }
}

#[test]
fn adr0011_git_switch_allow_and_deny_matrix_with_and_without_grants() {
    let (_guard, home, _cortex_home, grants_dir, ws) = fresh_env("matrix");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let _head = git_init_and_commit(&ws);

    let ws_str = ws.to_string_lossy().into_owned();
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let eval_cmd = |cmd: &str| {
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_str, "tool_name": "Bash", "tool_input": { "command": cmd } }),
            None,
            Some(&home),
        )
    };

    // 0. ADR-0021: In an unlocked workspace (`git_local_write_policy = workspace_allowed`),
    //    flag-free `git switch -c` / `--create` forms ALLOW without a grant, while unsafe
    //    forms STILL DENY as Tier-1 `NON_GRANTABLE_INVARIANT`.
    for unlocked_ok in [
        "git switch -c feat/foo",
        "git switch --create feat/foo",
        "git switch --create=feat/foo",
        "git -C . switch -c feat/dash-c",
    ] {
        let dec = eval_cmd(unlocked_ok);
        assert_eq!(
            dec.decision, "allow",
            "ADR-0021 unlocked workspace_allowed must allow `{unlocked_ok}`, got: {dec:?}"
        );
    }
    for unlocked_bad in [
        "git switch main",
        "git switch -C feat/foo",
        "git checkout -b feat/foo",
    ] {
        let dec = eval_cmd(unlocked_bad);
        assert_eq!(dec.decision, "deny", "unsafe `{unlocked_bad}` must still deny when unlocked");
        assert!(
            dec.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"),
            "expected NON_GRANTABLE_INVARIANT for `{unlocked_bad}`"
        );
    }

    // Pin a `Strict` v1.3 `policy.lock.json` (`git_local_write_policy = grant_required`) to
    // verify the full `ADR-0011 §4` grant-gating & `--once` zero-consumption matrix verbatim.
    let strict_controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
    let strict_lock = compute_policy_lock(&ws, &strict_controls, &[]).expect("compute strict lock");
    write_policy_lock_nofollow(&ws, &strict_lock).expect("write strict lock");
    git_run(&ws, &["add", "policy.lock.json"]);
    git_run(&ws, &["commit", "-q", "-m", "seal strict policy lock"]);

    // 1. Under `grant_required` without a grant, valid flag-free `git switch -c` / `--create`
    //    forms DENY as Tier-2A `TIER2_GRANTABLE` (`ACCESS_GRANT_REQUIRED`), NEVER as `NON_GRANTABLE_INVARIANT`.
    for grantable_cmd in [
        "git switch -c feat/foo",
        "git switch --create feat/foo",
        "git switch --create=feat/foo",
        "git -C . switch -c feat/dash-c",
    ] {
        let dec = eval_cmd(grantable_cmd);
        assert_eq!(dec.decision, "deny", "must deny without grant: {grantable_cmd}");
        assert_eq!(dec.rule_id.as_deref(), Some("guard.git.local-write"));
        let reason = dec.reason.unwrap_or_default();
        assert!(
            reason.contains("TIER2_GRANTABLE") && reason.contains("ACCESS_GRANT_REQUIRED"),
            "expected TIER2_GRANTABLE + ACCESS_GRANT_REQUIRED for `{grantable_cmd}`, got: {reason}"
        );
        assert!(
            !reason.contains("NON_GRANTABLE_INVARIANT"),
            "grantable `{grantable_cmd}` must not report NON_GRANTABLE_INVARIANT: {reason}"
        );
    }

    // 2. Grant covering ONLY `add,commit,stash` (excluding `branch`) must STILL deny `git switch -c`.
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
                GitLocalAction::Stash,
            ],
        },
        GrantDuration::Ttl { ttl_secs: 900 },
        "Non-branch local git actions",
        "human_tty_pin",
        Some(now + 900),
        Some(format_unix_to_rfc3339_utc(now + 900)),
        now,
    )
    .expect("mint non-branch grant");

    let no_branch_dec = eval_cmd("git switch -c feat/needs-branch-action");
    assert_eq!(no_branch_dec.decision, "deny");
    assert!(
        no_branch_dec
            .reason
            .unwrap_or_default()
            .contains("ACCESS_GRANT_REQUIRED")
    );

    // 3. Mint a `--once` grant for `GitLocalAction::Branch` ONLY.
    mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::GitLocalWrite,
        GrantTarget::GitLocal {
            actions: vec![GitLocalAction::Branch],
        },
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        "One-shot feature branch creation",
        "human_tty_pin",
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        Some(format_unix_to_rfc3339_utc(now + ONCE_GRANT_MAX_IDLE_SECS)),
        now,
    )
    .expect("mint --once branch grant");

    // 4. Every unsafe/extra-flag/start-point/bad-name/dynamic/inline/checkout/existing-branch
    //    invocation MUST fail closed in Phase 1 (`NON_GRANTABLE_INVARIANT`) with ZERO `--once` consumption!
    for forbidden_cmd in [
        "git switch main",
        "git switch",
        "git switch -",
        "git switch -C feat/foo",
        "git switch --force-create feat/foo",
        "git switch --force-create=feat/foo",
        "git switch -f -c feat/foo",
        "git switch -c feat/foo -f",
        "git switch --discard-changes -c feat/foo",
        "git switch --orphan feat/foo",
        "git switch --track -c feat/foo",
        "git switch --no-track -c feat/foo",
        "git switch --recurse-submodules -c feat/foo",
        "git switch -d HEAD~1",
        "git switch --detach HEAD~1",
        "git switch -c feat/foo HEAD~1",
        "git switch --create feat/foo origin/main",
        "git switch --create=feat/foo HEAD~1",
        "git switch -c feat/foo -c feat/bar",
        "git switch -- -c feat/foo",
        "git switch -c -- feat/foo",
        "git switch -c feat/foo --",
        "git switch -cfeat/foo",
        "git switch --cre=feat/foo",
        "git switch --create=",
        r#"git switch -c """#,
        "git switch -c -bad",
        "git switch -c .hidden",
        "git switch -c feat/.hidden",
        "git switch -c feat/foo.lock",
        "git switch -c feat/foo.LOCK/sub",
        "git switch -c feat/a..b",
        "git switch -c feat//bar",
        "git switch -c HEAD",
        "git switch -c FETCH_HEAD",
        "git switch -c refs/heads/evil",
        "git switch -c all",
        "git switch -c $(whoami)",
        r#"git switch -c "feat/$(id)""#,
        "git switch -c feat/*",
        "git switch -c feat/{a,b}",
        "git switch -c $BRANCH",
        "B=feat/foo; git switch -c $B",
        "git -c core.hooksPath=/tmp/evil switch -c feat/foo",
        "git -C /etc switch -c feat/foo",
        "git -C ../outside switch -c feat/foo",
        "GIT_DIR=/tmp/g git switch -c feat/foo",
        "git checkout -b feat/foo",
        "git checkout main",
        r#"python3 -c 'import subprocess; subprocess.run(["git", "switch", "-c", "feat/foo"])'"#,
    ] {
        let dec = eval_cmd(forbidden_cmd);
        assert_eq!(
            dec.decision, "deny",
            "forbidden command MUST deny even with active Branch grant: `{forbidden_cmd}` (got {dec:?})"
        );
        let reason = dec.reason.unwrap_or_default();
        assert!(
            reason.contains("NON_GRANTABLE_INVARIANT"),
            "forbidden command MUST deny as Tier-1 NON_GRANTABLE_INVARIANT: `{forbidden_cmd}`, got: {reason}"
        );
    }

    // 5. Because NONE of the forbidden commands burned the `--once` grant, a valid
    //    `git switch -c feat/once-ok` MUST now ALLOW and atomically consume it!
    let ok_once = eval_cmd("git switch -c feat/once-ok");
    assert_eq!(
        ok_once.decision, "allow",
        "legitimate `git switch -c` must allow on untouched --once grant: {ok_once:?}"
    );
    let spent_once = eval_cmd("git switch -c feat/once-second");
    assert_eq!(
        spent_once.decision, "deny",
        "--once Branch grant must not be reusable"
    );
    assert!(
        spent_once
            .reason
            .unwrap_or_default()
            .contains("ACCESS_GRANT_REQUIRED")
    );

    // 6. Mint TTL `Branch` grant: all three flag-free forms ALLOW, while compound commands with
    //    destructive actions STILL deny as Tier-1 `NON_GRANTABLE_INVARIANT`.
    mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::GitLocalWrite,
        GrantTarget::GitLocal {
            actions: vec![GitLocalAction::Branch],
        },
        GrantDuration::Ttl { ttl_secs: 900 },
        "TTL branch creation",
        "human_tty_pin",
        Some(now + 900),
        Some(format_unix_to_rfc3339_utc(now + 900)),
        now,
    )
    .expect("mint ttl branch grant");

    for ok_cmd in [
        "git switch -c feat/foo",
        "git switch --create feat/bar_1.0",
        "git switch --create=release/v3.10.0",
        r#"git switch -c "feat/quoted-name""#,
        "git -C . switch -c feat/inside-ws",
    ] {
        let dec = eval_cmd(ok_cmd);
        assert_eq!(
            dec.decision, "allow",
            "expected ALLOW with active Branch TTL grant for `{ok_cmd}`, got: {dec:?}"
        );
    }

    let compound_destructive = eval_cmd("git switch -c feat/foo && git reset --hard");
    assert_eq!(compound_destructive.decision, "deny");
    assert!(
        compound_destructive
            .reason
            .unwrap_or_default()
            .contains("NON_GRANTABLE_INVARIANT")
    );
}

#[test]
fn adr0011_git_switch_create_preserves_head_oid_and_stop_receipt() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("stop-receipt");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let head_before = git_init_and_commit(&ws);

    let ws_str = ws.to_string_lossy().into_owned();
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();

    // 1. Grant and consume a `--once` Tier-2A FsWrite grant for `.github/workflows/deploy.yml`
    //    bound to `head_before`, then edit the workflow file.
    let classified = classify_target_for_workspace(
        ".github/workflows/deploy.yml",
        &ws,
        Some(&home),
        Some(&cortex_home),
    )
    .expect("classify deploy.yml");
    assert_eq!(classified.tier, GrantTier::Tier2Grantable);

    mint_grant_into_store(
        &grants_dir,
        None,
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
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        "Update deploy workflow",
        "human_tty_pin",
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        Some(format_unix_to_rfc3339_utc(now + ONCE_GRANT_MAX_IDLE_SECS)),
        now,
    )
    .expect("mint --once workflow grant");

    let batch = check_and_consume_grants_for_batch(
        &grants_dir,
        &ws,
        &ws_ns,
        None,
        Some(&head_before),
        &[BatchGrantRequirement::Path {
            canonical_path: classified.canonical_path,
            workspace_rel_path: classified.workspace_rel_path,
            tier: GrantTier::Tier2Grantable,
            capability: GrantCapability::FsWrite,
        }],
        now + 1,
    );
    assert!(matches!(batch, BatchGrantDecision::Allowed { .. }));
    fs::write(
        ws.join(".github/workflows/deploy.yml"),
        "name: deploy-v2\n",
    )
    .unwrap();

    assert!(has_valid_stop_receipt_or_grant(
        &grants_dir,
        &ws,
        &ws_ns,
        ".github/workflows/deploy.yml",
        &head_before,
        None,
        Some(&home),
        Some(&cortex_home),
        now + 2,
    ));
    let scan_before = snapshot_working_tree_tier1_scan_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        None,
    );
    assert!(
        scan_before.details.is_empty(),
        "expected Stop gate exemption before `git switch -c`, got: {:?}",
        scan_before.details
    );

    // 2. Mint `Branch` grant, verify PreToolUse allows `git switch -c feat/from-head`, and run it.
    mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::GitLocalWrite,
        GrantTarget::GitLocal {
            actions: vec![GitLocalAction::Branch],
        },
        GrantDuration::Ttl { ttl_secs: 900 },
        "Create feature branch",
        "human_tty_pin",
        Some(now + 900),
        Some(format_unix_to_rfc3339_utc(now + 900)),
        now + 3,
    )
    .expect("mint branch grant");

    let switch_dec = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws_str,
            "tool_name": "Bash",
            "tool_input": { "command": "git switch -c feat/from-head" }
        }),
        None,
        Some(&home),
    );
    assert_eq!(switch_dec.decision, "allow", "{switch_dec:?}");

    git_run(&ws, &["switch", "-c", "feat/from-head"]);
    let branch_after = git_run(&ws, &["branch", "--show-current"]);
    let head_after = git_run(&ws, &["rev-parse", "HEAD"]);
    assert_eq!(branch_after, "feat/from-head");
    assert_eq!(
        head_after, head_before,
        "flag-free `git switch -c` MUST preserve HEAD OID"
    );

    // 3. `HEAD`-bound `Stop` receipt and `Stop` gate scan remain 100% valid after `git switch -c`!
    assert!(has_valid_stop_receipt_or_grant(
        &grants_dir,
        &ws,
        &ws_ns,
        ".github/workflows/deploy.yml",
        &head_after,
        None,
        Some(&home),
        Some(&cortex_home),
        now + 5,
    ));
    let scan_after = snapshot_working_tree_tier1_scan_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        None,
    );
    assert!(
        scan_after.details.is_empty(),
        "Stop gate must keep honoring HEAD-bound receipt after `git switch -c`, got: {:?}",
        scan_after.details
    );

    // 4. Once a new commit advances `HEAD` on the branch, the old `HEAD`-bound receipt expires.
    fs::write(ws.join("src/lib.rs"), "pub fn ok() -> usize { 1 }\n").unwrap();
    git_run(&ws, &["add", "src/lib.rs"]);
    git_run(&ws, &["commit", "-q", "-m", "advance head"]);
    let head_committed = git_run(&ws, &["rev-parse", "HEAD"]);
    assert_ne!(head_committed, head_before);
    assert!(
        !has_valid_stop_receipt_or_grant(
            &grants_dir,
            &ws,
            &ws_ns,
            ".github/workflows/deploy.yml",
            &head_committed,
            None,
            Some(&home),
            Some(&cortex_home),
            now + 6,
        ),
        "HEAD-bound Stop receipt MUST no longer match after HEAD advances"
    );
}
