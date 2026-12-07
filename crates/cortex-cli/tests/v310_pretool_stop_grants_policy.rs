//! Release 3B (`v3.10.0`, `ADR-0011 §2–§3`) end-to-end integration tests for `< 0.2 ms`
//! `RepoPathPolicy` enforcement across `PreToolUse`, `Grants`/`MCP`, and `Stop` (`HEAD ∪ worktree`
//! `strictest_union` + gitignored custom baseline).

#![forbid(unsafe_code)]

use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::grants::{
    StageAccessRequestError, StageAccessRequestInput, classify_target_for_workspace_with_policy,
    current_unix_secs, mint_grant_into_store, stage_access_request_for_workspace,
};
use cortex_cli::harnesses::guard_core::evaluate_pre_tool_use_payload;
use cortex_cli::harnesses::stop_gate::{
    load_stop_strictest_repo_path_policy,
    record_stop_ignored_baseline_if_absent_with_cortex_home,
    snapshot_working_tree_tier1_scan_with_cortex_home,
};
use cortex_core::grants::{
    GrantCapability, GrantDuration, GrantTarget, GrantTier, ONCE_GRANT_MAX_IDLE_SECS,
    format_unix_to_rfc3339_utc,
};
use cortex_core::policy_ratchet::{
    POLICY_LOCK_FILENAME, PolicyControls, compute_policy_lock,
    load_verified_repo_path_policy_fast, write_policy_lock_nofollow,
};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

struct ScopedTempDir(PathBuf);

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_env(label: &str) -> (ScopedTempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
    let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!(
        "cx-v310-policy-{label}-{}-{}",
        std::process::id(),
        &nonce[..12]
    ));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let cortex_home = home.join(".cortex");
    let ws = base.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&cortex_home).unwrap();
    fs::set_permissions(&cortex_home, fs::Permissions::from_mode(0o700)).unwrap();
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

fn git_init_only(ws: &Path) {
    git_run(ws, &["init", "-q"]);
    git_run(ws, &["config", "user.email", "test@cortex.local"]);
    git_run(ws, &["config", "user.name", "Cortex Test"]);
}

fn git_init_and_commit(ws: &Path) -> String {
    git_init_only(ws);
    git_run(ws, &["add", "-A"]);
    git_run(ws, &["commit", "-q", "-m", "initial"]);
    git_run(ws, &["rev-parse", "HEAD"])
}

fn seal_controls(ws: &Path, controls: &PolicyControls) {
    let lock = compute_policy_lock(ws, controls, &["repo:custom".to_string()])
        .expect("compute v1.2 policy lock");
    write_policy_lock_nofollow(ws, &lock).expect("write v1.2 policy lock");
}

fn to_set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn adr0011_scenario_b_custom_tier1_read_allow_write_deny_and_tier2a_grant_stop_lifecycle() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("scenario-b");
    fs::create_dir_all(ws.join("billing")).unwrap();
    fs::create_dir_all(ws.join("infra/prod")).unwrap();
    fs::create_dir_all(ws.join("migrations")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("billing/ledger.rs"), "pub fn debit() {}\n").unwrap();
    fs::write(ws.join("infra/prod/main.tf"), "resource \"aws_s3\" \"b\" {}\n").unwrap();
    fs::write(ws.join("migrations/001.sql"), "CREATE TABLE t (id INT);\n").unwrap();
    fs::write(ws.join("migrations/002.sql"), "ALTER TABLE t ADD c INT;\n").unwrap();
    fs::write(ws.join("Dockerfile"), "FROM scratch\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(ws.join(".env"), "SECRET_KEY=demo\n").unwrap();

    let mut controls = PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1);
    controls.protected_paths_tier1 = to_set(&["billing/**", "infra/prod/**", "Dockerfile"]);
    controls.protected_paths_tier2a = to_set(&["migrations/**"]);
    seal_controls(&ws, &controls);
    let _head = git_init_and_commit(&ws);

    let ws_str = ws.to_string_lossy().into_owned();
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let eval = |payload: serde_json::Value| evaluate_pre_tool_use_payload(&payload, None, Some(&home));

    // 1. Custom Tier-1 & Tier-2A paths remain 100% READABLE (never wired into is_secret_or_external_path_ctx),
    //    while Tier-2B `.env` remains read+write denied!
    for readable in [
        "billing/ledger.rs",
        "infra/prod/main.tf",
        "migrations/001.sql",
        "Dockerfile",
    ] {
        let dec = eval(json!({
            "cwd": ws_str,
            "tool_name": "Read",
            "tool_input": { "file_path": readable }
        }));
        assert_eq!(dec.decision, "allow", "custom protected `{readable}` must stay readable: {dec:?}");
    }
    for ro_shell in ["cat billing/ledger.rs", "cat Dockerfile", "cat Docker*"] {
        let dec = eval(json!({
            "cwd": ws_str,
            "tool_name": "Bash",
            "tool_input": { "command": ro_shell }
        }));
        assert_eq!(dec.decision, "allow", "read-only shell `{ro_shell}` must allow: {dec:?}");
    }
    let env_read = eval(json!({
        "cwd": ws_str,
        "tool_name": "Read",
        "tool_input": { "file_path": ".env" }
    }));
    assert_eq!(env_read.decision, "deny");
    assert!(
        env_read
            .reason
            .unwrap_or_default()
            .contains("TIER2_SENSITIVE_BREAK_GLASS")
    );

    // 2. Custom Tier-1 writes DENY as NON_GRANTABLE_INVARIANT, and MCP grant staging rejects them.
    for t1_path in ["billing/ledger.rs", "infra/prod/main.tf", "Dockerfile"] {
        let dec = eval(json!({
            "cwd": ws_str,
            "tool_name": "Write",
            "tool_input": { "file_path": t1_path, "content": "x\n" }
        }));
        assert_eq!(dec.decision, "deny", "custom Tier-1 `{t1_path}` write must deny");
        assert!(
            dec.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"),
            "custom Tier-1 `{t1_path}` must emit NON_GRANTABLE_INVARIANT"
        );
    }
    let now = current_unix_secs();
    let stage_t1 = stage_access_request_for_workspace(
        &grants_dir,
        None,
        &ws,
        &ws_ns,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: "billing/ledger.rs".to_string(),
            capability: "fs_write".to_string(),
            recursive: false,
            reason: "Try granting custom T1".to_string(),
            suggested_duration: Some("once".to_string()),
            session_id: None,
            request_subagent_read: false,
        },
        now,
    );
    assert!(
        matches!(stage_t1, Err(StageAccessRequestError::PermissionDenied(ref m)) if m.contains("NON_GRANTABLE_INVARIANT")),
        "expected NON_GRANTABLE_INVARIANT staging error for billing/ledger.rs, got: {stage_t1:?}"
    );

    // 3. Custom Tier-2A (`migrations/001.sql`) denies as TIER2_GRANTABLE before grant, stages via
    //    MCP `stage_access_request_for_workspace`, allows after mint, and exempts `Stop` via receipt!
    let mig_deny = eval(json!({
        "cwd": ws_str,
        "tool_name": "Write",
        "tool_input": { "file_path": "migrations/001.sql", "content": "-- updated\n" }
    }));
    assert_eq!(mig_deny.decision, "deny");
    let mig_reason = mig_deny.reason.unwrap_or_default();
    assert!(
        mig_reason.contains("TIER2_GRANTABLE") && mig_reason.contains("ACCESS_GRANT_REQUIRED"),
        "expected TIER2_GRANTABLE for migrations/001.sql, got: {mig_reason}"
    );

    let staged = stage_access_request_for_workspace(
        &grants_dir,
        None,
        &ws,
        &ws_ns,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: "migrations/001.sql".to_string(),
            capability: "fs_write".to_string(),
            recursive: false,
            reason: "Add column migration".to_string(),
            suggested_duration: Some("once".to_string()),
            session_id: None,
            request_subagent_read: false,
        },
        now,
    )
    .expect("stage custom Tier-2A request");
    assert_eq!(staged.tier, "tier2_grantable");
    assert_eq!(staged.status, "PROVISIONAL_PENDING_HUMAN_APPROVAL");

    let pol = load_verified_repo_path_policy_fast(&ws).expect("fast load policy");
    let c_mig = classify_target_for_workspace_with_policy(
        "migrations/001.sql",
        &ws,
        Some(&home),
        Some(&cortex_home),
        &pol,
    )
    .expect("classify migrations/001.sql");
    assert_eq!(c_mig.tier, GrantTier::Tier2Grantable);

    mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        GrantTarget::Path {
            canonical_path: c_mig.canonical_path,
            recursive: false,
            anchor_ancestor: None,
            rel_tail: None,
        },
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        "Approved migration edit",
        "human_tty_pin",
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        Some(format_unix_to_rfc3339_utc(now + ONCE_GRANT_MAX_IDLE_SECS)),
        now,
    )
    .expect("mint --once custom Tier-2A grant");

    // PreToolUse consumes the `--once` grant and records a HEAD-bound Stop write receipt!
    let mig_allow = eval(json!({
        "cwd": ws_str,
        "tool_name": "Write",
        "tool_input": { "file_path": "migrations/001.sql", "content": "CREATE TABLE t (id INT, c INT);\n" }
    }));
    assert_eq!(mig_allow.decision, "allow", "granted custom Tier-2A write must allow: {mig_allow:?}");

    fs::write(ws.join("migrations/001.sql"), "CREATE TABLE t (id INT, c INT);\n").unwrap();
    let stop_ok = snapshot_working_tree_tier1_scan_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        None,
    );
    assert_eq!(
        stop_ok.total_violations, 0,
        "Stop gate must exempt granted custom Tier-2A edit via HEAD-bound receipt: {stop_ok:?}"
    );

    // 4. Ungranted custom Tier-2A (`migrations/002.sql`), custom Tier-1 (`billing/ledger.rs`), and
    //    `migrations/001.sql.cortex-merge` sidecar MUST all fail `Stop` as tamper violations!
    fs::write(ws.join("migrations/002.sql"), "-- ungranted\n").unwrap();
    fs::write(ws.join("billing/ledger.rs"), "pub fn hacked() {}\n").unwrap();
    fs::write(ws.join("migrations/001.sql.cortex-merge"), "conflict\n").unwrap();
    let stop_fail = snapshot_working_tree_tier1_scan_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        None,
    );
    assert_eq!(stop_fail.tamper_violations, 3, "got: {stop_fail:?}");
    assert!(stop_fail.details.iter().any(|d| d.contains("migrations/002.sql")));
    assert!(stop_fail.details.iter().any(|d| d.contains("billing/ledger.rs")));
    assert!(
        stop_fail
            .details
            .iter()
            .any(|d| d.contains("migrations/001.sql.cortex-merge"))
    );
}

#[test]
fn adr0011_stage1_single_segment_bare_custom_paths_globs_and_proper_ancestors() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("stage1");
    fs::create_dir_all(ws.join("billing")).unwrap();
    fs::create_dir_all(ws.join("infra/prod")).unwrap();
    fs::create_dir_all(ws.join("infra/dev")).unwrap();
    fs::create_dir_all(ws.join("migrations")).unwrap();
    fs::create_dir_all(ws.join("docker")).unwrap();
    fs::write(ws.join("Dockerfile"), "FROM scratch\n").unwrap();
    fs::write(ws.join("billing/a.rs"), "pub fn a() {}\n").unwrap();
    fs::write(ws.join("infra/README.md"), "# infra\n").unwrap();
    fs::write(ws.join("infra/prod/main.tf"), "resource {}\n").unwrap();
    fs::write(ws.join("infra/dev/notes.txt"), "ok\n").unwrap();
    fs::write(ws.join("migrations/001.sql"), "SELECT 1;\n").unwrap();
    fs::write(ws.join("docker/base.yml"), "services: {}\n").unwrap();

    let mut controls = PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1);
    controls.protected_paths_tier1 = to_set(&["Dockerfile", "billing/**", "infra/prod/**", "docker/**"]);
    controls.protected_paths_tier2a = to_set(&["migrations/**"]);
    seal_controls(&ws, &controls);
    let _head = git_init_and_commit(&ws);

    let ws_str = ws.to_string_lossy().into_owned();
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let eval_bash = |cmd: &str| {
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_str, "tool_name": "Bash", "tool_input": { "command": cmd } }),
            None,
            Some(&home),
        )
    };

    // 1. Bare single-segment custom paths, wildcards, inline Python, and strict proper ancestors MUST deny!
    for (cmd, expected_rule) in [
        ("echo x >> Dockerfile", None),
        ("rm -rf billing", None),
        ("mv infra infra_bak", Some("guard.shell.protected-ancestor")),
        ("rm -rf infra", Some("guard.shell.protected-ancestor")),
        ("rm -f Docker*", None),
        ("rm -f billing/*", None),
        (r#"python3 -c 'open("Dockerfile","w").write("x")'"#, None),
        (
            r#"python3 -c 'import shutil; shutil.rmtree("infra")'"#,
            Some("guard.shell.protected-ancestor"),
        ),
    ] {
        let dec = eval_bash(cmd);
        assert_eq!(dec.decision, "deny", "Stage-1 custom attack must deny: `{cmd}` (got {dec:?})");
        assert!(
            dec.reason
                .as_deref()
                .unwrap_or("")
                .contains("NON_GRANTABLE_INVARIANT"),
            "expected NON_GRANTABLE_INVARIANT for `{cmd}`, got: {dec:?}"
        );
        if let Some(rule) = expected_rule {
            assert_eq!(
                dec.rule_id.as_deref(),
                Some(rule),
                "expected rule `{rule}` for `{cmd}`, got: {dec:?}"
            );
        }
    }

    // Custom JSON tool with non-standard key holding bare `Dockerfile` (`looks_like_leaf_path_with_policy`)
    let custom_json = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws_str,
            "tool_name": "custom_write",
            "tool_input": { "custom_key": "Dockerfile" }
        }),
        None,
        Some(&home),
    );
    assert_eq!(custom_json.decision, "deny", "bare custom key Dockerfile must deny: {custom_json:?}");
    assert!(
        custom_json
            .reason
            .unwrap_or_default()
            .contains("NON_GRANTABLE_INVARIANT")
    );

    // 2. Custom Tier-2A root `migrations` (for `migrations/**`) stays TIER2_GRANTABLE (NOT Tier-1 ancestor!)
    //    and allows once a recursive Tier-2A grant on `migrations` is minted!
    let mig_rm_deny = eval_bash("rm -rf migrations");
    assert_eq!(mig_rm_deny.decision, "deny");
    let mig_rm_reason = mig_rm_deny.reason.unwrap_or_default();
    assert!(
        mig_rm_reason.contains("TIER2_GRANTABLE") && !mig_rm_reason.contains("NON_GRANTABLE_INVARIANT"),
        "migrations root must stay TIER2_GRANTABLE, got: {mig_rm_reason}"
    );
    let pol = load_verified_repo_path_policy_fast(&ws).unwrap();
    let c_mig_dir = classify_target_for_workspace_with_policy(
        "migrations",
        &ws,
        Some(&home),
        Some(&cortex_home),
        &pol,
    )
    .unwrap();
    assert_eq!(c_mig_dir.tier, GrantTier::Tier2Grantable);
    let now = current_unix_secs();
    mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        GrantTarget::Path {
            canonical_path: c_mig_dir.canonical_path,
            recursive: true,
            anchor_ancestor: None,
            rel_tail: None,
        },
        GrantDuration::Ttl { ttl_secs: 900 },
        "Recursive migrations access",
        "human_tty_pin",
        Some(now + 900),
        Some(format_unix_to_rfc3339_utc(now + 900)),
        now,
    )
    .unwrap();
    let mig_rm_allow = eval_bash("rm -rf migrations");
    assert_eq!(mig_rm_allow.decision, "allow", "recursive grant must allow migrations root: {mig_rm_allow:?}");

    // 3. Zero false positives on bare `$PATH` binaries matching custom dirs, read-only infra, or siblings!
    for ok_cmd in [
        "docker ps",
        "cd infra && cat README.md",
        "echo ok > infra/dev/notes.txt",
        "rm -f *.log",
    ] {
        let dec = eval_bash(ok_cmd);
        assert_eq!(dec.decision, "allow", "benign command must allow: `{ok_cmd}` (got {dec:?})");
    }
}

#[test]
fn adr0011_relaxed_workflows_precedence_and_layer1_layer5_overrides() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("relaxed-wf");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/docs.yml"), "name: docs\n").unwrap();
    fs::write(ws.join(".github/workflows/release.yml"), "name: release\n").unwrap();
    fs::write(ws.join(".github/workflows/cortex-ci.yml"), "name: cortex-ci\n").unwrap();

    let mut controls = PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1);
    controls.relaxed_default_tier2a_paths = to_set(&[".github/workflows/**"]);
    controls.protected_paths_tier2a = to_set(&[".github/workflows/release.yml"]);
    seal_controls(&ws, &controls);
    let _head = git_init_and_commit(&ws);

    let ws_str = ws.to_string_lossy().into_owned();
    let ws_ns = resolve_workspace_namespace(&ws, None);

    // 1. Relaxed `.github/workflows/docs.yml` -> NormalWorkspace (Write ALLOW, Stop 0 violations,
    //    MCP grant staging reports normal workspace path).
    let docs_write = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws_str,
            "tool_name": "Write",
            "tool_input": { "file_path": ".github/workflows/docs.yml", "content": "name: docs-v2\n" }
        }),
        None,
        Some(&home),
    );
    assert_eq!(docs_write.decision, "allow", "relaxed workflow must allow write: {docs_write:?}");
    fs::write(ws.join(".github/workflows/docs.yml"), "name: docs-v2\n").unwrap();
    let stop_docs = snapshot_working_tree_tier1_scan_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        None,
    );
    assert_eq!(stop_docs.total_violations, 0, "relaxed workflow edit must pass Stop: {stop_docs:?}");

    let stage_docs = stage_access_request_for_workspace(
        &grants_dir,
        None,
        &ws,
        &ws_ns,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: ".github/workflows/docs.yml".to_string(),
            capability: "fs_write".to_string(),
            recursive: false,
            reason: "Already relaxed".to_string(),
            suggested_duration: Some("once".to_string()),
            session_id: None,
            request_subagent_read: false,
        },
        current_unix_secs(),
    );
    assert!(
        matches!(stage_docs, Err(StageAccessRequestError::InvalidParams(_))),
        "relaxed workflow must classify as NormalWorkspace in MCP staging: {stage_docs:?}"
    );

    // 2. Layer 1 `.github/workflows/cortex-ci.yml` STILL unconditionally Tier-1 denied!
    let ci_write = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws_str,
            "tool_name": "Write",
            "tool_input": { "file_path": ".github/workflows/cortex-ci.yml", "content": "pwn\n" }
        }),
        None,
        Some(&home),
    );
    assert_eq!(ci_write.decision, "deny");
    assert!(ci_write.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"));

    // 3. Layer 5 custom Tier-2A override `.github/workflows/release.yml` beats Layer 6 relaxation!
    let rel_write = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws_str,
            "tool_name": "Write",
            "tool_input": { "file_path": ".github/workflows/release.yml", "content": "name: rel2\n" }
        }),
        None,
        Some(&home),
    );
    assert_eq!(rel_write.decision, "deny");
    assert!(rel_write.reason.unwrap_or_default().contains("TIER2_GRANTABLE"));

    fs::write(ws.join(".github/workflows/release.yml"), "name: rel2\n").unwrap();
    let stop_rel = snapshot_working_tree_tier1_scan_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        None,
    );
    assert_eq!(stop_rel.tamper_violations, 1, "custom T2A override must fail Stop without grant: {stop_rel:?}");

    // 4. `.github` ancestor guard stays unconditionally Tier-1 even when workflows are relaxed.
    let mv_gh = evaluate_pre_tool_use_payload(
        &json!({ "cwd": ws_str, "tool_name": "Bash", "tool_input": { "command": "mv .github .github_bak" } }),
        None,
        Some(&home),
    );
    assert_eq!(mv_gh.decision, "deny");
    assert_eq!(mv_gh.rule_id.as_deref(), Some("guard.shell.protected-ancestor"));
}

#[test]
fn adr0011_tampered_and_symlinked_policy_lock_fail_closed_write_exec_vs_read_open() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tamper-lock");
    let outside = ws.parent().unwrap().join("outside-lock.json");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("billing")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(ws.join("billing/a.rs"), "pub fn a() {}\n").unwrap();
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap();

    let mut controls = PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1);
    controls.protected_paths_tier1 = to_set(&["billing/**"]);
    seal_controls(&ws, &controls);
    let valid_raw = fs::read_to_string(ws.join(POLICY_LOCK_FILENAME)).unwrap();
    fs::write(&outside, &valid_raw).unwrap();
    let _head = git_init_and_commit(&ws);

    let ws_str = ws.to_string_lossy().into_owned();
    let ws_ns = resolve_workspace_namespace(&ws, None);

    // Run identical assertions for (1) 1-byte tampered lockfile and (2) symlinked lockfile.
    for mode in ["tampered", "symlink"] {
        if mode == "tampered" {
            let bad = valid_raw.replacen("billing/**", "billing/*", 1);
            fs::write(ws.join(POLICY_LOCK_FILENAME), bad).unwrap();
        } else {
            fs::remove_file(ws.join(POLICY_LOCK_FILENAME)).unwrap();
            std::os::unix::fs::symlink(&outside, ws.join(POLICY_LOCK_FILENAME)).unwrap();
        }

        // Write & exec tools MUST fail closed even on normal workspace files!
        let write_normal = evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws_str,
                "tool_name": "Write",
                "tool_input": { "file_path": "src/lib.rs", "content": "pub fn edit() {}\n" }
            }),
            None,
            Some(&home),
        );
        assert_eq!(write_normal.decision, "deny", "{mode}: Write must fail closed");
        assert_eq!(write_normal.rule_id.as_deref(), Some("guard.policy.lock-tampered"));
        assert!(
            write_normal
                .reason
                .unwrap_or_default()
                .contains("POLICY_TAMPER_DETECTED")
        );

        let bash_exec = evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_str, "tool_name": "Bash", "tool_input": { "command": "cat src/lib.rs" } }),
            None,
            Some(&home),
        );
        assert_eq!(bash_exec.decision, "deny", "{mode}: Bash exec must fail closed");
        assert_eq!(bash_exec.rule_id.as_deref(), Some("guard.policy.lock-tampered"));

        // Read-only inspection of non-secret workspace files stays OPEN!
        for ro_path in ["src/lib.rs", "billing/a.rs"] {
            let ro_ok = evaluate_pre_tool_use_payload(
                &json!({ "cwd": ws_str, "tool_name": "Read", "tool_input": { "file_path": ro_path } }),
                None,
                Some(&home),
            );
            assert_eq!(ro_ok.decision, "allow", "{mode}: Read of `{ro_path}` must remain open: {ro_ok:?}");
        }

        // Tier-2B `.env` read STILL denies!
        let env_ro = evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_str, "tool_name": "Read", "tool_input": { "file_path": ".env" } }),
            None,
            Some(&home),
        );
        assert_eq!(env_ro.decision, "deny", "{mode}: Read of `.env` must still deny");
        assert!(
            env_ro
                .reason
                .unwrap_or_default()
                .contains("TIER2_SENSITIVE_BREAK_GLASS")
        );

        // MCP grant staging fails closed with PermissionDenied!
        let stage_err = stage_access_request_for_workspace(
            &grants_dir,
            None,
            &ws,
            &ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: "src/lib.rs".to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "test".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            current_unix_secs(),
        );
        assert!(
            matches!(stage_err, Err(StageAccessRequestError::PermissionDenied(_))),
            "{mode}: MCP staging must fail closed on bad policy.lock.json: {stage_err:?}"
        );

        // Stop gate fails closed with tamper violation!
        let stop_res = snapshot_working_tree_tier1_scan_with_cortex_home(
            &ws,
            Some(&home),
            Some(&cortex_home),
            None,
        );
        assert!(
            stop_res.tamper_violations >= 1
                && stop_res.details.iter().any(|d| d.contains("policy.lock.json")),
            "{mode}: Stop must fail closed with policy.lock.json tamper: {stop_res:?}"
        );
    }
}

#[test]
fn adr0011_stop_head_union_worktree_strictest_union_unborn_head_baseline_and_fast_loader_sla() {
    // (A) Committed HEAD locks `billing/**` and does NOT relax `.github/workflows/docs.yml`.
    //     Uncommitted worktree relaxation cannot weaken HEAD's policy in `Stop`!
    let (_guard, home, cortex_home, _grants_dir, ws) = fresh_env("stop-union");
    fs::create_dir_all(ws.join("billing")).unwrap();
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".gitignore"), "billing/local.cache\nbilling/new.cache\n").unwrap();
    fs::write(ws.join("billing/ledger.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(ws.join(".github/workflows/docs.yml"), "name: docs\n").unwrap();

    let mut head_controls = PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1);
    head_controls.protected_paths_tier1 = to_set(&["billing/**"]);
    seal_controls(&ws, &head_controls);
    let _head = git_init_and_commit(&ws);

    // (A1) Gitignored custom-protected baseline (`hooks.rs` / `hooks_ext.rs` flow):
    //      pre-existing `billing/local.cache` enters immutable session baseline -> 0 Stop violations;
    //      modifying it or creating `billing/new.cache` triggers Step-2 tamper!
    fs::write(ws.join("billing/local.cache"), "preexisting-cache\n").unwrap();
    let sid = "sess-v310-custom-baseline";
    record_stop_ignored_baseline_if_absent_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        Some(sid),
    );
    let clean_bl = snapshot_working_tree_tier1_scan_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        Some(sid),
    );
    assert_eq!(
        clean_bl.total_violations, 0,
        "pre-existing gitignored custom-protected file must be baselined: {clean_bl:?}"
    );

    fs::write(ws.join("billing/local.cache"), "mutated-cache\n").unwrap();
    fs::write(ws.join("billing/new.cache"), "brand-new\n").unwrap();
    let dirty_bl = snapshot_working_tree_tier1_scan_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        Some(sid),
    );
    assert_eq!(dirty_bl.tamper_violations, 2, "got: {dirty_bl:?}");
    assert!(dirty_bl.details.iter().any(|d| d.contains("billing/local.cache")));
    assert!(dirty_bl.details.iter().any(|d| d.contains("billing/new.cache")));
    fs::write(ws.join("billing/local.cache"), "preexisting-cache\n").unwrap();
    fs::remove_file(ws.join("billing/new.cache")).unwrap();

    // (A2) Fast-loader latency sanity check (single-file O_NOFOLLOW, zero tree walk).
    let _warm = load_verified_repo_path_policy_fast(&ws).expect("warm fast load");
    let iters = 50u32;
    let t0 = Instant::now();
    for _ in 0..iters {
        let p = load_verified_repo_path_policy_fast(&ws).expect("fast load");
        assert!(p.matches_custom_tier1(&["billing", "ledger.rs"]));
    }
    let avg_us = t0.elapsed().as_micros() / u128::from(iters);
    assert!(
        avg_us < 5_000,
        "load_verified_repo_path_policy_fast should stay fast (<5ms debug ceiling; <0.2ms release), got avg {avg_us}us"
    );

    // (A3) Reseal worktree `policy.lock.json` trying to drop `billing/**` & relax `.github/workflows/docs.yml`:
    //      `HEAD ∪ worktree` strictest union MUST preserve `billing/**` AND keep `docs.yml` unrelaxed!
    let mut weaker_wt = PolicyControls::minimal_solo_baseline(false, BTreeSet::new(), 1);
    weaker_wt.relaxed_default_tier2a_paths = to_set(&[".github/workflows/docs.yml"]);
    seal_controls(&ws, &weaker_wt);

    let union_pol = load_stop_strictest_repo_path_policy(&ws, true).expect("strictest union");
    assert!(union_pol.matches_custom_tier1(&["billing", "ledger.rs"]));
    assert!(!union_pol.is_relaxed_default_workflow(&[".github", "workflows", "docs.yml"]));

    fs::write(ws.join("billing/ledger.rs"), "pub fn tampered() {}\n").unwrap();
    fs::write(ws.join(".github/workflows/docs.yml"), "name: relaxed-attempt\n").unwrap();
    let stop_union = snapshot_working_tree_tier1_scan_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        Some(sid),
    );
    assert_eq!(stop_union.tamper_violations, 4, "got: {stop_union:?}");
    assert!(
        stop_union
            .details
            .iter()
            .any(|d| d == "[POLICY_TAMPER_DETECTED] policy.lock.json"),
        "missing modified policy.lock.json violation: {stop_union:?}"
    );
    assert!(
        stop_union
            .details
            .iter()
            .any(|d| d == "[POLICY_TAMPER_DETECTED] billing/ledger.rs"),
        "missing billing/ledger.rs violation: {stop_union:?}"
    );
    assert!(
        stop_union
            .details
            .iter()
            .any(|d| d == "[POLICY_TAMPER_DETECTED] .github/workflows/docs.yml"),
        "missing .github/workflows/docs.yml violation: {stop_union:?}"
    );
    assert!(
        stop_union.details.iter().any(|d| {
            d.contains("working-tree policy.lock.json weakens committed base policy")
                && d.contains("billing/**")
                && d.contains(".github/workflows/docs.yml")
        }),
        "missing explicit working-tree policy weakening violation: {stop_union:?}"
    );

    // (B) Unborn `HEAD`: honors valid worktree custom locks AND fails closed on corrupt lockfile!
    let (_g2, home2, ch2, _gd2, ws2) = fresh_env("unborn-head");
    git_init_only(&ws2);
    fs::create_dir_all(ws2.join("billing")).unwrap();
    fs::write(ws2.join("billing/ledger.rs"), "pub fn init() {}\n").unwrap();
    seal_controls(&ws2, &head_controls);
    let unborn_hit = snapshot_working_tree_tier1_scan_with_cortex_home(
        &ws2,
        Some(&home2),
        Some(&ch2),
        None,
    );
    assert!(
        unborn_hit.tamper_violations >= 1
            && unborn_hit.details.iter().any(|d| d.contains("billing/ledger.rs")),
        "unborn HEAD must enforce worktree custom Tier-1 lock: {unborn_hit:?}"
    );

    fs::write(ws2.join(POLICY_LOCK_FILENAME), "{corrupt-json").unwrap();
    let unborn_bad = snapshot_working_tree_tier1_scan_with_cortex_home(
        &ws2,
        Some(&home2),
        Some(&ch2),
        None,
    );
    assert_eq!(unborn_bad.tamper_violations, 1, "unborn HEAD corrupt lock must fail closed: {unborn_bad:?}");
    assert!(unborn_bad.details.iter().any(|d| d.contains("policy.lock.json")));
}
