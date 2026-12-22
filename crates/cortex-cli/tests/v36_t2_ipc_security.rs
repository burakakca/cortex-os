//! v3.6 Track 2 regression suite:
//! - #2: Shared OS-ancestry subagent quarantine across CLI commands (`outbox`, `init`, `audit export`,
//!   `tui`, `stats tokens`, `spec to-adr`, `devcontainer init`, `sync push/pull/shred`, `rules pack install`)
//! - #3: `rules pack install --allow-unsigned` requires `/dev/tty` PIN and refuses clobbering existing rules without `--force`
//! - #13: `cortex tui --snapshot/--json` and `cortex stats tokens` reject subagents & scope to workspace namespace
//! - #14 & #15: stateless `cortex adr site` rejects unsigned/unanchored ADRs and omitted-metadata / `rules:`-wrapped `local_only` rules
//! - #16: `cortex audit export` blocks subagents and protected output paths (`EXIT 78`)
//! - #17: Relay server connection cap (HTTP 503), pre-body auth (HTTP 403), and bounded request deadline
//! - #24: `AdminNodes` & `AdminRules` redact/filter `local_only` and `PROVISIONAL` under `cloud_llm`
//! - #25: `ancestry.rs` fails closed (`Unverified`) on 9-hop chains and `> 256 KiB` ancestor environments
//! - #26: `mcp-stdio` rejects >64 headers without blank-line terminator, duplicate `Content-Length`, and terminates on framing error
//! - #27: `mcp-stdio` rejects non-string `_meta`/`arguments.origin_trace_id` with `PermissionDenied`
//! - #30: production `cortex orchestrate` rejects `--runner direct-test` and subagent/ambient `CORTEX_ORIGIN_TRACE_ID`

#![forbid(unsafe_code)]

use cortex_cli::commands::adr_site_cmd::run_adr_site_cli_impl;
use cortex_cli::commands::audit_pack_cmd::{
    run_audit_export_cli_impl, run_rules_pack_install_cli_with_origin,
};
use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK};
use cortex_cli::ipc::peer_process::{
    ensure_human_non_subagent_process, inspect_current_process_quarantine,
    inspect_peer_process_origin_trace, PeerTraceInspection,
};
use cortex_cli::mcp_stdio::{
    handle_mcp_request, read_jsonrpc_message, run_mcp_stdio_loop, McpBridgeConfig, StdioFraming,
    JSONRPC_PERMISSION_DENIED,
};
use cortex_cli::relay::server::{
    open_relay_shared_state, serve_single_relay_stream, MAX_ACTIVE_RELAY_CONNECTIONS,
};
use cortex_cli::relay::{start_relay_server, RelayServerConfig};
use cortex_cli::serve::rpc_admin::{handle_admin_nodes, handle_admin_rules};
use cortex_cli::serve::{AuthenticatedSession, DaemonConfig, DaemonState};
use cortex_cli::tui::views::build_snapshot_payload_for_namespace;
use cortex_admin::queries::REDACTED_LOCAL_ONLY_BODY;
use cortex_admin::AdminReadStore;
use cortex_core::db::{insert_node, request_hitl_mutation};
use cortex_core::{
    CortexEngine, EpistemicStatus, EventsStore, HitlAction, NewNode, NodeType, PackAstFixture,
    PackAstRule, Reversibility, RulePackManifest, Sensitivity, SqlitePool, StageStatus,
    TokenUsageEventRecord,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

static T2_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir(PathBuf);

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scoped_tmp(prefix: &str) -> ScopedTempDir {
    let id = T2_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("cx_v36_t2_{prefix}_{}_{id}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    ScopedTempDir(p)
}

fn cortex_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cortex")
}

fn cortex_cmd() -> Command {
    let mut cmd = Command::new(cortex_bin());
    cmd.env("CORTEX_DISABLE_LOCAL_METRICS", "1");
    cmd
}

fn git_init_repo(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir repo");
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t2-test@cortex.local"],
        &["config", "user.name", "T2 Test"],
    ] {
        let st = Command::new("git").arg("-C").arg(dir).args(args).status().unwrap();
        assert!(st.success(), "git {args:?} failed");
    }
    fs::write(dir.join("README.md"), "# repo\n").unwrap();
    let _ = Command::new("git").arg("-C").arg(dir).args(["add", "README.md"]).status();
    let _ = Command::new("git").arg("-C").arg(dir).args(["commit", "-q", "-m", "init"]).status();
}

fn sample_rule(id: &str, pattern: &str) -> PackAstRule {
    PackAstRule {
        id: id.to_string(),
        language: "TypeScript".to_string(),
        yaml: format!(
            "id: {id}\nlanguage: TypeScript\nseverity: error\nmessage: Avoid dangerous call\nrule:\n  pattern: {pattern}\n"
        ),
        must_catch: vec![
            PackAstFixture {
                path: "src/a.ts".to_string(),
                content: "eval(input);\n".to_string(),
            },
            PackAstFixture {
                path: "src/b.ts".to_string(),
                content: "const x = eval('1+1');\n".to_string(),
            },
        ],
        must_pass: vec![PackAstFixture {
            path: "src/ok.ts".to_string(),
            content: "const ok = JSON.parse('{}');\n".to_string(),
        }],
    }
}

#[test]
fn t2_ancestry_9hop_and_oversized_env_and_scrubbed_cli_fail_closed() {
    // Subprocess recursion hook for 9-hop chain & >256 KiB parent environ tests.
    if let Ok(rem_raw) = std::env::var("__CX_T2_HOP_REMAINING") {
        let rem: usize = rem_raw.parse().expect("parse hop count");
        if rem > 0 {
            let exe = std::env::current_exe().unwrap();
            let mut cmd = Command::new(exe);
            cmd.args(["--exact", "t2_ancestry_9hop_and_oversized_env_and_scrubbed_cli_fail_closed"])
                .env("__CX_T2_HOP_REMAINING", (rem - 1).to_string());
            if rem == 1 {
                // Leaf scrubs CORTEX_ORIGIN_TRACE_ID before running final check.
                cmd.env_remove("CORTEX_ORIGIN_TRACE_ID");
            }
            let st = cmd.status().expect("spawn hop");
            assert!(st.success(), "hop {rem} failed");
            return;
        }
        // At hop 10 from tainted root (exceeding MAX_PEER_ANCESTOR_HOPS=8): MUST NOT be Clean!
        let insp = inspect_current_process_quarantine();
        assert!(
            matches!(insp, PeerTraceInspection::Unverified(_) | PeerTraceInspection::FoundTrace(_)),
            "9-hop chain must fail closed (never Clean), got {insp:?}"
        );
        assert!(ensure_human_non_subagent_process("test-9hop").is_err());
        return;
    }

    if std::env::var_os("__CX_T2_BIG_ENV_CHILD").is_some() {
        let insp = inspect_peer_process_origin_trace(std::process::id());
        assert!(
            matches!(insp, PeerTraceInspection::Unverified(_) | PeerTraceInspection::FoundTrace(_)),
            ">256 KiB ancestor env must fail closed (never Clean), got {insp:?}"
        );
        assert!(ensure_human_non_subagent_process("test-bigenv").is_err());
        return;
    }

    if std::env::var_os("__CX_T2_SCRUBBED_CLI_PARENT").is_some() {
        let ws = PathBuf::from(std::env::var("__CX_T2_WS").unwrap());
        let spec = ws.join("spec.md");
        let db = ws.join("cortex.sqlite");
        let out_audit = ws.join("audit.jsonl");

        let adr_dir = ws.join("docs/adr");
        let devc_dir = ws.join(".devcontainer");

        // All env-scrubbed invocations under tainted parent MUST exit 78 (`PolicyTamperDetected`).
        let cases: &[&[&str]] = &[
            &["init", "--workspace", ws.to_str().unwrap()],
            &["outbox", "list", "--workspace", ws.to_str().unwrap()],
            &["spec", "to-adr", spec.to_str().unwrap(), "--out-dir", adr_dir.to_str().unwrap()],
            &["devcontainer", "init", "--out-dir", devc_dir.to_str().unwrap()],
            &["sync", "pull", "--relay", "http://127.0.0.1:9", "--project-id", "p1", "--workspace", ws.to_str().unwrap(), "--db", db.to_str().unwrap()],
            &["audit", "export", "--out", out_audit.to_str().unwrap()],
            &["tui", "--snapshot", "--json", "--workspace", ws.to_str().unwrap(), "--db", db.to_str().unwrap()],
            &["stats", "tokens", "--workspace", ws.to_str().unwrap(), "--db", db.to_str().unwrap(), "--json"],
            &["orchestrate", "--runner", "srt", "--workspace", ws.to_str().unwrap(), "--cmd", "true"],
        ];
        for argv in cases {
            let out = cortex_cmd()
                .args(*argv)
                .env_remove("CORTEX_ORIGIN_TRACE_ID")
                .output()
                .expect("run scrubbed cli");
            assert_eq!(
                out.status.code(),
                Some(CanonicalExitCode::PolicyTamperDetected as i32),
                "env-scrubbed subagent child for {argv:?} must exit 78; stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        return;
    }

    // Positive control: normal clean test process is Clean.
    assert_eq!(inspect_peer_process_origin_trace(std::process::id()), PeerTraceInspection::Clean);
    assert!(ensure_human_non_subagent_process("clean-test").is_ok());

    // Negative 1: 9-hop chain (`P0(tainted) -> P1..P9 -> leaf(env-scrubbed)`) fails closed.
    let exe = std::env::current_exe().unwrap();
    let hop_st = Command::new(&exe)
        .args(["--exact", "t2_ancestry_9hop_and_oversized_env_and_scrubbed_cli_fail_closed"])
        .env("__CX_T2_HOP_REMAINING", "10")
        .env("CORTEX_ORIGIN_TRACE_ID", "subagent-9hop-root")
        .status()
        .expect("spawn 9-hop root");
    assert!(hop_st.success(), "9-hop test subprocess failed");

    // Negative 2: >256 KiB parent environment (3 x 100 KiB vars) alongside CORTEX_ORIGIN_TRACE_ID.
    let pad = "A".repeat(100 * 1024);
    let big_st = Command::new(&exe)
        .args(["--exact", "t2_ancestry_9hop_and_oversized_env_and_scrubbed_cli_fail_closed"])
        .env("__CX_T2_BIG_ENV_CHILD", "1")
        .env("BIG_PAD_1", &pad)
        .env("BIG_PAD_2", &pad)
        .env("BIG_PAD_3", &pad)
        .env("CORTEX_ORIGIN_TRACE_ID", "subagent-bigenv-parent")
        .status()
        .expect("spawn bigenv child");
    assert!(big_st.success(), "bigenv test subprocess failed");

    // Negative 3: env-scrubbed child CLI invocations under tainted parent all exit 78.
    let tmp = scoped_tmp("ancestry_cli");
    let ws = tmp.0.join("ws");
    git_init_repo(&ws);
    fs::write(ws.join("spec.md"), "# Spec\nWHEN a user logs in, THE SYSTEM SHALL verify JWT.\n").unwrap();
    let _ = SqlitePool::open_cortex(&ws.join("cortex.sqlite"), 1).unwrap();

    let scrubbed_st = Command::new(&exe)
        .args(["--exact", "t2_ancestry_9hop_and_oversized_env_and_scrubbed_cli_fail_closed"])
        .env("__CX_T2_SCRUBBED_CLI_PARENT", "1")
        .env("__CX_T2_WS", ws.to_str().unwrap())
        .env("CORTEX_ORIGIN_TRACE_ID", "subagent-parent-trace")
        .status()
        .expect("spawn scrubbed cli parent");
    assert!(scrubbed_st.success(), "scrubbed cli test subprocess failed");

    // Positive: clean caller succeeds on `spec to-adr` and `devcontainer init --dry-run`.
    let spec_ok = cortex_cmd()
        .args([
            "spec",
            "to-adr",
            ws.join("spec.md").to_str().unwrap(),
            "--uid",
            "ADR-SPEC-OK",
            "--out-dir",
            ws.join("docs/adr").to_str().unwrap(),
            "--json",
        ])
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .unwrap();
    assert_eq!(spec_ok.status.code(), Some(EXIT_OK as i32));
    assert!(ws.join("docs/adr/ADR-SPEC-OK.md").is_file());

    let dev_ok = cortex_cmd()
        .args(["devcontainer", "init", "--dry-run", "--json"])
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .unwrap();
    assert_eq!(dev_ok.status.code(), Some(EXIT_OK as i32));
}

#[test]
fn t2_rules_pack_allow_unsigned_requires_tty_and_refuses_overwrite_without_force() {
    let tmp = scoped_tmp("pack_tty_overwrite");
    let ws = tmp.0.join("ws");
    git_init_repo(&ws);
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    let existing_rule = ws.join(".cortex/rules/no-eval-call.yml");
    fs::write(
        &existing_rule,
        "id: no-eval-call\nlanguage: TypeScript\nseverity: error\nmessage: Real rule\nrule:\n  pattern: eval($X)\n",
    )
    .unwrap();

    // 1. Unsigned pack install without `/dev/tty` MUST fail closed (`EXIT 78`), leaving existing rule intact.
    let unsigned_pack = RulePackManifest {
        schema_version: "1.0".to_string(),
        pack_id: "unsigned-pack".to_string(),
        version: "1.0.0".to_string(),
        description: String::new(),
        tags: Vec::new(),
        signer_id: None,
        signature: None,
        rules: vec![sample_rule("no-eval-call", "eval($$$ARGS)")],
        adrs: vec![],
        critic_packs: Vec::new(),
    };
    let pack_path = tmp.0.join("unsigned.yaml");
    fs::write(&pack_path, serde_yaml::to_string(&unsigned_pack).unwrap()).unwrap();
    // Run in a detached session (`os.setsid()` inside `os.fork()`) so `/dev/tty` is absent even when
    // the outer test harness runs under a PTY.
    let unsigned_out = Command::new("python3")
        .args([
            "-c",
            "import os, subprocess, sys\npid = os.fork()\nif pid == 0:\n    os.setsid()\n    os._exit(subprocess.call(sys.argv[1:]))\n_, st = os.waitpid(pid, 0)\nsys.exit(os.waitstatus_to_exitcode(st))\n",
            cortex_bin(),
            "rules",
            "pack",
            "install",
            pack_path.to_str().unwrap(),
            "--workspace",
            ws.to_str().unwrap(),
            "--allow-unsigned",
            "--json",
        ])
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("spawn detached unsigned pack install");
    assert_eq!(
        unsigned_out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&unsigned_out.stdout),
        String::from_utf8_lossy(&unsigned_out.stderr),
    );
    assert!(fs::read_to_string(&existing_rule).unwrap().contains("eval($X)"));

    // 2. Signed pack install WITHOUT `--force` MUST refuse overwriting existing `.cortex/rules/no-eval-call.yml`.
    let key_priv = tmp.0.join("alice_ed25519");
    let key_gen = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_priv)
        .status()
        .expect("ssh-keygen");
    assert!(key_gen.success());
    let alice_pub = fs::read_to_string(tmp.0.join("alice_ed25519.pub")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "quorum_one_way_door = 1\nquorum_two_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\npubkey = \"{}\"\n",
            alice_pub.trim()
        ),
    )
    .unwrap();

    let mut signed_pack = unsigned_pack;
    signed_pack.pack_id = "signed-overwrite-pack".to_string();
    let _sig = cortex_core::sign_rule_pack_ssh_keygen(&mut signed_pack, &key_priv, "alice").unwrap();
    let signed_path = tmp.0.join("signed_overwrite.yaml");
    fs::write(&signed_path, serde_yaml::to_string(&signed_pack).unwrap()).unwrap();

    let rc_overwrite = run_rules_pack_install_cli_with_origin(
        signed_path,
        Some(ws.clone()),
        None,
        None,
        true,
        None,
        true,
    );
    assert_eq!(rc_overwrite, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert!(fs::read_to_string(&existing_rule).unwrap().contains("eval($X)"));

    // 3. Positive: signed pack installing a NEW rule ID succeeds (`EXIT_OK`).
    let mut fresh_pack = RulePackManifest {
        schema_version: "1.0".to_string(),
        pack_id: "signed-fresh-pack".to_string(),
        version: "1.0.0".to_string(),
        description: String::new(),
        tags: Vec::new(),
        signer_id: None,
        signature: None,
        rules: vec![sample_rule("no-fresh-eval", "eval($$$ARGS)")],
        adrs: vec![],
        critic_packs: Vec::new(),
    };
    let _fresh_sig = cortex_core::sign_rule_pack_ssh_keygen(&mut fresh_pack, &key_priv, "alice").unwrap();
    let fresh_path = tmp.0.join("signed_fresh.yaml");
    fs::write(&fresh_path, serde_yaml::to_string(&fresh_pack).unwrap()).unwrap();

    let rc_fresh = run_rules_pack_install_cli_with_origin(
        fresh_path,
        Some(ws.clone()),
        None,
        None,
        true,
        None,
        true,
    );
    assert_eq!(rc_fresh, ExitCode::from(EXIT_OK));
    assert!(ws.join(".cortex/rules/no-fresh-eval.yml").is_file());
}

#[test]
fn t2_audit_export_blocks_protected_paths_and_subagents() {
    let tmp = scoped_tmp("audit_export");
    let ws = tmp.0.join("ws");
    git_init_repo(&ws);
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    let const_path = ws.join("_genesis/constitution.yaml");
    fs::write(&const_path, "version: \"3.3\"\nproject_id: \"safe\"\n").unwrap();
    let orig_len = fs::metadata(&const_path).unwrap().len();

    // Negative 1: protected output path rejected (`EXIT 78`), file not truncated.
    let rc_prot = run_audit_export_cli_impl(const_path.clone(), None, None, true);
    assert_eq!(rc_prot, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert_eq!(fs::metadata(&const_path).unwrap().len(), orig_len);

    // Negative 2: subagent rejected even for safe output path.
    let safe_out = tmp.0.join("audit_export.jsonl");
    let sub_out = cortex_cmd()
        .args(["audit", "export", "--out", safe_out.to_str().unwrap(), "--json"])
        .env("CORTEX_ORIGIN_TRACE_ID", "subagent-audit-export")
        .output()
        .unwrap();
    assert_eq!(sub_out.status.code(), Some(CanonicalExitCode::PolicyTamperDetected as i32));
    assert!(!safe_out.exists());

    // Positive: clean human export to safe path succeeds against isolated events.sqlite.
    let isolated_events = tmp.0.join("events.sqlite");
    let _ = cortex_core::AuditLedgerStore::open(&isolated_events).unwrap();
    let rc_ok = run_audit_export_cli_impl(safe_out.clone(), Some(isolated_events), None, true);
    assert_eq!(rc_ok, ExitCode::from(EXIT_OK));
    assert!(safe_out.is_file());
}

#[test]
fn t2_tui_snapshot_and_stats_tokens_scope_namespace_and_block_subagents() {
    let tmp = scoped_tmp("tui_stats_ns");
    let ws_a = tmp.0.join("ws_a");
    let ws_b = tmp.0.join("ws_b");
    git_init_repo(&ws_a);
    git_init_repo(&ws_b);

    let ns_a = resolve_workspace_namespace(&ws_a, None);
    let ns_b = resolve_workspace_namespace(&ws_b, None);
    let cortex_db = tmp.0.join("cortex.sqlite");
    let events_db = tmp.0.join("events.sqlite");

    {
        let pool = SqlitePool::open_cortex(&cortex_db, 1).unwrap();
        let conn = pool.acquire().unwrap();
        cortex_core::db::insert_node_attested(
            &conn,
            &NewNode {
                uid: "NODE-A-1".to_string(),
                namespace: ns_a.clone(),
                node_type: NodeType::Decision,
                title: "Alpha Decision".to_string(),
                body: "Alpha body".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
            &cortex_core::ApprovalAttestation::TestSynthetic {
                reviewer_id: "cli-v36-test".to_string(),
            },
        )
        .unwrap();
        insert_node(
            &conn,
            &NewNode {
                uid: "NODE-B-SECRET".to_string(),
                namespace: ns_b.clone(),
                node_type: NodeType::Decision,
                title: "Beta Secret Decision".to_string(),
                body: "Beta secret body".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
        )
        .unwrap();
        request_hitl_mutation(
            &conn,
            "MUT-BETA-SECRET",
            "NODE-B-SECRET",
            1,
            HitlAction::PromoteTeachRule,
            "human",
            "BETA_SECRET_REASON",
            "2026-11-01T00:01:00Z",
        )
        .unwrap();
    }
    {
        let ev = EventsStore::open(&events_db).unwrap();
        ev.record_token_usage_event(&TokenUsageEventRecord {
            event_id: "TOK-A".to_string(),
            namespace: ns_a.clone(),
            session_id: "s-a".to_string(),
            surface: "alpha_surface".to_string(),
            estimated_tokens: 100,
            saved_tokens_dedup: 20,
            budget_tokens: 1024,
            truncated: false,
            created_at: "2099-01-01T00:00:00Z".to_string(),
        })
        .unwrap();
        ev.record_token_usage_event(&TokenUsageEventRecord {
            event_id: "TOK-B".to_string(),
            namespace: ns_b,
            session_id: "s-b".to_string(),
            surface: "beta_secret_surface".to_string(),
            estimated_tokens: 9999,
            saved_tokens_dedup: 0,
            budget_tokens: 1024,
            truncated: false,
            created_at: "2099-01-01T00:00:00Z".to_string(),
        })
        .unwrap();
    }

    // Negative: quarantined subagent blocked on `tui --snapshot --json` and `stats tokens`.
    for argv in [
        vec!["tui", "--snapshot", "--json", "--workspace", ws_a.to_str().unwrap(), "--db", cortex_db.to_str().unwrap(), "--events-db", events_db.to_str().unwrap()],
        vec!["stats", "tokens", "--workspace", ws_a.to_str().unwrap(), "--db", cortex_db.to_str().unwrap(), "--events-db", events_db.to_str().unwrap(), "--json"],
    ] {
        let out = cortex_cmd()
            .args(&argv)
            .env("CORTEX_ORIGIN_TRACE_ID", "subagent-tui-stats")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(CanonicalExitCode::PolicyTamperDetected as i32));
    }

    // Positive & tenant isolation: `ws_a` snapshot and stats tokens exclude `ws_b`.
    let store = AdminReadStore::open(&cortex_db, Some(&events_db), Some(&ws_a)).unwrap();
    let payload_a = build_snapshot_payload_for_namespace(&store, Some(&ns_a), 30).unwrap();
    assert_eq!(payload_a.overview.active_nodes, 1);
    assert!(payload_a.pending_hitl.is_empty());
    assert_eq!(payload_a.finops.token_stats.total_estimated_tokens, 100);

    let tui_ok = cortex_cmd()
        .args([
            "tui", "--snapshot", "--json",
            "--workspace", ws_a.to_str().unwrap(),
            "--db", cortex_db.to_str().unwrap(),
            "--events-db", events_db.to_str().unwrap(),
        ])
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .unwrap();
    assert_eq!(tui_ok.status.code(), Some(EXIT_OK as i32));
    let tui_stdout = String::from_utf8_lossy(&tui_ok.stdout);
    assert!(!tui_stdout.contains("MUT-BETA-SECRET"));
    assert!(!tui_stdout.contains("beta_secret_surface"));

    let stats_ok = cortex_cmd()
        .args([
            "stats", "tokens",
            "--workspace", ws_a.to_str().unwrap(),
            "--db", cortex_db.to_str().unwrap(),
            "--events-db", events_db.to_str().unwrap(),
            "--json",
        ])
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .unwrap();
    assert_eq!(stats_ok.status.code(), Some(EXIT_OK as i32));
    let stats_stdout = String::from_utf8_lossy(&stats_ok.stdout);
    assert!(stats_stdout.contains("alpha_surface"));
    assert!(!stats_stdout.contains("beta_secret_surface"));
}

#[test]
fn t2_stateless_adr_site_verifies_signatures_constitution_and_rules_metadata() {
    let tmp = scoped_tmp("adr_site_stateless");
    let ws = tmp.0.join("ws");
    git_init_repo(&ws);
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();

    let key_priv = tmp.0.join("alice_ed25519");
    assert!(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&key_priv).status().unwrap().success());
    let alice_pub = fs::read_to_string(tmp.0.join("alice_ed25519.pub")).unwrap();
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "quorum_one_way_door = 1\nquorum_two_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\npubkey = \"{}\"\n",
            alice_pub.trim()
        ),
    )
    .unwrap();
    fs::write(
        ws.join("_genesis/constitution.yaml"),
        "version: \"3.3\"\nproject_id: \"p-site\"\nidentity:\n  profile: \"Principal\"\n  primary_language: \"en\"\n  preserve_english_terms: true\naxioms:\n  - id: \"AX-ANCHORED\"\n    statement: \"Real anchored axiom body.\"\n    reversibility: \"one_way_door\"\n",
    )
    .unwrap();

    // Signed HUMAN_VERIFIED ADR -> MUST publish statelessly.
    let signed_raw = "---\nuid: ADR-SIGNED\ntitle: \"Signed ADR\"\nepistemic_status: HUMAN_VERIFIED\nreversibility: two_way_door\nsensitivity: shareable\n---\n\nSigned verified body.\n";
    let (stamped_md, _, blake3_hex) =
        cortex_cli::adr::stamp_markdown_document(signed_raw, "docs/adr/ADR-SIGNED.md", "2026-11-24T00:00:00Z").unwrap();
    let sig = cortex_core::maintainers::sign_adr_ssh_keygen(
        &key_priv,
        "ADR-SIGNED",
        &cortex_core::adr_frontmatter_signing_digest(
            &cortex_core::parse_markdown_adr(&stamped_md).unwrap().frontmatter,
            &blake3_hex,
        ),
    )
    .unwrap();
    let signed_final = format!(
        "---\nuid: ADR-SIGNED\ntitle: \"Signed ADR\"\nepistemic_status: HUMAN_VERIFIED\nreversibility: two_way_door\nsensitivity: shareable\ncortex_stamp: {}\ncortex_signer: alice\ncortex_sig: |\n  {}\n---\n\nSigned verified body.\n",
        blake3_hex,
        sig.trim().replace('\n', "\n  ")
    );
    fs::write(ws.join("docs/adr/ADR-SIGNED.md"), signed_final).unwrap();

    // Anchored CONSTITUTIONAL ADR -> MUST publish statelessly.
    fs::write(
        ws.join("docs/adr/AX-ANCHORED.md"),
        "---\nuid: AX-ANCHORED\ntitle: \"Anchored Axiom\"\nepistemic_status: CONSTITUTIONAL\nsensitivity: public\n---\nReal anchored axiom body.\n",
    )
    .unwrap();

    // Spoofs that MUST be excluded statelessly:
    fs::write(
        ws.join("docs/adr/ADR-UNSIG.md"),
        "---\nuid: ADR-UNSIG\ntitle: \"Unsigned Spoof\"\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\n---\nUNSIGNED_SPOOF\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-FAKE-CONST.md"),
        "---\nuid: ADR-FAKE-CONST\ntitle: \"Fake Axiom\"\nepistemic_status: CONSTITUTIONAL\nsensitivity: public\n---\nFAKE_CONSTITUTIONAL\n",
    )
    .unwrap();

    // Rules: valid public verified rule vs wrapped/omitted/unrecognized rules.
    fs::write(
        ws.join(".cortex/rules/verified.yml"),
        "id: verified-rule\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nseverity: error\nmessage: verified ok\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/unrecognized.yml"),
        "id: unrecognized-rule\nsensitivity: shareable\nepistemic_status: UNVERIFIED_DRAFT\nmessage: UNRECOGNIZED_LEAK\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/wrapped.yml"),
        "sensitivity: local_only\nepistemic_status: HUMAN_VERIFIED\nrules:\n  - id: wrapped-local-leak\n    message: WRAPPED_LOCAL_LEAK\n",
    )
    .unwrap();

    let out_dir = ws.join("site");
    let isolated_db = tmp.0.join("empty_cortex.sqlite");
    let _ = cortex_core::CortexEngine::open(&isolated_db, None, None, None, 1).unwrap();
    let rc = run_adr_site_cli_impl(out_dir.clone(), Some(ws), Some(isolated_db), true);
    assert_eq!(rc, ExitCode::from(EXIT_OK));

    let json_raw = fs::read_to_string(out_dir.join("portal-data.json")).unwrap();
    assert!(json_raw.contains("ADR-SIGNED"));
    assert!(json_raw.contains("AX-ANCHORED"));
    assert!(json_raw.contains("verified-rule"));
    for forbidden in [
        "ADR-UNSIG",
        "UNSIGNED_SPOOF",
        "ADR-FAKE-CONST",
        "FAKE_CONSTITUTIONAL",
        "unrecognized-rule",
        "UNRECOGNIZED_LEAK",
        "wrapped-local-leak",
        "WRAPPED_LOCAL_LEAK",
    ] {
        assert!(!json_raw.contains(forbidden), "leaked forbidden {forbidden}");
    }
}

#[test]
fn t2_admin_nodes_and_rules_enforce_cloud_llm_redaction() {
    let tmp = scoped_tmp("admin_egress");
    let ws = tmp.0.join("ws");
    git_init_repo(&ws);
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::write(
        ws.join(".cortex/rules/local_prov.yml"),
        "id: prov-local\nsensitivity: local_only\nstatus: PROVISIONAL\nmessage: SECRET_RULE_MSG\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/public_ok.yml"),
        "id: pub-verified\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nmessage: PUBLIC_RULE_MSG\n",
    )
    .unwrap();

    let cortex_db = tmp.0.join("cortex.sqlite");
    let engine = Arc::new(CortexEngine::open(&cortex_db, None, None, None, 2).unwrap());
    let ns = resolve_workspace_namespace(&ws, None);
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        cortex_core::db::insert_node_attested(
            &conn,
            &NewNode {
                uid: "DEC-LOCAL-SECRET".to_string(),
                namespace: ns.clone(),
                node_type: NodeType::Decision,
                title: "Secret".to_string(),
                body: "TOP_SECRET_LOCAL_ONLY_BODY".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
            &cortex_core::ApprovalAttestation::TestSynthetic {
                reviewer_id: "cli-v36-test".to_string(),
            },
        )
        .unwrap();
    }

    let state = DaemonState::with_cortex_engine(DaemonConfig::default(), engine);
    let cloud_sess = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: ns.clone(),
        effective_egress_mode: "cloud_llm",
        origin_trace_id: None,
        peer_pid: Some(std::process::id()),
        peer_privilege_verified: true,
        peer_tier: cortex_cli::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
    };
    let local_sess = AuthenticatedSession {
        effective_egress_mode: "strictly_local",
        ..cloud_sess.clone()
    };

    // Negative (`cloud_llm`): local_only body redacted; local_only/PROVISIONAL rule omitted.
    let cloud_nodes = handle_admin_nodes(&state, &cloud_sess, &Default::default()).unwrap();
    assert_eq!(cloud_nodes.len(), 1);
    assert_eq!(cloud_nodes[0].body, REDACTED_LOCAL_ONLY_BODY);
    let cloud_rules = handle_admin_rules(&state, &cloud_sess).unwrap();
    assert_eq!(cloud_rules.len(), 1);
    assert_eq!(cloud_rules[0].id, "pub-verified");

    // Positive (`strictly_local`): full body & all workspace rules visible.
    let local_nodes = handle_admin_nodes(&state, &local_sess, &Default::default()).unwrap();
    assert_eq!(local_nodes[0].body, "TOP_SECRET_LOCAL_ONLY_BODY");
    let local_rules = handle_admin_rules(&state, &local_sess).unwrap();
    assert_eq!(local_rules.len(), 2);
}

#[test]
fn t2_mcp_stdio_framing_and_non_string_origin_trace_fail_closed() {
    // 1. Positive: case-insensitive Content-length with auxiliary header + blank line.
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let valid_cl = format!("X-Custom: 1\r\nContent-length: {}\r\n\r\n{}", body.len(), body);
    let (msg, framing) = read_jsonrpc_message(&mut Cursor::new(valid_cl.as_bytes())).unwrap().unwrap();
    assert_eq!(framing, StdioFraming::ContentLength);
    assert_eq!(msg["method"], "ping");

    // 2. Negative: >64 header lines without blank-line terminator -> InvalidData.
    let mut pad_headers = String::from("Content-Length: 40\r\n");
    for i in 0..64 {
        pad_headers.push_str(&format!("X-Pad-{i}: val\r\n"));
    }
    pad_headers.push_str("\r\n");
    pad_headers.push_str(body);
    let err_64 = read_jsonrpc_message(&mut Cursor::new(pad_headers.as_bytes())).unwrap_err();
    assert_eq!(err_64.kind(), std::io::ErrorKind::InvalidData);

    // 3. Negative: duplicate Content-Length -> InvalidData & run_mcp_stdio_loop terminates immediately!
    let smuggled = format!(
        "Content-Length: 5\r\nContent-Length: {}\r\n\r\n{}\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}\n",
        body.len(),
        body
    );
    let rt = cortex_cli::runtime_init::build_tokio_runtime(1).unwrap();
    let cfg = McpBridgeConfig {
        socket_path: PathBuf::from("/tmp/nonexistent-t2-mcp.sock"),
        workspace_dir: PathBuf::from("/tmp"),
        env_egress_mode: None,
        local_endpoint_verified: false,
        env_origin_trace_id: None,
        rpc_timeout: Duration::from_secs(1),
    };
    let mut out_buf = Vec::new();
    let loop_res = rt.block_on(run_mcp_stdio_loop(Cursor::new(smuggled.as_bytes()), &mut out_buf, &cfg));
    assert!(loop_res.is_err(), "framing desync must terminate mcp-stdio loop");
    let out_str = String::from_utf8_lossy(&out_buf);
    assert!(out_str.contains("-32700"));
    assert!(!out_str.contains("\"id\":2"), "must not keep reading smuggled frames after framing error");

    // 4. Negative: non-string _meta/arguments.origin_trace_id -> JSONRPC_PERMISSION_DENIED (-32001).
    for payload in [
        json!({
            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
            "params": { "_meta": { "origin_trace_id": 9999 }, "name": "cortex_teach_rule", "arguments": { "title": "t", "body": "b" } }
        }),
        json!({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": { "name": "cortex_teach_rule", "arguments": { "origin_trace_id": { "id": "sub" }, "title": "t", "body": "b" } }
        }),
        json!({
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": { "name": "cortex_teach_rule", "arguments": { "origin_trace_id": true, "title": "t", "body": "b" } }
        }),
    ] {
        let reply = rt.block_on(handle_mcp_request(&payload, &cfg)).unwrap();
        assert_eq!(reply["error"]["code"], JSONRPC_PERMISSION_DENIED);
    }
}

struct HalfPipe {
    buf: std::collections::VecDeque<u8>,
    closed: bool,
    waker: Option<std::task::Waker>,
}

struct InMemStream {
    rx: Arc<std::sync::Mutex<HalfPipe>>,
    tx: Arc<std::sync::Mutex<HalfPipe>>,
}

impl InMemStream {
    fn pair() -> (Self, Self) {
        let a = Arc::new(std::sync::Mutex::new(HalfPipe {
            buf: std::collections::VecDeque::new(),
            closed: false,
            waker: None,
        }));
        let b = Arc::new(std::sync::Mutex::new(HalfPipe {
            buf: std::collections::VecDeque::new(),
            closed: false,
            waker: None,
        }));
        (
            Self { rx: Arc::clone(&a), tx: Arc::clone(&b) },
            Self { rx: b, tx: a },
        )
    }

    fn write_bytes(&self, bytes: &[u8]) {
        let mut g = self.tx.lock().unwrap();
        g.buf.extend(bytes);
        if let Some(w) = g.waker.take() {
            w.wake();
        }
    }

    async fn read_to_string_lossy(&self) -> String {
        let mut out = Vec::new();
        std::future::poll_fn(|cx| {
            let mut g = self.rx.lock().unwrap();
            if !g.buf.is_empty() {
                out.extend(g.buf.drain(..));
            }
            if g.closed {
                std::task::Poll::Ready(())
            } else {
                g.waker = Some(cx.waker().clone());
                std::task::Poll::Pending
            }
        })
        .await;
        String::from_utf8_lossy(&out).into_owned()
    }
}

impl Drop for InMemStream {
    fn drop(&mut self) {
        let mut g = self.tx.lock().unwrap();
        g.closed = true;
        if let Some(w) = g.waker.take() {
            w.wake();
        }
    }
}

impl tokio::io::AsyncRead for InMemStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut g = self.rx.lock().unwrap();
        if !g.buf.is_empty() {
            let n = g.buf.len().min(buf.remaining());
            for _ in 0..n {
                if let Some(b) = g.buf.pop_front() {
                    buf.put_slice(&[b]);
                }
            }
            return std::task::Poll::Ready(Ok(()));
        }
        if g.closed {
            return std::task::Poll::Ready(Ok(()));
        }
        g.waker = Some(cx.waker().clone());
        std::task::Poll::Pending
    }
}

impl tokio::io::AsyncWrite for InMemStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.write_bytes(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut g = self.tx.lock().unwrap();
        g.closed = true;
        if let Some(w) = g.waker.take() {
            w.wake();
        }
        std::task::Poll::Ready(Ok(()))
    }
}

#[test]
fn t2_relay_caps_concurrent_connections_and_rejects_unauth_before_body() {
    let tmp = scoped_tmp("relay_dos");
    let rt = cortex_cli::runtime_init::build_tokio_runtime(2).unwrap();
    let mut tokens = BTreeMap::new();
    tokens.insert("proj1".to_string(), vec!["secret-tok-1".to_string()]);
    let shared = open_relay_shared_state(&tmp.0.join("relay_duplex.sqlite"), tokens.clone()).unwrap();

    rt.block_on(async {
        // 1. Negative: unauthenticated POST with Content-Length: 4096 gets 403 BEFORE sending body!
        let (client, server) = InMemStream::pair();
        let st = Arc::clone(&shared);
        let srv = tokio::spawn(async move {
            serve_single_relay_stream(server, st, Duration::from_secs(3)).await;
        });
        client.write_bytes(
            b"POST /v1/projects/proj1/events HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4096\r\n\r\n",
        );
        let resp_str = client.read_to_string_lossy().await;
        srv.await.unwrap();
        assert!(
            resp_str.starts_with("HTTP/1.1 403 "),
            "unauth request must fail immediately after headers before body: {resp_str}"
        );

        // 2. Negative: Slowloris partial header exceeds total request deadline -> HTTP 408.
        let (slow_client, slow_server) = InMemStream::pair();
        let st_slow = Arc::clone(&shared);
        let slow_srv = tokio::spawn(async move {
            serve_single_relay_stream(slow_server, st_slow, Duration::from_millis(80)).await;
        });
        slow_client.write_bytes(b"POST /v1/projects/proj1/events HTTP/1.1\r\n");
        let slow_str = slow_client.read_to_string_lossy().await;
        slow_srv.await.unwrap();
        assert!(slow_str.starts_with("HTTP/1.1 408 "), "slowloris must timeout 408: {slow_str}");

        // 3. Negative: saturate MAX_ACTIVE_RELAY_CONNECTIONS -> overflow connection receives HTTP 503.
        let mut held_clients = Vec::new();
        let mut held_tasks = Vec::new();
        for _ in 0..MAX_ACTIVE_RELAY_CONNECTIONS {
            let (c, s) = InMemStream::pair();
            let st_h = Arc::clone(&shared);
            held_tasks.push(tokio::spawn(async move {
                serve_single_relay_stream(s, st_h, Duration::from_secs(5)).await;
            }));
            c.write_bytes(b"GET /health");
            held_clients.push(c);
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        let (ov_client, ov_server) = InMemStream::pair();
        serve_single_relay_stream(ov_server, Arc::clone(&shared), Duration::from_secs(2)).await;
        let ov_str = ov_client.read_to_string_lossy().await;
        assert!(ov_str.starts_with("HTTP/1.1 503 "), "saturated relay must return 503: {ov_str}");

        drop(held_clients);
        for t in held_tasks {
            let _ = t.await;
        }

        // 4. Positive: /health succeeds cleanly once slots drain.
        let (ok_client, ok_server) = InMemStream::pair();
        let st_ok = Arc::clone(&shared);
        let ok_srv = tokio::spawn(async move {
            serve_single_relay_stream(ok_server, st_ok, Duration::from_secs(2)).await;
        });
        ok_client.write_bytes(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let ok_str = ok_client.read_to_string_lossy().await;
        ok_srv.await.unwrap();
        assert!(ok_str.starts_with("HTTP/1.1 200 "), "health failed: {ok_str}");
    });

    // Optional live-TCP smoke check when running outside Seatbelt sandbox.
    if let Ok(handle) = rt.block_on(start_relay_server(RelayServerConfig {
        host: "127.0.0.1".to_string(),
        port: 0,
        db_path: tmp.0.join("relay_tcp.sqlite"),
        project_tokens: tokens,
        allow_non_loopback: false,
    })) {
        if let Ok(mut ok_s) = TcpStream::connect(handle.bound_addr) {
            ok_s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            ok_s.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
            let mut ok_resp = String::new();
            let _ = ok_s.read_to_string(&mut ok_resp);
            assert!(ok_resp.starts_with("HTTP/1.1 200 "), "tcp health failed: {ok_resp}");
        }
        handle.signal_shutdown();
        rt.block_on(handle.wait());
    }
}

#[test]
fn t2_prod_orchestrate_rejects_direct_test_and_subagent_override() {
    let tmp = scoped_tmp("orch_prod");
    let ws = tmp.0.join("ws");
    git_init_repo(&ws);
    let ch = tmp.0.join("ch");

    // Negative 1: production binary rejects `--runner direct-test`.
    let dt_out = cortex_cmd()
        .args([
            "orchestrate",
            "--runner",
            "direct-test",
            "--workspace",
            ws.to_str().unwrap(),
            "--cortex-home",
            ch.to_str().unwrap(),
            "--cmd",
            "true",
            "--json",
        ])
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .unwrap();
    assert!(!dt_out.status.success(), "production binary must reject --runner direct-test");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&dt_out.stdout),
        String::from_utf8_lossy(&dt_out.stderr)
    );
    assert!(combined.contains("unsupported `--runner direct-test`"), "got: {combined}");

    // Negative 2: quarantined subagent cannot run orchestrate or override trace ID.
    let sub_out = cortex_cmd()
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--workspace",
            ws.to_str().unwrap(),
            "--cortex-home",
            ch.to_str().unwrap(),
            "--origin-trace-id",
            "forged-override-999",
            "--cmd",
            "true",
            "--json",
        ])
        .env("CORTEX_ORIGIN_TRACE_ID", "subagent-parent-111")
        .output()
        .unwrap();
    assert_eq!(sub_out.status.code(), Some(CanonicalExitCode::PolicyTamperDetected as i32));
    let parsed: Value = serde_json::from_slice(&sub_out.stdout).unwrap();
    assert_eq!(parsed["state"], "POLICY_TAMPER_DETECTED");
}
