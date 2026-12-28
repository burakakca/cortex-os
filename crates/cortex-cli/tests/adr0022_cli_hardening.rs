//! `ADR-0022` End-to-End Subprocess Hardening Verification:
//! Verifies the compiled `cortex` binary directly (zero `unsafe` env mutation) across:
//! 1. `audit revisions` (`--json` & text) redacting `title_or_relation`, `body_or_weight`, and
//!    `change_reason` on `local_only` rows with zero `.git/cortex/` writes when `ws_cap.token` is absent.
//! 2. `audit verify` on `0444` read-only `events.sqlite` (populated + missing `audit_ledger` table).
//! 3. `critic` defaulting fail-closed to `"cloud_llm"` when `CORTEX_EGRESS_MODE` is unset OR set to
//!    `"strictly_local"` without a verified `0600` `local_endpoint.json`, hiding `LocalOnly` SCIP symbols.
//! 4. `hook-agy pre-tool-use` live binary ALLOW/DENY parity for `ADR-0022` commands.

#![forbid(unsafe_code)]

use cortex_cli::commands::common::compute_workspace_namespace_readonly;
use cortex_core::audit_ledger::{AuditLedgerInput, AuditLedgerStore};
use cortex_core::{
    ApprovalAttestation, CortexEngine, EpistemicStatus, NewNode, NodeType, Reversibility,
    Sensitivity, StageStatus,
};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cx-adr22-e2e-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn cortex_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cortex")
}

#[test]
fn adr0022_e2e_audit_revisions_redacts_all_local_only_fields_and_writes_zero_files() {
    let base = temp_dir("audit-rev");
    let ws = base.join("ws");
    let home = base.join("home");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&home).unwrap();
    assert!(
        Command::new("git")
            .current_dir(&ws)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );

    let db_path = base.join("cortex.sqlite");
    let ns = compute_workspace_namespace_readonly(&ws);
    {
        let engine = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
        let att = ApprovalAttestation::TestSynthetic { reviewer_id: "e2e".into() };
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "NODE-E2E-LOCAL".into(),
                    namespace: ns,
                    node_type: NodeType::Decision,
                    title: "SECRET_TITLE_DO_NOT_LEAK".into(),
                    body: "SECRET_BODY_DO_NOT_LEAK".into(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-12-06T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-06T00:00:00Z".into(),
                },
                &att,
            )
            .unwrap();
        engine
            .deprecate_node_with_approval(
                "HITL-E2E-1",
                "NODE-E2E-LOCAL",
                "reviewer",
                "SECRET_REASON_DO_NOT_LEAK",
                "2026-12-06T01:00:00Z",
            )
            .unwrap();
    }

    assert!(!ws.join(".git/cortex").exists());

    // 1. JSON output redacts title, body, AND change_reason.
    let out_json = Command::new(cortex_bin())
        .args(["audit", "revisions", "--workspace"])
        .arg(&ws)
        .arg("--db")
        .arg(&db_path)
        .arg("--json")
        .env("CORTEX_HOME", &home)
        .output()
        .unwrap();
    assert!(out_json.status.success(), "stderr={}", String::from_utf8_lossy(&out_json.stderr));
    let json_stdout = String::from_utf8_lossy(&out_json.stdout);
    assert!(!json_stdout.contains("SECRET_TITLE_DO_NOT_LEAK"), "leaked title: {json_stdout}");
    assert!(!json_stdout.contains("SECRET_BODY_DO_NOT_LEAK"), "leaked body: {json_stdout}");
    assert!(!json_stdout.contains("SECRET_REASON_DO_NOT_LEAK"), "leaked reason: {json_stdout}");
    let parsed: Value = serde_json::from_str(&json_stdout).expect("valid json");
    let rev = &parsed["revisions"][0];
    assert_eq!(rev["title_or_relation"], "[REDACTED: local_only]");
    assert_eq!(rev["body_or_weight"], "[REDACTED: local_only]");
    assert_eq!(rev["change_reason"], "[REDACTED: local_only]");

    // 2. Text output also redacts `change_reason` and leaks nothing.
    let out_txt = Command::new(cortex_bin())
        .args(["audit", "revisions", "--workspace"])
        .arg(&ws)
        .arg("--db")
        .arg(&db_path)
        .env("CORTEX_HOME", &home)
        .output()
        .unwrap();
    assert!(out_txt.status.success(), "stderr={}", String::from_utf8_lossy(&out_txt.stderr));
    let txt_stdout = String::from_utf8_lossy(&out_txt.stdout);
    assert!(!txt_stdout.contains("SECRET_TITLE_DO_NOT_LEAK"), "leaked title: {txt_stdout}");
    assert!(!txt_stdout.contains("SECRET_BODY_DO_NOT_LEAK"), "leaked body: {txt_stdout}");
    assert!(!txt_stdout.contains("SECRET_REASON_DO_NOT_LEAK"), "leaked reason: {txt_stdout}");
    assert!(txt_stdout.contains("[REDACTED: local_only]"), "expected redaction marker: {txt_stdout}");

    // 3. Zero files created under `.git/cortex/`.
    assert!(!ws.join(".git/cortex").exists(), "audit revisions must not create .git/cortex");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr0022_e2e_audit_verify_handles_0444_readonly_and_missing_table_events_db() {
    let base = temp_dir("audit-verify");
    let home = base.join("home");
    fs::create_dir_all(&home).unwrap();
    let ev_db = home.join("events.sqlite");

    {
        let store = AuditLedgerStore::open(&ev_db).unwrap();
        store
            .append_entry(&AuditLedgerInput {
                entry_id: "AUD-E2E-1".into(),
                actor: "human".into(),
                action: "GRANT_APPROVED".into(),
                target_uid: Some("GRT-E2E".into()),
                namespace: "ws:e2e".into(),
                detail_json: "{}".into(),
                created_at: "2026-12-06T12:00:00Z".into(),
            })
            .unwrap();
    }
    fs::set_permissions(&ev_db, fs::Permissions::from_mode(0o444)).unwrap();

    let out = Command::new(cortex_bin())
        .args(["audit", "verify", "--json"])
        .env("CORTEX_HOME", &home)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["ok"], true);
    assert_eq!(rep["total_entries"], 1);

    // Missing `audit_ledger` table on 0444 DB -> OK, 0 entries.
    let home2 = base.join("home2");
    fs::create_dir_all(&home2).unwrap();
    let ev_db2 = home2.join("events.sqlite");
    {
        let conn = rusqlite::Connection::open(&ev_db2).unwrap();
        conn.execute("CREATE TABLE other_events (id INTEGER PRIMARY KEY)", []).unwrap();
    }
    fs::set_permissions(&ev_db2, fs::Permissions::from_mode(0o444)).unwrap();
    let out2 = Command::new(cortex_bin())
        .args(["audit", "verify", "--json"])
        .env("CORTEX_HOME", &home2)
        .output()
        .unwrap();
    assert!(out2.status.success(), "stderr={}", String::from_utf8_lossy(&out2.stderr));
    let rep2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(rep2["ok"], true);
    assert_eq!(rep2["total_entries"], 0);

    fs::set_permissions(&ev_db, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&ev_db2, fs::Permissions::from_mode(0o600)).unwrap();
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr0022_e2e_critic_defaults_cloud_llm_hiding_local_only_scip_symbols() {
    let base = temp_dir("critic-egress");
    let ws = base.join("ws");
    let home = base.join("home");
    fs::create_dir_all(ws.join(".cortex-pack")).unwrap();
    fs::create_dir_all(&home).unwrap();
    assert!(
        Command::new("git")
            .current_dir(&ws)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );

    let db_path = base.join("cortex.sqlite");
    let code_db = base.join("cortex_code.sqlite");
    let ns = compute_workspace_namespace_readonly(&ws);
    {
        let engine = CortexEngine::open(&db_path, Some(&code_db), None, None, 2).unwrap();
        let scip_json = r#"{
            "documents": [
                {
                    "relative_path": "auth/secret_vault.rs",
                    "language": "rust",
                    "symbols": [{ "symbol": "s/vault().", "kind": "Function", "display_name": "secret_vault_fn" }],
                    "relationships": []
                },
                {
                    "relative_path": "src/handler.rs",
                    "language": "rust",
                    "symbols": [{ "symbol": "s/handle().", "kind": "Function", "display_name": "handle" }],
                    "relationships": [{
                        "src_symbol": "s/handle().",
                        "dst_file_path": "auth/secret_vault.rs",
                        "dst_symbol": "s/vault().",
                        "rel_kind": "CALLS"
                    }]
                }
            ]
        }"#;
        engine
            .ingest_scip_json_for_namespace(
                &ns,
                Sensitivity::LocalOnly,
                scip_json,
                "deadbeef",
                "2026-12-06T12:00:00Z",
            )
            .unwrap();
    }

    // 1. Unset `CORTEX_EGRESS_MODE` -> defaults fail-closed to `"cloud_llm"`, hiding `LocalOnly` SCIP symbols.
    let out_unset = Command::new(cortex_bin())
        .args(["critic", "--workspace"])
        .arg(&ws)
        .arg("--db")
        .arg(&db_path)
        .arg("--code-db")
        .arg(&code_db)
        .args(["--files", "src/handler.rs", "--json"])
        .env("CORTEX_HOME", &home)
        .env_remove("CORTEX_EGRESS_MODE")
        .output()
        .unwrap();
    assert!(out_unset.status.success(), "stderr={}", String::from_utf8_lossy(&out_unset.stderr));
    let body_unset = String::from_utf8_lossy(&out_unset.stdout);
    assert!(
        !body_unset.contains("secret_vault"),
        "unset CORTEX_EGRESS_MODE must hide LocalOnly SCIP symbol: {body_unset}"
    );
    let rep_unset: Value = serde_json::from_str(&body_unset).unwrap();
    assert!(rep_unset["one_hop_neighbors"].as_array().unwrap().is_empty());

    // 2. Spoofed `CORTEX_EGRESS_MODE=strictly_local` WITHOUT verified 0600 `local_endpoint.json`
    //    MUST ALSO fail closed to `"cloud_llm"`, hiding `LocalOnly` SCIP symbols!
    let out_spoof = Command::new(cortex_bin())
        .args(["critic", "--workspace"])
        .arg(&ws)
        .arg("--db")
        .arg(&db_path)
        .arg("--code-db")
        .arg(&code_db)
        .args(["--files", "src/handler.rs", "--json"])
        .env("CORTEX_HOME", &home)
        .env("CORTEX_EGRESS_MODE", "strictly_local")
        .output()
        .unwrap();
    assert!(out_spoof.status.success(), "stderr={}", String::from_utf8_lossy(&out_spoof.stderr));
    let body_spoof = String::from_utf8_lossy(&out_spoof.stdout);
    assert!(
        !body_spoof.contains("secret_vault"),
        "unverified CORTEX_EGRESS_MODE=strictly_local must hide LocalOnly SCIP symbol: {body_spoof}"
    );
    let rep_spoof: Value = serde_json::from_str(&body_spoof).unwrap();
    assert!(rep_spoof["one_hop_neighbors"].as_array().unwrap().is_empty());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr0022_e2e_live_hook_agy_pre_tool_use_binary_probes() {
    let base = temp_dir("hook-agy");
    let ws = base.join("ws");
    let home = base.join("home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(ws.join("docs/adr/ADR-0019.md"), "# ADR-0019\n").unwrap();
    fs::write(ws.join("pack.yml"), "pack_id: p\n").unwrap();
    fs::write(ws.join(".env"), "K=V\n").unwrap();

    let probe = |cmd: &str| -> Value {
        let payload = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        });
        let mut child = Command::new(cortex_bin())
            .args(["hook-agy", "pre-tool-use"])
            .env("HOME", &home)
            .env("CORTEX_HOME", home.join(".cortex"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "hook-agy failed on `{cmd}`: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).expect("json decision")
    };

    for ok in [
        "cortex adr lint docs/adr/ADR-0019.md",
        "cortex adr audit",
        "cortex adr health",
        "cortex adr health --json",
        "cortex adr health --strict --json 2>&1",
        "cortex rules lint",
        "cortex rules pack verify pack.yml",
        "cortex scip --json 2>&1",
    ] {
        let res = probe(ok);
        assert_eq!(res["decision"], "allow", "live hook-agy must allow `{ok}`, got {res}");
    }
    for bad in [
        "cortex adr stamp",
        "cortex adr health --workspace /tmp",
        "cortex adr health --db /tmp/x.sqlite",
        "cortex adr health docs/adr",
        "cortex adr health > /tmp/out.json",
        "cortex rules pack install foo.pack",
        "cortex ci-check --sarif-out /tmp/x.sarif",
        "cortex adr lint /tmp/outside.md",
        "cortex rules pack verify .env",
        "cortex stats tokens",
        "cortex rules pack verify > /tmp/x",
        "cortex -- approve",
        "cortex bootstrap --target claude",
        "cortex bootstrap --help",
        "cortex adr revoke ADR-0001 --reason x",
        "cortex adr revoke --help",
        "cortex critic --synthesize-rule b.json",
        "cortex critic --synthesize-rule=b.json",
    ] {
        let res = probe(bad);
        assert_eq!(res["decision"], "deny", "live hook-agy must deny `{bad}`, got {res}");
    }

    let probe_opencode = |cmd: &str| -> Value {
        let payload = serde_json::json!({
            "cwd": ws.to_string_lossy(),
            "tool_name": "bash",
            "tool_input": { "command": cmd }
        });
        let mut child = Command::new(cortex_bin())
            .args(["hook-opencode", "pre-tool-use"])
            .env("HOME", &home)
            .env("CORTEX_HOME", home.join(".cortex"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hook-opencode");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "hook-opencode must exit 0: {:?}", out);
        serde_json::from_slice(&out.stdout).expect("hook-opencode stdout json")
    };

    // Verify retired duplicate commands preserve minimal `protojson` on `hook-agy` (with canonical
    // replacement embedded in `reason`) AND emit structured `recommended_human_command` on
    // `hook-opencode`.
    for (cmd, expected) in [
        ("cortex bootstrap --target claude", "cortex init --target <harness>"),
        ("cortex adr revoke ADR-0001 --reason x", "cortex adr review <UID> --deprecate"),
        ("cortex critic --synthesize-rule b.json", "cortex synthesize-rule --bundle <PATH>"),
        ("cortex critic --synthesize-rule=b.json", "cortex synthesize-rule --bundle <PATH>"),
    ] {
        let agy = probe(cmd);
        assert_eq!(agy["decision"], "deny");
        assert!(
            agy.get("recommended_human_command").is_none(),
            "hook-agy must preserve minimal protojson wire schema for `{cmd}`: {agy}"
        );
        let reason = agy["reason"].as_str().unwrap_or("");
        assert!(
            reason.contains(&format!("ask the human user to run `{expected}`")),
            "hook-agy reason must cite canonical `{expected}` for `{cmd}`: {agy}"
        );

        let oc = probe_opencode(cmd);
        assert_eq!(oc["decision"], "deny");
        assert_eq!(oc["requires_human_tty"], true);
        assert_eq!(oc["blocked_by"], "policy_tamper");
        assert_eq!(
            oc["recommended_human_command"], expected,
            "live hook-opencode for `{cmd}`: {oc}"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn retired_duplicate_stubs_block_subagents_with_78_and_zero_writes() {
    let base = temp_dir("retired-subagent");
    let ws = base.join("ws");
    let home = base.join("home");
    let db = base.join("never.sqlite");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&home).unwrap();

    // Include cross-branch spoofing payloads inside `CORTEX_ORIGIN_TRACE_ID` to ensure closed-set
    // canonicalization still resolves the real retired command -> canonical replacement rather than
    // `cortex approve` or `cortex policy reseal`.
    let spoofed_traces = [
        "evil cannot invoke `cortex approve` spoof",
        "unable to verify non-subagent ancestry for `cortex policy reseal`",
    ];
    let cases: &[(&[&str], &str)] = &[
        (
            &["bootstrap", "--target", "claude", "--json"],
            "cortex init --target <harness>",
        ),
        (
            &["adr", "revoke", "ADR-0001", "--reason", "x", "--json"],
            "cortex adr review <UID> --deprecate",
        ),
        (
            &["critic", "--synthesize-rule", "bundle.json", "--json"],
            "cortex synthesize-rule --bundle <PATH>",
        ),
    ];

    for spoofed_trace in spoofed_traces {
        for (args, expected_cmd) in cases {
            let out = Command::new(cortex_bin())
                .args(*args)
                .arg("--workspace")
                .arg(&ws)
                .arg("--db")
                .arg(&db)
                .env("HOME", &home)
                .env("CORTEX_HOME", home.join(".cortex"))
                .env("CORTEX_ORIGIN_TRACE_ID", spoofed_trace)
                .output()
                .expect("spawn retired stub under subagent trace");
            assert_eq!(
                out.status.code(),
                Some(78),
                "subagent {args:?} must exit 78: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let parsed: Value = serde_json::from_slice(&out.stdout).expect("subagent json error");
            assert_eq!(parsed["ok"], false);
            assert_eq!(parsed["exit_code"], 78);
            assert_eq!(parsed["error_code"], "POLICY_TAMPER_DETECTED");
            assert_eq!(parsed["requires_human_tty"], true);
            assert_eq!(parsed["blocked_by"], "subagent_quarantine");
            assert_eq!(
                parsed["recommended_human_command"], *expected_cmd,
                "spoofed trace `{spoofed_trace}` must not override canonical recommended_human_command for {args:?}: {parsed}"
            );
        }
    }

    // Also verify `cortex adr review --json` emits structured JSON error under subagent quarantine.
    let rev_out = Command::new(cortex_bin())
        .args(["adr", "review", "ADR-0001", "--deprecate", "--json"])
        .arg("--workspace")
        .arg(&ws)
        .arg("--db")
        .arg(&db)
        .env("HOME", &home)
        .env("CORTEX_HOME", home.join(".cortex"))
        .env("CORTEX_ORIGIN_TRACE_ID", spoofed_traces[1])
        .output()
        .expect("spawn adr review under subagent trace");
    assert_eq!(rev_out.status.code(), Some(78));
    let rev_parsed: Value = serde_json::from_slice(&rev_out.stdout).expect("adr review json error");
    assert_eq!(rev_parsed["ok"], false);
    assert_eq!(rev_parsed["exit_code"], 78);
    assert_eq!(rev_parsed["blocked_by"], "subagent_quarantine");
    assert_eq!(rev_parsed["recommended_human_command"], "cortex adr review");

    assert!(!db.exists(), "retired stubs must create ZERO SQLite files");
    assert!(!ws.join(".claude").exists(), "retired stubs must write ZERO harness files");
    assert!(!ws.join(".cortex").exists(), "retired stubs must create ZERO .cortex dirs");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn two_tier_root_help_cli_and_hook_policy_e2e() {
    let base = temp_dir("two-tier-help");
    let ws = base.join("ws");
    let home = base.join("home");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&home).unwrap();

    // 1. Default `cortex --help` shows 10 Core Commands + advanced/team footer.
    let compact = Command::new(cortex_bin())
        .arg("--help")
        .env("NO_COLOR", "1")
        .output()
        .expect("run cortex --help");
    assert!(compact.status.success());
    let compact_out = String::from_utf8_lossy(&compact.stdout);
    assert!(compact_out.contains("Core Commands:"));
    assert!(compact_out.contains(
        "26 advanced/team commands (relay, sync, orchestrate, policy, scip, ui, ...) — run cortex --help --all."
    ));
    assert!(compact_out.lines().any(|l| l.starts_with("  init ")));
    assert!(compact_out.lines().any(|l| l.starts_with("  upgrade ")));
    assert!(!compact_out.lines().any(|l| l.starts_with("  relay ")));

    // 2. Full help variants show all 5 functional groups and advanced commands.
    for args in [
        &["--help", "--all"][..],
        &["--all", "--help"][..],
        &["-h", "--all"][..],
        &["-Vh", "--all"][..],
        &["help", "--all"][..],
        &["--all", "help"][..],
    ] {
        let out = Command::new(cortex_bin())
            .args(args)
            .env("NO_COLOR", "1")
            .output()
            .unwrap_or_else(|e| panic!("run cortex {args:?}: {e}"));
        assert!(
            out.status.success(),
            "cortex {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Daily & Diagnostics:"), "args={args:?}");
        assert!(stdout.contains("Daemon, Maintenance & Sync:"), "args={args:?}");
        assert!(
            stdout.lines().any(|l| l.starts_with("  relay ")),
            "args={args:?} missing relay"
        );
    }

    // 3. Standalone `--all` without `--help` and malformed help forms fail closed with EXIT 64.
    for args in [
        &["--all"][..],
        &["--all", "doctor"][..],
        &["--all", "--version"][..],
        &["--all", "help", "--all"][..],
        &["help", "--bogus"][..],
    ] {
        let out = Command::new(cortex_bin())
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("run cortex {args:?}: {e}"));
        assert_eq!(
            out.status.code(),
            Some(64),
            "cortex {args:?} must exit 64: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3b. `--all` after `--` stays positional, rendering compact Core Commands help.
    let dash_dash = Command::new(cortex_bin())
        .args(["--help", "--", "--all"])
        .env("NO_COLOR", "1")
        .output()
        .expect("run cortex --help -- --all");
    assert!(dash_dash.status.success());
    let dash_dash_out = String::from_utf8_lossy(&dash_dash.stdout);
    assert!(dash_dash_out.contains("Core Commands:"));
    assert!(!dash_dash_out.lines().any(|l| l.starts_with("  relay ")));

    // 4. Subcommand `--all` stays unaffected (`cortex lint --all --help` renders lint help).
    let lint_help = Command::new(cortex_bin())
        .args(["lint", "--all", "--help"])
        .output()
        .expect("run cortex lint --all --help");
    assert!(lint_help.status.success());
    let lint_out = String::from_utf8_lossy(&lint_help.stdout);
    assert!(lint_out.contains("Usage: cortex lint"));

    // 5. Live `hook-agy pre-tool-use` allows `cortex --help --all` and denies `cortex --all approve`.
    let probe = |cmd: &str| -> Value {
        let payload = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        });
        let mut child = Command::new(cortex_bin())
            .args(["hook-agy", "pre-tool-use"])
            .env("HOME", &home)
            .env("CORTEX_HOME", home.join(".cortex"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        serde_json::from_slice(&out.stdout).expect("json decision")
    };
    assert_eq!(probe("cortex --help --all")["decision"], "allow");
    assert_eq!(probe("cortex --all --help")["decision"], "allow");
    assert_eq!(probe("cortex help --all")["decision"], "allow");
    assert_eq!(probe("cortex --all approve")["decision"], "deny");
    assert_eq!(probe("cortex --all scip index")["decision"], "deny");

    let _ = fs::remove_dir_all(&base);
}
