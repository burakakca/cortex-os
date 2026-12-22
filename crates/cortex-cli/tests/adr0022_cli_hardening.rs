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
    ] {
        let res = probe(bad);
        assert_eq!(res["decision"], "deny", "live hook-agy must deny `{bad}`, got {res}");
    }

    let _ = fs::remove_dir_all(&base);
}
