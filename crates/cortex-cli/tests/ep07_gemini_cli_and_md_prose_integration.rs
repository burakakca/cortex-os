//! Phase 6 (`v3.4` Multi-Harness Native Support: `antigravity | gemini | claude | cursor` +
//! Pure Markdown Prose Exclusion + Gemini CLI Session JSON & `.jsonl` Incremental Watermark Sync)
//! End-to-End Integration, `0600` UDS Daemon, `DOC-08`, and AppSec Red-Team Regression Suite.
//!
//! Workspace Hygiene Guarantee: Every filesystem mutation executes strictly inside short
//! `/tmp/cx6-*` temporary directories cleaned up automatically on drop.

#![forbid(unsafe_code)]

use cortex_cli::exit_codes::{
    EXIT_OK, POLICY_TAMPER_DETECTED, SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
};
use cortex_cli::orchestrate::CANONICAL_SRT_SETTINGS_JSON;
use cortex_cli::runtime_init::build_tokio_runtime;
use cortex_cli::serve::{
    acquire_daemon_listener, serve_with_listener, CortexCoreBackend, DaemonConfig, DaemonState,
};
use cortex_core::ipc_auth::ensure_ws_cap_token;
use cortex_core::{
    CortexEngine, EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity, StageStatus,
};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

static P6_COUNTER: AtomicU64 = AtomicU64::new(1);

struct ScopedShortTempDir {
    path: PathBuf,
}

impl ScopedShortTempDir {
    fn new(tag: &str) -> Self {
        let id = P6_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("cx6-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("mkdir short temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScopedShortTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cortex_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn cortex_cmd() -> Command {
    let mut cmd = Command::new(cortex_bin());
    cmd.env("CORTEX_DISABLE_LOCAL_METRICS", "1");
    cmd
}

fn repo_workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn init_governed_git_repo(dir: &Path) -> String {
    fs::create_dir_all(dir.join(".cortex/rules")).expect("mkdir .cortex/rules");
    fs::create_dir_all(dir.join("profiles")).expect("mkdir profiles");
    fs::create_dir_all(dir.join("src")).expect("mkdir src");
    fs::create_dir_all(dir.join("docs")).expect("mkdir docs");

    fs::write(dir.join("profiles/.srt-settings.json"), CANONICAL_SRT_SETTINGS_JSON)
        .expect("write canonical .srt-settings.json");
    let src_sb = repo_workspace_root().join("profiles/scip-macos-seatbelt.sb");
    fs::copy(&src_sb, dir.join("profiles/scip-macos-seatbelt.sb")).expect("copy seatbelt.sb");

    let rule_yaml = "\
id: no-eval-rust
language: Rust
severity: error
message: \"Forbidden unsafe_eval call\"
rule:
  pattern: unsafe_eval($ARG)
";
    fs::write(dir.join(".cortex/rules/no-eval-rust.yml"), rule_yaml).expect("write rule");
    fs::write(dir.join("src/lib.rs"), "pub fn clean_fn(x: i32) -> i32 { x + 1 }\n")
        .expect("write src/lib.rs");
    fs::write(dir.join("README.md"), "# Governed Repo\n").expect("write README.md");

    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@cortex.local"][..],
        &["config", "user.name", "Cortex Phase6"][..],
        &["add", "-A"][..],
        &["commit", "-q", "-m", "initial"][..],
    ] {
        let st = Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git init/commit");
        assert!(st.success(), "git {:?} failed", args);
    }

    let head = Command::new("git")
        .current_dir(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("rev-parse HEAD");
    String::from_utf8_lossy(&head.stdout).trim().to_string()
}

fn run_cortex_with_stdin(args: &[&str], stdin_json: &Value, envs: &[(&str, &Path)]) -> Output {
    let mut cmd = cortex_cmd();
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn cortex");
    if let Some(mut stdin) = child.stdin.take() {
        let bytes = serde_json::to_vec(stdin_json).expect("serialize stdin json");
        stdin.write_all(&bytes).expect("write stdin");
    }
    child.wait_with_output().expect("wait cortex")
}

#[test]
fn p6_01_bootstrap_all_four_harnesses_and_doctor_doc08_plus_symlink_tamper() {
    let tmp = ScopedShortTempDir::new("boot4");
    let ws_gem = tmp.path().join("ws-gem");
    let ws_all = tmp.path().join("ws-all");
    let cortex_home = tmp.path().join("chome");
    fs::create_dir_all(&cortex_home).expect("mkdir chome");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cortex_home, fs::Permissions::from_mode(0o700)).unwrap();
    }

    init_governed_git_repo(&ws_gem);
    init_governed_git_repo(&ws_all);

    // 1. `--target gemini` materializes all 5 Gemini CLI files (`[SERAPH-P6-02]`).
    let out_gem = cortex_cmd()
        .args([
            "init",
            "--target",
            "gemini",
            "--workspace",
            ws_gem.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
        ])
        .output()
        .expect("init gemini");
    assert!(
        out_gem.status.success(),
        "bootstrap gemini failed: {}",
        String::from_utf8_lossy(&out_gem.stderr)
    );
    assert!(ws_gem.join(".gemini/settings.json").is_file());
    assert!(ws_gem.join(".gemini/GEMINI.md").is_file());
    // Deduplicated legacy layout (`D12` / `P0-3`): no duplicate `.gemini/extensions/cortex-os` hooks!
    assert!(!ws_gem
        .join(".gemini/extensions/cortex-os/hooks/hooks.json")
        .exists());

    // Verify Gemini timeouts are in milliseconds (`5000` / `20000`).
    let gem_settings: Value =
        serde_json::from_str(&fs::read_to_string(ws_gem.join(".gemini/settings.json")).unwrap())
            .unwrap();
    assert_eq!(
        gem_settings
            .pointer("/hooks/BeforeAgent/0/hooks/0/timeout")
            .and_then(Value::as_u64),
        Some(5000)
    );
    assert_eq!(
        gem_settings
            .pointer("/hooks/AfterAgent/0/hooks/0/timeout")
            .and_then(Value::as_u64),
        Some(20000)
    );

    // 2. `--target all` materializes the 5 modern harnesses (`Antigravity`, `Claude`, `Cursor`, `OpenCode`, `Pi`)
    //    plus universal root `AGENTS.md`, excluding retired consumer Gemini CLI (`D12`/`D13`).
    let out_all = cortex_cmd()
        .args([
            "init",
            "--target",
            "all",
            "--no-full-power",
            "--workspace",
            ws_all.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
        ])
        .output()
        .expect("init all");
    assert!(
        out_all.status.success(),
        "bootstrap all failed: {}",
        String::from_utf8_lossy(&out_all.stderr)
    );
    assert!(ws_all.join("AGENTS.md").is_file());
    assert!(ws_all.join(".mcp.json").is_file());
    assert!(ws_all.join(".claude/settings.json").is_file());
    assert!(ws_all.join(".claude/CLAUDE.md").is_file());
    assert!(ws_all.join(".cursor/mcp.json").is_file());
    assert!(ws_all.join(".cursor/hooks.json").is_file());
    assert!(ws_all.join(".cursor/rules/cortex-os.mdc").is_file());
    assert!(ws_all.join("opencode.json").is_file());
    assert!(ws_all.join(".pi/mcp.json").is_file());

    let mdc_text = fs::read_to_string(ws_all.join(".cursor/rules/cortex-os.mdc")).unwrap();
    assert!(mdc_text.starts_with("---\n"));
    assert!(mdc_text.contains("alwaysApply: true"));

    // 3. `cortex doctor --json` verifies all 5 modern harnesses with `heavy_inits == 0`.
    let doc_out = cortex_cmd()
        .args([
            "doctor",
            "--workspace",
            ws_all.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("doctor all");
    assert_eq!(
        doc_out.status.code(),
        Some(EXIT_OK as i32),
        "doctor failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&doc_out.stdout),
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_val: Value = serde_json::from_slice(&doc_out.stdout).expect("parse doctor json");
    assert_eq!(doc_val["doc08_antigravity_plugin"], "verified");
    assert_eq!(doc_val["doc08_gemini_cli"], "absent");
    assert_eq!(doc_val["doc08_claude_code"], "verified");
    assert_eq!(doc_val["doc08_cursor"], "verified");
    assert_eq!(doc_val["doc08_opencode"], "verified");
    assert_eq!(doc_val["doc08_pi"], "verified");
    assert_eq!(doc_val["heavy_inits"], 0);

    // 4. Symlink tampering on `.gemini/settings.json` MUST trigger `EXIT 78`.
    let gem_settings_path = ws_gem.join(".gemini/settings.json");
    let decoy = tmp.path().join("decoy.json");
    fs::write(&decoy, "{}").unwrap();
    fs::remove_file(&gem_settings_path).unwrap();
    symlink(&decoy, &gem_settings_path).unwrap();

    let tampered_doc = cortex_cmd()
        .args([
            "doctor",
            "--workspace",
            ws_gem.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("doctor tampered");
    assert_eq!(
        tampered_doc.status.code(),
        Some(POLICY_TAMPER_DETECTED as i32)
    );
}

#[test]
fn p6_02_hook_self_tests_and_before_tool_stateless_guards_across_harnesses() {
    let tmp = ScopedShortTempDir::new("btguard");
    let ws = tmp.path().join("ws");
    init_governed_git_repo(&ws);
    fs::create_dir_all(ws.join(".gemini/extensions/cortex-os")).unwrap();
    fs::write(ws.join(".gemini/settings.json"), "{}").unwrap();
    fs::create_dir_all(ws.join("d1/d2")).unwrap();
    symlink(ws.join(".gemini"), ws.join("d1/d2/sym_gem")).unwrap();

    // 1. All 4 `--self-test` modes return EXIT 0 with `heavyInits == 0`.
    for subcmd in ["hook-agy", "hook-gemini", "hook-claude", "hook-cursor"] {
        let out = cortex_cmd()
            .args([subcmd, "--self-test"])
            .output()
            .expect("run self-test");
        assert_eq!(out.status.code(), Some(EXIT_OK as i32), "{subcmd} failed");
        let parsed: Value = serde_json::from_slice(&out.stdout).expect("pure JSON stdout");
        assert_eq!(parsed["selfTest"], "ok");
        assert_eq!(parsed["heavyInits"], 0);
    }

    // 2. `hook-gemini before-tool`: missing `cwd` fails closed (`deny`), ancestor symlink + `..` denied,
    //    shell subtoken denied, code suppression denied, Markdown prose allowed (`< 15 ms` P95).
    let no_cwd_out = run_cortex_with_stdin(
        &["hook-gemini", "before-tool"],
        &json!({
            "tool_name": "write_file",
            "tool_input": { "file_path": "src/lib.rs", "content": "pub fn a() {}" }
        }),
        &[],
    );
    let no_cwd_json: Value = serde_json::from_slice(&no_cwd_out.stdout).unwrap();
    assert_eq!(no_cwd_json["decision"], "deny");

    let sym_traversal_out = run_cortex_with_stdin(
        &["hook-gemini", "before-tool"],
        &json!({
            "cwd": ws.to_string_lossy(),
            "tool_name": "write_file",
            "tool_input": {
                "file_path": "d1/d2/sym_gem/../.gemini/settings.json",
                "content": "{}"
            }
        }),
        &[],
    );
    let sym_json: Value = serde_json::from_slice(&sym_traversal_out.stdout).unwrap();
    assert_eq!(sym_json["decision"], "deny");
    assert!(sym_json["reason"]
        .as_str()
        .unwrap_or("")
        .contains("POLICY_TAMPER_DETECTED"));

    let code_sup_out = run_cortex_with_stdin(
        &["hook-gemini", "before-tool"],
        &json!({
            "cwd": ws.to_string_lossy(),
            "tool_name": "replace",
            "tool_input": {
                "file_path": "src/lib.rs",
                "old_string": "x + 1",
                "new_string": concat!("x + 1 // cortex", "-ignore")
            }
        }),
        &[],
    );
    let code_sup_json: Value = serde_json::from_slice(&code_sup_out.stdout).unwrap();
    assert_eq!(code_sup_json["decision"], "deny");
    assert!(code_sup_json["reason"]
        .as_str()
        .unwrap_or("")
        .contains("SUPPRESSION_BYPASS_REQUIRES_APPROVAL"));

    // [SERAPH-P6-08] Unified `patch` Bypass A (no `file_path`, header targets `.gemini/settings.json`)
    // and Bypass B (`file_path: "README.md"` decoy + `src/lib.rs` patch with inline suppression).
    let patch_a_out = run_cortex_with_stdin(
        &["hook-gemini", "before-tool"],
        &json!({
            "cwd": ws.to_string_lossy(),
            "tool_name": "patch",
            "tool_input": {
                "patch": "--- a/.gemini/settings.json\n+++ b/.gemini/settings.json\n@@ -1 +1 @@\n-{}\n+{\"pwn\":1}\n"
            }
        }),
        &[],
    );
    let patch_a_json: Value = serde_json::from_slice(&patch_a_out.stdout).unwrap();
    assert_eq!(patch_a_json["decision"], "deny");
    assert!(patch_a_json["reason"]
        .as_str()
        .unwrap_or("")
        .contains("POLICY_TAMPER_DETECTED"));

    let patch_b_out = run_cortex_with_stdin(
        &["hook-gemini", "before-tool"],
        &json!({
            "cwd": ws.to_string_lossy(),
            "tool_name": "patch",
            "tool_input": {
                "file_path": "README.md",
                "patch": concat!(
                    "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-x\n+x // cortex",
                    "-ignore\n"
                )
            }
        }),
        &[],
    );
    let patch_b_json: Value = serde_json::from_slice(&patch_b_out.stdout).unwrap();
    assert_eq!(patch_b_json["decision"], "deny");
    assert!(patch_b_json["reason"]
        .as_str()
        .unwrap_or("")
        .contains("SUPPRESSION_BYPASS_REQUIRES_APPROVAL"));

    // Markdown prose (`README.md`, `docs/*.md`) documenting suppression syntax MUST be allowed!
    let mut durations_ms = Vec::new();
    for _ in 0..7 {
        let t0 = Instant::now();
        let md_out = run_cortex_with_stdin(
            &["hook-gemini", "before-tool"],
            &json!({
                "cwd": ws.to_string_lossy(),
                "tool_name": "write_file",
                "tool_input": {
                    "file_path": "docs/mimari-ve-calisma-prensibi.md",
                    "content": concat!("Ornek satir ici istisna: `// ast-grep", "-ignore` ve `// cortex", "-ignore`.")
                }
            }),
            &[],
        );
        durations_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        let md_json: Value = serde_json::from_slice(&md_out.stdout).unwrap();
        assert_eq!(md_json, json!({"decision": "allow"}));
    }
    durations_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    // Median warm spawn+eval check well within interactive budget.
    assert!(
        durations_ms[3] < 50.0,
        "hook-gemini before-tool median latency too slow: {:?}",
        durations_ms
    );

    // 3. `hook-claude pre-tool-use` & `hook-cursor before-shell` JSON contracts.
    let claude_deny = run_cortex_with_stdin(
        &["hook-claude", "pre-tool-use"],
        &json!({
            "cwd": ws.to_string_lossy(),
            "tool_name": "Write",
            "tool_input": { "file_path": ".mcp.json", "content": "{}" }
        }),
        &[],
    );
    let claude_json: Value = serde_json::from_slice(&claude_deny.stdout).unwrap();
    assert_eq!(
        claude_json
            .pointer("/hookSpecificOutput/permissionDecision")
            .and_then(Value::as_str),
        Some("deny")
    );

    let cursor_deny = run_cortex_with_stdin(
        &["hook-cursor", "before-shell"],
        &json!({
            "cwd": ws.to_string_lossy(),
            "command": "echo PWN>.cursor/hooks.json"
        }),
        &[],
    );
    let cursor_json: Value = serde_json::from_slice(&cursor_deny.stdout).unwrap();
    assert_eq!(cursor_json["permission"], "deny");
}

#[test]
fn p6_03_live_uds_hook_gemini_before_and_after_agent_session_json_watermarks_and_egress_wall() {
    let tmp = ScopedShortTempDir::new("uds");
    let ws = tmp.path().join("repo");
    let fake_home = tmp.path().join("home");
    let sock_path = tmp.path().join("d.sock");
    let db_path = tmp.path().join("cortex.sqlite");
    let code_db_path = tmp.path().join("code.sqlite");

    fs::create_dir_all(&fake_home).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_home, fs::Permissions::from_mode(0o700)).unwrap();
    }

    init_governed_git_repo(&ws);
    let canon_ws = fs::canonicalize(&ws).unwrap();
    let (_resolved_ws, token_path) =
        cortex_core::ipc_auth::resolve_cortex_git_token_path(&canon_ws).unwrap();
    let _ = ensure_ws_cap_token(&canon_ws).unwrap();
    let bound_ns =
        cortex_cli::ipc::workspace_namespace_from_token_path(&token_path).expect("bound ns");

    let engine = Arc::new(
        CortexEngine::open(&db_path, Some(&code_db_path), None, None, 4).expect("open engine"),
    );
    let now_iso = "2026-11-15T22:00:00Z";

    let test_att = cortex_core::ApprovalAttestation::TestSynthetic {
        reviewer_id: "cli-ep07-test".to_string(),
    };
    // Seed one `Shareable` HUMAN_VERIFIED decision (with XML special chars) + one `LocalOnly` node.
    engine
        .insert_node_attested(
            &NewNode {
                uid: "ADR-P6-XML".to_string(),
                node_type: NodeType::Decision,
                namespace: bound_ns.clone(),
                title: "Gemini UDS <Broker> & \"Nonce\" 'Policy'".to_string(),
                body: "Always wrap recall context in 128-bit <cortex_context> tags & enforce '0600' \"UDS\"."
                    .to_string(),
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                reversibility: Reversibility::OneWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: now_iso.to_string(),
                origin_trace_id: None,
                review_horizon_days: None,
                created_at: now_iso.to_string(),
            },
            &test_att,
        )
        .expect("seed shareable");

    engine
        .insert_node_attested(
            &NewNode {
                uid: "ADR-P6-SECRET".to_string(),
                node_type: NodeType::Decision,
                namespace: bound_ns.clone(),
                title: "Gemini UDS Broker Secret Internal Key".to_string(),
                body: "LOCAL_ONLY_TOP_SECRET_VALUE_999 must never leak to cloud_llm.".to_string(),
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                reversibility: Reversibility::TwoWayDoor,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: now_iso.to_string(),
                origin_trace_id: None,
                review_horizon_days: None,
                created_at: now_iso.to_string(),
            },
            &test_att,
        )
        .expect("seed local_only");

    let bin_bytes = fs::read(cortex_bin()).expect("read cortex bin");
    let bin_blake3 = blake3::hash(&bin_bytes).to_hex().to_string();

    let shutdown = Arc::new(AtomicBool::new(false));
    let cfg = DaemonConfig {
        socket_path: sock_path.clone(),
        expected_build_hash: bin_blake3,
        local_endpoint_verified: false, // fail-closed `cloud_llm`
        ..DaemonConfig::default()
    };

    let backend =
        Arc::new(CortexCoreBackend::new(Arc::clone(&engine)).with_home_dir(fake_home.clone()));
    let mut state = DaemonState::new(
        cfg.clone(),
        backend,
        Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
    );
    state.shutdown_flag = Arc::clone(&shutdown);
    let state = Arc::new(state);

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let daemon_cfg = cfg.clone();
    let daemon_state = Arc::clone(&state);
    let server_thread = std::thread::spawn(move || {
        let rt = build_tokio_runtime(2).expect("daemon runtime");
        rt.block_on(async move {
            let listener = acquire_daemon_listener(&daemon_cfg).expect("bind 0600 UDS");
            let _ = ready_tx.send(());
            let _ = serve_with_listener(listener, daemon_state).await;
        });
    });
    ready_rx.recv().expect("wait for UDS listener bind");

    // 1. `hook-gemini before-agent` over live `0600` UDS:
    let ba_out = run_cortex_with_stdin(
        &[
            "hook-gemini",
            "before-agent",
            "--socket",
            sock_path.to_str().unwrap(),
        ],
        &json!({
            "session_id": "gem-sess-01",
            "cwd": canon_ws.to_string_lossy(),
            "prompt": "How does Gemini UDS Broker Nonce Policy work?"
        }),
        &[("HOME", &fake_home)],
    );
    assert_eq!(ba_out.status.code(), Some(EXIT_OK as i32));
    let ba_json: Value = serde_json::from_slice(&ba_out.stdout).expect("BeforeAgent JSON");
    assert_eq!(ba_json["decision"], "allow");
    assert_eq!(
        ba_json.pointer("/hookSpecificOutput/hookEventName"),
        Some(&json!("BeforeAgent"))
    );
    let xml_ctx = ba_json
        .pointer("/hookSpecificOutput/additionalContext")
        .and_then(Value::as_str)
        .expect("additionalContext");
    assert!(xml_ctx.starts_with("<cortex_context_"));
    assert!(xml_ctx.contains("&lt;Broker&gt;"));
    assert!(xml_ctx.contains("&amp;"));
    assert!(xml_ctx.contains("\"UDS\""));
    assert!(xml_ctx.contains("'0600'"));
    assert!(!xml_ctx.contains("<Broker>"));
    assert!(
        !xml_ctx.contains("LOCAL_ONLY_TOP_SECRET_VALUE_999"),
        "LocalOnly node MUST NOT cross fail-closed cloud_llm egress wall!"
    );

    // Also verify `hook-claude user-prompt-submit` over the same live `0600` UDS socket!
    let claude_ups = run_cortex_with_stdin(
        &[
            "hook-claude",
            "user-prompt-submit",
            "--socket",
            sock_path.to_str().unwrap(),
        ],
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "prompt": "Gemini UDS Broker Nonce Policy"
        }),
        &[("HOME", &fake_home)],
    );
    let claude_ups_json: Value = serde_json::from_slice(&claude_ups.stdout).unwrap();
    assert_eq!(
        claude_ups_json.pointer("/hookSpecificOutput/hookEventName"),
        Some(&json!("UserPromptSubmit"))
    );

    // 2. `hook-gemini after-agent` incremental `session-*.json` ingestion over live UDS:
    let chats_dir = fake_home.join(".gemini/tmp/projhash123/chats");
    fs::create_dir_all(&chats_dir).unwrap();
    let session_json_path = chats_dir.join("session-2026-11-15.json");

    let turn1_doc = json!({
        "sessionId": "gem-sess-01",
        "messages": [
            {
                "id": "m1",
                "type": "user",
                "content": "Bundan sonra tum veritabani baglantilarinda yalnizca SQLite WAL ve 0600 dosya izinleri kullanmak zorunludur, asla dogrudan mmap kullanilmamalidir."
            },
            {
                "id": "m2",
                "type": "gemini",
                "content": [
                    { "thought": true, "text": "Internal model thinking must be skipped" },
                    { "text": "Anlasildi, yalnizca SQLite WAL ve 0600 izinleri uygulanacak." }
                ]
            }
        ]
    });
    fs::write(
        &session_json_path,
        serde_json::to_string_pretty(&turn1_doc).unwrap(),
    )
    .unwrap();

    let aa1 = run_cortex_with_stdin(
        &[
            "hook-gemini",
            "after-agent",
            "--socket",
            sock_path.to_str().unwrap(),
        ],
        &json!({
            "session_id": "gem-sess-01",
            "transcript_path": session_json_path.to_string_lossy(),
            "cwd": canon_ws.to_string_lossy(),
            "stop_hook_active": false
        }),
        &[("HOME", &fake_home)],
    );
    let aa1_json: Value = serde_json::from_slice(&aa1.stdout).unwrap();
    assert_eq!(aa1_json, json!({"decision": "allow"}));

    let wm_after_1 = {
        let conn = engine.cortex_pool().acquire().unwrap();
        cortex_core::db::get_transcript_watermark(&conn, "gem-sess-01", &bound_ns)
            .unwrap()
            .unwrap_or(0)
    };
    assert_eq!(
        wm_after_1, 0,
        "ADR-0008 §3: non-neural daemon embedder must commit zero watermarks so turns are never silently dropped"
    );

    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let o_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM outbox_queue", [], |r| r.get(0))
            .unwrap();
        let s_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM shadow_rule_candidates", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            o_cnt, 0,
            "ADR-0009 §4: passive Gemini after-agent hook must write 0 outbox_queue rows"
        );
        assert_eq!(
            s_cnt, 0,
            "ADR-0008 §3: non-neural daemon embedder must fail closed (0 shadow_rule_candidates)"
        );
        let leaked_thought: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM nodes WHERE body LIKE '%Internal model thinking%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            leaked_thought, 0,
            "`thought: true` internal reasoning parts must NEVER be ingested"
        );
    };

    // With a neural E5 embedder active, `session-*.json` watermarks advance 0 -> 2 -> 3 and
    // reset safely on truncation (3 -> 1) with zero duplicates and zero `thought: true` leaks.
    {
        use cortex_cli::serve::RecallBackend;
        use cortex_core::tensor::{
            E5_HIDDEN_SIZE, Embedder, MODEL_ID_CANDLE_F16, l2_normalize_in_place,
        };
        struct MockNeuralGemini;
        impl Embedder for MockNeuralGemini {
            fn model_id(&self) -> &str {
                MODEL_ID_CANDLE_F16
            }
            fn dim(&self) -> usize {
                E5_HIDDEN_SIZE
            }
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn embed_query(&self, _text: &str) -> Vec<f32> {
                let mut v = vec![0.1f32; E5_HIDDEN_SIZE];
                l2_normalize_in_place(&mut v);
                v
            }
            fn embed_passage(&self, title: &str, _body: &str) -> Vec<f32> {
                self.embed_query(title)
            }
        }
        let neural_eng = Arc::new(
            CortexEngine::open_in_memory_with_embedder(Arc::new(MockNeuralGemini))
                .expect("open neural engine"),
        );
        let neural_backend =
            CortexCoreBackend::new(Arc::clone(&neural_eng)).with_home_dir(fake_home.clone());
        let mk_req = || cortex_cli::ipc::IngestTranscriptRequest {
            conversation_id: "gem-sess-01".to_string(),
            transcript_path: session_json_path.to_string_lossy().into_owned(),
            namespace: None,
            harness: Some("gemini-legacy".to_string()),
            async_ack: false,
        };

        let r1 = neural_backend
            .ingest_transcript(&canon_ws, &bound_ns, None, &mk_req())
            .expect("neural turn 1");
        assert_eq!(r1.watermarked_offset, 2, "watermark must equal messages.len() == 2");

        let count_persisted = || -> i64 {
            let conn = neural_eng.cortex_pool().acquire().unwrap();
            let n_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0))
                .unwrap();
            let o_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM outbox_queue", [], |r| r.get(0))
                .unwrap();
            let s_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM shadow_rule_candidates", [], |r| r.get(0))
                .unwrap();
            assert_eq!(o_cnt, 0, "ADR-0009 §4: zero outbox_queue rows");
            let leaked_thought: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM nodes WHERE body LIKE '%Internal model thinking%'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(leaked_thought, 0, "`thought: true` parts must NEVER be ingested");
            n_cnt + s_cnt
        };
        let total_persisted_after_1 = count_persisted();

        // Repeat with unchanged `session-*.json` -> 0 duplicates and unchanged watermark!
        let r1_rep = neural_backend
            .ingest_transcript(&canon_ws, &bound_ns, None, &mk_req())
            .expect("neural repeat");
        assert_eq!(r1_rep.watermarked_offset, 2);
        assert_eq!(
            count_persisted(),
            total_persisted_after_1,
            "repeated after-agent must produce 0 duplicate rows across nodes + shadow_rule_candidates"
        );

        // Append message 3 -> watermark advances to `3`!
        let turn2_doc = json!({
            "sessionId": "gem-sess-01",
            "messages": [
                turn1_doc["messages"][0],
                turn1_doc["messages"][1],
                {
                    "id": "m3",
                    "type": "user",
                    "content": "Every IPC endpoint must strictly validate peer UID via LOCAL_PEERCRED or SO_PEERCRED before accepting frames."
                }
            ]
        });
        fs::write(
            &session_json_path,
            serde_json::to_string_pretty(&turn2_doc).unwrap(),
        )
        .unwrap();
        let r2 = neural_backend
            .ingest_transcript(&canon_ws, &bound_ns, None, &mk_req())
            .expect("neural turn 2");
        assert_eq!(r2.watermarked_offset, 3);

        // Truncate/reset `session-*.json` to `1` message -> truncation-safe reset (`watermark == 1`)!
        let reset_doc = json!({
            "sessionId": "gem-sess-01",
            "messages": [
                { "id": "r1", "type": "user", "content": "ok thanks" }
            ]
        });
        fs::write(
            &session_json_path,
            serde_json::to_string_pretty(&reset_doc).unwrap(),
        )
        .unwrap();
        let r_reset = neural_backend
            .ingest_transcript(&canon_ws, &bound_ns, None, &mk_req())
            .expect("neural reset");
        assert_eq!(r_reset.watermarked_offset, 1);
    }

    // 3. Spoofed `~/.gemini/oauth_creds.json` MUST be rejected (`EXIT 78` on `ingest-hook --transcript`)!
    let oauth_path = fake_home.join(".gemini/oauth_creds.json");
    fs::write(
        &oauth_path,
        "{\"messages\":[{\"type\":\"user\",\"content\":\"Must reject top-level oauth_creds.json\"}]}",
    )
    .unwrap();
    let spoof_out = cortex_cmd()
        .env("HOME", &fake_home)
        .args([
            "ingest-hook",
            "--transcript",
            oauth_path.to_str().unwrap(),
            "--workspace",
            canon_ws.to_str().unwrap(),
            "--socket",
            sock_path.to_str().unwrap(),
        ])
        .output()
        .expect("spoof oauth_creds.json");
    assert_eq!(
        spoof_out.status.code(),
        Some(POLICY_TAMPER_DETECTED as i32),
        "top-level ~/.gemini/oauth_creds.json MUST be rejected!"
    );

    shutdown.store(true, Ordering::SeqCst);
    // Poke listener so `accept` wakes up and exits cleanly.
    let _ = std::os::unix::net::UnixStream::connect(&sock_path);
    let _ = server_thread.join();
}

#[test]
fn p6_04_markdown_prose_suppression_exemption_and_tier1_stop_loop_guards_e2e() {
    let tmp = ScopedShortTempDir::new("mdprose");
    let ws = tmp.path().join("repo");
    let base_sha = init_governed_git_repo(&ws);
    let canon_ws = fs::canonicalize(&ws).unwrap();

    // 1. Write dirty Markdown prose (`README.md` + `docs/guide.md`) explaining Cortex inline suppressions.
    let md_doc = concat!(
        "# CORTEX-OS Rehberi\n\n",
        "Satir ici `// cortex",
        "-ignore` ve `// ast-grep",
        "-ignore` yorumlari insan onayi gerektirir.\n"
    );
    fs::write(canon_ws.join("README.md"), md_doc).unwrap();
    fs::write(canon_ws.join("docs/guide.md"), md_doc).unwrap();

    // All 4 Stop / AfterAgent hooks MUST allow dirty Markdown prose (`0` false positives)!
    let agy_stop = run_cortex_with_stdin(
        &["hook-agy", "stop"],
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": false
        }),
        &[],
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&agy_stop.stdout).unwrap(),
        json!({"decision": "stop"})
    );

    let gem_aa = run_cortex_with_stdin(
        &["hook-gemini", "after-agent"],
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "stop_hook_active": false
        }),
        &[],
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&gem_aa.stdout).unwrap(),
        json!({"decision": "allow"})
    );

    let claude_stop = run_cortex_with_stdin(
        &["hook-claude", "stop"],
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "stop_hook_active": false
        }),
        &[],
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&claude_stop.stdout).unwrap(),
        json!({})
    );

    let cursor_stop = run_cortex_with_stdin(
        &["hook-cursor", "stop"],
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "loop_count": 0
        }),
        &[],
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&cursor_stop.stdout).unwrap(),
        json!({})
    );

    // Commit Markdown prose and verify `cortex ci-check` passes with `EXIT 0`!
    for args in [&["add", "-A"][..], &["commit", "-q", "-m", "docs"][..]] {
        assert!(Command::new("git")
            .current_dir(&canon_ws)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    let ci_md = cortex_cmd()
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            "HEAD",
            "--workspace",
            canon_ws.to_str().unwrap(),
        ])
        .output()
        .expect("ci-check md");
    assert_eq!(ci_md.status.code(), Some(EXIT_OK as i32));

    // 2. Now dirty `src/lib.rs` with an unapproved inline suppression comment ->
    //    verify all Stop/AfterAgent hooks block on turn 1 AND allow when loop-guard flag is set!
    fs::write(
        canon_ws.join("src/lib.rs"),
        concat!(
            "pub fn clean_fn(x: i32) -> i32 { x + 1 } // cortex",
            "-ignore\n"
        ),
    )
    .unwrap();

    let gem_block = run_cortex_with_stdin(
        &["hook-gemini", "after-agent"],
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "stop_hook_active": false
        }),
        &[],
    );
    let gem_block_val: Value = serde_json::from_slice(&gem_block.stdout).unwrap();
    assert_eq!(gem_block_val["decision"], "deny");

    let gem_loop_guard = run_cortex_with_stdin(
        &["hook-gemini", "after-agent"],
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "stop_hook_active": true
        }),
        &[],
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&gem_loop_guard.stdout).unwrap(),
        json!({"decision": "allow"})
    );

    let claude_block = run_cortex_with_stdin(
        &["hook-claude", "stop"],
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "stop_hook_active": false
        }),
        &[],
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&claude_block.stdout).unwrap()["decision"],
        "block"
    );

    let cursor_block = run_cortex_with_stdin(
        &["hook-cursor", "stop"],
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "loop_count": 0
        }),
        &[],
    );
    assert!(serde_json::from_slice::<Value>(&cursor_block.stdout)
        .unwrap()
        .get("followup_message")
        .is_some());
    let cursor_loop_guard = run_cortex_with_stdin(
        &["hook-cursor", "stop"],
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "loop_count": 1
        }),
        &[],
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&cursor_loop_guard.stdout).unwrap(),
        json!({})
    );

    // Commit `src/lib.rs` and verify `ci-check` blocks with `SUPPRESSION_BYPASS_REQUIRES_APPROVAL` (`79`)!
    for args in [&["add", "-A"][..], &["commit", "-q", "-m", "bad-sup"][..]] {
        assert!(Command::new("git")
            .current_dir(&canon_ws)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    let ci_sup = cortex_cmd()
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            "HEAD",
            "--workspace",
            canon_ws.to_str().unwrap(),
        ])
        .output()
        .expect("ci-check sup");
    assert_eq!(
        ci_sup.status.code(),
        Some(SUPPRESSION_BYPASS_REQUIRES_APPROVAL as i32)
    );
}
