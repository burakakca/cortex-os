//! Wave A Step A7 End-to-End Regression Suite (`DF-314-08`, `DF-314-09` metrics,
//! `DF-314-27` stop_continue, `DF-314-32` `.jsonl.prev`, `DF-314-43` passive Stop transcript sync).

#![forbid(unsafe_code)]

use cortex_cli::exit_codes::{EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_cli::quality_metrics::{
    append_quality_metric_to_path, current_unix_secs, prev_metrics_path, QualityMetricEvent,
};
use cortex_cli::runtime_init::build_tokio_runtime;
use cortex_cli::serve::{
    acquire_daemon_listener, serve_with_listener, CortexCoreBackend, DaemonConfig, DaemonState,
};
use cortex_core::ipc_auth::ensure_ws_cap_token;
use cortex_core::CortexEngine;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

static A7_COUNTER: AtomicU64 = AtomicU64::new(1);

struct ScopedShortTempDir {
    path: PathBuf,
}

impl ScopedShortTempDir {
    fn new(tag: &str) -> Self {
        let id = A7_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("cxa7-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create short temp dir");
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

fn init_clean_git_repo(dir: &Path) {
    fs::create_dir_all(dir.join("src")).expect("mkdir src");
    fs::write(dir.join("src/lib.rs"), "pub fn ok(x: i32) -> i32 { x + 1 }\n").expect("write lib.rs");
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "a7@cortex.local"][..],
        &["config", "user.name", "Cortex A7"][..],
        &["add", "-A"][..],
        &["commit", "-q", "-m", "initial"][..],
    ] {
        let st = Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .expect("git init/commit");
        assert!(st.success(), "git {args:?} failed");
    }
}

fn init_private_cortex_home(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir cortex home");
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    // Seed an empty sentinel `cortex.sqlite` so `initialized_home == true`.
    fs::write(dir.join("cortex.sqlite"), b"").expect("seed cortex.sqlite");
}

fn run_hook_stdin(
    args: &[&str],
    payload: &Value,
    home: &Path,
    cortex_home: Option<&Path>,
    local_metrics_opt_in: bool,
    disable_metrics: bool,
) -> Output {
    let mut cmd = Command::new(cortex_bin());
    cmd.args(args)
        .env("HOME", home)
        .env_remove("CORTEX_HOME")
        .env_remove("CORTEX_LOCAL_METRICS")
        .env_remove("CORTEX_DISABLE_LOCAL_METRICS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(ch) = cortex_home {
        cmd.env("CORTEX_HOME", ch);
    }
    if local_metrics_opt_in {
        cmd.env("CORTEX_LOCAL_METRICS", "1");
    }
    if disable_metrics {
        cmd.env("CORTEX_DISABLE_LOCAL_METRICS", "1");
    }
    let mut child = cmd.spawn().expect("spawn cortex hook");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(serde_json::to_string(payload).unwrap().as_bytes())
        .expect("write hook stdin");
    child.wait_with_output().expect("wait cortex hook")
}

fn read_metric_lines(path: &Path) -> Vec<QualityMetricEvent> {
    if !path.exists() {
        return Vec::new();
    }
    fs::read_to_string(path)
        .expect("read metrics.jsonl")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse QualityMetricEvent"))
        .collect()
}

#[test]
fn df314_08_debug_binary_isolates_default_cortex_home_and_allows_isolated_or_opt_in() {
    let tmp = ScopedShortTempDir::new("iso");
    let ws = tmp.path().join("ws");
    let fake_home = tmp.path().join("home");
    let default_ch = fake_home.join(".cortex");
    let isolated_ch = tmp.path().join("isolated-ch");

    init_clean_git_repo(&ws);
    init_private_cortex_home(&default_ch);
    init_private_cortex_home(&isolated_ch);

    let default_metrics = default_ch.join("metrics.jsonl");
    let isolated_metrics = isolated_ch.join("metrics.jsonl");
    let payload = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "edit_file", "args": { "Path": "src/lib.rs", "Replacement": "pub fn ok() {}" } }
    });

    // 1. Debug binary with unset CORTEX_HOME MUST write 0 lines to $HOME/.cortex/metrics.jsonl!
    let out1 = run_hook_stdin(
        &["hook-agy", "pre-tool-use"],
        &payload,
        &fake_home,
        None,
        false,
        false,
    );
    assert_eq!(out1.status.code(), Some(EXIT_OK as i32));
    assert!(
        read_metric_lines(&default_metrics).is_empty(),
        "debug binary with unset CORTEX_HOME must write 0 lines to default $HOME/.cortex/metrics.jsonl"
    );

    // 2. Debug binary with explicit CORTEX_HOME=$HOME/.cortex MUST STILL write 0 lines!
    let out2 = run_hook_stdin(
        &["hook-agy", "pre-tool-use"],
        &payload,
        &fake_home,
        Some(&default_ch),
        false,
        false,
    );
    assert_eq!(out2.status.code(), Some(EXIT_OK as i32));
    assert!(
        read_metric_lines(&default_metrics).is_empty(),
        "debug binary with CORTEX_HOME=$HOME/.cortex must write 0 lines"
    );

    // 3. Isolated non-default CORTEX_HOME=<tmp> (with CORTEX_DISABLE_LOCAL_METRICS unset) writes normally!
    let out3 = run_hook_stdin(
        &["hook-agy", "pre-tool-use"],
        &payload,
        &fake_home,
        Some(&isolated_ch),
        false,
        false,
    );
    assert_eq!(out3.status.code(), Some(EXIT_OK as i32));
    let iso_events = read_metric_lines(&isolated_metrics);
    assert_eq!(iso_events.len(), 1, "isolated CORTEX_HOME must record metric");
    assert_eq!(iso_events[0].event_kind, "pre_tool_use");
    assert!(
        read_metric_lines(&default_metrics).is_empty(),
        "default $HOME/.cortex/metrics.jsonl must remain untouched"
    );

    // 4. Explicit CORTEX_LOCAL_METRICS=1 opt-in writes to $HOME/.cortex/metrics.jsonl.
    let out4 = run_hook_stdin(
        &["hook-agy", "pre-tool-use"],
        &payload,
        &fake_home,
        None,
        true,
        false,
    );
    assert_eq!(out4.status.code(), Some(EXIT_OK as i32));
    assert_eq!(
        read_metric_lines(&default_metrics).len(),
        1,
        "CORTEX_LOCAL_METRICS=1 opt-in must record metric"
    );

    // 5. CORTEX_DISABLE_LOCAL_METRICS=1 overrides CORTEX_LOCAL_METRICS=1 and isolated CORTEX_HOME.
    let out5 = run_hook_stdin(
        &["hook-agy", "pre-tool-use"],
        &payload,
        &fake_home,
        Some(&isolated_ch),
        true,
        true,
    );
    assert_eq!(out5.status.code(), Some(EXIT_OK as i32));
    assert_eq!(
        read_metric_lines(&isolated_metrics).len(),
        1,
        "CORTEX_DISABLE_LOCAL_METRICS=1 must suppress metric writes"
    );
}

#[test]
fn df314_27_all_six_harnesses_record_stop_continue_and_stats_quality_reports_it() {
    let tmp = ScopedShortTempDir::new("stop6");
    let ws = tmp.path().join("ws");
    let fake_home = tmp.path().join("home");
    let isolated_ch = tmp.path().join("ch");

    init_clean_git_repo(&ws);
    fs::create_dir_all(&fake_home).unwrap();
    init_private_cortex_home(&isolated_ch);

    // Dirty `src/lib.rs` with an unapproved inline suppression so every harness Stop requests continue.
    fs::write(
        ws.join("src/lib.rs"),
        concat!("pub fn ok(x: i32) -> i32 { x + 1 } // cortex", "-ignore\n"),
    )
    .unwrap();

    let missing_sock = tmp.path().join("offline.sock");
    let sock_str = missing_sock.to_str().unwrap();
    let ws_str = ws.to_string_lossy().to_string();

    let harness_runs: &[(&[&str], Value)] = &[
        (
            &["hook-agy", "stop", "--socket", sock_str],
            json!({
                "cwd": ws_str,
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": false
            }),
        ),
        (
            &["hook-claude", "stop", "--socket", sock_str],
            json!({ "cwd": ws_str, "stop_hook_active": false }),
        ),
        (
            &["hook-cursor", "stop", "--socket", sock_str],
            json!({
                "cwd": ws_str,
                "loop_count": 0,
                "stop_hook_active": false,
                "status": "completed"
            }),
        ),
        (
            &["hook-gemini", "after-agent", "--socket", sock_str],
            json!({ "cwd": ws_str, "stop_hook_active": false }),
        ),
        (
            &["hook-opencode", "stop", "--socket", sock_str],
            json!({ "cwd": ws_str, "stop_hook_active": false }),
        ),
        (
            &["hook-pi", "stop", "--socket", sock_str],
            json!({ "cwd": ws_str, "stop_hook_active": false }),
        ),
    ];

    for (args, payload) in harness_runs {
        let out = run_hook_stdin(args, payload, &fake_home, Some(&isolated_ch), false, false);
        assert_eq!(
            out.status.code(),
            Some(EXIT_OK as i32),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Add 1 clean/non-continue stop (loop guard active -> `{"decision":"stop"}`).
    let stop_clean = run_hook_stdin(
        &["hook-agy", "stop", "--socket", sock_str],
        &json!({
            "cwd": ws_str,
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": true
        }),
        &fake_home,
        Some(&isolated_ch),
        false,
        false,
    );
    assert_eq!(stop_clean.status.code(), Some(EXIT_OK as i32));
    assert_eq!(
        serde_json::from_slice::<Value>(&stop_clean.stdout).unwrap(),
        json!({"decision": "stop"})
    );

    let metrics_file = isolated_ch.join("metrics.jsonl");
    let json_out = Command::new(cortex_bin())
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .args([
            "stats",
            "quality",
            "--metrics-file",
            metrics_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run stats quality --json");
    assert_eq!(json_out.status.code(), Some(EXIT_OK as i32));
    let report: Value = serde_json::from_slice(&json_out.stdout).expect("parse stats quality json");
    assert_eq!(report["stop_calls"], 7);
    assert_eq!(
        report["stop_continue_calls"], 6,
        "all 6 harnesses' continue decisions must increment stop_continue_calls: {report}"
    );
    assert_eq!(report["stop_violation_calls"], 6);
    assert_eq!(report["by_harness"]["antigravity"], 2);
    assert_eq!(report["by_harness"]["claude"], 1);
    assert_eq!(report["by_harness"]["cursor"], 1);
    assert_eq!(report["by_harness"]["gemini-legacy"], 1);
    assert_eq!(report["by_harness"]["opencode"], 1);
    assert_eq!(report["by_harness"]["pi"], 1);

    // Human-readable output displays stop_continue_calls and Stop transcript summary.
    let text_out = Command::new(cortex_bin())
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .args([
            "stats",
            "quality",
            "--metrics-file",
            metrics_file.to_str().unwrap(),
        ])
        .output()
        .expect("run stats quality text");
    assert_eq!(text_out.status.code(), Some(EXIT_OK as i32));
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        text.contains("Stop hooks:         7 calls (6 continue, 6 with violations"),
        "expected continue count in stats quality output:\n{text}"
    );
    assert!(
        text.contains("Stop transcript:"),
        "expected Stop transcript line in stats quality output:\n{text}"
    );
}

#[test]
fn df314_32_stats_quality_cli_aggregates_prev_and_rejects_prev_symlink_exit_78() {
    let tmp = ScopedShortTempDir::new("prev");
    let metrics_file = tmp.path().join("metrics.jsonl");
    let prev_file = prev_metrics_path(&metrics_file);
    let now = current_unix_secs();

    let mk_recall = |ts: u64, lat: f64| QualityMetricEvent {
        ts_unix: ts,
        event_kind: "pre_invocation".to_string(),
        harness: "antigravity".to_string(),
        latency_ms: lat,
        fastpath_skipped: false,
        active_count: 1,
        revoked_count: 0,
        scip_count: 0,
        active_truncated: false,
        code_db_timed_out: false,
        code_db_timeout_cause: None,
        code_db_latency_us: None,
        scip_aug_us: None,
        scip_aug_timed_out: false,
        code_db_stats_complete: None,
        code_db_path_stats_state: None,
        scip_degraded: false,
        scip_degraded_cause: None,
        tokens_est: 220,
        denied_rule_id: None,
        mcp_tool_name: None,
        outcome_kind: Some("emitted".to_string()),
        stop_violations: None,
        stop_continue: None,
        transcript_sync_outcome: None,
        transcript_sync_detail: None,
        transcript_sync_accepted: None,
        build_version: None,
        git_sha: None,
    };

    for i in 0..3 {
        append_quality_metric_to_path(&prev_file, &mk_recall(now - 300 - i, 240.0)).unwrap();
        append_quality_metric_to_path(&metrics_file, &mk_recall(now - 10 - i, 250.0)).unwrap();
    }

    let ok_out = Command::new(cortex_bin())
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .args([
            "stats",
            "quality",
            "--metrics-file",
            metrics_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run stats quality with .jsonl.prev");
    assert_eq!(ok_out.status.code(), Some(EXIT_OK as i32));
    let rep: Value = serde_json::from_slice(&ok_out.stdout).expect("parse json");
    assert_eq!(rep["total_events"], 6);
    assert_eq!(rep["pre_invocation_calls"], 6);
    assert!(
        rep["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| !a.as_str().unwrap_or("").contains("PreInvocation recall p95")),
        "250ms recall p95 must NOT trigger 400ms alert: {rep}"
    );

    // Replace `.jsonl.prev` with a symlink -> MUST fail closed with EXIT 78 (`POLICY_TAMPER_DETECTED`).
    let outside = tmp.path().join("outside.jsonl");
    fs::write(&outside, "{}\n").unwrap();
    fs::remove_file(&prev_file).unwrap();
    symlink(&outside, &prev_file).unwrap();

    let tamper_out = Command::new(cortex_bin())
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .args([
            "stats",
            "quality",
            "--metrics-file",
            metrics_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run stats quality with symlinked .jsonl.prev");
    assert_eq!(
        tamper_out.status.code(),
        Some(POLICY_TAMPER_DETECTED as i32),
        "symlinked .jsonl.prev must exit 78; stderr={}",
        String::from_utf8_lossy(&tamper_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&tamper_out.stderr).contains("POLICY_TAMPER_DETECTED"),
        "stderr={}",
        String::from_utf8_lossy(&tamper_out.stderr)
    );
}

#[test]
fn df314_43_stop_transcript_sync_all_seven_outcomes_and_build_hash_mismatch_e2e() {
    let tmp = ScopedShortTempDir::new("sync7");
    let ws = tmp.path().join("ws");
    let fake_home = tmp.path().join("home");
    let isolated_ch = tmp.path().join("ch");

    init_clean_git_repo(&ws);
    fs::create_dir_all(&fake_home).unwrap();
    init_private_cortex_home(&isolated_ch);
    let _ = ensure_ws_cap_token(&ws).expect("provision ws_cap.token");

    let tdir = fake_home.join(".gemini/antigravity-cli/brain/conv-a7/.system_generated/logs");
    fs::create_dir_all(&tdir).unwrap();
    let tpath = tdir.join("conv.jsonl");
    fs::write(
        &tpath,
        "{\"role\":\"user\",\"content\":\"All services must enforce strict request timeouts and never use raw SQL.\"}\n",
    )
    .unwrap();

    let missing_sock = tmp.path().join("no-daemon.sock");
    let missing_sock_str = missing_sock.to_str().unwrap();
    let ws_str = ws.to_string_lossy().to_string();
    let tp_str = tpath.to_string_lossy().to_string();

    // 1. `skipped_stop_active`
    let _ = run_hook_stdin(
        &["hook-claude", "stop", "--socket", missing_sock_str],
        &json!({ "cwd": ws_str, "stop_hook_active": true }),
        &fake_home,
        Some(&isolated_ch),
        false,
        false,
    );

    // 2. `skipped_missing_workspace`
    let _ = run_hook_stdin(
        &["hook-claude", "stop", "--socket", missing_sock_str],
        &json!({ "stop_hook_active": false }),
        &fake_home,
        Some(&isolated_ch),
        false,
        false,
    );

    // 3. `skipped_missing_path`
    let _ = run_hook_stdin(
        &["hook-agy", "stop", "--socket", missing_sock_str],
        &json!({
            "cwd": ws_str,
            "conversationId": "conv-a7",
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": false
        }),
        &fake_home,
        Some(&isolated_ch),
        false,
        false,
    );

    // 4. `skipped_unverified_session`
    let _ = run_hook_stdin(
        &["hook-agy", "stop", "--socket", missing_sock_str],
        &json!({
            "cwd": ws_str,
            "transcriptPath": tp_str,
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": false
        }),
        &fake_home,
        Some(&isolated_ch),
        false,
        false,
    );

    // 5. `skipped_daemon_offline` (0 local DB opens when daemon offline)
    let _ = run_hook_stdin(
        &["hook-agy", "stop", "--socket", missing_sock_str],
        &json!({
            "cwd": ws_str,
            "conversationId": "conv-a7",
            "transcriptPath": tp_str,
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": false
        }),
        &fake_home,
        Some(&isolated_ch),
        false,
        false,
    );

    // 6. `error_or_timeout` via LIVE `BUILD_HASH_MISMATCH` UDS daemon (or non-socket fallback
    //    if OS sandbox restricts Unix listener bind).
    let mismatch_sock = tmp.path().join("mismatch.sock");
    let daemon_db = tmp.path().join("daemon.sqlite");
    let mismatch_cfg = DaemonConfig {
        socket_path: mismatch_sock.clone(),
        expected_build_hash: "0000000000000000000000000000000000000000000000000000000000000000"
            .to_string(),
        ..DaemonConfig::default()
    };
    let rt = build_tokio_runtime(2).expect("build tokio runtime");
    let listener_opt = rt.block_on(async { acquire_daemon_listener(&mismatch_cfg).ok() });
    if let Some(listener) = listener_opt {
        let engine = Arc::new(CortexEngine::open(&daemon_db, None, None, None, 2).unwrap());
        let backend =
            Arc::new(CortexCoreBackend::new(engine).with_home_dir(fake_home.clone()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut state = DaemonState::new(
            mismatch_cfg,
            backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        state.shutdown_flag = Arc::clone(&shutdown);
        let state = Arc::new(state);
        let srv_state = Arc::clone(&state);
        let srv = std::thread::spawn(move || {
            rt.block_on(async move {
                let _ = serve_with_listener(listener, srv_state).await;
            });
        });

        // Wait briefly for socket file presence.
        for _ in 0..20 {
            if mismatch_sock.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let out_mm = run_hook_stdin(
            &["hook-agy", "stop", "--socket", mismatch_sock.to_str().unwrap()],
            &json!({
                "cwd": ws_str,
                "conversationId": "conv-a7",
                "transcriptPath": tp_str,
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": false
            }),
            &fake_home,
            Some(&isolated_ch),
            false,
            false,
        );
        assert_eq!(out_mm.status.code(), Some(EXIT_OK as i32));

        shutdown.store(true, Ordering::SeqCst);
        let _ = std::os::unix::net::UnixStream::connect(&mismatch_sock);
        let _ = srv.join();
    } else {
        // Fallback when running in a network/UDS-bind-restricted sandbox: regular file socket path
        // exercises `HookConnectError::AuthOrProtocol` -> `error_or_timeout`.
        fs::write(&mismatch_sock, b"not-a-socket").unwrap();
        let out_mm = run_hook_stdin(
            &["hook-agy", "stop", "--socket", mismatch_sock.to_str().unwrap()],
            &json!({
                "cwd": ws_str,
                "conversationId": "conv-a7",
                "transcriptPath": tp_str,
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": false
            }),
            &fake_home,
            Some(&isolated_ch),
            false,
            false,
        );
        assert_eq!(out_mm.status.code(), Some(EXIT_OK as i32));
    }

    // 7. `synced` via explicit `--db` local sync
    let stop_db = tmp.path().join("stop_sync.sqlite");
    let out_sync = run_hook_stdin(
        &["hook-agy", "stop", "--db", stop_db.to_str().unwrap()],
        &json!({
            "cwd": ws_str,
            "conversationId": "conv-a7",
            "transcriptPath": tp_str,
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": false
        }),
        &fake_home,
        Some(&isolated_ch),
        false,
        false,
    );
    assert_eq!(out_sync.status.code(), Some(EXIT_OK as i32));

    // Summarize via `cortex stats quality --json` and verify ALL 7 outcomes!
    let metrics_file = isolated_ch.join("metrics.jsonl");
    let stats_out = Command::new(cortex_bin())
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .args([
            "stats",
            "quality",
            "--metrics-file",
            metrics_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run stats quality --json");
    assert_eq!(stats_out.status.code(), Some(EXIT_OK as i32));
    let rep: Value = serde_json::from_slice(&stats_out.stdout).expect("parse report json");
    let outcomes = &rep["stop_transcript_sync_outcomes"];
    for key in [
        "skipped_stop_active",
        "skipped_missing_workspace",
        "skipped_missing_path",
        "skipped_unverified_session",
        "skipped_daemon_offline",
        "error_or_timeout",
        "synced",
    ] {
        assert_eq!(
            outcomes[key], 1,
            "expected stop_transcript_sync_outcomes[{key}] == 1, got: {outcomes}"
        );
    }
    assert_eq!(rep["stop_calls"], 7);
}
