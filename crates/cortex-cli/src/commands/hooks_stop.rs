//! Shared `Stop` / `AfterAgent` hook execution, loop-free continuation detection,
//! and passive `U-Gate v2` transcript-sync telemetry helpers across all 6 harnesses.

#![forbid(unsafe_code)]

use super::common::{read_stdin_json_checked, resolve_home_dir_opt, StdinJsonRead};
use super::hooks_payload::extract_verified_hook_session_id;
use super::memory::{sync_verified_transcript_turn_classified, TranscriptSyncOutcome};
use crate::exit_codes::EXIT_OK;
use crate::harnesses::HarnessId;
use crate::hook_agy::{
    snapshot_working_tree_tier1_violation_details,
    snapshot_working_tree_tier1_violation_details_with_session,
};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

/// Structured passive transcript-sync telemetry attached to `"stop"` quality events (`DF-314-43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TranscriptSyncTelemetry {
    pub(crate) outcome: &'static str,
    pub(crate) accepted_count: Option<usize>,
    pub(crate) detail: Option<&'static str>,
}

impl TranscriptSyncTelemetry {
    pub(crate) const fn skipped(outcome: &'static str) -> Self {
        Self {
            outcome,
            accepted_count: None,
            detail: None,
        }
    }
}

pub(crate) fn snapshot_tier1_if_active(
    skip_scan: bool,
    effective_ws: Option<&Path>,
    home_dir: Option<&Path>,
    session_id: Option<&str>,
) -> (usize, Vec<String>) {
    if skip_scan {
        return (0, Vec::new());
    }
    effective_ws.map_or((0, Vec::new()), |ws| {
        snapshot_working_tree_tier1_violation_details_with_session(ws, home_dir, session_id)
    })
}

struct PreparedTranscriptSync<'a> {
    ws: &'a Path,
    home: &'a Path,
    raw_tp: &'a str,
    sid: String,
}

fn prepare_transcript_sync<'a>(
    harness: HarnessId,
    skip_sync: bool,
    payload: &'a Value,
    ws_opt: Option<&'a Path>,
    home_opt: Option<&'a Path>,
) -> Result<PreparedTranscriptSync<'a>, TranscriptSyncTelemetry> {
    if skip_sync
        || payload
            .get("stop_hook_active")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return Err(TranscriptSyncTelemetry::skipped("skipped_stop_active"));
    }
    let (Some(ws), Some(home)) = (ws_opt, home_opt) else {
        return Err(TranscriptSyncTelemetry::skipped("skipped_missing_workspace"));
    };
    let Some(raw_tp) = payload
        .get("transcript_path")
        .or_else(|| payload.get("transcriptPath"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(if harness == HarnessId::OpenCode {
            TranscriptSyncTelemetry::skipped("skipped_unsupported")
        } else {
            TranscriptSyncTelemetry::skipped("skipped_missing_path")
        });
    };
    // ADR-0016 §3: require verified non-sentinel session_id so missing IDs never falsely corroborate.
    let Some(sid) = extract_verified_hook_session_id(payload) else {
        return Err(TranscriptSyncTelemetry::skipped("skipped_unverified_session"));
    };
    Ok(PreparedTranscriptSync {
        ws,
        home,
        raw_tp,
        sid,
    })
}

fn execute_prepared_transcript_sync(
    harness: HarnessId,
    prep: PreparedTranscriptSync<'_>,
    socket: Option<PathBuf>,
    db: Option<PathBuf>,
) -> TranscriptSyncTelemetry {
    let trace = std::env::var("CORTEX_ORIGIN_TRACE_ID").ok();
    // ADR-0016 §1: Stop hooks skip passive sync silently when daemon is offline
    // (0 in-process SQLite/E5 opens unless explicit `--db` was requested on CLI).
    let allow_local_db_fallback = db.is_some();
    match sync_verified_transcript_turn_classified(
        prep.ws,
        prep.home,
        Path::new(prep.raw_tp),
        &prep.sid,
        Some(harness),
        allow_local_db_fallback,
        socket,
        db,
        trace,
    ) {
        TranscriptSyncOutcome::Synced {
            accepted_count,
            detail,
            ..
        } => TranscriptSyncTelemetry {
            outcome: "synced",
            accepted_count: Some(accepted_count),
            detail,
        },
        TranscriptSyncOutcome::Queued => TranscriptSyncTelemetry {
            outcome: "queued",
            accepted_count: None,
            detail: None,
        },
        TranscriptSyncOutcome::SkippedDaemonOffline => {
            TranscriptSyncTelemetry::skipped("skipped_daemon_offline")
        }
        TranscriptSyncOutcome::ErrorOrTimeout(_) => {
            TranscriptSyncTelemetry::skipped("error_or_timeout")
        }
    }
}

/// Run passive transcript sync and working-tree Tier-1 snapshot scanning, overlapping them on
/// disjoint resources via fallible `Builder::spawn_scoped` only when both operations are active
/// and explicit `--db` is unset (an explicit `--db` path may reside inside the workspace and
/// create SQLite `-wal`/`-shm` files concurrently with `git add -A`). Falls back sequentially
/// without panicking if thread spawning fails (e.g. `EAGAIN`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_stop_sync_and_tier1_scan(
    harness: HarnessId,
    skip_sync: bool,
    skip_scan: bool,
    payload: &Value,
    ws_opt: Option<&Path>,
    home_opt: Option<&Path>,
    session_id: Option<&str>,
    socket: Option<PathBuf>,
    db: Option<PathBuf>,
) -> (TranscriptSyncTelemetry, (usize, Vec<String>)) {
    let prepared_sync = prepare_transcript_sync(harness, skip_sync, payload, ws_opt, home_opt);
    let scan_will_run = !skip_scan && ws_opt.is_some();

    match prepared_sync {
        Ok(prep) if scan_will_run && db.is_none() => std::thread::scope(|scope| {
            let sync_ws = prep.ws;
            let sync_home = prep.home;
            let sync_raw_tp = prep.raw_tp;
            let sync_sid = prep.sid.clone();
            let sync_socket = socket.clone();
            match std::thread::Builder::new()
                .name("cortex-stop-sync".to_string())
                .spawn_scoped(scope, move || {
                    execute_prepared_transcript_sync(
                        harness,
                        PreparedTranscriptSync {
                            ws: sync_ws,
                            home: sync_home,
                            raw_tp: sync_raw_tp,
                            sid: sync_sid,
                        },
                        sync_socket,
                        None,
                    )
                }) {
                Ok(sync_handle) => {
                    let scan_res =
                        snapshot_tier1_if_active(skip_scan, ws_opt, home_opt, session_id);
                    let sync_telemetry = sync_handle
                        .join()
                        .unwrap_or_else(|_| TranscriptSyncTelemetry::skipped("error_or_timeout"));
                    (sync_telemetry, scan_res)
                }
                Err(_) => {
                    let sync_telemetry =
                        execute_prepared_transcript_sync(harness, prep, socket, None);
                    let scan_res =
                        snapshot_tier1_if_active(skip_scan, ws_opt, home_opt, session_id);
                    (sync_telemetry, scan_res)
                }
            }
        }),
        Ok(prep) => {
            let sync_telemetry = execute_prepared_transcript_sync(harness, prep, socket, db);
            let scan_res = snapshot_tier1_if_active(skip_scan, ws_opt, home_opt, session_id);
            (sync_telemetry, scan_res)
        }
        Err(skipped_telemetry) => {
            let scan_res = snapshot_tier1_if_active(skip_scan, ws_opt, home_opt, session_id);
            (skipped_telemetry, scan_res)
        }
    }
}

pub(crate) fn fail_closed_stop_stdin_error(
    msg: &str,
    home_dir: Option<&Path>,
) -> (usize, Vec<String>) {
    let mut violations = 1usize;
    let mut details = vec![format!("[HOOK_STDIN_ERROR] {msg}")];
    if let Ok(cwd) = std::env::current_dir() {
        let (wt_violations, wt_details) =
            snapshot_working_tree_tier1_violation_details(&cwd, home_dir);
        violations = violations.saturating_add(wt_violations);
        details.extend(wt_details);
    }
    (violations, details)
}

#[cfg(test)]
pub(crate) fn evaluate_simple_stop_stdin(
    read: StdinJsonRead,
    home_opt: Option<&Path>,
    resolve_ws: impl FnOnce(&Value) -> Option<PathBuf>,
    format_stop: impl FnOnce(bool, usize, &[String]) -> String,
) -> String {
    match read {
        StdinJsonRead::OversizedOrMalformed(msg) => {
            let (violations, details) = fail_closed_stop_stdin_error(&msg, home_opt);
            format_stop(false, violations, &details)
        }
        StdinJsonRead::Empty => format_stop(false, 0, &[]),
        StdinJsonRead::Ok(payload) => {
            let ws_opt = resolve_ws(&payload);
            let session_id = extract_verified_hook_session_id(&payload);
            let stop_active = payload
                .get("stop_hook_active")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (violations, details) = snapshot_tier1_if_active(
                stop_active,
                ws_opt.as_deref(),
                home_opt,
                session_id.as_deref(),
            );
            format_stop(stop_active, violations, &details)
        }
    }
}

fn harness_metric_label(harness: HarnessId) -> &'static str {
    match harness {
        HarnessId::Antigravity => "antigravity",
        HarnessId::GeminiLegacy => "gemini-legacy",
        HarnessId::Claude => "claude",
        HarnessId::Cursor => "cursor",
        HarnessId::OpenCode => "opencode",
        HarnessId::Pi => "pi",
    }
}

/// Parse emitted `Stop` / `AfterAgent` JSON structurally across all 6 harnesses (`DF-314-27`):
/// - Antigravity / OpenCode / Pi: `{"decision":"continue", ...}`
/// - Claude Code: `{"decision":"block", ...}`
/// - Gemini Legacy: `{"decision":"deny", ...}`
/// - Cursor: `{"followup_message":"..."}` (non-empty string)
/// - Generic explicit continuation: `{"continue":true}`
pub(crate) fn stop_output_requests_continue(json_line: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(json_line) else {
        return false;
    };
    if v.get("continue").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    if v.get("decision")
        .and_then(Value::as_str)
        .is_some_and(|d| matches!(d, "continue" | "block" | "deny"))
    {
        return true;
    }
    v.get("followup_message")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

pub(crate) fn run_simple_stop_flow(
    harness: HarnessId,
    socket: Option<PathBuf>,
    resolve_ws: impl FnOnce(&Value) -> Option<PathBuf>,
    format_stop: impl FnOnce(bool, usize, &[String]) -> String,
) -> ExitCode {
    let started = Instant::now();
    let home_opt = resolve_home_dir_opt();
    let (out, violations, outcome_kind, sync_telemetry) = match read_stdin_json_checked() {
        StdinJsonRead::OversizedOrMalformed(msg) => {
            let (violations, details) = fail_closed_stop_stdin_error(&msg, home_opt.as_deref());
            (
                format_stop(false, violations, &details),
                violations,
                "stop_stdin_error",
                None,
            )
        }
        StdinJsonRead::Empty => (format_stop(false, 0, &[]), 0, "stop_clean", None),
        StdinJsonRead::Ok(payload) => {
            let ws_opt = resolve_ws(&payload);
            let session_id = extract_verified_hook_session_id(&payload);
            let stop_active = payload
                .get("stop_hook_active")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (sync_telemetry, (violations, details)) = run_stop_sync_and_tier1_scan(
                harness,
                stop_active,
                stop_active,
                &payload,
                ws_opt.as_deref(),
                home_opt.as_deref(),
                session_id.as_deref(),
                socket,
                None,
            );
            let kind = if violations > 0 {
                "stop_violation"
            } else {
                "stop_clean"
            };
            (
                format_stop(stop_active, violations, &details),
                violations,
                kind,
                Some(sync_telemetry),
            )
        }
    };
    crate::quality_metrics::record_stop_metric_with_detail(
        harness_metric_label(harness),
        started.elapsed().as_secs_f64() * 1000.0,
        violations,
        stop_output_requests_continue(&out),
        outcome_kind,
        sync_telemetry.map(|s| s.outcome),
        sync_telemetry.and_then(|s| s.accepted_count),
        sync_telemetry.and_then(|s| s.detail),
    );
    println!("{out}");
    ExitCode::from(EXIT_OK)
}

#[cfg(test)]
pub(crate) fn maybe_sync_transcript_turn(
    harness: HarnessId,
    skip_sync: bool,
    payload: &Value,
    ws_opt: Option<&Path>,
    home_opt: Option<&Path>,
    socket: Option<PathBuf>,
    db: Option<PathBuf>,
) -> TranscriptSyncTelemetry {
    match prepare_transcript_sync(harness, skip_sync, payload, ws_opt, home_opt) {
        Ok(prep) => execute_prepared_transcript_sync(harness, prep, socket, db),
        Err(skipped) => skipped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harnesses::claude::format_claude_stop_output_with_details;
    use crate::harnesses::cursor::format_cursor_stop_output_with_details;
    use crate::harnesses::gemini_legacy::decide_after_agent_action_with_details;
    use crate::harnesses::opencode::format_opencode_stop_output_with_details;
    use crate::harnesses::pi::format_pi_stop_output_with_details;
    use crate::harnesses::stop_gate_diag::decide_stop_action_with_details;
    use serde_json::json;
    use std::fs;

    #[test]
    fn df314_27_stop_output_requests_continue_six_harness_matrix_and_negatives() {
        let details = vec!["src/lib.rs:1 [no-raw-sql]".to_string()];

        // Positive: all 6 harnesses requesting continuation.
        let agy_cont = decide_stop_action_with_details("NO_TOOL_CALL", false, 1, &details).to_json_line();
        let claude_cont = format_claude_stop_output_with_details(false, 1, &details);
        let cursor_cont = format_cursor_stop_output_with_details(0, false, 1, &details);
        let gemini_cont = decide_after_agent_action_with_details(false, false, 1, &details).to_json_line();
        let opencode_cont = format_opencode_stop_output_with_details(false, 1, &details);
        let pi_cont = format_pi_stop_output_with_details(false, 1, &details);

        for (label, raw) in [
            ("antigravity", agy_cont),
            ("claude", claude_cont),
            ("cursor", cursor_cont),
            ("gemini-legacy", gemini_cont),
            ("opencode", opencode_cont),
            ("pi", pi_cont),
            ("explicit-continue-bool", r#"{"continue":true}"#.to_string()),
        ] {
            assert!(
                stop_output_requests_continue(&raw),
                "{label} continue output must be detected: {raw}"
            );
        }

        // Negative: clean stops across all 6 harnesses + adversarial JSON string payloads.
        let agy_stop = decide_stop_action_with_details("NO_TOOL_CALL", false, 0, &[]).to_json_line();
        let claude_stop = format_claude_stop_output_with_details(false, 0, &[]);
        let cursor_stop = format_cursor_stop_output_with_details(0, false, 0, &[]);
        let gemini_stop = decide_after_agent_action_with_details(false, false, 0, &[]).to_json_line();
        let opencode_stop = format_opencode_stop_output_with_details(false, 0, &[]);
        let pi_stop = format_pi_stop_output_with_details(false, 0, &[]);

        for (label, raw) in [
            ("antigravity-stop", agy_stop),
            ("claude-stop", claude_stop),
            ("cursor-stop", cursor_stop),
            ("gemini-stop", gemini_stop),
            ("opencode-stop", opencode_stop),
            ("pi-stop", pi_stop),
            (
                "escaped-continue-in-reason",
                r#"{"decision":"allow","reason":"\"continue\":true"}"#.to_string(),
            ),
            (
                "escaped-block-in-reason",
                r#"{"decision":"stop","reason":"\"decision\":\"block\""}"#.to_string(),
            ),
            (
                "empty-followup-message",
                r#"{"followup_message":"   "}"#.to_string(),
            ),
            ("continue-false", r#"{"continue":false}"#.to_string()),
            ("invalid-json", "\"continue\":true".to_string()),
        ] {
            assert!(
                !stop_output_requests_continue(&raw),
                "{label} must NOT be classified as continue: {raw}"
            );
        }
    }

    #[test]
    fn df314_43_maybe_sync_transcript_turn_classifies_all_seven_outcomes() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-hooks-stop-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let ws = base.join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ws_str = ws_canon.to_string_lossy().to_string();
        let claude_slug: String = ws_str
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let tpath = home.join(format!(".claude/projects/{claude_slug}/s1.jsonl"));
        fs::create_dir_all(tpath.parent().unwrap()).unwrap();
        fs::write(
            &tpath,
            format!(
                "{{\"type\":\"user\",\"cwd\":\"{ws_str}\",\"message\":{{\"role\":\"user\",\"content\":\"Always enforce mTLS across services.\"}}}}\n"
            ),
        )
        .unwrap();

        // 1. skipped_stop_active (via skip_sync=true and via payload stop_hook_active=true)
        assert_eq!(
            maybe_sync_transcript_turn(
                HarnessId::Claude,
                true,
                &json!({}),
                Some(&ws),
                Some(&home),
                None,
                None,
            ),
            TranscriptSyncTelemetry::skipped("skipped_stop_active")
        );
        assert_eq!(
            maybe_sync_transcript_turn(
                HarnessId::Claude,
                false,
                &json!({"stop_hook_active": true}),
                Some(&ws),
                Some(&home),
                None,
                None,
            ),
            TranscriptSyncTelemetry::skipped("skipped_stop_active")
        );

        // 2. skipped_missing_workspace
        assert_eq!(
            maybe_sync_transcript_turn(
                HarnessId::Claude,
                false,
                &json!({}),
                None,
                Some(&home),
                None,
                None,
            ),
            TranscriptSyncTelemetry::skipped("skipped_missing_workspace")
        );

        // 3. skipped_missing_path (non-OpenCode) and skipped_unsupported (OpenCode empty path)
        assert_eq!(
            maybe_sync_transcript_turn(
                HarnessId::Claude,
                false,
                &json!({"session_id": "sess-1"}),
                Some(&ws),
                Some(&home),
                None,
                None,
            ),
            TranscriptSyncTelemetry::skipped("skipped_missing_path")
        );
        assert_eq!(
            maybe_sync_transcript_turn(
                HarnessId::OpenCode,
                false,
                &json!({"session_id": "sess-oc"}),
                Some(&ws),
                Some(&home),
                None,
                None,
            ),
            TranscriptSyncTelemetry::skipped("skipped_unsupported")
        );

        // 4. skipped_unverified_session
        assert_eq!(
            maybe_sync_transcript_turn(
                HarnessId::Claude,
                false,
                &json!({"transcript_path": tpath.to_string_lossy()}),
                Some(&ws),
                Some(&home),
                None,
                None,
            ),
            TranscriptSyncTelemetry::skipped("skipped_unverified_session")
        );

        // 5. skipped_daemon_offline (verified transcript, missing socket, no local DB fallback)
        let missing_sock = base.join("no-daemon.sock");
        assert_eq!(
            maybe_sync_transcript_turn(
                HarnessId::Claude,
                false,
                &json!({
                    "session_id": "sess-offline",
                    "transcript_path": tpath.to_string_lossy()
                }),
                Some(&ws),
                Some(&home),
                Some(missing_sock.clone()),
                None,
            ),
            TranscriptSyncTelemetry::skipped("skipped_daemon_offline")
        );

        // 6. error_or_timeout (cross-harness verification failure & non-socket UDS tamper)
        assert_eq!(
            maybe_sync_transcript_turn(
                HarnessId::Pi,
                false,
                &json!({
                    "session_id": "sess-wrong-harness",
                    "transcript_path": tpath.to_string_lossy()
                }),
                Some(&ws),
                Some(&home),
                Some(missing_sock),
                None,
            ),
            TranscriptSyncTelemetry::skipped("error_or_timeout")
        );
        let bogus_sock = base.join("not-a-socket.sock");
        fs::write(&bogus_sock, "not a unix socket").unwrap();
        assert_eq!(
            maybe_sync_transcript_turn(
                HarnessId::Claude,
                false,
                &json!({
                    "session_id": "sess-bad-sock",
                    "transcript_path": tpath.to_string_lossy()
                }),
                Some(&ws),
                Some(&home),
                Some(bogus_sock),
                None,
            ),
            TranscriptSyncTelemetry::skipped("error_or_timeout")
        );

        // 7. synced (explicit local DB path enables local sync and returns accepted_count)
        let db_path = base.join("stop-sync.sqlite");
        let synced = maybe_sync_transcript_turn(
            HarnessId::Claude,
            false,
            &json!({
                "session_id": "sess-synced",
                "transcript_path": tpath.to_string_lossy()
            }),
            Some(&ws),
            Some(&home),
            None,
            Some(db_path),
        );
        assert_eq!(synced.outcome, "synced");
        assert!(synced.accepted_count.is_some());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn run_stop_sync_and_tier1_scan_overlaps_active_sync_and_scan_cleanly() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-hooks-stop-par-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let ws = base.join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&ws)
                .args(args)
                .output()
                .expect("git");
            assert!(out.status.success(), "{:?}", args);
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);
        fs::write(ws.join("README.md"), "# Init\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "init"]);

        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ws_str = ws_canon.to_string_lossy().to_string();
        let claude_slug: String = ws_str
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let tpath = home.join(format!(".claude/projects/{claude_slug}/s1.jsonl"));
        fs::create_dir_all(tpath.parent().unwrap()).unwrap();
        fs::write(
            &tpath,
            format!(
                "{{\"type\":\"user\",\"cwd\":\"{ws_str}\",\"message\":{{\"role\":\"user\",\"content\":\"Always enforce mTLS across services.\"}}}}\n"
            ),
        )
        .unwrap();

        // Trigger a clean Stop violation (dirty `.env`) while transcript sync runs concurrently.
        fs::write(ws.join(".env"), "TOKEN=secret\n").unwrap();
        let payload = json!({
            "session_id": "sess-par-1",
            "transcript_path": tpath.to_string_lossy(),
        });
        let db_path = base.join("par-sync.sqlite");
        let (sync_tel, (violations, details)) = run_stop_sync_and_tier1_scan(
            HarnessId::Claude,
            false,
            false,
            &payload,
            Some(&ws),
            Some(&home),
            Some("sess-par-1"),
            None,
            Some(db_path),
        );
        assert_eq!(sync_tel.outcome, "synced");
        assert!(sync_tel.accepted_count.is_some());
        assert_eq!(violations, 1, "Tier-1 scan must still catch .env tamper: {details:?}");
        assert!(details.iter().any(|d| d.contains(".env")), "{details:?}");

        // When skip_scan=true, sync still runs and scan returns 0 cleanly without spawning.
        let (sync_only, (skip_v, skip_d)) = run_stop_sync_and_tier1_scan(
            HarnessId::Claude,
            false,
            true,
            &payload,
            Some(&ws),
            Some(&home),
            Some("sess-par-1"),
            Some(base.join("missing.sock")),
            None,
        );
        assert_eq!(sync_only.outcome, "skipped_daemon_offline");
        assert_eq!(skip_v, 0);
        assert!(skip_d.is_empty());

        // When skip_sync=true and skip_scan=false, sync skips while Tier-1 scan still fires.
        let (scan_only_sync, (scan_v, scan_d)) = run_stop_sync_and_tier1_scan(
            HarnessId::Claude,
            true,
            false,
            &payload,
            Some(&ws),
            Some(&home),
            Some("sess-par-1"),
            Some(base.join("missing.sock")),
            None,
        );
        assert_eq!(scan_only_sync.outcome, "skipped_stop_active");
        assert_eq!(scan_v, 1, "Tier-1 scan must still run when skip_sync=true: {scan_d:?}");
        assert!(scan_d.iter().any(|d| d.contains(".env")), "{scan_d:?}");

        // Concurrent `Builder::spawn_scoped` path (`db == None`, both active) runs both cleanly.
        let (conc_sync, (conc_v, conc_d)) = run_stop_sync_and_tier1_scan(
            HarnessId::Claude,
            false,
            false,
            &payload,
            Some(&ws),
            Some(&home),
            Some("sess-par-1"),
            Some(base.join("missing.sock")),
            None,
        );
        assert_eq!(conc_sync.outcome, "skipped_daemon_offline");
        assert_eq!(conc_v, 1, "concurrent path must catch .env: {conc_d:?}");

        // Explicit `--db` residing inside workspace executes sequentially (sync finishes before
        // `git add -A`, deterministically catching both `.env` and `snapshot.key` with zero WAL race).
        let in_ws_db = ws.join("local-sync.sqlite");
        let (ws_db_sync, (ws_db_v, ws_db_d)) = run_stop_sync_and_tier1_scan(
            HarnessId::Claude,
            false,
            false,
            &payload,
            Some(&ws),
            Some(&home),
            Some("sess-par-1"),
            None,
            Some(in_ws_db),
        );
        assert_eq!(ws_db_sync.outcome, "synced");
        assert!(
            ws_db_v >= 1 && ws_db_d.iter().any(|d| d.contains(".env")),
            "in-workspace --db must finish sync before scan and catch .env cleanly: {ws_db_d:?}"
        );
        assert!(
            ws_db_d.iter().any(|d| d.contains("snapshot.key")),
            "sequential sync-before-scan must deterministically observe snapshot.key created by --db: {ws_db_d:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
