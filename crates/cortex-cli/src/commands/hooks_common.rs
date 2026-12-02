//! Shared hook recall, session extraction, `PreToolUse`, `PreInvocation`, `Stop`, and
//! transcript-sync helpers for all 6 harness lifecycle command handlers.

#![forbid(unsafe_code)]

use super::common::{
    read_stdin_json_checked, read_stdin_json_value, resolve_home_dir_opt, StdinJsonRead,
};
use super::memory::sync_verified_transcript_turn_for_harness;
use crate::harnesses::HarnessId;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::harnesses::stateless_fallback::{
    build_stateless_offline_xml_fallback_deduped_with_epoch,
    evaluate_pre_invocation_step_fast_path, format_drift_notice_once_for_workspace,
    format_offline_notice_once_for_workspace, StatelessFallbackOutcome, StepFastPathDecision,
};
use crate::hook_agy::{
    snapshot_working_tree_tier1_violation_details,
    snapshot_working_tree_tier1_violation_details_with_session,
};
use crate::ipc::{
    resolve_client_egress_mode, resolve_default_socket_path, verify_local_endpoint_from_config,
    ClientConnectOptions, HookConnectError, IpcClient,
};

/// Clean fail-closed notice emitted (`EXIT 0`) when `policy.lock.json` mandates
/// `egress_mode = "strictly_local"` on an unverified cloud LLM host harness (`H7`).
pub const STRICTLY_LOCAL_CLOUD_SUPPRESSED_NOTICE: &str =
    "strictly_local: cloud egress suppressed; local governance guards remain active";

/// Build a fail-closed CSPRNG-delimited notice envelope with zero `local_only` or private context
/// when `egress_mode = "strictly_local"` suppresses cloud recall (`H7`).
pub fn build_strictly_local_suppressed_notice_xml() -> String {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| "00000000000000000000000000000000".to_string());
    format!(
        "<cortex_context_{nonce}>\n<policy_notice mode=\"strictly_local\" egress=\"suppressed\">{STRICTLY_LOCAL_CLOUD_SUPPRESSED_NOTICE}</policy_notice>\n</cortex_context_{nonce}>"
    )
}
use crate::runtime_init::{build_tokio_runtime, CommandInitPolicy, SubcommandLazyResource};
use cortex_core::ipc_auth::resolve_cortex_git_token_path;
use cortex_core::DEFAULT_HOOK_TOKEN_BUDGET;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

pub fn extract_hook_session_id(payload: &Value) -> Option<String> {
    [
        "conversationId",
        "conversation_id",
        "session_id",
        "sessionId",
        "sessionID",
        "thread_id",
        "chat_id",
        "chatId",
        "run_id",
        "runId",
        "agent_session_id",
        "agentSessionId",
    ]
    .into_iter()
    .find_map(|k| {
        payload
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
    .map(ToOwned::to_owned)
}

fn is_verified_session_id(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 {
        return false;
    }
    if s.chars().any(|c| c.is_control() || matches!(c, '*' | '?' | '/' | '\\')) {
        return false;
    }
    let low = s.to_ascii_lowercase();
    !matches!(
        low.as_str(),
        "agy-default-session"
            | "gemini-default-session"
            | "default-session"
            | "default"
            | "null"
            | "undefined"
            | "none"
    ) && !low.ends_with("-default-session")
}

/// Extract a verified top-level harness `session_id` / `conversation_id`,
/// rejecting empty strings, control/wildcard characters, and sentinel defaults (`TM-21`).
pub fn extract_verified_hook_session_id(payload: &Value) -> Option<String> {
    extract_hook_session_id(payload).filter(|s| is_verified_session_id(s))
}

fn parse_nonzero_epoch_value(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .filter(|&x| x > 0)
            .map(|x| x.to_string())
            .or_else(|| n.as_i64().filter(|&x| x > 0).map(|x| x.to_string())),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() || t == "0" {
                None
            } else {
                Some(t.to_string())
            }
        }
        _ => None,
    }
}

fn is_truthy_compaction_flag(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_u64().is_some_and(|x| x > 0),
        Value::String(s) => {
            let t = s.trim();
            t.eq_ignore_ascii_case("true") || t == "1"
        }
        _ => false,
    }
}

/// Extract compaction / context-reset epoch metadata from a `PreInvocation` hook payload.
/// Baseline turns (`0`, `false`, or absent) return `None` so omitting vs zeroing fields never
/// creates spurious re-injections.
pub fn extract_hook_compaction_epoch(payload: &Value) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(ep) = ["compaction_epoch", "compactionEpoch"]
        .into_iter()
        .find_map(|k| payload.get(k).and_then(parse_nonzero_epoch_value))
    {
        parts.push(format!("epoch={ep}"));
    }
    if let Some(cnt) = ["compaction_count", "compactionCount"]
        .into_iter()
        .find_map(|k| payload.get(k).and_then(parse_nonzero_epoch_value))
    {
        parts.push(format!("count={cnt}"));
    }
    if let Some(id) = ["compaction_id", "compactionId"]
        .into_iter()
        .find_map(|k| payload.get(k).and_then(parse_nonzero_epoch_value))
    {
        parts.push(format!("id={id}"));
    }
    if !parts.is_empty() {
        return Some(parts.join(";"));
    }
    let reset = [
        "context_reset",
        "contextReset",
        "post_compaction",
        "postCompaction",
        "compacted",
    ]
    .into_iter()
    .any(|k| payload.get(k).is_some_and(is_truthy_compaction_flag));
    reset.then(|| "reset=1".to_string())
}

pub(super) fn extract_hook_query(payload: &Value) -> &str {
    payload.get("lastUserInput").or_else(|| payload.get("prompt")).or_else(|| payload.get("userInput"))
        .and_then(Value::as_str).map_or("", str::trim)
}

fn normalize_hook_active_path(raw: &str, effective_ws: &Path) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.contains('\0') {
        return None;
    }
    let normalized = trimmed.replace('\\', "/");
    let rel_str = if Path::new(&normalized).is_absolute() {
        let p = Path::new(&normalized);
        let stripped = p.strip_prefix(effective_ws).ok().or_else(|| {
            let canon_ws = fs::canonicalize(effective_ws).ok()?;
            p.strip_prefix(&canon_ws).ok()
        })?;
        stripped.to_string_lossy().replace('\\', "/")
    } else {
        normalized.trim_start_matches("./").to_string()
    };
    let clean = rel_str.trim_matches('/');
    if clean.is_empty() || clean.split('/').any(|seg| seg == "..") {
        return None;
    }
    Some(clean.to_string())
}

/// Extract bounded workspace-relative active/open/edited file paths from harness `PreInvocation`
/// payloads for `path_globs` scoping and `1.25x` RRF boosting (`ADR-0003`).
pub fn extract_hook_active_paths(payload: &Value, effective_ws: &Path) -> Vec<String> {
    const MAX_HOOK_ACTIVE_PATHS: usize = 16;
    let mut out: Vec<String> = Vec::new();
    let mut push_raw = |raw: &str| {
        if out.len() >= MAX_HOOK_ACTIVE_PATHS {
            return;
        }
        if let Some(norm) = normalize_hook_active_path(raw, effective_ws)
            && !out.iter().any(|existing| existing == &norm)
        {
            out.push(norm);
        }
    };

    for arr_key in [
        "active_paths",
        "activePaths",
        "open_files",
        "openFiles",
        "edited_files",
        "editedFiles",
        "changed_files",
        "changedFiles",
        "files",
    ] {
        if let Some(arr) = payload.get(arr_key).and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    push_raw(s);
                } else if let Some(s) = item
                    .get("path")
                    .or_else(|| item.get("filePath"))
                    .or_else(|| item.get("file_path"))
                    .and_then(Value::as_str)
                {
                    push_raw(s);
                }
            }
        }
    }

    for str_key in [
        "active_file",
        "activeFile",
        "current_file",
        "currentFile",
        "file_path",
        "filePath",
        "target_file",
        "targetFile",
        "path",
    ] {
        if let Some(s) = payload.get(str_key).and_then(Value::as_str) {
            push_raw(s);
        }
    }

    if let Some(ti) = payload.get("tool_input").or_else(|| payload.get("toolInput")) {
        for key in ["path", "Path", "file_path", "filePath", "TargetFile", "AbsolutePath"] {
            if let Some(s) = ti.get(key).and_then(Value::as_str) {
                push_raw(s);
            }
        }
    }

    out
}

pub(super) fn is_continuation_active(payload: &Value) -> bool {
    payload.get("continuationActive").and_then(Value::as_bool).unwrap_or(false)
        || payload.get("executionNum").and_then(Value::as_u64).is_some_and(|n| n > 0)
}

pub(super) fn extract_hook_invocation_num(payload: &Value) -> Option<u64> {
    payload
        .get("invocationNum")
        .or_else(|| payload.get("invocation_num"))
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
}

fn resolve_stateless_offline_fallback(
    effective_ws: &Path,
    query: &str,
    session_key_opt: Option<&str>,
    compaction_epoch_opt: Option<&str>,
) -> Option<String> {
    match build_stateless_offline_xml_fallback_deduped_with_epoch(
        effective_ws,
        query,
        session_key_opt,
        compaction_epoch_opt,
    ) {
        StatelessFallbackOutcome::Emit(xml) => Some(xml),
        StatelessFallbackOutcome::AlreadyEmittedForSession => None,
        StatelessFallbackOutcome::NoLocalSnapshot => {
            if let Some(w) = format_offline_notice_once_for_workspace(effective_ws, session_key_opt) {
                eprintln!("{w}");
            }
            None
        }
    }
}

/// Query `cortex serve` over `0600` UDS with `DEFAULT_HOOK_TOKEN_BUDGET` (`1200`) and `session_id`
/// delta deduplication, falling back to `build_stateless_offline_xml_fallback_deduped` ONLY when
/// the daemon socket is missing or `UnixStream::connect` returns `NotFound`/`ConnectionRefused` (`D3`, `D4`).
pub fn fetch_hook_recall_xml(
    effective_ws: &Path,
    query: &str,
    session_id: Option<String>,
    socket_override: Option<PathBuf>,
) -> Option<String> {
    fetch_hook_recall_xml_with_epoch(effective_ws, query, session_id, None, socket_override)
}

pub fn fetch_hook_recall_xml_with_epoch(
    effective_ws: &Path,
    query: &str,
    session_id: Option<String>,
    compaction_epoch: Option<String>,
    socket_override: Option<PathBuf>,
) -> Option<String> {
    fetch_hook_recall_xml_with_epoch_and_paths(
        effective_ws,
        query,
        session_id,
        compaction_epoch,
        Vec::new(),
        socket_override,
    )
}

pub fn fetch_hook_recall_xml_with_epoch_and_paths(
    effective_ws: &Path,
    query: &str,
    session_id: Option<String>,
    compaction_epoch: Option<String>,
    active_paths: Vec<String>,
    socket_override: Option<PathBuf>,
) -> Option<String> {
    let query = query.trim();
    if query.is_empty() {
        return None;
    }

    // `H7`: Enforce `egress_mode = "strictly_local"` cleanly across all 6 harnesses.
    // Detect verified loopback local-LLM endpoint via `0600` config only (never unverified env
    // vars per `AX-002`). On an unverified cloud host, fail closed with an `EXIT 0` notice
    // envelope and ZERO `local_only` or private workspace context leaked!
    let local_endpoint_verified = verify_local_endpoint_from_config(effective_ws);
    let locked_strictly_local = match cortex_core::verify_policy_lock_nofollow(effective_ws) {
        Ok(Some(lock)) => lock
            .effective_controls
            .egress_mode
            .trim()
            .eq_ignore_ascii_case("strictly_local"),
        Ok(None) => false,
        Err(tamper_msg) => {
            return Some(
                crate::harnesses::stateless_fallback::build_policy_tamper_warning_xml(&tamper_msg),
            );
        }
    };
    if locked_strictly_local && !local_endpoint_verified {
        return Some(build_strictly_local_suppressed_notice_xml());
    }

    let socket_path = socket_override.unwrap_or_else(resolve_default_socket_path);
    if matches!(fs::symlink_metadata(&socket_path), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        return resolve_stateless_offline_fallback(
            effective_ws,
            query,
            session_id.as_deref(),
            compaction_epoch.as_deref(),
        );
    }
    let Ok(rt) = build_tokio_runtime(1) else {
        return None;
    };
    let env_egress = std::env::var("CORTEX_EGRESS_MODE").ok();
    let requested_egress = if local_endpoint_verified
        && (locked_strictly_local
            || env_egress
                .as_deref()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("strictly_local")))
    {
        "strictly_local"
    } else {
        resolve_client_egress_mode(env_egress.as_deref(), local_endpoint_verified)
    };
    let opts = ClientConnectOptions {
        socket_path,
        workspace_dir: effective_ws.to_path_buf(),
        requested_egress_mode: Some(requested_egress.to_string()),
        local_endpoint_verified,
        origin_trace_id: std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
        timeout: Duration::from_millis(500),
    };
    let (query_owned, sid_for_ipc, epoch_for_ipc) =
        (query.to_string(), session_id.clone(), compaction_epoch.clone());
    // Debug builds hash an unoptimized ~84 MiB binary in `compute_binary_build_hash()`, while
    // `opts.timeout` still enforces strict `500ms` bounds on connect, HELLO, and RPC I/O.
    let outer_timeout = if cfg!(debug_assertions) {
        Duration::from_millis(3000)
    } else {
        Duration::from_millis(500)
    };
    let ipc_outcome = rt.block_on(async move {
        tokio::time::timeout(outer_timeout, async move {
            let mut client =
                IpcClient::connect_and_handshake_classified(&opts, resolve_cortex_git_token_path)
                    .await?;
            Ok::<_, HookConnectError>(
                client
                    .recall_context_with_session_and_epoch(
                        query_owned,
                        None,
                        DEFAULT_HOOK_TOKEN_BUDGET,
                        sid_for_ipc,
                        epoch_for_ipc,
                        active_paths,
                    )
                    .await,
            )
        })
        .await
    });
    match ipc_outcome {
        Ok(Ok(Ok(out))) => extract_non_empty_recall_xml(out),
        Ok(Err(HookConnectError::DaemonOffline(_))) => resolve_stateless_offline_fallback(
            effective_ws,
            query,
            session_id.as_deref(),
            compaction_epoch.as_deref(),
        ),
        Ok(Err(HookConnectError::AuthOrProtocol(ref err))) => {
            let msg = err.to_string();
            if msg.contains("POLICY_EGRESS_DENIED") {
                Some(build_strictly_local_suppressed_notice_xml())
            } else if msg.contains("POLICY_TAMPER_DETECTED") {
                Some(crate::harnesses::stateless_fallback::build_policy_tamper_warning_xml(&msg))
            } else {
                if let Some(notice) = format_hook_mismatch_stderr_notice(&msg) {
                    eprintln!("{notice}");
                }
                None
            }
        }
        Ok(Ok(Err(_))) | Err(_) => None,
    }
}

fn format_hook_mismatch_stderr_notice(msg: &str) -> Option<String> {
    let code = crate::commands::service_lifecycle::classify_hello_mismatch_code(msg)?;
    Some(format!(
        "[CORTEX-OS: daemon/client mismatch ({code}) — run `cortex service restart` and reload IDE MCP servers]"
    ))
}

pub(crate) fn extract_non_empty_recall_xml(out: crate::ipc::RecallContextResponse) -> Option<String> {
    if out.matched_nodes > 0
        || out.revoked_count > 0
        || out.code_symbols_count > 0
        || out.active_grants_count > 0
    {
        Some(out.xml_context)
    } else {
        None
    }
}

pub(super) fn emit_self_test_result(
    hook_label: &str,
    res: Result<(), String>,
    heavy_gate: &SubcommandLazyResource<()>,
) -> ExitCode {
    if let Err(err) = res {
        eprintln!("{hook_label} self-test failed: {err}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    println!(
        "{{\"selfTest\":\"ok\",\"failClosedEgress\":\"cloud_llm\",\"heavyInits\":{}}}",
        heavy_gate.init_call_count()
    );
    ExitCode::from(EXIT_OK)
}

fn extract_denied_rule_from_decision_value(v: &Value) -> Option<String> {
    let is_denied = v.get("decision").and_then(Value::as_str) == Some("deny")
        || v.get("permission").and_then(Value::as_str) == Some("deny")
        || v.pointer("/hookSpecificOutput/permissionDecision").and_then(Value::as_str)
            == Some("deny");
    if !is_denied {
        return None;
    }
    if let Some(rule) = v
        .get("rule_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(rule.to_string());
    }
    for msg_opt in [
        v.get("reason").and_then(Value::as_str),
        v.get("user_message").and_then(Value::as_str),
        v.pointer("/hookSpecificOutput/permissionDecisionReason").and_then(Value::as_str),
    ] {
        if let Some(msg) = msg_opt
            && let Some(start) = msg.find("[rule=")
        {
            let rest = &msg[start + 6..];
            if let Some(end) = rest.find(']') {
                let rule = rest[..end].trim();
                if !rule.is_empty() {
                    return Some(rule.to_string());
                }
            }
        }
    }
    Some("unknown".to_string())
}

fn inspect_recall_xml_metrics(xml: &str) -> (usize, usize, usize, bool, usize) {
    let active = xml.matches("<node ").count();
    let revoked = xml.matches("<decision ").count();
    let scip = xml.matches("<symbol ").count();
    let active_section = xml
        .split_once("<active_knowledge>")
        .and_then(|(_, rest)| rest.split_once("</active_knowledge>"))
        .map_or("", |(sec, _)| sec);
    let truncated = active > 0
        && (active_section.contains("...") || active_section.contains("truncated=\"true\""));
    let tokens_est = xml.len().div_ceil(4);
    (active, revoked, scip, truncated, tokens_est)
}

pub(super) fn emit_pre_tool_decision<T: Serialize>(
    harness: &str,
    heavy_gate: &SubcommandLazyResource<()>,
    fallback_json: &str,
    eval: impl FnOnce(&Value, Option<&Path>, Option<&Path>) -> T,
) -> ExitCode {
    debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroDb);
    let started = Instant::now();
    let payload = read_stdin_json_value();
    let decision = eval(&payload, None, resolve_home_dir_opt().as_deref());
    let denied_rule_id = serde_json::to_value(&decision)
        .ok()
        .and_then(|v| extract_denied_rule_from_decision_value(&v));
    crate::quality_metrics::record_quality_metric_best_effort(
        crate::quality_metrics::QualityMetricEvent {
            ts_unix: crate::quality_metrics::current_unix_secs(),
            event_kind: "pre_tool_use".to_string(),
            harness: harness.to_string(),
            latency_ms: started.elapsed().as_secs_f64() * 1000.0,
            fastpath_skipped: false,
            active_count: 0,
            revoked_count: 0,
            scip_count: 0,
            active_truncated: false,
            tokens_est: 0,
            denied_rule_id,
            mcp_tool_name: None,
        },
    );
    println!("{}", serde_json::to_string(&decision).unwrap_or_else(|_| fallback_json.to_string()));
    ExitCode::from(EXIT_OK)
}

pub(super) fn run_pre_invocation_flow(
    harness: &str,
    heavy_gate: &SubcommandLazyResource<()>,
    expect_stateless: bool,
    short_circuit_continuation: bool,
    socket: Option<PathBuf>,
    resolve_ws: impl FnOnce(&Value) -> Option<PathBuf>,
    format_out: impl FnOnce(Option<&str>) -> String,
) -> ExitCode {
    if expect_stateless {
        debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroDb);
    }
    let started = Instant::now();
    let payload = read_stdin_json_value();
    let compaction_epoch = extract_hook_compaction_epoch(&payload);
    let mut fastpath_skipped = false;
    let xml_opt = if short_circuit_continuation
        && compaction_epoch.is_none()
        && is_continuation_active(&payload)
    {
        fastpath_skipped = true;
        None
    } else if let Some(ws) = resolve_ws(&payload) {
        let session_id = extract_hook_session_id(&payload);
        let verified_sid = extract_verified_hook_session_id(&payload);
        let query = extract_hook_query(&payload);
        let active_paths = extract_hook_active_paths(&payload, &ws);
        let mut effective_epoch = compaction_epoch;
        let skip_unchanged_step = if short_circuit_continuation {
            match evaluate_pre_invocation_step_fast_path(
                &ws,
                verified_sid.as_deref(),
                extract_hook_invocation_num(&payload),
                query,
                effective_epoch.as_deref(),
                &active_paths,
            ) {
                StepFastPathDecision::SkipUnchangedStep => true,
                StepFastPathDecision::RunRecall {
                    implicit_reset_epoch,
                } => {
                    if effective_epoch.is_none() {
                        effective_epoch = implicit_reset_epoch;
                    }
                    false
                }
            }
        } else {
            false
        };
        if skip_unchanged_step {
            fastpath_skipped = true;
            None
        } else {
            if let Some(drift_notice) =
                format_drift_notice_once_for_workspace(&ws, session_id.as_deref())
            {
                eprintln!("{drift_notice}");
            }
            fetch_hook_recall_xml_with_epoch_and_paths(
                &ws,
                query,
                session_id,
                effective_epoch,
                active_paths,
                socket,
            )
        }
    } else {
        None
    };
    let (active_count, revoked_count, scip_count, active_truncated, tokens_est) = xml_opt
        .as_deref()
        .map_or((0, 0, 0, false, 0), inspect_recall_xml_metrics);
    crate::quality_metrics::record_quality_metric_best_effort(
        crate::quality_metrics::QualityMetricEvent {
            ts_unix: crate::quality_metrics::current_unix_secs(),
            event_kind: "pre_invocation".to_string(),
            harness: harness.to_string(),
            latency_ms: started.elapsed().as_secs_f64() * 1000.0,
            fastpath_skipped,
            active_count,
            revoked_count,
            scip_count,
            active_truncated,
            tokens_est,
            denied_rule_id: None,
            mcp_tool_name: None,
        },
    );
    println!("{}", format_out(xml_opt.as_deref()));
    ExitCode::from(EXIT_OK)
}

pub(super) fn snapshot_tier1_if_active(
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
            let stop_active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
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

pub(super) fn run_simple_stop_flow(
    harness: HarnessId,
    socket: Option<PathBuf>,
    resolve_ws: impl FnOnce(&Value) -> Option<PathBuf>,
    format_stop: impl FnOnce(bool, usize, &[String]) -> String,
) -> ExitCode {
    let home_opt = resolve_home_dir_opt();
    let out = match read_stdin_json_checked() {
        StdinJsonRead::OversizedOrMalformed(msg) => {
            let (violations, details) = fail_closed_stop_stdin_error(&msg, home_opt.as_deref());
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
            maybe_sync_transcript_turn(
                harness,
                stop_active,
                &payload,
                ws_opt.as_deref(),
                home_opt.as_deref(),
                socket,
                None,
            );
            let (violations, details) = snapshot_tier1_if_active(
                stop_active,
                ws_opt.as_deref(),
                home_opt.as_deref(),
                session_id.as_deref(),
            );
            format_stop(stop_active, violations, &details)
        }
    };
    println!("{out}");
    ExitCode::from(EXIT_OK)
}

pub(super) fn maybe_sync_transcript_turn(
    harness: HarnessId,
    skip_sync: bool,
    payload: &Value,
    ws_opt: Option<&Path>,
    home_opt: Option<&Path>,
    socket: Option<PathBuf>,
    db: Option<PathBuf>,
) {
    if skip_sync
        || payload
            .get("stop_hook_active")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return;
    }
    let (Some(ws), Some(home)) = (ws_opt, home_opt) else {
        return;
    };
    let Some(raw_tp) = payload
        .get("transcript_path")
        .or_else(|| payload.get("transcriptPath"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    // ADR-0016 §3: require verified non-sentinel session_id so missing IDs never falsely corroborate.
    let Some(sid) = extract_verified_hook_session_id(payload) else {
        return;
    };
    let trace = std::env::var("CORTEX_ORIGIN_TRACE_ID").ok();
    // ADR-0016 §1: Stop hooks skip passive sync silently when daemon is offline
    // (0 in-process SQLite/E5 opens unless explicit `--db` was requested on CLI).
    let allow_local_db_fallback = db.is_some();
    let _ = sync_verified_transcript_turn_for_harness(
        ws,
        home,
        Path::new(raw_tp),
        &sid,
        Some(harness),
        allow_local_db_fallback,
        socket,
        db,
        trace,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::RecallContextResponse;

    #[test]
    fn hooks_common_returns_xml_when_matched_nodes_zero_and_active_grants_positive() {
        let with_grant = RecallContextResponse {
            xml_context: "<cortex_context_0123456789abcdef0123456789abcdef><active_grants/></cortex_context_0123456789abcdef0123456789abcdef>".to_string(),
            nonce: "0123456789abcdef0123456789abcdef".to_string(),
            effective_egress_mode: "cloud_llm".to_string(),
            bound_namespace: "ws:11111111111111111111111111111111".to_string(),
            matched_nodes: 0,
            revoked_count: 0,
            code_symbols_count: 0,
            active_grants_count: 1,
            total_latency_us: 50,
            code_db_latency_us: 0,
        };
        assert!(extract_non_empty_recall_xml(with_grant).is_some());

        let empty = RecallContextResponse {
            xml_context: "<cortex_context_0123456789abcdef0123456789abcdef/>".to_string(),
            nonce: "0123456789abcdef0123456789abcdef".to_string(),
            effective_egress_mode: "cloud_llm".to_string(),
            bound_namespace: "ws:11111111111111111111111111111111".to_string(),
            matched_nodes: 0,
            revoked_count: 0,
            code_symbols_count: 0,
            active_grants_count: 0,
            total_latency_us: 50,
            code_db_latency_us: 0,
        };
        assert!(extract_non_empty_recall_xml(empty).is_none());
    }

    #[test]
    fn h7_strictly_local_suppresses_cloud_egress_cleanly_without_leaking_context() {
        use cortex_core::{
            build_constitution_from_template, compute_policy_lock, write_policy_lock_nofollow,
            PolicyControls, PolicyTemplateKind,
        };
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("cx-hooks-h7-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(
            std::process::Command::new("git")
                .current_dir(&dir)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );

        let mut c = build_constitution_from_template(PolicyTemplateKind::Strict, Some("h7"));
        c.axioms[0].statement = "TOP_SECRET_LOCAL_ONLY_AXIOM_BODY".to_string();
        c.write_to_workspace_nofollow(&dir).unwrap();
        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        controls.egress_mode = "strictly_local".to_string();
        let lock = compute_policy_lock(&dir, &controls, &[]).expect("compute lock");
        write_policy_lock_nofollow(&dir, &lock).unwrap();

        let missing_sock = dir.join("no-daemon.sock");
        // 1. Unverified cloud host under `strictly_local`: returns clean notice envelope with ZERO secret leak!
        let suppressed = fetch_hook_recall_xml_with_epoch_and_paths(
            &dir,
            "TOP_SECRET_LOCAL_ONLY_AXIOM_BODY",
            None,
            None,
            Vec::new(),
            Some(missing_sock.clone()),
        )
        .expect("must emit clean strictly_local notice envelope");
        assert!(
            suppressed.contains(STRICTLY_LOCAL_CLOUD_SUPPRESSED_NOTICE),
            "expected suppressed notice, got: {suppressed}"
        );
        assert!(
            !suppressed.contains("TOP_SECRET_LOCAL_ONLY_AXIOM_BODY"),
            "must NOT leak workspace axioms/private context when cloud egress is suppressed"
        );

        // 2. Verified `0600` loopback local_endpoint.json inside `.git/cortex/` allows local recall!
        let git_cortex = dir.join(".git/cortex");
        fs::create_dir_all(&git_cortex).unwrap();
        fs::set_permissions(&git_cortex, fs::Permissions::from_mode(0o700)).unwrap();
        let cfg = git_cortex.join("local_endpoint.json");
        fs::write(&cfg, r#"{"verified":true,"endpoint":"http://127.0.0.1:11434"}"#).unwrap();
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();

        let allowed = fetch_hook_recall_xml_with_epoch_and_paths(
            &dir,
            "TOP_SECRET_LOCAL_ONLY_AXIOM_BODY",
            None,
            None,
            Vec::new(),
            Some(missing_sock),
        )
        .expect("verified local endpoint should receive offline recall");
        assert!(
            allowed.contains("TOP_SECRET_LOCAL_ONLY_AXIOM_BODY"),
            "verified local endpoint should recall workspace axioms: {allowed}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hook_mismatch_stderr_notice_matches_hello_mismatch_codes_only() {
        let mismatch = format_hook_mismatch_stderr_notice(
            "HELLO rejected (BUILD_HASH_MISMATCH): daemon binary differs",
        )
        .expect("BUILD_HASH_MISMATCH must produce concise stderr notice");
        assert!(mismatch.contains("BUILD_HASH_MISMATCH"), "notice={mismatch}");
        assert!(mismatch.contains("cortex service restart"), "notice={mismatch}");
        assert!(mismatch.contains("reload IDE MCP servers"), "notice={mismatch}");

        assert!(
            format_hook_mismatch_stderr_notice("HELLO rejected (PEER_CRED_DENIED): uid mismatch")
                .is_none(),
            "non-mismatch auth error must not emit mismatch notice"
        );
    }
}