//! Shared hook recall, session extraction, `PreToolUse`, `PreInvocation`, `Stop`, and
//! transcript-sync helpers for all 6 harness lifecycle command handlers.

#![forbid(unsafe_code)]

use super::common::{read_stdin_json_value, resolve_home_dir_opt};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::harnesses::stateless_fallback::{
    build_stateless_offline_xml_bootstrap_deduped,
    build_stateless_offline_xml_fallback_deduped_with_epoch, check_pre_invocation_step_fast_path,
    commit_pre_invocation_step_fast_path, format_drift_notice_once_for_workspace,
    format_offline_notice_once_for_workspace, is_timeout_circuit_open,
    record_timeout_and_should_fallback, reset_timeout_circuit_breaker,
    should_emit_mismatch_notice_once_for_workspace, StatelessFallbackOutcome, StepFastPathDecision,
    STATELESS_OFFLINE_BANNER,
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
use crate::runtime_init::{
    build_current_thread_tokio_runtime, CommandInitPolicy, SubcommandLazyResource,
};
use cortex_core::ipc_auth::resolve_cortex_git_token_path;
use cortex_core::DEFAULT_HOOK_TOKEN_BUDGET;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

pub use super::hooks_payload::{
    extract_hook_active_paths, extract_hook_compaction_epoch, extract_hook_session_id,
    extract_verified_hook_session_id,
};
pub(super) use super::hooks_payload::{
    extract_hook_invocation_num, extract_hook_query, is_continuation_active,
};
pub(crate) use super::hooks_stop::{
    fail_closed_stop_stdin_error, maybe_sync_transcript_turn, run_simple_stop_flow,
    snapshot_tier1_if_active, stop_output_requests_continue,
};
#[cfg(test)]
pub(crate) use super::hooks_stop::evaluate_simple_stop_stdin;

/// Calibrated `PreInvocation` IPC & outer wall-clock timeouts (`DF-314-09`).
/// Release stays well inside `hooks.json`'s `5000 ms` budget while giving cold/idle local E5
/// neural recall room to finish on Step 1 instead of dropping context until Step 2.
pub(crate) const PRE_INVOCATION_RPC_TIMEOUT_RELEASE_MS: u64 = 1500;
pub(crate) const PRE_INVOCATION_OUTER_TIMEOUT_RELEASE_MS: u64 = 1800;
pub(crate) const PRE_INVOCATION_RPC_TIMEOUT_DEBUG_MS: u64 = 3000;
pub(crate) const PRE_INVOCATION_OUTER_TIMEOUT_DEBUG_MS: u64 = 3500;

pub(crate) const fn pre_invocation_timeouts_ms(debug_assertions: bool) -> (u64, u64) {
    if debug_assertions {
        (
            PRE_INVOCATION_RPC_TIMEOUT_DEBUG_MS,
            PRE_INVOCATION_OUTER_TIMEOUT_DEBUG_MS,
        )
    } else {
        (
            PRE_INVOCATION_RPC_TIMEOUT_RELEASE_MS,
            PRE_INVOCATION_OUTER_TIMEOUT_RELEASE_MS,
        )
    }
}

fn resolve_stateless_offline_fallback_classified(
    effective_ws: &Path,
    query: &str,
    session_key_opt: Option<&str>,
    compaction_epoch_opt: Option<&str>,
    session_bootstrap: bool,
) -> (Option<String>, &'static str) {
    let outcome = if session_bootstrap {
        build_stateless_offline_xml_bootstrap_deduped(
            effective_ws,
            session_key_opt,
            compaction_epoch_opt,
        )
    } else {
        build_stateless_offline_xml_fallback_deduped_with_epoch(
            effective_ws,
            query,
            session_key_opt,
            compaction_epoch_opt,
        )
    };
    match outcome {
        StatelessFallbackOutcome::Emit(xml) => (Some(xml), "offline_fallback"),
        StatelessFallbackOutcome::AlreadyEmittedForSession => (None, "dedup_suppressed"),
        StatelessFallbackOutcome::NoLocalSnapshot => {
            if let Some(w) = format_offline_notice_once_for_workspace(effective_ws, session_key_opt) {
                eprintln!("{w}");
            }
            (None, "offline_fallback")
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
    fetch_hook_recall_classified(
        effective_ws,
        query,
        session_id,
        compaction_epoch,
        active_paths,
        socket_override,
        false,
    )
    .xml
}

struct HookRecallOutcome {
    xml: Option<String>,
    outcome_kind: &'static str,
    allow_step_commit: bool,
    code_db: crate::quality_metrics::CodeDbTelemetry,
}

impl HookRecallOutcome {
    fn new(xml: Option<String>, outcome_kind: &'static str, allow_step_commit: bool) -> Self {
        Self {
            xml,
            outcome_kind,
            allow_step_commit,
            code_db: crate::quality_metrics::CodeDbTelemetry::default(),
        }
    }
}

fn code_db_telemetry_from_recall_response(
    out: &crate::ipc::RecallContextResponse,
) -> crate::quality_metrics::CodeDbTelemetry {
    let scip_executed = ((!out.cache_hit && !out.chatter_abstained)
        && (out.code_db_path_stats_state.is_some() || out.code_db_latency_us > 0))
        || out.code_db_timed_out;
    crate::quality_metrics::CodeDbTelemetry {
        timed_out: out.code_db_timed_out,
        timeout_cause: out.code_db_timeout_cause.clone(),
        latency_us: (scip_executed
            && (out.code_db_latency_us > 0 || out.code_db_path_stats_state.is_some()))
        .then_some(out.code_db_latency_us),
        aug_us: (out.scip_aug_us > 0 || out.scip_aug_timed_out).then_some(out.scip_aug_us),
        aug_timed_out: out.scip_aug_timed_out,
        stats_complete: out.code_db_stats_complete,
        path_stats_state: out.code_db_path_stats_state.clone(),
    }
}

fn fetch_hook_recall_classified(
    effective_ws: &Path,
    query: &str,
    session_id: Option<String>,
    compaction_epoch: Option<String>,
    active_paths: Vec<String>,
    socket_override: Option<PathBuf>,
    session_bootstrap: bool,
) -> HookRecallOutcome {
    let query = query.trim();
    if !session_bootstrap && query.is_empty() {
        return HookRecallOutcome::new(None, "ood_abstained", true);
    }

    // `H7`: Enforce `egress_mode = "strictly_local"` cleanly across all 6 harnesses.
    // Detect verified loopback local-LLM endpoint via `0600` config only (never unverified env
    // vars per `AX-002`). On an unverified cloud host, fail closed with an `EXIT 0` notice
    // envelope and ZERO `local_only` or private workspace context leaked!
    let local_endpoint_verified = verify_local_endpoint_from_config(effective_ws);
    let locked_strictly_local = match cortex_core::verify_policy_lock_canonical_fast(effective_ws) {
        Ok(Some(lock)) => {
            lock.effective_controls
                .egress_mode
                .trim()
                .eq_ignore_ascii_case("strictly_local")
                || lock
                    .parent_controls_floor
                    .as_ref()
                    .is_some_and(|f| f.egress_mode.trim().eq_ignore_ascii_case("strictly_local"))
        }
        Ok(None) => false,
        Err(tamper_msg) => {
            return HookRecallOutcome::new(
                Some(crate::harnesses::stateless_fallback::build_policy_tamper_warning_xml(
                    &tamper_msg,
                )),
                "policy_tamper",
                true,
            );
        }
    };
    if locked_strictly_local && !local_endpoint_verified {
        return HookRecallOutcome::new(
            Some(build_strictly_local_suppressed_notice_xml()),
            "strictly_local_suppressed",
            true,
        );
    }

    let socket_path = socket_override.unwrap_or_else(resolve_default_socket_path);
    if matches!(fs::symlink_metadata(&socket_path), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        let (xml, outcome_kind) = resolve_stateless_offline_fallback_classified(
            effective_ws,
            query,
            session_id.as_deref(),
            compaction_epoch.as_deref(),
            session_bootstrap,
        );
        return HookRecallOutcome::new(xml, outcome_kind, true);
    }
    let Ok(rt) = build_current_thread_tokio_runtime() else {
        return HookRecallOutcome::new(None, "ipc_error_or_timeout", false);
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
    let circuit_key = if session_bootstrap { "__session_bootstrap__" } else { query };
    if is_timeout_circuit_open(effective_ws, session_id.as_deref(), circuit_key) {
        let (xml, _fallback_kind) = resolve_stateless_offline_fallback_classified(
            effective_ws,
            query,
            session_id.as_deref(),
            compaction_epoch.as_deref(),
            session_bootstrap,
        );
        return HookRecallOutcome::new(xml, "ipc_error_or_timeout", true);
    }
    let (rpc_timeout_ms, outer_timeout_ms) = pre_invocation_timeouts_ms(cfg!(debug_assertions));
    let opts = ClientConnectOptions {
        socket_path,
        workspace_dir: effective_ws.to_path_buf(),
        requested_egress_mode: Some(requested_egress.to_string()),
        local_endpoint_verified,
        origin_trace_id: std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
        timeout: Duration::from_millis(rpc_timeout_ms),
    };
    let (query_owned, sid_for_ipc, epoch_for_ipc) =
        (query.to_string(), session_id.clone(), compaction_epoch.clone());
    // Release builds budget 1500ms RPC / 1800ms outer (inside hooks.json 5000ms) for cold/idle
    // neural E5 recall; debug builds budget 3000ms RPC / 3500ms outer for unoptimized binary hashing.
    let outer_timeout = Duration::from_millis(outer_timeout_ms);
    let ipc_outcome = rt.block_on(async move {
        tokio::time::timeout(outer_timeout, async move {
            let mut client =
                IpcClient::connect_and_handshake_classified(&opts, resolve_cortex_git_token_path)
                    .await?;
            let res = if session_bootstrap {
                client
                    .recall_context_bootstrap(
                        None,
                        DEFAULT_HOOK_TOKEN_BUDGET,
                        sid_for_ipc,
                        epoch_for_ipc,
                    )
                    .await
            } else {
                client
                    .recall_context_with_session_and_epoch(
                        query_owned,
                        None,
                        DEFAULT_HOOK_TOKEN_BUDGET,
                        sid_for_ipc,
                        epoch_for_ipc,
                        active_paths,
                    )
                    .await
            };
            Ok::<_, HookConnectError>(res)
        })
        .await
    });
    match ipc_outcome {
        Ok(Ok(Ok(out))) => {
            reset_timeout_circuit_breaker(effective_ws, session_id.as_deref(), circuit_key);
            let dedup_saved = out.dedup_suppressed_tokens;
            let code_db = code_db_telemetry_from_recall_response(&out);
            match extract_non_empty_recall_xml(out) {
                Some(xml) => HookRecallOutcome {
                    xml: Some(xml),
                    outcome_kind: "emitted",
                    allow_step_commit: true,
                    code_db,
                },
                None if dedup_saved > 0 => HookRecallOutcome {
                    xml: None,
                    outcome_kind: "dedup_suppressed",
                    allow_step_commit: true,
                    code_db,
                },
                None => HookRecallOutcome {
                    xml: None,
                    outcome_kind: "ood_abstained",
                    allow_step_commit: true,
                    code_db,
                },
            }
        }
        Ok(Err(HookConnectError::DaemonOffline(_))) => {
            let (xml, outcome_kind) = resolve_stateless_offline_fallback_classified(
                effective_ws,
                query,
                session_id.as_deref(),
                compaction_epoch.as_deref(),
                session_bootstrap,
            );
            HookRecallOutcome::new(xml, outcome_kind, true)
        }
        Ok(Err(HookConnectError::AuthOrProtocol(ref err)))
        | Ok(Ok(Err(ref err))) => classify_auth_or_protocol_error(
            err,
            effective_ws,
            query,
            session_id.as_deref(),
            compaction_epoch.as_deref(),
            session_bootstrap,
        ),
        Err(_) => {
            if record_timeout_and_should_fallback(effective_ws, session_id.as_deref(), circuit_key)
            {
                let (xml, _fallback_kind) = resolve_stateless_offline_fallback_classified(
                    effective_ws,
                    query,
                    session_id.as_deref(),
                    compaction_epoch.as_deref(),
                    session_bootstrap,
                );
                return HookRecallOutcome::new(xml, "ipc_error_or_timeout", true);
            }
            HookRecallOutcome::new(None, "ipc_error_or_timeout", false)
        }
    }
}

fn classify_auth_or_protocol_error(
    err: &std::io::Error,
    effective_ws: &Path,
    query: &str,
    session_id: Option<&str>,
    compaction_epoch: Option<&str>,
    session_bootstrap: bool,
) -> HookRecallOutcome {
    let msg = err.to_string();
    let circuit_key = if session_bootstrap { "__session_bootstrap__" } else { query };
    if msg.contains("POLICY_TAMPER_DETECTED") {
        HookRecallOutcome::new(
            Some(crate::harnesses::stateless_fallback::build_policy_tamper_warning_xml(&msg)),
            "policy_tamper",
            true,
        )
    } else if msg.contains("POLICY_EGRESS_DENIED") {
        HookRecallOutcome::new(
            Some(build_strictly_local_suppressed_notice_xml()),
            "strictly_local_suppressed",
            true,
        )
    } else if let Some(code) = extract_anchored_hello_mismatch_code(&msg) {
        let first_notice_for_session =
            should_emit_mismatch_notice_once_for_workspace(effective_ws, session_id, &code);
        if first_notice_for_session
            && let Some(notice) = format_hook_mismatch_stderr_notice(&msg)
        {
            eprintln!("{notice}");
        }
        let fallback = if session_bootstrap {
            build_stateless_offline_xml_bootstrap_deduped(effective_ws, session_id, compaction_epoch)
        } else {
            build_stateless_offline_xml_fallback_deduped_with_epoch(
                effective_ws,
                query,
                session_id,
                compaction_epoch,
            )
        };
        let xml = match fallback {
            StatelessFallbackOutcome::Emit(raw_xml) => {
                Some(attach_daemon_mismatch_notice_xml(&code, Some(raw_xml)))
            }
            StatelessFallbackOutcome::AlreadyEmittedForSession => None,
            StatelessFallbackOutcome::NoLocalSnapshot => {
                first_notice_for_session.then(|| attach_daemon_mismatch_notice_xml(&code, None))
            }
        };
        HookRecallOutcome::new(xml, "ipc_error_or_timeout", true)
    } else if err.kind() == std::io::ErrorKind::TimedOut {
        if record_timeout_and_should_fallback(effective_ws, session_id, circuit_key) {
            let (xml, _fallback_kind) = resolve_stateless_offline_fallback_classified(
                effective_ws,
                query,
                session_id,
                compaction_epoch,
                session_bootstrap,
            );
            HookRecallOutcome::new(xml, "ipc_error_or_timeout", true)
        } else {
            HookRecallOutcome::new(None, "ipc_error_or_timeout", false)
        }
    } else {
        HookRecallOutcome::new(None, "ipc_error_or_timeout", false)
    }
}

/// Strictly match an explicit `HELLO rejected (<code>):` prefix so socket-path tamper
/// errors whose path happens to contain `"HELLO rejected (BUILD_HASH_MISMATCH)"` never downgrade.
fn extract_anchored_hello_mismatch_code(msg: &str) -> Option<String> {
    let code = crate::commands::service_lifecycle::classify_hello_mismatch_code(msg)?;
    let anchor = format!("HELLO rejected ({code}):");
    msg.starts_with(&anchor).then_some(code)
}

fn attach_daemon_mismatch_notice_xml(code: &str, offline_xml_opt: Option<String>) -> String {
    let esc_code = crate::xml_envelope::escape_xml(code);
    let notice_line = format!(
        "<policy_notice code=\"{esc_code}\" mode=\"stateless_fallback\">daemon/client mismatch ({esc_code}) — stateless fallback active; run `cortex service restart` and reload IDE MCP servers</policy_notice>"
    );
    if let Some(raw_xml) = offline_xml_opt {
        let xml = if let Some(rest) = raw_xml.strip_prefix(STATELESS_OFFLINE_BANNER) {
            format!(
                "[CORTEX-OS: daemon mismatch ({esc_code}) — stateless Git snapshot active]{rest}"
            )
        } else {
            raw_xml
        };
        if let Some(close_pos) = xml.rfind("</cortex_context_") {
            let mut out = String::with_capacity(xml.len() + notice_line.len() + 2);
            out.push_str(&xml[..close_pos]);
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&notice_line);
            out.push('\n');
            out.push_str(&xml[close_pos..]);
            return out;
        }
    }
    let nonce = crate::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| "00000000000000000000000000000000".to_string());
    format!(
        "<cortex_context_{nonce}>\n{notice_line}\n</cortex_context_{nonce}>"
    )
}

fn format_hook_mismatch_stderr_notice(msg: &str) -> Option<String> {
    let code = extract_anchored_hello_mismatch_code(msg)?;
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

pub(super) fn extract_denied_rule_from_decision_value(v: &Value) -> Option<String> {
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
    crate::quality_metrics::record_pre_tool_metric(
        harness,
        started.elapsed().as_secs_f64() * 1000.0,
        denied_rule_id,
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
    let (xml_opt, outcome_kind, code_db) = if short_circuit_continuation
        && compaction_epoch.is_none()
        && is_continuation_active(&payload)
    {
        fastpath_skipped = true;
        (None, "fastpath_skipped", crate::quality_metrics::CodeDbTelemetry::default())
    } else if let Some(ws) = resolve_ws(&payload) {
        let session_id = extract_hook_session_id(&payload);
        let verified_sid = extract_verified_hook_session_id(&payload);
        let query = extract_hook_query(&payload);
        let active_paths = extract_hook_active_paths(&payload, &ws);
        let invocation_num = extract_hook_invocation_num(&payload);
        let mut effective_epoch = compaction_epoch;
        let skip_unchanged_step = if short_circuit_continuation {
            match check_pre_invocation_step_fast_path(
                &ws,
                verified_sid.as_deref(),
                invocation_num,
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
            (None, "fastpath_skipped", crate::quality_metrics::CodeDbTelemetry::default())
        } else {
            // Capture stop baseline only on non-fast-path turns so unchanged steps stay ~0.3ms.
            let home_opt = resolve_home_dir_opt();
            crate::harnesses::stop_gate::record_stop_ignored_baseline_if_absent(
                &ws,
                home_opt.as_deref(),
                verified_sid.as_deref(),
            );
            if let Some(drift_notice) =
                format_drift_notice_once_for_workspace(&ws, session_id.as_deref())
            {
                eprintln!("{drift_notice}");
            }
            let recall_out = fetch_hook_recall_classified(
                &ws,
                query,
                session_id,
                effective_epoch.clone(),
                active_paths.clone(),
                socket,
                false,
            );
            // Commit the `.seen` step marker ONLY after recall completes (or hits a deterministic
            // mismatch handled via stateless fallback), never before recall or on transient timeout/kill.
            if short_circuit_continuation && recall_out.allow_step_commit {
                commit_pre_invocation_step_fast_path(
                    &ws,
                    verified_sid.as_deref(),
                    invocation_num,
                    query,
                    effective_epoch.as_deref(),
                    &active_paths,
                );
            }
            (recall_out.xml, recall_out.outcome_kind, recall_out.code_db)
        }
    } else {
        (None, "ood_abstained", crate::quality_metrics::CodeDbTelemetry::default())
    };
    crate::quality_metrics::record_pre_invocation_metric_with_code_db_telemetry(
        harness,
        started.elapsed().as_secs_f64() * 1000.0,
        fastpath_skipped,
        outcome_kind,
        xml_opt.as_deref(),
        &code_db,
    );
    println!("{}", format_out(xml_opt.as_deref()));
    ExitCode::from(EXIT_OK)
}

pub(super) fn run_session_start_bootstrap_flow(
    harness: &str,
    heavy_gate: &SubcommandLazyResource<()>,
    socket: Option<PathBuf>,
    resolve_ws: impl FnOnce(&Value) -> Option<PathBuf>,
    format_out: impl FnOnce(Option<&str>) -> String,
) -> ExitCode {
    debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroDb);
    let started = Instant::now();
    let payload = read_stdin_json_value();
    let compaction_epoch = extract_hook_compaction_epoch(&payload);
    let (xml_opt, outcome_kind, code_db) = if let Some(ws) = resolve_ws(&payload) {
        let session_id = extract_hook_session_id(&payload);
        let verified_sid = extract_verified_hook_session_id(&payload);
        let home_opt = resolve_home_dir_opt();
        crate::harnesses::stop_gate::record_stop_ignored_baseline_if_absent(
            &ws,
            home_opt.as_deref(),
            verified_sid.as_deref(),
        );
        if let Some(drift_notice) =
            format_drift_notice_once_for_workspace(&ws, session_id.as_deref())
        {
            eprintln!("{drift_notice}");
        }
        let recall_out = fetch_hook_recall_classified(
            &ws,
            "",
            session_id,
            compaction_epoch,
            Vec::new(),
            socket,
            true,
        );
        (recall_out.xml, recall_out.outcome_kind, recall_out.code_db)
    } else {
        (None, "ood_abstained", crate::quality_metrics::CodeDbTelemetry::default())
    };
    crate::quality_metrics::record_pre_invocation_metric_with_code_db_telemetry(
        harness,
        started.elapsed().as_secs_f64() * 1000.0,
        false,
        outcome_kind,
        xml_opt.as_deref(),
        &code_db,
    );
    println!("{}", format_out(xml_opt.as_deref()));
    ExitCode::from(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::RecallContextResponse;

    #[test]
    fn df314_09_pre_invocation_timeouts_match_release_and_debug_budgets() {
        let (rel_rpc, rel_outer) = pre_invocation_timeouts_ms(false);
        let (dbg_rpc, dbg_outer) = pre_invocation_timeouts_ms(true);
        assert_eq!((rel_rpc, rel_outer), (1500, 1800));
        assert_eq!((dbg_rpc, dbg_outer), (3000, 3500));
        assert!(rel_rpc < rel_outer && rel_outer < 5000);
        assert!(dbg_rpc < dbg_outer);
    }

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
            dedup_suppressed_tokens: 0,
            total_latency_us: 50,
            code_db_latency_us: 0,
            code_db_timed_out: false,
            code_db_timeout_cause: None,
            scip_aug_us: 0,
            scip_aug_timed_out: false,
            code_db_stats_complete: None,
            code_db_path_stats_state: None,
            cache_hit: false,
            chatter_abstained: false,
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
            dedup_suppressed_tokens: 0,
            total_latency_us: 50,
            code_db_latency_us: 0,
            code_db_timed_out: false,
            code_db_timeout_cause: None,
            scip_aug_us: 0,
            scip_aug_timed_out: false,
            code_db_stats_complete: None,
            code_db_path_stats_state: None,
            cache_hit: false,
            chatter_abstained: false,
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
        assert!(
            extract_anchored_hello_mismatch_code(
                "UDS path `/tmp/HELLO rejected (BUILD_HASH_MISMATCH)/daemon.sock` is not a non-symlink Unix socket"
            )
            .is_none(),
            "socket-path tamper containing embedded HELLO rejected substring must never trigger mismatch fallback"
        );

        let standalone = attach_daemon_mismatch_notice_xml("BUILD_HASH_MISMATCH", None);
        assert!(standalone.starts_with("<cortex_context_"));
        assert!(standalone.contains("code=\"BUILD_HASH_MISMATCH\""));
        assert!(standalone.contains("cortex service restart"));

        let offline = format!(
            "{STATELESS_OFFLINE_BANNER}\n<cortex_context_0123456789abcdef0123456789abcdef>\n<active_decisions><node uid=\"ADR-1\">ok</node></active_decisions>\n</cortex_context_0123456789abcdef0123456789abcdef>"
        );
        let merged = attach_daemon_mismatch_notice_xml("BUILD_HASH_MISMATCH", Some(offline));
        assert!(!merged.contains("daemon offline"), "must not emit contradictory offline banner: {merged}");
        assert!(merged.contains("daemon mismatch (BUILD_HASH_MISMATCH)"));
        assert!(merged.ends_with("</cortex_context_0123456789abcdef0123456789abcdef>"));
        assert!(merged.contains("ADR-1"));
        assert!(merged.contains("code=\"BUILD_HASH_MISMATCH\""));
    }

    #[test]
    fn connect_hello_timeout_feeds_circuit_breaker_while_auth_denial_stays_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "cx-hooks-cb-timeout-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let c = cortex_core::build_constitution_from_template(
            cortex_core::PolicyTemplateKind::Balanced,
            Some("cb-test"),
        );
        c.write_to_workspace_nofollow(&dir).unwrap();

        let query = "parameterized SQL queries";
        let sid = Some("sess-cb-timeout");
        // 1. Genuine auth error never trips the timeout circuit breaker even after repeated hits.
        let auth_err = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "HELLO rejected (PEER_CRED_DENIED): uid mismatch",
        );
        for _ in 0..3 {
            let out = classify_auth_or_protocol_error(&auth_err, &dir, query, sid, None, false);
            assert!(out.xml.is_none());
            assert!(!out.allow_step_commit);
        }
        assert!(
            !is_timeout_circuit_open(&dir, sid, query),
            "auth failures must never trip the timeout circuit breaker"
        );

        // 2. Connect/HELLO `TimedOut` increments the circuit breaker and trips offline fallback
        //    once consecutive timeouts reach the threshold.
        let timeout_err =
            std::io::Error::new(std::io::ErrorKind::TimedOut, "UDS handshake timed out");
        let mut tripped_fallback = false;
        for _ in 0..4 {
            let out = classify_auth_or_protocol_error(&timeout_err, &dir, query, sid, None, false);
            if out.allow_step_commit && out.xml.is_some() {
                tripped_fallback = true;
                break;
            }
        }
        assert!(
            tripped_fallback && is_timeout_circuit_open(&dir, sid, query),
            "repeated connect/HELLO timeouts must trip circuit breaker into stateless offline fallback"
        );

        // 3. Compound error containing both POLICY_EGRESS_DENIED wrapper and POLICY_TAMPER_DETECTED
        //    must classify as policy_tamper (never downgraded to strictly_local_suppressed).
        let tamper_wrapped = std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "HELLO rejected (POLICY_EGRESS_DENIED): POLICY_TAMPER_DETECTED: invalid locked egress_mode",
        );
        let tamper_out =
            classify_auth_or_protocol_error(&tamper_wrapped, &dir, query, sid, None, false);
        assert_eq!(tamper_out.outcome_kind, "policy_tamper");

        reset_timeout_circuit_breaker(&dir, sid, query);
        let _ = fs::remove_dir_all(&dir);
    }
}