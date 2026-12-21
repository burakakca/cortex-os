//! Antigravity (`hook-agy`), Claude Code (`hook-claude`), and Gemini (`hook-gemini`)
//! lifecycle command handlers + backward-compatible re-exports.

#![forbid(unsafe_code)]

pub use super::hooks_common::{
    extract_hook_active_paths, extract_hook_compaction_epoch, extract_hook_session_id,
    extract_verified_hook_session_id, fetch_hook_recall_xml, fetch_hook_recall_xml_with_epoch,
    fetch_hook_recall_xml_with_epoch_and_paths,
};
pub use super::hooks_ext::{run_hook_cursor_cli, run_hook_opencode_cli, run_hook_pi_cli};

use super::common::{read_stdin_json_checked, resolve_home_dir_opt, StdinJsonRead};
use super::hooks_common::{
    emit_pre_tool_decision, emit_self_test_result, fail_closed_stop_stdin_error,
    is_continuation_active, maybe_sync_transcript_turn, run_pre_invocation_flow,
    run_simple_stop_flow, snapshot_tier1_if_active, stop_output_requests_continue,
};
use crate::cli::{
    HookAgyArgs, HookAgyEvent, HookClaudeArgs, HookClaudeEvent, HookGeminiArgs, HookGeminiEvent,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::harnesses::HarnessId;
use crate::hook_agy::{
    decide_stop_action_with_details, effective_hook_workspace, evaluate_antigravity_pre_tool_strict,
    format_pre_invocation_output, run_hook_agy_self_test,
};
use crate::hook_claude::{
    effective_claude_workspace, evaluate_claude_pre_tool_use_json,
    format_claude_stop_output_with_details, format_user_prompt_submit_output,
    run_hook_claude_self_test,
};
use crate::hook_gemini::{
    decide_after_agent_action_with_details, effective_gemini_workspace,
    evaluate_before_tool_payload, format_before_agent_output, run_hook_gemini_self_test,
};
use crate::runtime_init::SubcommandLazyResource;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

fn agy_workspace_from_payload(payload: &Value) -> Option<PathBuf> {
    let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
    let ws_paths: Vec<String> = payload
        .get("workspacePaths")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
        .unwrap_or_default();
    effective_hook_workspace(stdin_cwd, &ws_paths).map(Path::to_path_buf)
}

/// Minimal Antigravity `PreToolUse` JSON wire envelope (`DF-01`): Antigravity's strict
/// `protojson` unmarshaler rejects extra top-level fields (`rule_id`, `matched_token`), while
/// `reason` already embeds `[rule=<rule_id>]` for full diagnostics.
#[derive(serde::Serialize)]
struct AntigravityPreToolWireDecision {
    decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

pub fn run_hook_agy_cli(args: HookAgyArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    if args.self_test {
        return emit_self_test_result("hook-agy", run_hook_agy_self_test(), heavy_gate);
    }

    match args.event {
        Some(HookAgyEvent::PreToolUse) => emit_pre_tool_decision(
            "antigravity",
            heavy_gate,
            "{\"decision\":\"deny\"}",
            |payload, fallback_ws, home| {
                let dec = evaluate_antigravity_pre_tool_strict(payload, fallback_ws, home);
                AntigravityPreToolWireDecision {
                    decision: dec.decision,
                    reason: dec.reason,
                }
            },
        ),
        Some(HookAgyEvent::PreInvocation) => run_pre_invocation_flow(
            "antigravity",
            heavy_gate,
            true,
            true,
            args.socket,
            agy_workspace_from_payload,
            format_pre_invocation_output,
        ),
        Some(HookAgyEvent::Stop) => {
            let started = Instant::now();
            let home_opt = resolve_home_dir_opt();
            let (decision, violations, outcome_kind, sync_telemetry) =
                match read_stdin_json_checked() {
                    StdinJsonRead::OversizedOrMalformed(msg) => {
                        let (violations, details) =
                            fail_closed_stop_stdin_error(&msg, home_opt.as_deref());
                        (
                            decide_stop_action_with_details(
                                "NO_TOOL_CALL",
                                false,
                                violations,
                                &details,
                            ),
                            violations,
                            "stop_stdin_error",
                            None,
                        )
                    }
                    StdinJsonRead::Empty => (
                        decide_stop_action_with_details("", false, 0, &[]),
                        0,
                        "stop_clean",
                        None,
                    ),
                    StdinJsonRead::Ok(payload) => {
                        let ws_opt = agy_workspace_from_payload(&payload);
                        let session_id = extract_verified_hook_session_id(&payload);
                        let term = payload
                            .get("terminationReason")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let cont = is_continuation_active(&payload);
                        let skip_sync = cont || (!term.is_empty() && term != "NO_TOOL_CALL");
                        let sync_telemetry = maybe_sync_transcript_turn(
                            HarnessId::Antigravity,
                            skip_sync,
                            &payload,
                            ws_opt.as_deref(),
                            home_opt.as_deref(),
                            args.socket,
                            args.db,
                        );
                        let (violations, details) = snapshot_tier1_if_active(
                            cont || term != "NO_TOOL_CALL",
                            ws_opt.as_deref(),
                            home_opt.as_deref(),
                            session_id.as_deref(),
                        );
                        let kind = if violations > 0 {
                            "stop_violation"
                        } else {
                            "stop_clean"
                        };
                        (
                            decide_stop_action_with_details(term, cont, violations, &details),
                            violations,
                            kind,
                            Some(sync_telemetry),
                        )
                    }
                };
            let json_line = decision.to_json_line();
            crate::quality_metrics::record_stop_metric_with_detail(
                "antigravity",
                started.elapsed().as_secs_f64() * 1000.0,
                violations,
                stop_output_requests_continue(&json_line),
                outcome_kind,
                sync_telemetry.map(|s| s.outcome),
                sync_telemetry.and_then(|s| s.accepted_count),
                sync_telemetry.and_then(|s| s.detail),
            );
            println!("{json_line}");
            ExitCode::from(EXIT_OK)
        }
        None => {
            eprintln!("missing hook-agy event (`pre-invocation`, `pre-tool-use`, `stop`, or `--self-test`)");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

pub fn run_hook_gemini_cli(args: HookGeminiArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    if args.self_test {
        return emit_self_test_result("hook-gemini", run_hook_gemini_self_test(), heavy_gate);
    }

    match args.event {
        Some(HookGeminiEvent::BeforeTool) => emit_pre_tool_decision(
            "gemini-legacy",
            heavy_gate,
            "{\"decision\":\"deny\"}",
            evaluate_before_tool_payload,
        ),
        Some(HookGeminiEvent::BeforeAgent) => run_pre_invocation_flow(
            "gemini-legacy",
            heavy_gate,
            true,
            true,
            args.socket,
            |p| {
                effective_gemini_workspace(p.get("cwd").and_then(Value::as_str))
                    .map(Path::to_path_buf)
            },
            format_before_agent_output,
        ),
        Some(HookGeminiEvent::AfterAgent) => {
            let started = Instant::now();
            let home_opt = resolve_home_dir_opt();
            let (decision, violations, outcome_kind, sync_telemetry) =
                match read_stdin_json_checked() {
                    StdinJsonRead::OversizedOrMalformed(msg) => {
                        let (violations, details) =
                            fail_closed_stop_stdin_error(&msg, home_opt.as_deref());
                        (
                            decide_after_agent_action_with_details(
                                false,
                                false,
                                violations,
                                &details,
                            ),
                            violations,
                            "stop_stdin_error",
                            None,
                        )
                    }
                    StdinJsonRead::Empty => (
                        decide_after_agent_action_with_details(false, false, 0, &[]),
                        0,
                        "stop_clean",
                        None,
                    ),
                    StdinJsonRead::Ok(payload) => {
                        let ws_opt = effective_gemini_workspace(
                            payload.get("cwd").and_then(Value::as_str),
                        )
                        .map(Path::to_path_buf);
                        let session_id = extract_verified_hook_session_id(&payload);
                        let stop_active = payload
                            .get("stop_hook_active")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let cont = is_continuation_active(&payload);
                        let sync_telemetry = maybe_sync_transcript_turn(
                            HarnessId::GeminiLegacy,
                            stop_active,
                            &payload,
                            ws_opt.as_deref(),
                            home_opt.as_deref(),
                            args.socket,
                            args.db,
                        );
                        let (violations, details) = snapshot_tier1_if_active(
                            stop_active || cont,
                            ws_opt.as_deref(),
                            home_opt.as_deref(),
                            session_id.as_deref(),
                        );
                        let kind = if violations > 0 {
                            "stop_violation"
                        } else {
                            "stop_clean"
                        };
                        (
                            decide_after_agent_action_with_details(
                                stop_active,
                                cont,
                                violations,
                                &details,
                            ),
                            violations,
                            kind,
                            Some(sync_telemetry),
                        )
                    }
                };
            let json_line = decision.to_json_line();
            crate::quality_metrics::record_stop_metric_with_detail(
                "gemini-legacy",
                started.elapsed().as_secs_f64() * 1000.0,
                violations,
                stop_output_requests_continue(&json_line),
                outcome_kind,
                sync_telemetry.map(|s| s.outcome),
                sync_telemetry.and_then(|s| s.accepted_count),
                sync_telemetry.and_then(|s| s.detail),
            );
            println!("{json_line}");
            ExitCode::from(EXIT_OK)
        }
        None => {
            eprintln!("missing hook-gemini event (`before-agent`, `before-tool`, `after-agent`, or `--self-test`)");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

pub fn run_hook_claude_cli(args: HookClaudeArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    if args.self_test {
        return emit_self_test_result("hook-claude", run_hook_claude_self_test(), heavy_gate);
    }

    match args.event {
        Some(HookClaudeEvent::PreToolUse) => emit_pre_tool_decision(
            "claude",
            heavy_gate,
            "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\"}}",
            evaluate_claude_pre_tool_use_json,
        ),
        Some(HookClaudeEvent::UserPromptSubmit) => run_pre_invocation_flow(
            "claude",
            heavy_gate,
            true,
            true,
            args.socket,
            |p| {
                effective_claude_workspace(p.get("cwd").and_then(Value::as_str))
                    .map(Path::to_path_buf)
            },
            format_user_prompt_submit_output,
        ),
        Some(HookClaudeEvent::Stop) => run_simple_stop_flow(
            HarnessId::Claude,
            args.socket,
            |p| effective_claude_workspace(p.get("cwd").and_then(Value::as_str)).map(Path::to_path_buf),
            format_claude_stop_output_with_details,
        ),
        None => {
            eprintln!("missing hook-claude event (`user-prompt-submit`, `pre-tool-use`, `stop`, or `--self-test`)");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}