//! Cursor, OpenCode, and Pi Coding Agent lifecycle hook CLI handlers (`D12`, `D13`).

#![forbid(unsafe_code)]

use super::common::{read_stdin_json_checked, resolve_home_dir_opt, StdinJsonRead};
use super::hooks_common::{
    emit_pre_tool_decision, emit_self_test_result, extract_verified_hook_session_id,
    fail_closed_stop_stdin_error, maybe_sync_transcript_turn, run_pre_invocation_flow,
    run_simple_stop_flow, snapshot_tier1_if_active, stop_output_requests_continue,
};
use crate::cli::{
    HookCursorArgs, HookCursorEvent, HookOpenCodeArgs, HookOpenCodeEvent, HookPiArgs, HookPiEvent,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::harnesses::HarnessId;
use crate::harnesses::cursor::{
    effective_cursor_workspace, evaluate_cursor_before_shell_json,
    evaluate_cursor_pre_tool_use_json, extract_cursor_workspace_roots,
    format_cursor_before_prompt_output, format_cursor_stop_output_with_details,
    run_hook_cursor_self_test,
};
use crate::harnesses::opencode::{
    effective_opencode_workspace, evaluate_opencode_pre_tool_use,
    format_opencode_pre_invocation_output, format_opencode_stop_output_with_details,
    run_hook_opencode_self_test,
};
use crate::harnesses::pi::{
    effective_pi_workspace, evaluate_pi_pre_tool_use, format_pi_before_agent_output,
    format_pi_stop_output_with_details, run_hook_pi_self_test,
};
use crate::runtime_init::SubcommandLazyResource;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

fn cursor_workspace_from_payload(payload: &Value) -> Option<PathBuf> {
    let roots = extract_cursor_workspace_roots(payload);
    effective_cursor_workspace(payload.get("cwd").and_then(Value::as_str), &roots)
        .map(Path::to_path_buf)
}

fn opencode_workspace_from_payload(payload: &Value) -> Option<PathBuf> {
    effective_opencode_workspace(
        payload.get("cwd").and_then(Value::as_str),
        payload.get("worktree").and_then(Value::as_str),
    )
    .map(Path::to_path_buf)
}

pub fn run_hook_cursor_cli(args: HookCursorArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    if args.self_test {
        return emit_self_test_result("hook-cursor", run_hook_cursor_self_test(), heavy_gate);
    }

    match args.event {
        Some(HookCursorEvent::BeforePrompt) => run_pre_invocation_flow(
            "cursor",
            heavy_gate,
            true,
            false,
            args.socket,
            cursor_workspace_from_payload,
            format_cursor_before_prompt_output,
        ),
        Some(HookCursorEvent::BeforeShell) => emit_pre_tool_decision(
            "cursor",
            heavy_gate,
            "{\"permission\":\"deny\"}",
            evaluate_cursor_before_shell_json,
        ),
        Some(HookCursorEvent::PreToolUse) => emit_pre_tool_decision(
            "cursor",
            heavy_gate,
            "{\"permission\":\"deny\"}",
            evaluate_cursor_pre_tool_use_json,
        ),
        Some(HookCursorEvent::Stop) => {
            let started = Instant::now();
            let home_opt = resolve_home_dir_opt();
            let (out, violations, outcome_kind, sync_telemetry) =
                match read_stdin_json_checked() {
                    StdinJsonRead::OversizedOrMalformed(msg) => {
                        let (violations, details) =
                            fail_closed_stop_stdin_error(&msg, home_opt.as_deref());
                        (
                            format_cursor_stop_output_with_details(0, false, violations, &details),
                            violations,
                            "stop_stdin_error",
                            None,
                        )
                    }
                    StdinJsonRead::Empty => (
                        format_cursor_stop_output_with_details(0, false, 0, &[]),
                        0,
                        "stop_clean",
                        None,
                    ),
                    StdinJsonRead::Ok(payload) => {
                        let ws_opt = cursor_workspace_from_payload(&payload);
                        let session_id = extract_verified_hook_session_id(&payload);
                        let loop_count =
                            payload.get("loop_count").and_then(Value::as_u64).unwrap_or(0);
                        let stop_active = payload
                            .get("stop_hook_active")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let status_skip = payload
                            .get("status")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s != "completed");
                        let sync_telemetry = maybe_sync_transcript_turn(
                            HarnessId::Cursor,
                            loop_count > 0 || stop_active || status_skip,
                            &payload,
                            ws_opt.as_deref(),
                            home_opt.as_deref(),
                            args.socket,
                            None,
                        );
                        let (violations, details) = snapshot_tier1_if_active(
                            loop_count > 0 || stop_active || status_skip,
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
                            format_cursor_stop_output_with_details(
                                loop_count,
                                stop_active || status_skip,
                                violations,
                                &details,
                            ),
                            violations,
                            kind,
                            Some(sync_telemetry),
                        )
                    }
                };
            crate::quality_metrics::record_stop_metric(
                "cursor",
                started.elapsed().as_secs_f64() * 1000.0,
                violations,
                stop_output_requests_continue(&out),
                outcome_kind,
                sync_telemetry.map(|s| s.outcome),
                sync_telemetry.and_then(|s| s.accepted_count),
            );
            println!("{out}");
            ExitCode::from(EXIT_OK)
        }
        None => {
            eprintln!("missing hook-cursor event (`before-prompt`, `before-shell`, `pre-tool-use`, `stop`, or `--self-test`)");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

pub fn run_hook_opencode_cli(
    args: HookOpenCodeArgs,
    heavy_gate: &SubcommandLazyResource<()>,
) -> ExitCode {
    if args.self_test {
        return emit_self_test_result("hook-opencode", run_hook_opencode_self_test(), heavy_gate);
    }

    match args.event {
        Some(HookOpenCodeEvent::PreToolUse) => emit_pre_tool_decision(
            "opencode",
            heavy_gate,
            "{\"decision\":\"deny\"}",
            evaluate_opencode_pre_tool_use,
        ),
        Some(HookOpenCodeEvent::PreInvocation) => run_pre_invocation_flow(
            "opencode",
            heavy_gate,
            true,
            false,
            args.socket,
            opencode_workspace_from_payload,
            format_opencode_pre_invocation_output,
        ),
        Some(HookOpenCodeEvent::Stop) => run_simple_stop_flow(
            HarnessId::OpenCode,
            args.socket,
            opencode_workspace_from_payload,
            format_opencode_stop_output_with_details,
        ),
        None => {
            eprintln!("missing hook-opencode event (`pre-invocation`, `pre-tool-use`, `stop`, or `--self-test`)");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

pub fn run_hook_pi_cli(args: HookPiArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    if args.self_test {
        return emit_self_test_result("hook-pi", run_hook_pi_self_test(), heavy_gate);
    }

    match args.event {
        Some(HookPiEvent::PreToolUse) => emit_pre_tool_decision(
            "pi",
            heavy_gate,
            "{\"decision\":\"deny\"}",
            evaluate_pi_pre_tool_use,
        ),
        Some(HookPiEvent::BeforeAgent) => run_pre_invocation_flow(
            "pi",
            heavy_gate,
            true,
            false,
            args.socket,
            |p| {
                effective_pi_workspace(p.get("cwd").and_then(Value::as_str))
                    .map(Path::to_path_buf)
            },
            format_pi_before_agent_output,
        ),
        Some(HookPiEvent::Stop) => run_simple_stop_flow(
            HarnessId::Pi,
            args.socket,
            |p| effective_pi_workspace(p.get("cwd").and_then(Value::as_str)).map(Path::to_path_buf),
            format_pi_stop_output_with_details,
        ),
        None => {
            eprintln!("missing hook-pi event (`before-agent`, `pre-tool-use`, `stop`, or `--self-test`)");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}