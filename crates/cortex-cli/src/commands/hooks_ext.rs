//! Cursor, OpenCode, and Pi Coding Agent lifecycle hook CLI handlers (`D12`, `D13`).

#![forbid(unsafe_code)]

use super::common::{read_stdin_json_value, resolve_home_dir_opt};
use super::hooks::{
    emit_self_test_result, extract_hook_query, extract_hook_session_id, fetch_hook_recall_xml,
};
use crate::cli::{
    HookCursorArgs, HookCursorEvent, HookOpenCodeArgs, HookOpenCodeEvent, HookPiArgs, HookPiEvent,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::harnesses::opencode::{
    effective_opencode_workspace, evaluate_opencode_pre_tool_use,
    format_opencode_pre_invocation_output, format_opencode_stop_output_with_details,
    run_hook_opencode_self_test,
};
use crate::harnesses::pi::{
    effective_pi_workspace, evaluate_pi_pre_tool_use, format_pi_before_agent_output,
    format_pi_stop_output_with_details, run_hook_pi_self_test,
};
use crate::hook_agy::snapshot_working_tree_tier1_violation_details;
use crate::hook_cursor::{
    effective_cursor_workspace, evaluate_cursor_before_shell_json, extract_cursor_workspace_roots,
    format_cursor_stop_output_with_details, run_hook_cursor_self_test,
};
use crate::runtime_init::{CommandInitPolicy, SubcommandLazyResource};
use serde_json::Value;
use std::path::Path;
use std::process::ExitCode;

pub fn run_hook_cursor_cli(args: HookCursorArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    if args.self_test {
        return emit_self_test_result("hook-cursor", run_hook_cursor_self_test(), heavy_gate);
    }

    match args.event {
        Some(HookCursorEvent::BeforeShell) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let home_dir = resolve_home_dir_opt();
            println!("{}", evaluate_cursor_before_shell_json(&payload, None, home_dir.as_deref()));
            ExitCode::from(EXIT_OK)
        }
        Some(HookCursorEvent::Stop) => {
            let payload = read_stdin_json_value();
            let roots = extract_cursor_workspace_roots(&payload);
            let effective_ws_opt =
                effective_cursor_workspace(payload.get("cwd").and_then(Value::as_str), &roots)
                    .map(Path::to_path_buf);
            let home_dir_opt = resolve_home_dir_opt();
            let loop_count = payload.get("loop_count").and_then(Value::as_u64).unwrap_or(0);
            let stop_hook_active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
            let (violations, details) = if loop_count == 0 && !stop_hook_active {
                effective_ws_opt
                    .as_deref()
                    .map_or((0, Vec::new()), |ws| snapshot_working_tree_tier1_violation_details(ws, home_dir_opt.as_deref()))
            } else {
                (0, Vec::new())
            };
            println!(
                "{}",
                format_cursor_stop_output_with_details(loop_count, stop_hook_active, violations, &details)
            );
            ExitCode::from(EXIT_OK)
        }
        None => {
            eprintln!("missing hook-cursor event (`before-shell`, `stop`, or `--self-test`)");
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
        Some(HookOpenCodeEvent::PreToolUse) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let home_dir = resolve_home_dir_opt();
            let decision = evaluate_opencode_pre_tool_use(&payload, None, home_dir.as_deref());
            println!(
                "{}",
                serde_json::to_string(&decision)
                    .unwrap_or_else(|_| "{\"decision\":\"deny\"}".to_string())
            );
            ExitCode::from(EXIT_OK)
        }
        Some(HookOpenCodeEvent::PreInvocation) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
            let worktree = payload.get("worktree").and_then(Value::as_str);
            let Some(effective_ws) = effective_opencode_workspace(stdin_cwd, worktree) else {
                println!("{}", format_opencode_pre_invocation_output(None));
                return ExitCode::from(EXIT_OK);
            };
            let xml_opt = fetch_hook_recall_xml(
                effective_ws,
                extract_hook_query(&payload),
                extract_hook_session_id(&payload),
                args.socket,
            );
            println!("{}", format_opencode_pre_invocation_output(xml_opt.as_deref()));
            ExitCode::from(EXIT_OK)
        }
        Some(HookOpenCodeEvent::Stop) => {
            let payload = read_stdin_json_value();
            let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
            let worktree = payload.get("worktree").and_then(Value::as_str);
            let effective_ws_opt =
                effective_opencode_workspace(stdin_cwd, worktree).map(Path::to_path_buf);
            let home_dir_opt = resolve_home_dir_opt();
            let stop_hook_active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
            let (violations, details) = if !stop_hook_active {
                effective_ws_opt
                    .as_deref()
                    .map_or((0, Vec::new()), |ws| snapshot_working_tree_tier1_violation_details(ws, home_dir_opt.as_deref()))
            } else {
                (0, Vec::new())
            };
            println!(
                "{}",
                format_opencode_stop_output_with_details(stop_hook_active, violations, &details)
            );
            ExitCode::from(EXIT_OK)
        }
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
        Some(HookPiEvent::PreToolUse) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let home_dir = resolve_home_dir_opt();
            let decision = evaluate_pi_pre_tool_use(&payload, None, home_dir.as_deref());
            println!(
                "{}",
                serde_json::to_string(&decision)
                    .unwrap_or_else(|_| "{\"decision\":\"deny\"}".to_string())
            );
            ExitCode::from(EXIT_OK)
        }
        Some(HookPiEvent::BeforeAgent) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let Some(effective_ws) = effective_pi_workspace(payload.get("cwd").and_then(Value::as_str)) else {
                println!("{}", format_pi_before_agent_output(None));
                return ExitCode::from(EXIT_OK);
            };
            let xml_opt = fetch_hook_recall_xml(
                effective_ws,
                extract_hook_query(&payload),
                extract_hook_session_id(&payload),
                args.socket,
            );
            println!("{}", format_pi_before_agent_output(xml_opt.as_deref()));
            ExitCode::from(EXIT_OK)
        }
        Some(HookPiEvent::Stop) => {
            let payload = read_stdin_json_value();
            let effective_ws_opt =
                effective_pi_workspace(payload.get("cwd").and_then(Value::as_str)).map(Path::to_path_buf);
            let home_dir_opt = resolve_home_dir_opt();
            let stop_hook_active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
            let (violations, details) = if !stop_hook_active {
                effective_ws_opt
                    .as_deref()
                    .map_or((0, Vec::new()), |ws| snapshot_working_tree_tier1_violation_details(ws, home_dir_opt.as_deref()))
            } else {
                (0, Vec::new())
            };
            println!(
                "{}",
                format_pi_stop_output_with_details(stop_hook_active, violations, &details)
            );
            ExitCode::from(EXIT_OK)
        }
        None => {
            eprintln!("missing hook-pi event (`before-agent`, `pre-tool-use`, `stop`, or `--self-test`)");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}
