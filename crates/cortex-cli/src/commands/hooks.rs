//! Antigravity (`hook-agy`), Claude Code (`hook-claude`), and Gemini (`hook-gemini`)
//! lifecycle command handlers + shared `1200`-token BPE recall & `D3` offline fallback.

#![forbid(unsafe_code)]

pub use super::hooks_ext::{run_hook_cursor_cli, run_hook_opencode_cli, run_hook_pi_cli};

use super::common::{read_stdin_json_value, resolve_home_dir_opt};
use super::memory::sync_verified_transcript_turn;
use crate::cli::{
    HookAgyArgs, HookAgyEvent, HookClaudeArgs, HookClaudeEvent, HookGeminiArgs, HookGeminiEvent,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::harnesses::stateless_fallback::{
    build_stateless_offline_xml_fallback, format_offline_notice_once_for_workspace,
};
use crate::hook_agy::{
    decide_stop_action_with_details, effective_hook_workspace, evaluate_antigravity_pre_tool_strict,
    format_pre_invocation_output, run_hook_agy_self_test,
    snapshot_working_tree_tier1_violation_details,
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
use crate::ipc::{
    resolve_client_egress_mode, resolve_default_socket_path, ClientConnectOptions, IpcClient,
};
use crate::runtime_init::{build_tokio_runtime, CommandInitPolicy, SubcommandLazyResource};
use cortex_core::ipc_auth::resolve_cortex_git_token_path;
use cortex_core::DEFAULT_HOOK_TOKEN_BUDGET;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

pub fn extract_hook_session_id(payload: &Value) -> Option<String> {
    for key in ["conversationId", "conversation_id", "session_id", "sessionId"] {
        if let Some(s) = payload.get(key).and_then(Value::as_str).map(str::trim)
            && !s.is_empty()
        {
            return Some(s.to_string());
        }
    }
    None
}

pub(super) fn extract_hook_query(payload: &Value) -> &str {
    payload
        .get("lastUserInput")
        .or_else(|| payload.get("prompt"))
        .or_else(|| payload.get("userInput"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
}

/// Query `cortex serve` over `0600` UDS with `DEFAULT_HOOK_TOKEN_BUDGET` (`1200`) and `session_id`
/// delta deduplication, falling back to `build_stateless_offline_xml_fallback` ONLY when the daemon
/// socket is unreachable (`D3`, `D4`).
pub fn fetch_hook_recall_xml(
    effective_ws: &Path,
    query: &str,
    session_id: Option<String>,
    socket_override: Option<PathBuf>,
) -> Option<String> {
    if query.is_empty() {
        return None;
    }
    let Ok(rt) = build_tokio_runtime(1) else {
        return build_stateless_offline_xml_fallback(effective_ws, query);
    };

    let socket_path = socket_override.unwrap_or_else(resolve_default_socket_path);
    let env_egress = std::env::var("CORTEX_EGRESS_MODE").ok();
    let effective_egress = resolve_client_egress_mode(env_egress.as_deref(), false);
    let opts = ClientConnectOptions {
        socket_path,
        workspace_dir: effective_ws.to_path_buf(),
        requested_egress_mode: Some(effective_egress.to_string()),
        local_endpoint_verified: false,
        origin_trace_id: std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
        timeout: Duration::from_millis(500),
    };
    let query_owned = query.to_string();
    let session_key_for_offline = session_id.clone();

    let ipc_outcome = rt.block_on(async move {
        let mut client =
            IpcClient::connect_and_handshake(&opts, resolve_cortex_git_token_path).await?;
        Ok::<_, std::io::Error>(
            client
                .recall_context_with_session(
                    query_owned,
                    None,
                    DEFAULT_HOOK_TOKEN_BUDGET,
                    session_id,
                )
                .await,
        )
    });

    match ipc_outcome {
        Ok(Ok(out))
            if out.matched_nodes > 0 || out.revoked_count > 0 || out.code_symbols_count > 0 =>
        {
            Some(out.xml_context)
        }
        Ok(Ok(_)) | Ok(Err(_)) => None,
        Err(_daemon_offline) => build_stateless_offline_xml_fallback(effective_ws, query)
            .or_else(|| {
                format_offline_notice_once_for_workspace(
                    effective_ws,
                    session_key_for_offline.as_deref(),
                )
                .map(ToOwned::to_owned)
            }),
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

pub fn run_hook_agy_cli(args: HookAgyArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    if args.self_test {
        return emit_self_test_result("hook-agy", run_hook_agy_self_test(), heavy_gate);
    }

    match args.event {
        Some(HookAgyEvent::PreToolUse) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let home_dir = resolve_home_dir_opt();
            let decision = evaluate_antigravity_pre_tool_strict(&payload, None, home_dir.as_deref());
            println!(
                "{}",
                serde_json::to_string(&decision)
                    .unwrap_or_else(|_| "{\"decision\":\"deny\"}".to_string())
            );
            ExitCode::from(EXIT_OK)
        }
        Some(HookAgyEvent::PreInvocation) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
            let ws_paths: Vec<String> = payload
                .get("workspacePaths")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
                .unwrap_or_default();
            let Some(effective_ws) = effective_hook_workspace(stdin_cwd, &ws_paths) else {
                println!("{{}}");
                return ExitCode::from(EXIT_OK);
            };
            let xml_opt = fetch_hook_recall_xml(
                effective_ws,
                extract_hook_query(&payload),
                extract_hook_session_id(&payload),
                args.socket,
            );
            println!("{}", format_pre_invocation_output(xml_opt.as_deref()));
            ExitCode::from(EXIT_OK)
        }
        Some(HookAgyEvent::Stop) => {
            let payload = read_stdin_json_value();
            let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
            let ws_paths: Vec<String> = payload
                .get("workspacePaths")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
                .unwrap_or_default();
            let effective_ws_opt = effective_hook_workspace(stdin_cwd, &ws_paths).map(Path::to_path_buf);
            let home_dir_opt = resolve_home_dir_opt();

            if let (Some(ws), Some(home)) = (effective_ws_opt.as_deref(), home_dir_opt.as_deref())
                && let Some(raw_tp) = payload
                    .get("transcriptPath")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let conv_id = payload
                    .get("conversationId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("agy-default-session");
                let _ = sync_verified_transcript_turn(
                    ws,
                    home,
                    Path::new(raw_tp),
                    conv_id,
                    args.socket,
                    args.db,
                    std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
                );
            }

            let termination_reason = payload.get("terminationReason").and_then(Value::as_str).unwrap_or("");
            let continuation_active = payload
                .get("continuationActive")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || payload
                    .get("executionNum")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n > 0);
            let (violations, details) = if !continuation_active && termination_reason == "NO_TOOL_CALL" {
                effective_ws_opt
                    .as_deref()
                    .map_or((0, Vec::new()), |ws| snapshot_working_tree_tier1_violation_details(ws, home_dir_opt.as_deref()))
            } else {
                (0, Vec::new())
            };
            println!(
                "{}",
                decide_stop_action_with_details(termination_reason, continuation_active, violations, &details)
                    .to_json_line()
            );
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
        Some(HookGeminiEvent::BeforeTool) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let home_dir = resolve_home_dir_opt();
            let decision = evaluate_before_tool_payload(&payload, None, home_dir.as_deref());
            println!(
                "{}",
                serde_json::to_string(&decision)
                    .unwrap_or_else(|_| "{\"decision\":\"deny\"}".to_string())
            );
            ExitCode::from(EXIT_OK)
        }
        Some(HookGeminiEvent::BeforeAgent) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let Some(effective_ws) = effective_gemini_workspace(payload.get("cwd").and_then(Value::as_str)) else {
                println!("{}", format_before_agent_output(None));
                return ExitCode::from(EXIT_OK);
            };
            let xml_opt = fetch_hook_recall_xml(
                effective_ws,
                extract_hook_query(&payload),
                extract_hook_session_id(&payload),
                args.socket,
            );
            println!("{}", format_before_agent_output(xml_opt.as_deref()));
            ExitCode::from(EXIT_OK)
        }
        Some(HookGeminiEvent::AfterAgent) => {
            let payload = read_stdin_json_value();
            let effective_ws_opt =
                effective_gemini_workspace(payload.get("cwd").and_then(Value::as_str)).map(Path::to_path_buf);
            let home_dir_opt = resolve_home_dir_opt();
            if let (Some(ws), Some(home)) = (effective_ws_opt.as_deref(), home_dir_opt.as_deref())
                && let Some(raw_tp) = payload
                    .get("transcript_path")
                    .or_else(|| payload.get("transcriptPath"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let session_id = extract_hook_session_id(&payload)
                    .unwrap_or_else(|| "gemini-default-session".to_string());
                let _ = sync_verified_transcript_turn(
                    ws,
                    home,
                    Path::new(raw_tp),
                    &session_id,
                    args.socket,
                    args.db,
                    std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
                );
            }

            let stop_hook_active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
            let continuation_active = payload
                .get("continuationActive")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || payload
                    .get("executionNum")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n > 0);
            let (violations, details) = if !stop_hook_active && !continuation_active {
                effective_ws_opt
                    .as_deref()
                    .map_or((0, Vec::new()), |ws| snapshot_working_tree_tier1_violation_details(ws, home_dir_opt.as_deref()))
            } else {
                (0, Vec::new())
            };
            println!(
                "{}",
                decide_after_agent_action_with_details(stop_hook_active, continuation_active, violations, &details)
                    .to_json_line()
            );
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
        Some(HookClaudeEvent::PreToolUse) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let home_dir = resolve_home_dir_opt();
            println!("{}", evaluate_claude_pre_tool_use_json(&payload, None, home_dir.as_deref()));
            ExitCode::from(EXIT_OK)
        }
        Some(HookClaudeEvent::UserPromptSubmit) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let Some(effective_ws) = effective_claude_workspace(payload.get("cwd").and_then(Value::as_str)) else {
                println!("{}", format_user_prompt_submit_output(None));
                return ExitCode::from(EXIT_OK);
            };
            let xml_opt = fetch_hook_recall_xml(
                effective_ws,
                extract_hook_query(&payload),
                extract_hook_session_id(&payload),
                args.socket,
            );
            println!("{}", format_user_prompt_submit_output(xml_opt.as_deref()));
            ExitCode::from(EXIT_OK)
        }
        Some(HookClaudeEvent::Stop) => {
            let payload = read_stdin_json_value();
            let effective_ws_opt =
                effective_claude_workspace(payload.get("cwd").and_then(Value::as_str)).map(Path::to_path_buf);
            let home_dir_opt = resolve_home_dir_opt();
            let stop_hook_active = payload.get("stop_hook_active").and_then(Value::as_bool).unwrap_or(false);
            let (violations, details) = if !stop_hook_active {
                effective_ws_opt
                    .as_deref()
                    .map_or((0, Vec::new()), |ws| snapshot_working_tree_tier1_violation_details(ws, home_dir_opt.as_deref()))
            } else {
                (0, Vec::new())
            };
            println!("{}", format_claude_stop_output_with_details(stop_hook_active, violations, &details));
            ExitCode::from(EXIT_OK)
        }
        None => {
            eprintln!("missing hook-claude event (`user-prompt-submit`, `pre-tool-use`, `stop`, or `--self-test`)");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}
