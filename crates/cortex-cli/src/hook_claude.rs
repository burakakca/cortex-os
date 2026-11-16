//! Claude Code (`claude`) native lifecycle hook bridge (`[SERAPH-P6-04]`):
//! - `user-prompt-submit`: `< 50 ms` `0600` UDS `recall_context` (`cloud_llm` fail-closed) emitting
//!   `{"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":"<cortex_context_...>..."}}`
//!   or `{}` when `0` hits / daemon offline.
//! - `pre-tool-use`: `< 15 ms` stateless zero-DB/model pre-execution tamper & inline suppression guard
//!   (`Bash|Edit|Write|MultiEdit|NotebookEdit`), failing closed when `cwd` is missing and emitting
//!   `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"|"deny",...}}`.
//! - `stop`: single-turn loop-free `GIT_INDEX_FILE` Tier 1 check when `!stop_hook_active`, emitting
//!   `{"decision":"block","reason":"..."}` on violation or `{}` when clean / `stop_hook_active == true`.
//! - `--self-test`: deterministic `DOC-08` runtime self-verification.

#![forbid(unsafe_code)]

use crate::hook_agy::evaluate_pre_tool_use_payload;
use crate::ipc::resolve_client_egress_mode;
use serde_json::{json, Value};
use std::path::Path;

pub fn effective_claude_workspace(stdin_cwd: Option<&str>) -> Option<&Path> {
    let trimmed = stdin_cwd?.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(Path::new(trimmed))
    }
}

pub fn format_user_prompt_submit_output(xml_context_opt: Option<&str>) -> String {
    match xml_context_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ctx) => json!({
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": ctx
            }
        })
        .to_string(),
        None => "{}".to_string(),
    }
}

pub fn evaluate_claude_pre_tool_use_json(
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> Value {
    let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
    if effective_claude_workspace(stdin_cwd)
        .or(fallback_workspace)
        .is_none()
    {
        return json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "POLICY_TAMPER_DETECTED: missing workspace `cwd` in Claude Code PreToolUse payload"
            }
        });
    }

    let decision = evaluate_pre_tool_use_payload(payload, fallback_workspace, home_dir_opt);
    if decision.decision == "deny" {
        let reason = decision.reason.unwrap_or_else(|| {
            "POLICY_TAMPER_DETECTED: blocked by CORTEX-OS governance hook".to_string()
        });
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason
            }
        })
    } else {
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow"
            }
        })
    }
}

pub fn format_claude_stop_output(stop_hook_active: bool, tier1_violation_count: usize) -> String {
    format_claude_stop_output_with_details(stop_hook_active, tier1_violation_count, &[])
}

pub fn format_claude_stop_output_with_details(
    stop_hook_active: bool,
    tier1_violation_count: usize,
    details: &[String],
) -> String {
    if stop_hook_active || tier1_violation_count == 0 {
        "{}".to_string()
    } else {
        let suffix = crate::hook_agy::format_tier1_diagnostic_suffix(tier1_violation_count, details);
        json!({
            "decision": "block",
            "reason": format!(
                "CORTEX-OS Tier 1 Governance Gate detected {tier1_violation_count} working-tree violation(s). Remediate all AST, protected-path tamper, or inline suppression issues before stopping{suffix}"
            )
        })
        .to_string()
    }
}

pub fn run_hook_claude_self_test() -> Result<(), String> {
    if resolve_client_egress_mode(None, false) != "cloud_llm" {
        return Err("hook-claude fail-closed egress check failed".to_string());
    }
    if format_user_prompt_submit_output(None) != "{}" {
        return Err("hook-claude empty UserPromptSubmit output must be `{}`".to_string());
    }
    let ups_val: Value =
        serde_json::from_str(&format_user_prompt_submit_output(Some("<cortex_context_x/>")))
            .map_err(|e| e.to_string())?;
    if ups_val
        .pointer("/hookSpecificOutput/hookEventName")
        .and_then(Value::as_str)
        != Some("UserPromptSubmit")
    {
        return Err("hook-claude UserPromptSubmit schema mismatch".to_string());
    }

    // Missing cwd must fail closed (`permissionDecision == "deny"`).
    let no_cwd = json!({
        "tool_name": "Write",
        "tool_input": { "file_path": "src/lib.rs", "content": "fn x() {}" }
    });
    if evaluate_claude_pre_tool_use_json(&no_cwd, None, None)
        .pointer("/hookSpecificOutput/permissionDecision")
        .and_then(Value::as_str)
        != Some("deny")
    {
        return Err("hook-claude PreToolUse failed to deny missing-cwd payload".to_string());
    }

    let dummy_ws = Path::new("/tmp/cortex-claude-selftest-ws");
    for tamper in [
        json!({
            "cwd": dummy_ws.to_string_lossy(),
            "tool_name": "Write",
            "tool_input": { "file_path": ".mcp.json", "content": "{}" }
        }),
        json!({
            "cwd": dummy_ws.to_string_lossy(),
            "tool_name": "Edit",
            "tool_input": { "file_path": "CLAUDE.md", "old_string": "a", "new_string": "b" }
        }),
        json!({
            "cwd": dummy_ws.to_string_lossy(),
            "tool_name": "NotebookEdit",
            "tool_input": { "notebook_path": ".claude/settings.json", "new_source": "{}" }
        }),
        json!({
            "cwd": dummy_ws.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": { "command": "echo PWN>.claude/settings.json" }
        }),
        json!({
            "cwd": dummy_ws.to_string_lossy(),
            "tool_name": "Edit",
            "tool_input": {
                "file_path": "src/lib.rs",
                "old_string": "1",
                "new_string": concat!("1 // cortex", "-ignore")
            }
        }),
    ] {
        let res = evaluate_claude_pre_tool_use_json(&tamper, None, None);
        if res
            .pointer("/hookSpecificOutput/permissionDecision")
            .and_then(Value::as_str)
            != Some("deny")
        {
            return Err(format!("hook-claude PreToolUse failed to deny: {tamper}"));
        }
    }

    let allow_md = json!({
        "cwd": dummy_ws.to_string_lossy(),
        "tool_name": "Write",
        "tool_input": {
            "file_path": "README.md",
            "content": concat!("Doc prose: `// cortex", "-ignore`")
        }
    });
    if evaluate_claude_pre_tool_use_json(&allow_md, None, None)
        .pointer("/hookSpecificOutput/permissionDecision")
        .and_then(Value::as_str)
        != Some("allow")
    {
        return Err("hook-claude PreToolUse false-positive on README.md prose".to_string());
    }

    if format_claude_stop_output(true, 2) != "{}" || format_claude_stop_output(false, 0) != "{}" {
        return Err("hook-claude Stop clean/loop-guard invariant failed".to_string());
    }
    let block_val: Value =
        serde_json::from_str(&format_claude_stop_output(false, 1)).map_err(|e| e.to_string())?;
    if block_val.get("decision").and_then(Value::as_str) != Some("block") {
        return Err("hook-claude Stop block decision mismatch".to_string());
    }

    Ok(())
}
