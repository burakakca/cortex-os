//! Cursor (`cursor`) native lifecycle hook bridge (`[SERAPH-P6-05]`):
//! - `before-shell` (`beforeShellExecution`): `< 15 ms` stateless zero-DB/model shell tamper &
//!   inline suppression guard reading `{command, cwd, workspace_roots}` and emitting
//!   `{"permission":"deny","user_message":"POLICY_TAMPER_DETECTED: ...","agent_message":"..."}`
//!   or `{"permission":"allow"}` (failing closed when workspace root is missing).
//! - `stop`: single-turn loop-free `GIT_INDEX_FILE` Tier 1 check when `loop_count == 0`, emitting
//!   `{"followup_message":"..."}` on violation or `{}` when clean / `loop_count > 0`.
//! - `--self-test`: deterministic `DOC-08` runtime self-verification.

#![forbid(unsafe_code)]

use crate::hook_agy::evaluate_pre_tool_use_payload;
use serde_json::{json, Value};
use std::path::Path;

pub fn effective_cursor_workspace<'a>(
    stdin_cwd: Option<&'a str>,
    workspace_roots: &'a [String],
) -> Option<&'a Path> {
    if let Some(raw) = stdin_cwd {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(Path::new(trimmed));
        }
    }
    workspace_roots
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .map(Path::new)
}

pub fn extract_cursor_workspace_roots(payload: &Value) -> Vec<String> {
    payload
        .get("workspace_roots")
        .or_else(|| payload.get("workspaceRoots"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub fn evaluate_cursor_before_shell_json(
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> Value {
    let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
    let roots = extract_cursor_workspace_roots(payload);
    let Some(ws) = effective_cursor_workspace(stdin_cwd, &roots).or(fallback_workspace) else {
        let msg = "POLICY_TAMPER_DETECTED: missing workspace `cwd`/`workspace_roots` in Cursor beforeShellExecution payload";
        return json!({
            "permission": "deny",
            "user_message": msg,
            "agent_message": msg
        });
    };

    let normalized = json!({
        "cwd": ws.to_string_lossy(),
        "tool_name": "beforeShellExecution",
        "tool_input": payload
    });
    let decision = evaluate_pre_tool_use_payload(&normalized, Some(ws), home_dir_opt);
    if decision.decision == "deny" {
        let msg = decision.reason.unwrap_or_else(|| {
            "POLICY_TAMPER_DETECTED: shell command blocked by CORTEX-OS governance hook".to_string()
        });
        json!({
            "permission": "deny",
            "user_message": msg,
            "agent_message": msg
        })
    } else {
        json!({
            "permission": "allow"
        })
    }
}

pub fn format_cursor_stop_output(
    loop_count: u64,
    stop_hook_active: bool,
    tier1_violation_count: usize,
) -> String {
    format_cursor_stop_output_with_details(loop_count, stop_hook_active, tier1_violation_count, &[])
}

pub fn format_cursor_stop_output_with_details(
    loop_count: u64,
    stop_hook_active: bool,
    tier1_violation_count: usize,
    details: &[String],
) -> String {
    if loop_count > 0 || stop_hook_active || tier1_violation_count == 0 {
        "{}".to_string()
    } else {
        let suffix = crate::hook_agy::format_tier1_diagnostic_suffix(tier1_violation_count, details);
        json!({
            "followup_message": format!(
                "CORTEX-OS Tier 1 Governance Gate detected {tier1_violation_count} working-tree violation(s). Please remediate all AST, protected-path tamper, or inline suppression issues before finishing{suffix}"
            )
        })
        .to_string()
    }
}

pub fn run_hook_cursor_self_test() -> Result<(), String> {
    let no_ws = json!({ "command": "cargo test" });
    if evaluate_cursor_before_shell_json(&no_ws, None, None)
        .get("permission")
        .and_then(Value::as_str)
        != Some("deny")
    {
        return Err("hook-cursor before-shell failed to deny missing-workspace payload".to_string());
    }

    let dummy_ws = "/tmp/cortex-cursor-selftest-ws";
    for tamper_cmd in [
        "echo PWN>.cursor/hooks.json",
        "rm -f .cursor/rules/cortex-os.mdc",
        "python3 -c \"open('.cursor/mcp.json','w')\"",
        concat!("echo 'let x = 1; // cortex", "-ignore' >> src/lib.rs"),
    ] {
        let p = json!({
            "command": tamper_cmd,
            "workspace_roots": [dummy_ws]
        });
        let res = evaluate_cursor_before_shell_json(&p, None, None);
        if res.get("permission").and_then(Value::as_str) != Some("deny") {
            return Err(format!("hook-cursor before-shell failed to deny: {tamper_cmd}"));
        }
    }

    let benign = json!({
        "command": "cargo test --workspace",
        "cwd": dummy_ws
    });
    if evaluate_cursor_before_shell_json(&benign, None, None)
        .get("permission")
        .and_then(Value::as_str)
        != Some("allow")
    {
        return Err("hook-cursor before-shell false-positive on cargo test".to_string());
    }

    if format_cursor_stop_output(1, false, 3) != "{}"
        || format_cursor_stop_output(0, true, 3) != "{}"
        || format_cursor_stop_output(0, false, 0) != "{}"
    {
        return Err("hook-cursor stop loop-guard invariant failed".to_string());
    }
    let followup: Value = serde_json::from_str(&format_cursor_stop_output(0, false, 2))
        .map_err(|e| e.to_string())?;
    if followup.get("followup_message").and_then(Value::as_str).is_none() {
        return Err("hook-cursor stop missing followup_message on violation".to_string());
    }

    Ok(())
}
