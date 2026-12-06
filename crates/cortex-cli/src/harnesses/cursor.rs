//! Cursor (`cursor`) native bootstrap, `DOC-08` layout verifier, and lifecycle hook evaluators
//! (`[SERAPH-P6-05]`, `D13`).

#![forbid(unsafe_code)]

use crate::commands::hooks_common::extract_verified_hook_session_id;
use crate::harnesses::git_hooks::render_cursor_adr_mdc;
use crate::harnesses::guard_core::{evaluate_pre_tool_use_for_harness, PreToolUseDecision};
use crate::harnesses::io_safe::{
    check_optional_regular_file_nofollow, ensure_real_dir, read_regular_utf8_nofollow,
    serialize_pretty_json, verify_dir_chain_nofollow,
};
use crate::harnesses::skills_templates::{
    canonical_mcp_config_json_with_options, render_harness_rules_md,
    verify_progressive_skills_bundle_if_present, write_progressive_skills_bundle_with_preserved,
};
use crate::harnesses::stop_gate::format_tier1_stop_reason_from_details;
use crate::harnesses::{
    BootstrapOptions, HarnessAdapter, HarnessId, write_managed_file_or_preserve,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone, Copy)]
pub struct CursorAdapter;

impl HarnessAdapter for CursorAdapter {
    fn id(&self) -> HarnessId {
        HarnessId::Cursor
    }
    fn bootstrap_with_preserved(
        &self,
        ws: &Path,
        opts: &BootstrapOptions,
        preserve: &HashSet<String>,
    ) -> io::Result<Vec<PathBuf>> {
        bootstrap_cursor_with_preserved(ws, opts, preserve)
    }
    fn verify_layout(&self, ws: &Path) -> Result<bool, String> {
        verify_cursor_layout(ws)
    }
    fn run_self_test(&self) -> Result<(), String> {
        run_hook_cursor_self_test()
    }
}

pub fn cursor_hooks_json_with_options(opts: &BootstrapOptions) -> io::Result<Value> {
    let before_prompt =
        opts.format_hook_command("hook-cursor before-prompt", "{\"continue\":true}")?;
    let before_shell =
        opts.format_hook_command("hook-cursor before-shell", "{\"permission\":\"allow\"}")?;
    let pre_tool_use =
        opts.format_hook_command("hook-cursor pre-tool-use", "{\"permission\":\"allow\"}")?;
    let stop_cmd = opts.format_hook_command("hook-cursor stop", "{}")?;
    Ok(json!({
        "version": 1,
        "hooks": {
            "beforeSubmitPrompt": [{ "command": before_prompt, "timeout": 5 }],
            "beforeShellExecution": [{ "command": before_shell, "timeout": 5, "failClosed": true }],
            "beforeMCPExecution": [{ "command": pre_tool_use, "timeout": 5, "failClosed": true }],
            "preToolUse": [{ "command": pre_tool_use, "timeout": 5, "failClosed": true }],
            "stop": [{ "command": stop_cmd, "timeout": 20, "loop_limit": 1 }]
        }
    }))
}

pub fn cursor_hooks_json() -> Value {
    cursor_hooks_json_with_options(&BootstrapOptions::default()).expect("default cursor hooks")
}

pub fn bootstrap_cursor(
    workspace_root: &Path,
    opts: &BootstrapOptions,
) -> io::Result<Vec<PathBuf>> {
    bootstrap_cursor_with_preserved(workspace_root, opts, &HashSet::new())
}

pub(crate) fn bootstrap_cursor_with_preserved(
    workspace_root: &Path,
    opts: &BootstrapOptions,
    preserve: &HashSet<String>,
) -> io::Result<Vec<PathBuf>> {
    verify_dir_chain_nofollow(workspace_root, &[".cursor", "rules"])
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let cursor_dir = workspace_root.join(".cursor");
    ensure_real_dir(&cursor_dir)?;
    let mut written = Vec::new();

    write_managed_file_or_preserve(
        workspace_root,
        ".cursor/mcp.json",
        &serialize_pretty_json(&canonical_mcp_config_json_with_options(opts)?)?,
        preserve,
        &mut written,
    )?;
    write_managed_file_or_preserve(
        workspace_root,
        ".cursor/hooks.json",
        &serialize_pretty_json(&cursor_hooks_json_with_options(opts)?)?,
        preserve,
        &mut written,
    )?;
    write_managed_file_or_preserve(
        workspace_root,
        ".cursor/rules/cortex-os.mdc",
        render_harness_rules_md(HarnessId::Cursor, opts).as_bytes(),
        preserve,
        &mut written,
    )?;
    write_managed_file_or_preserve(
        workspace_root,
        ".cursor/rules/cortex-adr.mdc",
        render_cursor_adr_mdc().as_bytes(),
        preserve,
        &mut written,
    )?;

    written.extend(write_progressive_skills_bundle_with_preserved(
        workspace_root,
        &cursor_dir.join("skills"),
        preserve,
    )?);
    verify_cursor_layout(workspace_root)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    Ok(written)
}

/// `DOC-08` Cursor native layout verifier (`O_NOFOLLOW`).
/// Pure-value `DOC-08` `.cursor/hooks.json` validator (`ADR-0018` §3).
pub fn verify_cursor_hooks_json_val(
    hooks_val: &Value,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    let bp_cmd = hooks_val.pointer("/hooks/beforeSubmitPrompt/0/command").and_then(Value::as_str).unwrap_or("");
    let bs_cmd = hooks_val.pointer("/hooks/beforeShellExecution/0/command").and_then(Value::as_str).unwrap_or("");
    let bm_cmd = hooks_val.pointer("/hooks/beforeMCPExecution/0/command").and_then(Value::as_str).unwrap_or("");
    let pt_cmd = hooks_val.pointer("/hooks/preToolUse/0/command").and_then(Value::as_str).unwrap_or("");
    let stp_cmd = hooks_val.pointer("/hooks/stop/0/command").and_then(Value::as_str).unwrap_or("");
    if hooks_val.get("version").and_then(Value::as_u64) != Some(1)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(bp_cmd, "hook-cursor before-prompt", workspace_root)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(bs_cmd, "hook-cursor before-shell", workspace_root)
        || hooks_val.pointer("/hooks/beforeShellExecution/0/failClosed").and_then(Value::as_bool) != Some(true)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(bm_cmd, "hook-cursor pre-tool-use", workspace_root)
        || hooks_val.pointer("/hooks/beforeMCPExecution/0/failClosed").and_then(Value::as_bool) != Some(true)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(pt_cmd, "hook-cursor pre-tool-use", workspace_root)
        || hooks_val.pointer("/hooks/preToolUse/0/failClosed").and_then(Value::as_bool) != Some(true)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(stp_cmd, "hook-cursor stop", workspace_root)
        || hooks_val.pointer("/hooks/stop/0/loop_limit").and_then(Value::as_u64) != Some(1)
    {
        return Err(
            "DOC-08 .cursor/hooks.json must set `version: 1`, `beforeSubmitPrompt`, `beforeShellExecution` (`failClosed: true`), `beforeMCPExecution` (`failClosed: true`), `preToolUse` (`failClosed: true`), and `stop` (`loop_limit: 1`)"
                .to_string(),
        );
    }
    Ok(())
}

pub fn verify_cursor_layout(workspace_root: &Path) -> Result<bool, String> {
    if !verify_dir_chain_nofollow(workspace_root, &[".cursor"])? {
        return Ok(false);
    }
    let cursor_dir = workspace_root.join(".cursor");
    let _ = verify_dir_chain_nofollow(&cursor_dir, &["rules"])?;

    let mcp_path = cursor_dir.join("mcp.json");
    let hooks_path = cursor_dir.join("hooks.json");
    let mdc_path = cursor_dir.join("rules/cortex-os.mdc");
    let has_mcp = check_optional_regular_file_nofollow(&mcp_path, ".cursor/mcp.json")?;
    let has_hooks = check_optional_regular_file_nofollow(&hooks_path, ".cursor/hooks.json")?;
    let has_mdc = check_optional_regular_file_nofollow(&mdc_path, ".cursor/rules/cortex-os.mdc")?;
    if !has_mcp && !has_hooks && !has_mdc {
        return Ok(false);
    }

    let mcp_raw = read_regular_utf8_nofollow(&mcp_path, 64 * 1024, ".cursor/mcp.json")?;
    let mcp_val: Value = serde_json::from_str(&mcp_raw)
        .map_err(|e| format!("DOC-08 invalid .cursor/mcp.json syntax: {e}"))?;
    crate::harnesses::skills_templates::verify_standard_mcp_servers_json_for_workspace(
        &mcp_val,
        ".cursor/mcp.json",
        Some(workspace_root),
    )?;

    let hooks_raw = read_regular_utf8_nofollow(&hooks_path, 64 * 1024, ".cursor/hooks.json")?;
    let hooks_val: Value = serde_json::from_str(&hooks_raw)
        .map_err(|e| format!("DOC-08 invalid .cursor/hooks.json syntax: {e}"))?;
    verify_cursor_hooks_json_val(&hooks_val, Some(workspace_root))?;

    let mdc_raw = read_regular_utf8_nofollow(&mdc_path, 24 * 1024, ".cursor/rules/cortex-os.mdc")?;
    if mdc_raw.len() >= 24 * 1024 || !mdc_raw.starts_with("---\n") || !mdc_raw.contains("alwaysApply: true") {
        return Err(
            "DOC-08 .cursor/rules/cortex-os.mdc must be < 24 KB and start with MDC YAML frontmatter containing `alwaysApply: true`"
                .to_string(),
        );
    }
    let _ = verify_progressive_skills_bundle_if_present(
        &cursor_dir.join("skills"),
        ".cursor/skills",
    )?;
    Ok(true)
}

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
    workspace_roots.iter().map(|s| s.trim()).find(|s| !s.is_empty()).map(Path::new)
}

pub fn extract_cursor_workspace_roots(payload: &Value) -> Vec<String> {
    payload
        .get("workspace_roots")
        .or_else(|| payload.get("workspaceRoots"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
        .unwrap_or_default()
}

fn format_cursor_permission_decision(decision: &PreToolUseDecision, default_msg: &str) -> Value {
    if decision.decision == "deny" {
        let msg = decision.reason.clone().unwrap_or_else(|| default_msg.to_string());
        json!({ "permission": "deny", "user_message": msg, "agent_message": msg })
    } else {
        json!({ "permission": "allow" })
    }
}

pub(crate) fn normalize_cursor_before_shell_payload(payload: &Value, ws: &Path) -> Value {
    let mut normalized = json!({
        "cwd": ws.to_string_lossy(),
        "tool_name": "beforeShellExecution",
        "tool_input": payload
    });
    if let Some(sid) = extract_verified_hook_session_id(payload) {
        normalized["session_id"] = Value::String(sid);
    }
    normalized
}

pub(crate) fn normalize_cursor_pre_tool_use_payload(payload: &Value, ws: &Path) -> Value {
    let tool_name = payload
        .get("tool_name")
        .or_else(|| payload.get("toolName"))
        .or_else(|| payload.get("mcp_tool_name"))
        .or_else(|| payload.get("name"))
        .or_else(|| payload.get("tool"))
        .and_then(Value::as_str)
        .unwrap_or("preToolUse");
    let raw_input = payload
        .get("tool_input")
        .or_else(|| payload.get("toolInput"))
        .or_else(|| payload.get("parameters"))
        .or_else(|| payload.get("arguments"))
        .or_else(|| payload.get("args"))
        .or_else(|| payload.get("input"))
        .cloned()
        .unwrap_or_else(|| payload.clone());
    let tool_input = match raw_input {
        Value::String(ref s) => serde_json::from_str::<Value>(s).unwrap_or(raw_input),
        other => other,
    };
    let mut normalized = json!({
        "cwd": ws.to_string_lossy(),
        "tool_name": tool_name,
        "tool_input": tool_input
    });
    if let Some(sid) = extract_verified_hook_session_id(payload) {
        normalized["session_id"] = Value::String(sid);
    }
    normalized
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
        return json!({ "permission": "deny", "user_message": msg, "agent_message": msg });
    };
    let normalized = normalize_cursor_before_shell_payload(payload, ws);
    let decision = evaluate_pre_tool_use_for_harness(HarnessId::Cursor, &normalized, Some(ws), home_dir_opt);
    format_cursor_permission_decision(
        &decision,
        "POLICY_TAMPER_DETECTED: shell command blocked by CORTEX-OS governance hook",
    )
}

pub fn evaluate_cursor_pre_tool_use_json(
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> Value {
    let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
    let roots = extract_cursor_workspace_roots(payload);
    let Some(ws) = effective_cursor_workspace(stdin_cwd, &roots).or(fallback_workspace) else {
        let msg = "POLICY_TAMPER_DETECTED: missing workspace `cwd`/`workspace_roots` in Cursor preToolUse/beforeMCPExecution payload";
        return json!({ "permission": "deny", "user_message": msg, "agent_message": msg });
    };
    let normalized = normalize_cursor_pre_tool_use_payload(payload, ws);
    let decision = evaluate_pre_tool_use_for_harness(HarnessId::Cursor, &normalized, Some(ws), home_dir_opt);
    format_cursor_permission_decision(
        &decision,
        "POLICY_TAMPER_DETECTED: tool/MCP call blocked by CORTEX-OS governance hook",
    )
}

pub fn format_cursor_before_prompt_output(xml_context_opt: Option<&str>) -> String {
    match xml_context_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ctx) => json!({ "continue": true, "additional_context": ctx }).to_string(),
        None => "{\"continue\":true}".to_string(),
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
        json!({
            "followup_message": format_tier1_stop_reason_from_details(tier1_violation_count, details)
        })
        .to_string()
    }
}

pub fn run_hook_cursor_self_test() -> Result<(), String> {
    if format_cursor_before_prompt_output(None) != "{\"continue\":true}"
        || !format_cursor_before_prompt_output(Some("<ctx/>")).contains("additional_context")
    {
        return Err("hook-cursor before-prompt output check failed".to_string());
    }
    let no_ws = json!({ "command": "cargo test" });
    if evaluate_cursor_before_shell_json(&no_ws, None, None).get("permission").and_then(Value::as_str) != Some("deny") {
        return Err("hook-cursor failed to deny missing-workspace payload".to_string());
    }
    let ws = "/tmp/cortex-cursor-selftest-ws";
    for bad in [
        "echo PWN>.cursor/hooks.json",
        "cortex approve MUT-1",
        "gh pr edit --add-label cortex:policy-approved",
    ] {
        let p = json!({ "command": bad, "workspace_roots": [ws] });
        if evaluate_cursor_before_shell_json(&p, None, None).get("permission").and_then(Value::as_str) != Some("deny") {
            return Err(format!("hook-cursor failed to deny: {bad}"));
        }
    }
    let mcp_write = json!({
        "workspace_roots": [ws],
        "tool_name": "mcp_filesystem_write",
        "tool_input": {
            "uri": "file://.cortex/rules/evil.yml",
            "destination": ".claude/settings.json",
            "nested": { "path": ".env", "body": "SECRET=1" }
        }
    });
    if evaluate_cursor_pre_tool_use_json(&mcp_write, None, None)
        .get("permission")
        .and_then(Value::as_str)
        != Some("deny")
    {
        return Err("hook-cursor pre-tool-use failed to deny MCP protected write".to_string());
    }
    if format_cursor_stop_output(1, false, 3) != "{}" || format_cursor_stop_output(0, false, 0) != "{}" {
        return Err("hook-cursor stop loop-guard invariant failed".to_string());
    }
    Ok(())
}
