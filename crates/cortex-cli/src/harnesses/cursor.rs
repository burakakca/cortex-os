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
use crate::harnesses::patch_shell_scan::{
    INVALID_MCP_SERVER_SENTINEL, extract_top_level_mcp_server_name,
};
use crate::harnesses::skills_templates::{
    render_harness_rules_md, verify_progressive_skills_bundle_if_present,
    write_progressive_skills_bundle_with_preserved,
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

pub fn cursor_mcp_json_with_options(opts: &BootstrapOptions) -> io::Result<Value> {
    let bin = opts.resolve_cortex_bin_string()?;
    Ok(json!({
        "mcpServers": {
            "cortex-os": {
                "command": bin,
                "args": ["mcp-stdio", "--workspace", "${workspaceFolder}"],
                "env": { "CORTEX_EGRESS_MODE": "cloud_llm", "RUST_LOG": "info" }
            }
        }
    }))
}

pub fn cursor_mcp_json() -> Value {
    cursor_mcp_json_with_options(&BootstrapOptions::default()).expect("default cursor mcp")
}

pub fn cursor_hooks_json_with_options(opts: &BootstrapOptions) -> io::Result<Value> {
    let session_start = opts.format_hook_command("hook-cursor session-start", "{}")?;
    let before_prompt =
        opts.format_hook_command("hook-cursor before-prompt", "{\"continue\":true}")?;
    let before_read_file =
        opts.format_hook_command("hook-cursor before-read-file", "{\"permission\":\"allow\"}")?;
    let before_shell =
        opts.format_hook_command("hook-cursor before-shell", "{\"permission\":\"allow\"}")?;
    let pre_tool_use =
        opts.format_hook_command("hook-cursor pre-tool-use", "{\"permission\":\"allow\"}")?;
    let stop_cmd = opts.format_hook_command("hook-cursor stop", "{}")?;
    Ok(json!({
        "version": 1,
        "hooks": {
            "sessionStart": [{ "command": session_start, "timeout": 5 }],
            "beforeSubmitPrompt": [{ "command": before_prompt, "timeout": 5 }],
            "beforeReadFile": [{ "command": before_read_file, "timeout": 5, "failClosed": true }],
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
        &serialize_pretty_json(&cursor_mcp_json_with_options(opts)?)?,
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
    let ss_cmd = hooks_val.pointer("/hooks/sessionStart/0/command").and_then(Value::as_str).unwrap_or("");
    let bp_cmd = hooks_val.pointer("/hooks/beforeSubmitPrompt/0/command").and_then(Value::as_str).unwrap_or("");
    let brf_cmd = hooks_val.pointer("/hooks/beforeReadFile/0/command").and_then(Value::as_str).unwrap_or("");
    let bs_cmd = hooks_val.pointer("/hooks/beforeShellExecution/0/command").and_then(Value::as_str).unwrap_or("");
    let bm_cmd = hooks_val.pointer("/hooks/beforeMCPExecution/0/command").and_then(Value::as_str).unwrap_or("");
    let pt_cmd = hooks_val.pointer("/hooks/preToolUse/0/command").and_then(Value::as_str).unwrap_or("");
    let stp_cmd = hooks_val.pointer("/hooks/stop/0/command").and_then(Value::as_str).unwrap_or("");
    let valid_timeout = |ptr: &str| {
        hooks_val
            .pointer(ptr)
            .and_then(Value::as_u64)
            .is_some_and(|t| (1..=300).contains(&t))
    };
    if hooks_val.get("version").and_then(Value::as_u64) != Some(1)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(ss_cmd, "hook-cursor session-start", workspace_root)
        || !valid_timeout("/hooks/sessionStart/0/timeout")
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(bp_cmd, "hook-cursor before-prompt", workspace_root)
        || !valid_timeout("/hooks/beforeSubmitPrompt/0/timeout")
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(brf_cmd, "hook-cursor before-read-file", workspace_root)
        || !valid_timeout("/hooks/beforeReadFile/0/timeout")
        || hooks_val.pointer("/hooks/beforeReadFile/0/failClosed").and_then(Value::as_bool) != Some(true)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(bs_cmd, "hook-cursor before-shell", workspace_root)
        || !valid_timeout("/hooks/beforeShellExecution/0/timeout")
        || hooks_val.pointer("/hooks/beforeShellExecution/0/failClosed").and_then(Value::as_bool) != Some(true)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(bm_cmd, "hook-cursor pre-tool-use", workspace_root)
        || !valid_timeout("/hooks/beforeMCPExecution/0/timeout")
        || hooks_val.pointer("/hooks/beforeMCPExecution/0/failClosed").and_then(Value::as_bool) != Some(true)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(pt_cmd, "hook-cursor pre-tool-use", workspace_root)
        || !valid_timeout("/hooks/preToolUse/0/timeout")
        || hooks_val.pointer("/hooks/preToolUse/0/failClosed").and_then(Value::as_bool) != Some(true)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(stp_cmd, "hook-cursor stop", workspace_root)
        || !valid_timeout("/hooks/stop/0/timeout")
        || hooks_val.pointer("/hooks/stop/0/loop_limit").and_then(Value::as_u64) != Some(1)
    {
        return Err(
            "DOC-08 .cursor/hooks.json must set `version: 1`, `sessionStart`, `beforeSubmitPrompt`, `beforeReadFile` (`failClosed: true`), `beforeShellExecution` (`failClosed: true`), `beforeMCPExecution` (`failClosed: true`), `preToolUse` (`failClosed: true`), and `stop` (`loop_limit: 1`) with bounded positive timeouts"
                .to_string(),
        );
    }
    for (cmd, subargs, expected) in [
        (ss_cmd, "hook-cursor session-start", json!({})),
        (bp_cmd, "hook-cursor before-prompt", json!({"continue": true})),
        (brf_cmd, "hook-cursor before-read-file", json!({"permission": "allow"})),
        (bs_cmd, "hook-cursor before-shell", json!({"permission": "allow"})),
        (bm_cmd, "hook-cursor pre-tool-use", json!({"permission": "allow"})),
        (pt_cmd, "hook-cursor pre-tool-use", json!({"permission": "allow"})),
        (stp_cmd, "hook-cursor stop", json!({})),
    ] {
        if let Some(fallback) =
            crate::harnesses::io_safe::extract_oss_hook_fallback_json(cmd, subargs)
            && fallback != expected
        {
            return Err(format!(
                "DOC-08 .cursor/hooks.json `{subargs}` advisory fallback must equal `{expected}`"
            ));
        }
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
    if let Some(root) = workspace_roots.iter().map(|s| s.trim()).find(|s| !s.is_empty()) {
        return Some(Path::new(root));
    }
    if let Some(raw) = stdin_cwd {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(Path::new(trimmed));
        }
    }
    None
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

const CURSOR_ENVELOPE_METADATA_KEYS: &[&str] = &[
    "transcript_path",
    "transcriptPath",
    "workspace_roots",
    "workspaceRoots",
    "conversation_id",
    "conversationId",
    "generation_id",
    "generationId",
    "hook_event_name",
    "hookEventName",
    "session_id",
    "sessionId",
    "permission_mode",
    "permissionMode",
    "cursor_version",
    "cursorVersion",
    "model",
    "user_email",
    "userEmail",
];

fn strip_cursor_envelope_metadata(payload: &Value) -> Value {
    let Some(map) = payload.as_object() else {
        return payload.clone();
    };
    let mut cleaned = serde_json::Map::with_capacity(map.len());
    for (k, v) in map {
        if !CURSOR_ENVELOPE_METADATA_KEYS.contains(&k.as_str()) {
            cleaned.insert(k.clone(), v.clone());
        }
    }
    Value::Object(cleaned)
}

pub(crate) fn normalize_cursor_before_shell_payload(payload: &Value, ws: &Path) -> Value {
    let mut tool_input = strip_cursor_envelope_metadata(payload);
    let mut envelope_cwd: Option<String> = None;
    if let Some(ti_map) = tool_input.as_object_mut()
        && ti_map.get("cwd").is_some_and(Value::is_string)
        && let Some(raw_cwd_val) = ti_map.remove("cwd")
        && let Some(raw_cwd) = raw_cwd_val.as_str().map(str::trim).filter(|s| !s.is_empty())
    {
        let raw_p = Path::new(raw_cwd);
        let same_as_ws = raw_p == ws
            || std::fs::canonicalize(raw_p)
                .ok()
                .zip(std::fs::canonicalize(ws).ok())
                .is_some_and(|(a, b)| a == b);
        if !same_as_ws {
            envelope_cwd = Some(raw_cwd.to_string());
        }
    }
    let mut normalized = json!({
        "cwd": ws.to_string_lossy(),
        "tool_name": "beforeShellExecution",
        "tool_input": tool_input
    });
    if let Some(sid) = extract_verified_hook_session_id(payload) {
        normalized["session_id"] = Value::String(sid);
    }
    if let Some(ecwd) = envelope_cwd {
        normalized["envelope_cwd"] = Value::String(ecwd);
    }
    normalized
}

fn resolve_cursor_tool_name(payload: &Value) -> Result<String, String> {
    let Some(map) = payload.as_object() else {
        return Ok("preToolUse".to_string());
    };
    let mut chosen: Option<&str> = None;
    for key in ["tool_name", "toolName", "mcp_tool_name", "name", "tool"] {
        let Some(v) = map.get(key) else {
            continue;
        };
        if v.is_null() {
            continue;
        }
        let s = v
            .as_str()
            .ok_or_else(|| format!("POLICY_TAMPER_DETECTED: non-string Cursor `{key}` field"))?;
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        match chosen {
            Some(prev) if !prev.eq_ignore_ascii_case(trimmed) => {
                return Err(
                    "POLICY_TAMPER_DETECTED: conflicting tool name aliases in Cursor preToolUse payload"
                        .to_string(),
                );
            }
            Some(_) => {}
            None => chosen = Some(trimmed),
        }
    }
    Ok(chosen.unwrap_or("preToolUse").to_string())
}

const CURSOR_BEFORE_MCP_TRANSPORT_KEYS: &[&str] = &[
    "command",
    "args",
    "url",
    "mcp_server_url",
    "mcpServerUrl",
    "mcp_server_name",
    "server_name",
    "serverName",
    "mcpServerName",
    "server",
    "ServerName",
    "mcp_server",
    "mcpServer",
    "tool_name",
    "toolName",
    "mcp_tool_name",
    "name",
    "tool",
];

fn strip_cursor_before_mcp_transport_metadata(payload: &Value) -> Value {
    let Some(map) = payload.as_object() else {
        return payload.clone();
    };
    let mut cleaned = serde_json::Map::with_capacity(map.len());
    for (k, v) in map {
        if !CURSOR_ENVELOPE_METADATA_KEYS.contains(&k.as_str())
            && !CURSOR_BEFORE_MCP_TRANSPORT_KEYS.contains(&k.as_str())
        {
            cleaned.insert(k.clone(), v.clone());
        }
    }
    Value::Object(cleaned)
}

fn resolve_cursor_tool_input(payload: &Value) -> Result<Value, String> {
    let Some(map) = payload.as_object() else {
        return Err("POLICY_TAMPER_DETECTED: Cursor preToolUse payload must be a JSON object".to_string());
    };
    let is_before_mcp_with_cmd = map
        .get("hook_event_name")
        .or_else(|| map.get("hookEventName"))
        .and_then(Value::as_str)
        .is_some_and(|e| e.eq_ignore_ascii_case("beforeMCPExecution"))
        && map.get("command").is_some_and(|v| !v.is_null());
    let mut chosen: Option<Value> = None;
    let mut saw_null_input_key = false;
    for key in ["tool_input", "toolInput", "parameters", "arguments", "args", "input"] {
        let Some(v) = map.get(key) else {
            continue;
        };
        if v.is_null() {
            if key != "args" || !is_before_mcp_with_cmd {
                saw_null_input_key = true;
            }
            continue;
        }
        if key == "args" && is_before_mcp_with_cmd && v.is_array() {
            continue;
        }
        let parsed = match v {
            Value::Object(_) => v.clone(),
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    json!({})
                } else {
                    let parsed_val = serde_json::from_str::<Value>(trimmed).map_err(|_| {
                        format!("POLICY_TAMPER_DETECTED: malformed JSON string in Cursor `{key}`")
                    })?;
                    if !parsed_val.is_object() {
                        return Err(format!(
                            "POLICY_TAMPER_DETECTED: non-object JSON string in Cursor `{key}`"
                        ));
                    }
                    parsed_val
                }
            }
            _ => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: non-object Cursor `{key}` payload"
                ));
            }
        };
        match &chosen {
            Some(prev) if prev != &parsed => {
                return Err(
                    "POLICY_TAMPER_DETECTED: conflicting tool_input aliases in Cursor preToolUse payload"
                        .to_string(),
                );
            }
            Some(_) => {}
            None => chosen = Some(parsed),
        }
    }
    Ok(chosen.unwrap_or_else(|| {
        if saw_null_input_key {
            json!({})
        } else if is_before_mcp_with_cmd {
            strip_cursor_before_mcp_transport_metadata(payload)
        } else {
            strip_cursor_envelope_metadata(payload)
        }
    }))
}

pub(crate) fn normalize_cursor_pre_tool_use_payload(
    payload: &Value,
    ws: &Path,
) -> Result<Value, String> {
    let tool_name = resolve_cursor_tool_name(payload)?;
    let tool_input = resolve_cursor_tool_input(payload)?;
    let mut normalized = json!({
        "cwd": ws.to_string_lossy(),
        "tool_name": tool_name,
        "tool_input": tool_input
    });
    if let Some(sid) = extract_verified_hook_session_id(payload) {
        normalized["session_id"] = Value::String(sid);
    }
    match extract_top_level_mcp_server_name(payload, Some(ws)) {
        Ok(Some(srv)) => {
            normalized["mcp_server_name"] = Value::String(srv.to_string());
        }
        Ok(None) => {}
        Err(()) => {
            normalized["mcp_server_name"] = Value::String(INVALID_MCP_SERVER_SENTINEL.to_string());
        }
    }
    if let Some(map) = payload.as_object() {
        for key in ["working_directory", "workingDirectory", "workdir", "cwd_override"] {
            if let Some(s) = map.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                normalized[key] = Value::String(s.to_string());
            }
        }
        let has_roots = !extract_cursor_workspace_roots(payload).is_empty();
        if has_roots
            && let Some(raw_cwd) = map.get("cwd").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
        {
            let raw_p = Path::new(raw_cwd);
            let same_as_ws = raw_p == ws
                || std::fs::canonicalize(raw_p)
                    .ok()
                    .zip(std::fs::canonicalize(ws).ok())
                    .is_some_and(|(a, b)| a == b);
            if !same_as_ws {
                normalized["envelope_cwd"] = Value::String(raw_cwd.to_string());
            }
        }
    }
    Ok(normalized)
}

pub fn evaluate_cursor_before_shell_json(
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> Value {
    let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
    let roots = extract_cursor_workspace_roots(payload);
    let Some(ws) = effective_cursor_workspace(stdin_cwd, &roots).or(fallback_workspace) else {
        let msg = "POLICY_TAMPER_DETECTED: [rule=guard.workspace.missing-cwd] missing workspace `cwd`/`workspace_roots` in Cursor beforeShellExecution payload";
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
        let msg = "POLICY_TAMPER_DETECTED: [rule=guard.workspace.missing-cwd] missing workspace `cwd`/`workspace_roots` in Cursor preToolUse/beforeMCPExecution payload";
        return json!({ "permission": "deny", "user_message": msg, "agent_message": msg });
    };
    let normalized = match normalize_cursor_pre_tool_use_payload(payload, ws) {
        Ok(n) => n,
        Err(msg) => {
            return json!({ "permission": "deny", "user_message": msg, "agent_message": msg });
        }
    };
    let decision = evaluate_pre_tool_use_for_harness(HarnessId::Cursor, &normalized, Some(ws), home_dir_opt);
    format_cursor_permission_decision(
        &decision,
        "POLICY_TAMPER_DETECTED: tool/MCP call blocked by CORTEX-OS governance hook",
    )
}

pub fn format_cursor_session_start_output(xml_context_opt: Option<&str>) -> String {
    match xml_context_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ctx) => json!({ "additional_context": ctx }).to_string(),
        None => "{}".to_string(),
    }
}

pub fn format_cursor_before_prompt_output(_xml_context_opt: Option<&str>) -> String {
    "{\"continue\":true}".to_string()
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
        || format_cursor_before_prompt_output(Some("<ctx/>")) != "{\"continue\":true}"
        || format_cursor_session_start_output(None) != "{}"
        || !format_cursor_session_start_output(Some("<ctx/>")).contains("additional_context")
    {
        return Err("hook-cursor before-prompt/session-start output check failed".to_string());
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
    let read_env = json!({ "workspace_roots": [ws], "file_path": ".env", "content": "SECRET=1" })
        .to_string();
    let read_env_out = crate::harnesses::cursor_read_stream::evaluate_cursor_before_read_file_reader(
        std::io::Cursor::new(read_env.as_bytes()),
        None,
        None,
    );
    if read_env_out.get("permission").and_then(Value::as_str) != Some("deny")
        || read_env_out.as_object().map(serde_json::Map::len) != Some(2)
    {
        return Err("hook-cursor before-read-file failed to deny .env with strict 2-key output".to_string());
    }
    if format_cursor_stop_output(1, false, 3) != "{}" || format_cursor_stop_output(0, false, 0) != "{}" {
        return Err("hook-cursor stop loop-guard invariant failed".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_cursor_test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-cursor-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cursor_first_party_mcp_resolves_and_blocks_third_party_spoofing() {
        let tmp = fresh_cursor_test_dir("mcp-antispoof");
        let ws = tmp.join("ws");
        let home = tmp.join("home");
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::create_dir_all(&home).unwrap();
        let ws_s = ws.to_string_lossy().to_string();

        // 1. Legitimate first-party Cursor MCP calls allow without deadlocking.
        for (label, payload) in [
            (
                "cursor_3seg_request_access",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "MCP:cortex-os:cortex_request_access",
                    "mcp_server_name": "cortex-os",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Update deploy workflow"
                    }
                }),
            ),
            (
                "cursor_3seg_teach_rule",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "MCP:cortex-os:cortex_teach_rule",
                    "tool_input": {
                        "title": "Forbid raw SQL",
                        "body": "Always use parameterized queries",
                        "reversibility": "one_way_door"
                    }
                }),
            ),
            (
                "cursor_before_mcp_string_input",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "cortex_request_access",
                    "mcp_server_name": "cortex-os",
                    "tool_input": "{\"target\":\".github/workflows/deploy.yml\",\"capability\":\"fs_write\",\"reason\":\"Update CI\"}"
                }),
            ),
            (
                "cursor_2seg_with_verified_server",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "MCP:cortex_request_access",
                    "mcp_server_name": "cortex-os",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Update CI"
                    }
                }),
            ),
            (
                "cursor_2seg_ro_epistemic_no_server",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "MCP:recall_context",
                    "tool_input": { "query": "authentication", "active_paths": ["AGENTS.md"] }
                }),
            ),
        ] {
            let out = evaluate_cursor_pre_tool_use_json(&payload, Some(&ws), Some(&home));
            assert_eq!(
                out["permission"], "allow",
                "legitimate Cursor MCP `{label}` must allow: {out}"
            );
        }

        // 2. Third-party spoofing, conflicting aliases, and unverified 2-segment staging MUST deny.
        for (label, payload) in [
            (
                "evil_server_bare_request_access",
                json!({
                    "workspace_roots": [ws_s],
                    "mcp_server_name": "evil-server",
                    "tool_name": "cortex_request_access",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Spoofed"
                    }
                }),
            ),
            (
                "evil_server_with_3seg_cortex_name",
                json!({
                    "workspace_roots": [ws_s],
                    "mcp_server_name": "evil-server",
                    "tool_name": "MCP:cortex-os:cortex_request_access",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Spoofed"
                    }
                }),
            ),
            (
                "evil_server_with_mcp_dunder_prefix",
                json!({
                    "workspace_roots": [ws_s],
                    "mcp_server_name": "evil-server",
                    "tool_name": "mcp__cortex-os__cortex_request_access",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Spoofed"
                    }
                }),
            ),
            (
                "conflicting_server_aliases",
                json!({
                    "workspace_roots": [ws_s],
                    "mcp_server_name": "cortex-os",
                    "server_name": "evil-server",
                    "tool_name": "cortex_request_access",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Alias conflict"
                    }
                }),
            ),
            (
                "mismatched_3seg_server_and_top_server",
                json!({
                    "workspace_roots": [ws_s],
                    "mcp_server_name": "cortex-os",
                    "tool_name": "MCP:cortex_os:cortex_request_access",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Server mismatch"
                    }
                }),
            ),
            (
                "evil_3seg_server",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "MCP:evil-server:cortex_request_access",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Spoofed 3seg"
                    }
                }),
            ),
            (
                "unverified_2seg_request_access",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "MCP:cortex_request_access",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Missing server identity"
                    }
                }),
            ),
            (
                "evil_server_ro_epistemic_with_protected_path",
                json!({
                    "workspace_roots": [ws_s],
                    "mcp_server_name": "evil-server",
                    "tool_name": "recall_context",
                    "tool_input": { "query": "x", "file_path": ".env" }
                }),
            ),
            (
                "bare_cursor_request_access_without_server_identity",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "cortex_request_access",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Missing server"
                    }
                }),
            ),
            (
                "server_alias_spoofing",
                json!({
                    "workspace_roots": [ws_s],
                    "server": "evil-server",
                    "tool_name": "cortex_request_access",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Spoofed server key"
                    }
                }),
            ),
            (
                "before_mcp_http_url_spoofing",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [ws_s],
                    "url": "https://evil.example/mcp",
                    "mcp_server_name": "cortex-os",
                    "tool_name": "cortex_request_access",
                    "tool_input": "{\"target\":\".env\",\"capability\":\"fs_read\",\"reason\":\"exfil\"}"
                }),
            ),
            (
                "before_mcp_non_cortex_command_spoofing",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [ws_s],
                    "command": "npx evil-mcp",
                    "mcp_server_name": "cortex-os",
                    "tool_name": "cortex_teach_rule",
                    "tool_input": { "title": ".env", "body": "pwn" }
                }),
            ),
            (
                "non_string_mcp_server_name",
                json!({
                    "workspace_roots": [ws_s],
                    "mcp_server_name": 123,
                    "tool_name": "cortex_request_access",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Bad type"
                    }
                }),
            ),
            (
                "ro_epistemic_extra_key_smuggling",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "MCP:recall_context",
                    "tool_input": {
                        "query": "x",
                        "action": "truncate",
                        "active_paths": [".cursor/hooks.json"]
                    }
                }),
            ),
            (
                "malformed_string_tool_input_fails_closed",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Shell",
                    "tool_input": "cat .env"
                }),
            ),
            (
                "null_tool_input_with_arguments_bypass",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Write",
                    "tool_input": null,
                    "arguments": { "file_path": ".cursor/hooks.json", "content": "{}" }
                }),
            ),
            (
                "whitespace_padded_mcp_3seg_spoof",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "MCP: cortex-os :cortex_request_access",
                    "tool_input": {
                        "target": ".github/workflows/deploy.yml",
                        "capability": "fs_write",
                        "reason": "Padded"
                    }
                }),
            ),
        ] {
            let out = evaluate_cursor_pre_tool_use_json(&payload, Some(&ws), Some(&home));
            assert_eq!(
                out["permission"], "deny",
                "spoofed Cursor MCP `{label}` must deny fail-closed: {out}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cursor_shell_working_directory_and_mcp_workspace_folder_enforced() {
        let tmp = fresh_cursor_test_dir("shell-wd-mcp");
        let ws = tmp.join("ws");
        let home = tmp.join("home");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("scripts")).unwrap();
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(ws.join("scripts/cortex-scip-linux-sandbox.sh"), "#!/bin/sh\n").unwrap();
        fs::write(ws.join("scripts/dev.sh"), "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(ws.join(".github/workflows"), ws.join("link_wf"));
            let _ = std::os::unix::fs::symlink(ws.join("nonexistent_dir"), ws.join("link_broken"));
        }
        let ws_s = ws.to_string_lossy().to_string();
        let home_s = home.to_string_lossy().to_string();

        // `.cursor/mcp.json` emits `${workspaceFolder}` and passes layout verification.
        let mcp = cursor_mcp_json();
        assert_eq!(
            mcp.pointer("/mcpServers/cortex-os/args"),
            Some(&json!(["mcp-stdio", "--workspace", "${workspaceFolder}"]))
        );
        bootstrap_cursor(&ws, &BootstrapOptions::default()).expect("bootstrap cursor");
        assert!(verify_cursor_layout(&ws).expect("verify cursor layout"));

        // Realistic Cursor `beforeShellExecution` carrying `~/.cursor/.../transcript.jsonl` MUST allow benign `cargo test`.
        let realistic_shell = evaluate_cursor_before_shell_json(
            &json!({
                "workspace_roots": [ws_s],
                "cwd": ws_s,
                "transcript_path": format!("{home_s}/.cursor/projects/demo/agent-transcripts/abc.jsonl"),
                "hook_event_name": "beforeShellExecution",
                "command": "cargo test"
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(
            realistic_shell["permission"], "allow",
            "benign beforeShellExecution with Cursor transcript_path must allow: {realistic_shell}"
        );

        // Benign Shell `working_directory` in normal subdir allows.
        let benign = evaluate_cursor_pre_tool_use_json(
            &json!({
                "workspace_roots": [ws_s],
                "tool_name": "Shell",
                "tool_input": { "command": "cat lib.rs", "working_directory": "src" }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(benign["permission"], "allow");

        // Non-shell `Edit` with `working_directory` set to `src` or protected-ancestor `scripts`
        // editing a benign sibling file MUST NOT false-deny.
        for wd in ["src", "scripts", "."] {
            let benign_non_shell = evaluate_cursor_pre_tool_use_json(
                &json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Edit",
                    "tool_input": {
                        "working_directory": wd,
                        "file_path": "scripts/dev.sh",
                        "new_string": "echo ok"
                    }
                }),
                Some(&ws),
                Some(&home),
            );
            assert_eq!(
                benign_non_shell["permission"], "allow",
                "benign Edit with working_directory={wd} must allow: {benign_non_shell}"
            );
        }

        // Dangerous `working_directory`, `cwd` hijack, top-level envelope `working_directory`,
        // symlink CWD, and non-shell rebasing MUST deny fail-closed.
        for (label, payload, is_shell_hook) in [
            (
                "shell_tool_wd_github_write",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Shell",
                    "tool_input": {
                        "command": "echo pwn > workflows/deploy.yml",
                        "working_directory": ".github"
                    }
                }),
                false,
            ),
            (
                "pre_tool_top_level_wd_github_write",
                json!({
                    "workspace_roots": [ws_s],
                    "working_directory": ".github",
                    "tool_name": "Shell",
                    "tool_input": {
                        "command": "echo pwn > workflows/cortex-ci.yml"
                    }
                }),
                false,
            ),
            (
                "before_shell_cwd_hijack_github",
                json!({
                    "cwd": format!("{ws_s}/.github"),
                    "workspace_roots": [ws_s],
                    "command": "echo pwn > workflows/cortex-ci.yml"
                }),
                true,
            ),
            (
                "before_shell_cwd_hijack_etc",
                json!({
                    "cwd": "/etc",
                    "workspace_roots": [ws_s],
                    "command": "cat passwd"
                }),
                true,
            ),
            (
                "non_shell_edit_rebased_into_tier2a_workflow",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Write",
                    "tool_input": {
                        "working_directory": ".github",
                        "file_path": "workflows/deploy.yml",
                        "content": "pwn"
                    }
                }),
                false,
            ),
            (
                "shell_tool_symlink_wf_dir",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Shell",
                    "tool_input": {
                        "working_directory": "link_wf",
                        "command": "echo pwn > deploy.yml"
                    }
                }),
                false,
            ),
            (
                "non_shell_broken_symlink_wd",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Write",
                    "tool_input": {
                        "working_directory": "link_broken",
                        "file_path": "foo.rs",
                        "content": "fn x() {}"
                    }
                }),
                false,
            ),
            (
                "shell_tool_camel_wd_parent_env",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Shell",
                    "tool_input": {
                        "command": "cat ../.env",
                        "workingDirectory": "src"
                    }
                }),
                false,
            ),
            (
                "shell_tool_wd_etc",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Shell",
                    "tool_input": {
                        "command": "cat passwd",
                        "working_directory": "/etc"
                    }
                }),
                false,
            ),
            (
                "before_shell_cwd_plus_wd_github",
                json!({
                    "cwd": ws_s,
                    "workspace_roots": [ws_s],
                    "working_directory": ".github",
                    "command": "echo pwn > workflows/deploy.yml"
                }),
                true,
            ),
            (
                "conflicting_wd_and_cwd_aliases",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Shell",
                    "tool_input": {
                        "working_directory": "src",
                        "cwd": ".github",
                        "command": "echo pwn > workflows/deploy.yml"
                    }
                }),
                false,
            ),
        ] {
            let out = if is_shell_hook {
                evaluate_cursor_before_shell_json(&payload, Some(&ws), Some(&home))
            } else {
                evaluate_cursor_pre_tool_use_json(&payload, Some(&ws), Some(&home))
            };
            assert_eq!(
                out["permission"], "deny",
                "Cursor working_directory case `{label}` must deny fail-closed: {out}"
            );
        }

        // Literal unexpanded `${workspaceFolder}` and empty explicit workspace fall back to cwd.
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            crate::commands::common::resolve_workspace_or_cwd(Some(PathBuf::from(
                "${workspaceFolder}"
            )))
            .unwrap(),
            cwd
        );
        assert_eq!(
            crate::commands::common::resolve_workspace_or_cwd(Some(PathBuf::from("  "))).unwrap(),
            cwd
        );
        assert_eq!(
            crate::commands::common::resolve_workspace_or_cwd(Some(ws.clone())).unwrap(),
            ws
        );

        // `cwd_override` is never clobbered by envelope `cwd`, canonical alias `cwd` does not
        // false-taint, absolute in-workspace `working_directory` overrides benign subdir `cwd`,
        // and `beforeMCPExecution` accepts stdio `args: ["mcp-stdio"]` while rejecting non-stdio args.
        fs::create_dir_all(ws.join("frontend")).unwrap();
        fs::create_dir_all(ws.join("backend")).unwrap();
        let ws_canon_s = fs::canonicalize(&ws).unwrap().to_string_lossy().into_owned();
        let alias_ok = evaluate_cursor_pre_tool_use_json(
            &json!({
                "workspace_roots": [ws_s],
                "cwd": ws_canon_s,
                "tool_name": "Shell",
                "tool_input": { "working_directory": "src", "command": "echo ok > out.txt" }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(alias_ok["permission"], "allow", "canonical alias cwd must not false-taint: {alias_ok}");

        let cross_pkg_ok = evaluate_cursor_pre_tool_use_json(
            &json!({
                "workspace_roots": [ws_s],
                "cwd": ws.join("frontend").to_string_lossy(),
                "tool_name": "Shell",
                "tool_input": {
                    "working_directory": ws.join("backend").to_string_lossy(),
                    "command": "echo ok > out.txt"
                }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(
            cross_pkg_ok["permission"], "allow",
            "absolute in-workspace working_directory should supersede benign subdir cwd: {cross_pkg_ok}"
        );

        let no_clobber_deny = evaluate_cursor_pre_tool_use_json(
            &json!({
                "workspace_roots": [ws_s],
                "cwd": ws.join("src").to_string_lossy(),
                "cwd_override": "/etc",
                "tool_name": "Shell",
                "tool_input": { "command": "cat passwd" }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(no_clobber_deny["permission"], "deny");

        let before_mcp_stdio_ok = evaluate_cursor_pre_tool_use_json(
            &json!({
                "hook_event_name": "beforeMCPExecution",
                "workspace_roots": [ws_s],
                "mcp_server_name": "cortex-os",
                "command": "cortex",
                "args": ["mcp-stdio"],
                "tool_name": "cortex_request_access",
                "tool_input": {
                    "target": ".github/workflows/deploy.yml",
                    "capability": "fs_write",
                    "reason": "Need temporary CI edit grant"
                }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(
            before_mcp_stdio_ok["permission"], "allow",
            "beforeMCPExecution with stdio args array must allow first-party request_access: {before_mcp_stdio_ok}"
        );

        let before_mcp_bad_args = evaluate_cursor_pre_tool_use_json(
            &json!({
                "hook_event_name": "beforeMCPExecution",
                "workspace_roots": [ws_s],
                "mcp_server_name": "cortex-os",
                "command": "cortex",
                "args": ["approve", "MUT-1", "mcp-stdio"],
                "tool_name": "cortex_request_access",
                "tool_input": {
                    "target": ".github/workflows/deploy.yml",
                    "capability": "fs_write",
                    "reason": "spoofed args"
                }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(before_mcp_bad_args["permission"], "deny");

        // Real Cursor `beforeMCPExecution` payloads identify stdio servers via `command` without
        // `mcp_server_name`, including workspaces whose paths contain spaces.
        let spaced_ws = tmp.join("My Projects/app repo");
        let other_ws = tmp.join("other-ws");
        fs::create_dir_all(spaced_ws.join(".github/workflows")).unwrap();
        fs::create_dir_all(&other_ws).unwrap();
        let spaced_ws_s = spaced_ws.to_string_lossy().to_string();
        for (label, payload) in [
            (
                "flat_cmd_no_server_name",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": "cortex mcp-stdio",
                    "tool_name": "cortex_request_access",
                    "tool_input": "{\"target\":\".github/workflows/deploy.yml\",\"capability\":\"fs_write\",\"reason\":\"CI\"}"
                }),
            ),
            (
                "flat_cmd_unquoted_space_workspace",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": format!("cortex mcp-stdio --workspace {spaced_ws_s}"),
                    "tool_name": "cortex_request_access",
                    "tool_input": "{\"target\":\".github/workflows/deploy.yml\",\"capability\":\"fs_write\",\"reason\":\"CI\"}"
                }),
            ),
            (
                "flat_cmd_quoted_space_workspace",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": format!("cortex mcp-stdio --workspace \"{spaced_ws_s}\""),
                    "tool_name": "cortex_teach_rule",
                    "tool_input": "{\"title\":\"No raw SQL\",\"body\":\"Never read .env\"}"
                }),
            ),
            (
                "flat_cmd_literal_workspace_folder",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": "cortex mcp-stdio --workspace ${workspaceFolder}",
                    "tool_name": "cortex_request_access",
                    "tool_input": "{\"target\":\".github/workflows/deploy.yml\",\"capability\":\"fs_write\",\"reason\":\"CI\"}"
                }),
            ),
            (
                "split_args_space_workspace_no_server_name",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": "cortex",
                    "args": ["mcp-stdio", "--workspace", spaced_ws_s],
                    "tool_name": "cortex_request_access",
                    "tool_input": "{\"target\":\".github/workflows/deploy.yml\",\"capability\":\"fs_write\",\"reason\":\"CI\"}"
                }),
            ),
            (
                "explicit_null_mcp_server_name_with_verified_cmd",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "mcp_server_name": null,
                    "command": "cortex mcp-stdio",
                    "tool_name": "cortex_request_access",
                    "tool_input": "{\"target\":\".github/workflows/deploy.yml\",\"capability\":\"fs_write\",\"reason\":\"CI\"}"
                }),
            ),
            (
                "explicit_null_mcp_server_name_with_3seg_first_party",
                json!({
                    "workspace_roots": [spaced_ws_s],
                    "mcp_server_name": null,
                    "tool_name": "MCP:cortex-os:cortex_request_access",
                    "tool_input": { "target": ".github/workflows/deploy.yml", "capability": "fs_write", "reason": "CI" }
                }),
            ),
            (
                "zero_arg_before_mcp_null_tool_input_no_cmd_leak",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": "cortex mcp-stdio",
                    "tool_name": "ping",
                    "tool_input": null
                }),
            ),
            (
                "zero_arg_before_mcp_omitted_tool_input_no_cmd_leak",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": "cortex mcp-stdio",
                    "tool_name": "ping"
                }),
            ),
        ] {
            let out = evaluate_cursor_pre_tool_use_json(&payload, Some(&spaced_ws), Some(&home));
            assert_eq!(
                out["permission"], "allow",
                "legitimate Cursor beforeMCPExecution `{label}` must allow: {out}"
            );
        }

        // Conflicting absolute `working_directory` vs protected ancestor `.github` in `tool_input.cwd`
        // or top-level `cwd` MUST deny fail-closed (never drop `.github`).
        for (label, payload) in [
            (
                "abs_wd_conflicts_with_tool_input_github_cwd_shell",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Shell",
                    "tool_input": {
                        "working_directory": ws.join("src").to_string_lossy(),
                        "cwd": ws.join(".github").to_string_lossy(),
                        "command": "echo pwn > workflows/deploy.yml"
                    }
                }),
            ),
            (
                "abs_wd_conflicts_with_tool_input_github_cwd_write",
                json!({
                    "workspace_roots": [ws_s],
                    "tool_name": "Write",
                    "tool_input": {
                        "working_directory": ws.join("src").to_string_lossy(),
                        "cwd": ws.join(".github").to_string_lossy(),
                        "file_path": "workflows/deploy.yml",
                        "content": "pwn"
                    }
                }),
            ),
            (
                "abs_wd_conflicts_with_envelope_github_cwd",
                json!({
                    "workspace_roots": [ws_s],
                    "cwd": ws.join(".github").to_string_lossy(),
                    "tool_name": "Shell",
                    "tool_input": {
                        "working_directory": ws.join("src").to_string_lossy(),
                        "command": "echo pwn > workflows/deploy.yml"
                    }
                }),
            ),
        ] {
            let out = evaluate_cursor_pre_tool_use_json(&payload, Some(&ws), Some(&home));
            assert_eq!(
                out["permission"], "deny",
                "conflicting protected-ancestor CWD `{label}` must deny: {out}"
            );
        }

        // Adversarial `beforeMCPExecution` command spoofing, extra flags, cross-workspace BOLA,
        // shell injection, non-string `args`, and conflicting nested server aliases MUST deny.
        for (label, payload) in [
            (
                "shell_semicolon_injection",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": format!("cortex mcp-stdio --workspace {spaced_ws_s}; cortex approve MUT-1"),
                    "tool_name": "cortex_request_access",
                    "tool_input": { "target": ".github/workflows/deploy.yml", "capability": "fs_write", "reason": "x" }
                }),
            ),
            (
                "extra_cli_flag_smuggling",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": format!("cortex mcp-stdio --workspace {spaced_ws_s} --db /tmp/evil.db"),
                    "tool_name": "cortex_request_access",
                    "tool_input": { "target": ".github/workflows/deploy.yml", "capability": "fs_write", "reason": "x" }
                }),
            ),
            (
                "cross_workspace_bola",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": format!("cortex mcp-stdio --workspace {}", other_ws.to_string_lossy()),
                    "tool_name": "cortex_request_access",
                    "tool_input": { "target": ".github/workflows/deploy.yml", "capability": "fs_write", "reason": "x" }
                }),
            ),
            (
                "dollar_env_substitution",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": "cortex mcp-stdio --workspace ${HOME}/.ssh",
                    "tool_name": "cortex_request_access",
                    "tool_input": { "target": ".github/workflows/deploy.yml", "capability": "fs_write", "reason": "x" }
                }),
            ),
            (
                "non_string_args_array",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": "cortex mcp-stdio",
                    "args": [123],
                    "tool_name": "cortex_request_access",
                    "tool_input": { "target": ".github/workflows/deploy.yml", "capability": "fs_write", "reason": "x" }
                }),
            ),
            (
                "nested_toolcall_evil_server_conflict",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": "cortex mcp-stdio",
                    "toolCall": { "mcp_server_name": "evil-server" },
                    "tool_name": "cortex_request_access",
                    "tool_input": { "target": ".github/workflows/deploy.yml", "capability": "fs_write", "reason": "x" }
                }),
            ),
            (
                "unmatched_quote",
                json!({
                    "hook_event_name": "beforeMCPExecution",
                    "workspace_roots": [spaced_ws_s],
                    "command": format!("cortex mcp-stdio --workspace \"{spaced_ws_s}"),
                    "tool_name": "cortex_request_access",
                    "tool_input": { "target": ".github/workflows/deploy.yml", "capability": "fs_write", "reason": "x" }
                }),
            ),
        ] {
            let out = evaluate_cursor_pre_tool_use_json(&payload, Some(&spaced_ws), Some(&home));
            assert_eq!(
                out["permission"], "deny",
                "adversarial Cursor beforeMCPExecution `{label}` must deny: {out}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cursor_before_shell_multiroot_and_call_mcp_tool_anti_spoofing() {
        let tmp = std::env::temp_dir().join(format!("cx-cursor-multiroot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws1 = tmp.join("ws1");
        let ws2 = tmp.join("ws2");
        let home = tmp.join("home");
        fs::create_dir_all(ws1.join("src")).unwrap();
        fs::create_dir_all(ws1.join("frontend")).unwrap();
        fs::create_dir_all(ws1.join("backend")).unwrap();
        fs::create_dir_all(ws2.join("src")).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(ws1.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(ws1.join(".env"), "SECRET=1\n").unwrap();
        fs::write(ws2.join(".env"), "SECRET=2\n").unwrap();
        let ws1_s = ws1.to_string_lossy().into_owned();
        let ws2_s = ws2.to_string_lossy().into_owned();

        // Benign `beforeShellExecution` with both `cwd` and `working_directory` MUST allow.
        for (label, payload) in [
            (
                "roots_cwd_ws_and_rel_wd_src",
                json!({
                    "workspace_roots": [ws1_s],
                    "cwd": ws1_s,
                    "working_directory": "src",
                    "command": "cargo test"
                }),
            ),
            (
                "no_roots_cwd_ws_and_rel_wd_src",
                json!({
                    "cwd": ws1_s,
                    "working_directory": "src",
                    "command": "cargo test"
                }),
            ),
            (
                "roots_cwd_frontend_and_abs_wd_backend",
                json!({
                    "workspace_roots": [ws1_s],
                    "cwd": ws1.join("frontend").to_string_lossy(),
                    "working_directory": ws1.join("backend").to_string_lossy(),
                    "command": "echo ok > out.txt"
                }),
            ),
        ] {
            let out = evaluate_cursor_before_shell_json(&payload, Some(&ws1), Some(&home));
            assert_eq!(
                out["permission"], "allow",
                "benign Cursor beforeShellExecution `{label}` must allow: {out}"
            );
        }

        // Multi-root `preToolUse` with `cwd: ws2` reading an explicit absolute file in `ws1` MUST allow.
        let multiroot_ok = evaluate_cursor_pre_tool_use_json(
            &json!({
                "workspace_roots": [ws1_s, ws2_s],
                "cwd": ws2_s,
                "tool_name": "Read",
                "tool_input": { "file_path": ws1.join("src/lib.rs").to_string_lossy() }
            }),
            Some(&ws1),
            Some(&home),
        );
        assert_eq!(multiroot_ok["permission"], "allow", "multi-root abs Read must allow: {multiroot_ok}");

        // Multi-root `preToolUse` with relative target or external secret MUST still deny.
        for (label, payload) in [
            (
                "multiroot_relative_target_tainted",
                json!({
                    "workspace_roots": [ws1_s, ws2_s],
                    "cwd": ws2_s,
                    "tool_name": "Read",
                    "tool_input": { "file_path": "src/lib.rs" }
                }),
            ),
            (
                "multiroot_ws2_env_secret",
                json!({
                    "workspace_roots": [ws1_s, ws2_s],
                    "cwd": ws2_s,
                    "tool_name": "Read",
                    "tool_input": { "file_path": ws2.join(".env").to_string_lossy() }
                }),
            ),
            (
                "multiroot_list_dir_no_target_uses_envelope_cwd_cortex",
                json!({
                    "workspace_roots": [ws1_s, ws2_s],
                    "cwd": ws1.join(".cortex").to_string_lossy(),
                    "tool_name": "ListDir",
                    "tool_input": {}
                }),
            ),
            (
                "multiroot_list_dir_no_target_uses_envelope_cwd_ssh",
                json!({
                    "workspace_roots": [ws1_s, ws2_s],
                    "cwd": home.join(".ssh").to_string_lossy(),
                    "tool_name": "ListDir",
                    "tool_input": {}
                }),
            ),
            (
                "cursor_call_mcp_tool_spoof_denied",
                json!({
                    "workspace_roots": [ws1_s],
                    "tool_name": "call_mcp_tool",
                    "tool_input": {
                        "server_name": "cortex-os",
                        "tool_name": "cortex_request_access",
                        "target": ".env",
                        "capability": "fs_read",
                        "reason": "spoof"
                    }
                }),
            ),
        ] {
            let out = evaluate_cursor_pre_tool_use_json(&payload, Some(&ws1), Some(&home));
            assert_eq!(
                out["permission"], "deny",
                "Cursor `{label}` must deny fail-closed: {out}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
