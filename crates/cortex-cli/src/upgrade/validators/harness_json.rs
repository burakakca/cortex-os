//! Strict per-file schema allowlists and `DOC-08` + `DOC-09` structural validators for Category B
//! harness hook and MCP JSON templates (`ADR-0018` §3).

#![forbid(unsafe_code)]

use crate::doctor::mcp_scan::verify_mcp_config_value_strict;
use crate::harnesses::antigravity::verify_antigravity_hooks_json_val;
use crate::harnesses::claude::verify_claude_settings_json_val;
use crate::harnesses::cursor::verify_cursor_hooks_json_val;
use crate::harnesses::gemini_legacy::{
    verify_gemini_extension_json_val, verify_gemini_settings_json_val,
};
use crate::harnesses::opencode::verify_opencode_config_json_val;
use crate::harnesses::skills_templates::verify_standard_mcp_servers_json_for_workspace;
use serde_json::{Map, Value as JsonValue};
use std::path::Path;

fn require_object_keys_only<'a>(
    val: &'a JsonValue,
    label: &str,
    allowed: &[&str],
) -> Result<&'a Map<String, JsonValue>, String> {
    let obj = val.as_object().ok_or_else(|| {
        format!("POLICY_TAMPER_DETECTED: `{label}` must be a JSON object")
    })?;
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: `{label}` contains disallowed key `{key}`"
            ));
        }
    }
    Ok(obj)
}

fn require_single_entry_array<'a>(
    val: Option<&'a JsonValue>,
    label: &str,
) -> Result<&'a JsonValue, String> {
    let arr = val.and_then(JsonValue::as_array).ok_or_else(|| {
        format!("POLICY_TAMPER_DETECTED: `{label}` must be a JSON array")
    })?;
    if arr.len() != 1 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{label}` must contain exactly 1 governance entry (found {})",
            arr.len()
        ));
    }
    Ok(&arr[0])
}

fn validate_command_hook_entry(
    entry: &JsonValue,
    label: &str,
    allowed_keys: &[&str],
) -> Result<(), String> {
    let obj = require_object_keys_only(entry, label, allowed_keys)?;
    if allowed_keys.contains(&"type") && obj.get("type").and_then(JsonValue::as_str) != Some("command") {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{label}.type` must equal \"command\""
        ));
    }
    Ok(())
}

fn validate_standard_cortex_mcp_entry(val: &JsonValue, label: &str) -> Result<(), String> {
    let servers = val.get("mcpServers").and_then(JsonValue::as_object).ok_or_else(|| {
        format!("POLICY_TAMPER_DETECTED: `{label}` missing `mcpServers` object")
    })?;
    let cortex = servers.get("cortex-os").ok_or_else(|| {
        format!("POLICY_TAMPER_DETECTED: `{label}` missing `mcpServers.cortex-os`")
    })?;
    let obj = require_object_keys_only(
        cortex,
        &format!("{label}.mcpServers.cortex-os"),
        &["command", "args", "env"],
    )?;
    if let Some(env_val) = obj.get("env") {
        require_object_keys_only(
            env_val,
            &format!("{label}.mcpServers.cortex-os.env"),
            &["CORTEX_EGRESS_MODE", "RUST_LOG"],
        )?;
    }
    Ok(())
}

fn validate_claude_settings_strict(
    val: &JsonValue,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    let root = require_object_keys_only(val, ".claude/settings.json", &["hooks"])?;
    let hooks = require_object_keys_only(
        root.get("hooks").unwrap_or(&JsonValue::Null),
        ".claude/settings.json.hooks",
        &["UserPromptSubmit", "PreToolUse", "Stop"],
    )?;
    for (event, outer_keys) in [
        ("UserPromptSubmit", &["hooks"][..]),
        ("PreToolUse", &["matcher", "hooks"][..]),
        ("Stop", &["hooks"][..]),
    ] {
        let outer = require_single_entry_array(
            hooks.get(event),
            &format!(".claude/settings.json.hooks.{event}"),
        )?;
        let outer_obj = require_object_keys_only(
            outer,
            &format!(".claude/settings.json.hooks.{event}[0]"),
            outer_keys,
        )?;
        let inner = require_single_entry_array(
            outer_obj.get("hooks"),
            &format!(".claude/settings.json.hooks.{event}[0].hooks"),
        )?;
        validate_command_hook_entry(
            inner,
            &format!(".claude/settings.json.hooks.{event}[0].hooks[0]"),
            &["type", "command", "timeout"],
        )?;
    }
    verify_claude_settings_json_val(val, workspace_root)
}

fn validate_antigravity_hooks_strict(
    val: &JsonValue,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    let root = require_object_keys_only(
        val,
        ".agents/plugins/cortex-os/hooks.json",
        &["cortex-os-governance"],
    )?;
    let gov = require_object_keys_only(
        root.get("cortex-os-governance").unwrap_or(&JsonValue::Null),
        ".agents/plugins/cortex-os/hooks.json.cortex-os-governance",
        &["PreInvocation", "PreToolUse", "Stop"],
    )?;
    let pre_inv = require_single_entry_array(gov.get("PreInvocation"), "hooks.json.PreInvocation")?;
    validate_command_hook_entry(
        pre_inv,
        "hooks.json.PreInvocation[0]",
        &["type", "command", "timeout"],
    )?;
    let pre_tool = require_single_entry_array(gov.get("PreToolUse"), "hooks.json.PreToolUse")?;
    let pre_tool_obj =
        require_object_keys_only(pre_tool, "hooks.json.PreToolUse[0]", &["matcher", "hooks"])?;
    let inner = require_single_entry_array(
        pre_tool_obj.get("hooks"),
        "hooks.json.PreToolUse[0].hooks",
    )?;
    validate_command_hook_entry(
        inner,
        "hooks.json.PreToolUse[0].hooks[0]",
        &["type", "command", "timeout"],
    )?;
    let stop = require_single_entry_array(gov.get("Stop"), "hooks.json.Stop")?;
    validate_command_hook_entry(stop, "hooks.json.Stop[0]", &["type", "command", "timeout"])?;
    verify_antigravity_hooks_json_val(val, workspace_root)
}

fn validate_cursor_hooks_strict(
    val: &JsonValue,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    let root = require_object_keys_only(val, ".cursor/hooks.json", &["version", "hooks"])?;
    let hooks = require_object_keys_only(
        root.get("hooks").unwrap_or(&JsonValue::Null),
        ".cursor/hooks.json.hooks",
        &[
            "beforeSubmitPrompt",
            "beforeShellExecution",
            "beforeMCPExecution",
            "preToolUse",
            "stop",
        ],
    )?;
    for (event, keys) in [
        ("beforeSubmitPrompt", &["command", "timeout"][..]),
        ("beforeShellExecution", &["command", "timeout", "failClosed"][..]),
        ("beforeMCPExecution", &["command", "timeout", "failClosed"][..]),
        ("preToolUse", &["command", "timeout", "failClosed"][..]),
        ("stop", &["command", "timeout", "loop_limit"][..]),
    ] {
        let entry = require_single_entry_array(
            hooks.get(event),
            &format!(".cursor/hooks.json.hooks.{event}"),
        )?;
        require_object_keys_only(
            entry,
            &format!(".cursor/hooks.json.hooks.{event}[0]"),
            keys,
        )?;
    }
    verify_cursor_hooks_json_val(val, workspace_root)
}

fn validate_gemini_settings_strict(
    val: &JsonValue,
    workspace_root: Option<&Path>,
    cortex_home: Option<&Path>,
) -> Result<(), String> {
    let root = require_object_keys_only(val, ".gemini/settings.json", &["mcpServers", "hooks"])?;
    validate_standard_cortex_mcp_entry(val, ".gemini/settings.json")?;
    let hooks = require_object_keys_only(
        root.get("hooks").unwrap_or(&JsonValue::Null),
        ".gemini/settings.json.hooks",
        &["BeforeAgent", "BeforeTool", "AfterAgent"],
    )?;
    for event in ["BeforeAgent", "BeforeTool", "AfterAgent"] {
        let outer = require_single_entry_array(
            hooks.get(event),
            &format!(".gemini/settings.json.hooks.{event}"),
        )?;
        let outer_obj = require_object_keys_only(
            outer,
            &format!(".gemini/settings.json.hooks.{event}[0]"),
            &["matcher", "hooks"],
        )?;
        if matches!(event, "BeforeAgent" | "AfterAgent")
            && outer_obj.get("matcher").and_then(JsonValue::as_str) != Some("*")
        {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: `.gemini/settings.json.hooks.{event}[0].matcher` must equal \"*\""
            ));
        }
        let inner = require_single_entry_array(
            outer_obj.get("hooks"),
            &format!(".gemini/settings.json.hooks.{event}[0].hooks"),
        )?;
        validate_command_hook_entry(
            inner,
            &format!(".gemini/settings.json.hooks.{event}[0].hooks[0]"),
            &["name", "type", "command", "timeout"],
        )?;
    }
    verify_gemini_settings_json_val(val, workspace_root)?;
    verify_mcp_config_value_strict(
        ".gemini/settings.json",
        "mcpServers",
        val,
        workspace_root,
        cortex_home,
    )
}

fn validate_gemini_extension_strict(
    val: &JsonValue,
    workspace_root: Option<&Path>,
    cortex_home: Option<&Path>,
) -> Result<(), String> {
    let root = require_object_keys_only(
        val,
        ".gemini/extensions/cortex-os/gemini-extension.json",
        &["name", "version", "description", "contextFileName", "mcpServers"],
    )?;
    if let Some(ctx) = root.get("contextFileName")
        && ctx.as_str() != Some("GEMINI.md")
    {
        return Err(
            "POLICY_TAMPER_DETECTED: gemini-extension.json `contextFileName` must equal \"GEMINI.md\""
                .to_string(),
        );
    }
    validate_standard_cortex_mcp_entry(val, ".gemini/extensions/cortex-os/gemini-extension.json")?;
    verify_gemini_extension_json_val(val, workspace_root)?;
    verify_mcp_config_value_strict(
        ".gemini/extensions/cortex-os/gemini-extension.json",
        "mcpServers",
        val,
        workspace_root,
        cortex_home,
    )
}

fn validate_opencode_config_strict(
    val: &JsonValue,
    workspace_root: Option<&Path>,
    cortex_home: Option<&Path>,
) -> Result<(), String> {
    let root = require_object_keys_only(val, "opencode.json", &["$schema", "mcp", "plugin"])?;
    let plugin_entry = require_single_entry_array(root.get("plugin"), "opencode.json.plugin")?;
    if plugin_entry.as_str() != Some("./.opencode/plugins/cortex-os.ts") {
        return Err(
            "POLICY_TAMPER_DETECTED: `opencode.json.plugin` must contain only \"./.opencode/plugins/cortex-os.ts\""
                .to_string(),
        );
    }
    let mcp = root.get("mcp").and_then(JsonValue::as_object).ok_or_else(|| {
        "POLICY_TAMPER_DETECTED: `opencode.json` missing `mcp` object".to_string()
    })?;
    let cortex = mcp.get("cortex-os").ok_or_else(|| {
        "POLICY_TAMPER_DETECTED: `opencode.json` missing `mcp.cortex-os`".to_string()
    })?;
    let cortex_obj = require_object_keys_only(
        cortex,
        "opencode.json.mcp.cortex-os",
        &["type", "command", "environment"],
    )?;
    if let Some(env_val) = cortex_obj.get("environment") {
        require_object_keys_only(
            env_val,
            "opencode.json.mcp.cortex-os.environment",
            &["CORTEX_EGRESS_MODE", "RUST_LOG"],
        )?;
    }
    verify_opencode_config_json_val(val, workspace_root)?;
    verify_mcp_config_value_strict("opencode.json", "mcp", val, workspace_root, cortex_home)
}

/// Validate a Category B hook/MCP JSON template purely from in-memory UTF-8 text (`DOC-08` +
/// `DOC-09` + strict per-file key allowlists; `ADR-0018` §3).
pub(super) fn validate_category_b_json_str(
    norm_rel: &str,
    raw: &str,
    workspace_root: Option<&Path>,
    cortex_home: Option<&Path>,
) -> Result<(), String> {
    let val: JsonValue = serde_json::from_str(raw)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: invalid JSON in `{norm_rel}`: {e}"))?;
    match norm_rel {
        ".agents/plugins/cortex-os/hooks.json" => {
            validate_antigravity_hooks_strict(&val, workspace_root)
        }
        ".agents/plugins/cortex-os/mcp_config.json"
        | ".mcp.json"
        | ".cursor/mcp.json"
        | ".pi/mcp.json" => {
            require_object_keys_only(&val, norm_rel, &["mcpServers"])?;
            validate_standard_cortex_mcp_entry(&val, norm_rel)?;
            verify_standard_mcp_servers_json_for_workspace(&val, norm_rel, workspace_root)?;
            verify_mcp_config_value_strict(norm_rel, "mcpServers", &val, workspace_root, cortex_home)
        }
        ".claude/settings.json" => validate_claude_settings_strict(&val, workspace_root),
        ".cursor/hooks.json" => validate_cursor_hooks_strict(&val, workspace_root),
        "opencode.json" => validate_opencode_config_strict(&val, workspace_root, cortex_home),
        ".gemini/settings.json" => {
            validate_gemini_settings_strict(&val, workspace_root, cortex_home)
        }
        ".gemini/extensions/cortex-os/gemini-extension.json" => {
            validate_gemini_extension_strict(&val, workspace_root, cortex_home)
        }
        _ => Err(format!(
            "POLICY_TAMPER_DETECTED: `{norm_rel}` is not an allowlisted Category B JSON template"
        )),
    }
}
