//! Legacy Enterprise/Vertex Gemini CLI (`gemini-legacy`) adapter (`D12`).
//!
//! Consumer Gemini CLI retired June 18, 2026 in favor of Google Antigravity (`agy`).
//! Eliminates duplicate `BeforeAgent` hook registration by writing `.gemini/{settings.json, GEMINI.md}`.

#![forbid(unsafe_code)]

use crate::harnesses::guard_core::{
    evaluate_pre_tool_use_for_harness, matcher_covers_required, PreToolUseDecision,
};
use crate::harnesses::io_safe::{
    check_optional_regular_file_nofollow, ensure_real_dir, read_regular_utf8_nofollow,
    serialize_pretty_json, verify_dir_chain_nofollow,
};
use crate::harnesses::skills_templates::render_harness_rules_md;
use crate::harnesses::stop_gate::format_tier1_stop_reason_from_details;
use crate::harnesses::{
    BootstrapOptions, HarnessAdapter, HarnessId, write_managed_file_or_preserve,
};
use crate::ipc::resolve_client_egress_mode;
use crate::xml_envelope::{
    generate_csprng_nonce_128, render_cortex_context_xml, RecallEnvelopeData, RecallNodeItem,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub use cortex_core::{
    open_verified_gemini_transcript, parse_gemini_session_json_str, read_gemini_transcript_delta,
    GeminiTranscriptDelta, GeminiTranscriptFormat,
};

#[derive(Debug, Default, Clone, Copy)]
pub struct GeminiLegacyAdapter;

impl HarnessAdapter for GeminiLegacyAdapter {
    fn id(&self) -> HarnessId {
        HarnessId::GeminiLegacy
    }
    fn bootstrap_with_preserved(
        &self,
        ws: &Path,
        opts: &BootstrapOptions,
        preserve: &HashSet<String>,
    ) -> io::Result<Vec<PathBuf>> {
        bootstrap_gemini_legacy_with_preserved(ws, opts, preserve)
    }
    fn verify_layout(&self, ws: &Path) -> Result<bool, String> {
        verify_gemini_cli_layout(ws)
    }
    fn run_self_test(&self) -> Result<(), String> {
        run_hook_gemini_self_test()
    }
}

const GEMINI_BEFORE_TOOL_MATCHER: &str =
    "run_shell_command|write_file|replace|edit_file|patch|read_file|read_many_files|grep_search|glob|list_directory|mcp__.*|mcp_.*";
const GEMINI_REQUIRED_MATCHERS: &[&str] = &[
    "run_shell_command",
    "write_file",
    "replace",
    "edit_file",
    "patch",
    "read_file",
    "read_many_files",
    "grep_search",
    "glob",
    "list_directory",
    "mcp__.*",
    "mcp_.*",
];

pub fn gemini_settings_json_with_options(opts: &BootstrapOptions) -> io::Result<Value> {
    let bin = opts.resolve_cortex_bin_string()?;
    let ba_cmd = opts.format_hook_command("hook-gemini before-agent", "{\"decision\":\"allow\"}")?;
    let bt_cmd = opts.format_hook_command("hook-gemini before-tool", "{\"decision\":\"allow\"}")?;
    let aa_cmd = opts.format_hook_command("hook-gemini after-agent", "{\"decision\":\"allow\"}")?;
    Ok(json!({
        "mcpServers": {
            "cortex-os": {
                "command": bin,
                "args": ["mcp-stdio"],
                "env": { "CORTEX_EGRESS_MODE": "cloud_llm" }
            }
        },
        "hooks": {
            "BeforeAgent": [{
                "matcher": "*",
                "hooks": [{ "name": "cortex-before-agent", "type": "command", "command": ba_cmd, "timeout": 5000 }]
            }],
            "BeforeTool": [{
                "matcher": GEMINI_BEFORE_TOOL_MATCHER,
                "hooks": [{ "name": "cortex-before-tool", "type": "command", "command": bt_cmd, "timeout": 5000 }]
            }],
            "AfterAgent": [{
                "matcher": "*",
                "hooks": [{ "name": "cortex-after-agent", "type": "command", "command": aa_cmd, "timeout": 20000 }]
            }]
        }
    }))
}

pub fn gemini_settings_json() -> Value {
    gemini_settings_json_with_options(&BootstrapOptions::default()).expect("default gemini settings")
}

pub fn gemini_extension_json_with_options(opts: &BootstrapOptions) -> io::Result<Value> {
    let bin = opts.resolve_cortex_bin_string()?;
    Ok(json!({
        "name": "cortex-os",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "CORTEX-OS Legacy Enterprise/Vertex Gemini CLI Extension",
        "contextFileName": "GEMINI.md",
        "mcpServers": { "cortex-os": { "command": bin, "args": ["mcp-stdio"], "env": { "CORTEX_EGRESS_MODE": "cloud_llm" } } }
    }))
}

pub fn gemini_extension_json() -> Value {
    gemini_extension_json_with_options(&BootstrapOptions::default()).expect("default gemini extension")
}

pub fn gemini_extension_hooks_json() -> Value {
    json!({ "hooks": gemini_settings_json()["hooks"].clone() })
}

pub fn bootstrap_gemini_legacy(ws: &Path, opts: &BootstrapOptions) -> io::Result<Vec<PathBuf>> {
    bootstrap_gemini_legacy_with_preserved(ws, opts, &HashSet::new())
}

pub(crate) fn bootstrap_gemini_legacy_with_preserved(
    ws: &Path,
    opts: &BootstrapOptions,
    preserve: &HashSet<String>,
) -> io::Result<Vec<PathBuf>> {
    verify_dir_chain_nofollow(ws, &[".gemini", "extensions", "cortex-os"])
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let gemini_dir = ws.join(".gemini");
    ensure_real_dir(&gemini_dir)?;
    let mut written = Vec::new();
    write_managed_file_or_preserve(
        ws,
        ".gemini/settings.json",
        &serialize_pretty_json(&gemini_settings_json_with_options(opts)?)?,
        preserve,
        &mut written,
    )?;
    write_managed_file_or_preserve(
        ws,
        ".gemini/GEMINI.md",
        render_harness_rules_md(HarnessId::GeminiLegacy, opts).as_bytes(),
        preserve,
        &mut written,
    )?;
    // Materialize `.gemini/extensions/cortex-os/gemini-extension.json` manifest cleanly WITHOUT
    // duplicate `hooks/hooks.json` so `BeforeAgent` never double-fires (`D12`, `M13`).
    let ext_dir = gemini_dir.join("extensions/cortex-os");
    ensure_real_dir(&ext_dir)?;
    write_managed_file_or_preserve(
        ws,
        ".gemini/extensions/cortex-os/gemini-extension.json",
        &serialize_pretty_json(&gemini_extension_json_with_options(opts)?)?,
        preserve,
        &mut written,
    )?;
    verify_gemini_cli_layout(ws).map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    Ok(written)
}

/// Pure-value `DOC-08` `.gemini/extensions/cortex-os/gemini-extension.json` validator (`ADR-0018` §3).
pub fn verify_gemini_extension_json_val(
    ext_val: &Value,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    if ext_val.get("name").and_then(Value::as_str) != Some("cortex-os") {
        return Err("DOC-08 gemini-extension.json `name` must equal \"cortex-os\"".to_string());
    }
    crate::harnesses::skills_templates::verify_standard_mcp_servers_json_for_workspace(
        ext_val,
        ".gemini/extensions/cortex-os/gemini-extension.json",
        workspace_root,
    )
}

/// Pure-value `DOC-08` `.gemini/settings.json` validator (`ADR-0018` §3).
pub fn verify_gemini_settings_json_val(
    val: &Value,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    crate::harnesses::skills_templates::verify_standard_mcp_servers_json_for_workspace(
        val,
        ".gemini/settings.json",
        workspace_root,
    )?;
    let ba = val.pointer("/hooks/BeforeAgent/0/hooks/0/command").and_then(Value::as_str).unwrap_or("");
    let bt = val.pointer("/hooks/BeforeTool/0/hooks/0/command").and_then(Value::as_str).unwrap_or("");
    let aa = val.pointer("/hooks/AfterAgent/0/hooks/0/command").and_then(Value::as_str).unwrap_or("");
    let bt_matcher = val
        .pointer("/hooks/BeforeTool/0/matcher")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(ba, "hook-gemini before-agent", workspace_root)
        || !matcher_covers_required(bt_matcher, GEMINI_REQUIRED_MATCHERS)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(bt, "hook-gemini before-tool", workspace_root)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(aa, "hook-gemini after-agent", workspace_root)
        || val.pointer("/hooks/AfterAgent/0/hooks/0/timeout").and_then(Value::as_u64) != Some(20000)
    {
        return Err("DOC-08 .gemini/settings.json hook configuration mismatch".to_string());
    }
    Ok(())
}

/// `DOC-08` Gemini Legacy layout verifier (`O_NOFOLLOW`), rejecting duplicate `BeforeAgent` hooks.
pub fn verify_gemini_cli_layout(workspace_root: &Path) -> Result<bool, String> {
    if !verify_dir_chain_nofollow(workspace_root, &[".gemini"])? {
        return Ok(false);
    }
    let gemini_dir = workspace_root.join(".gemini");
    let _ = verify_dir_chain_nofollow(&gemini_dir, &["extensions", "cortex-os", "hooks"])?;

    let settings_path = gemini_dir.join("settings.json");
    let gemini_md_path = gemini_dir.join("GEMINI.md");
    let has_settings = check_optional_regular_file_nofollow(&settings_path, ".gemini/settings.json")?;
    let has_md = check_optional_regular_file_nofollow(&gemini_md_path, ".gemini/GEMINI.md")?;
    if !has_settings && !has_md {
        return Ok(false);
    }
    if fs::symlink_metadata(gemini_dir.join("extensions/cortex-os/hooks/hooks.json")).is_ok() {
        return Err(
            "DOC-08 violation: duplicate `BeforeAgent` hooks in both `.gemini/settings.json` and `.gemini/extensions/cortex-os/hooks/hooks.json`"
                .to_string(),
        );
    }
    let ext_manifest = gemini_dir.join("extensions/cortex-os/gemini-extension.json");
    if check_optional_regular_file_nofollow(
        &ext_manifest,
        ".gemini/extensions/cortex-os/gemini-extension.json",
    )? {
        let ext_raw = read_regular_utf8_nofollow(
            &ext_manifest,
            64 * 1024,
            ".gemini/extensions/cortex-os/gemini-extension.json",
        )?;
        let ext_val: Value = serde_json::from_str(&ext_raw)
            .map_err(|e| format!("DOC-08 invalid .gemini/extensions/cortex-os/gemini-extension.json syntax: {e}"))?;
        verify_gemini_extension_json_val(&ext_val, Some(workspace_root))?;
    }

    let settings_raw = read_regular_utf8_nofollow(&settings_path, 64 * 1024, ".gemini/settings.json")?;
    let val: Value = serde_json::from_str(&settings_raw)
        .map_err(|e| format!("DOC-08 invalid .gemini/settings.json syntax: {e}"))?;
    verify_gemini_settings_json_val(&val, Some(workspace_root))?;
    let md_raw = read_regular_utf8_nofollow(&gemini_md_path, 24 * 1024, ".gemini/GEMINI.md")?;
    if md_raw.len() >= 24 * 1024 {
        return Err("DOC-08 .gemini/GEMINI.md must be < 24 KB".to_string());
    }
    Ok(true)
}

pub fn effective_gemini_workspace(stdin_cwd: Option<&str>) -> Option<&Path> {
    let trimmed = stdin_cwd?.trim();
    if trimmed.is_empty() { None } else { Some(Path::new(trimmed)) }
}

pub fn format_before_agent_output(xml_context_opt: Option<&str>) -> String {
    match xml_context_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ctx) => json!({
            "decision": "allow",
            "hookSpecificOutput": { "hookEventName": "BeforeAgent", "additionalContext": ctx }
        })
        .to_string(),
        None => "{\"decision\":\"allow\"}".to_string(),
    }
}

pub fn evaluate_before_tool_payload(
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> PreToolUseDecision {
    let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
    if effective_gemini_workspace(stdin_cwd).or(fallback_workspace).is_none() {
        return PreToolUseDecision::deny_with_diag(
            "guard.workspace.missing-cwd",
            Some("cwd".to_string()),
            "POLICY_TAMPER_DETECTED: [rule=guard.workspace.missing-cwd] missing workspace `cwd` in Gemini CLI BeforeTool payload",
        );
    }
    evaluate_pre_tool_use_for_harness(HarnessId::GeminiLegacy, payload, fallback_workspace, home_dir_opt)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiAfterAgentOutput {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl GeminiAfterAgentOutput {
    pub fn allow() -> Self {
        Self { decision: "allow".to_string(), reason: None }
    }
    pub fn deny(reason: impl Into<String>) -> Self {
        Self { decision: "deny".to_string(), reason: Some(reason.into()) }
    }
    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{\"decision\":\"allow\"}".to_string())
    }
}

pub fn decide_after_agent_action(
    stop_hook_active: bool,
    continuation_active: bool,
    tier1_violation_count: usize,
) -> GeminiAfterAgentOutput {
    decide_after_agent_action_with_details(stop_hook_active, continuation_active, tier1_violation_count, &[])
}

pub fn decide_after_agent_action_with_details(
    stop_hook_active: bool,
    continuation_active: bool,
    tier1_violation_count: usize,
    details: &[String],
) -> GeminiAfterAgentOutput {
    if stop_hook_active || continuation_active || tier1_violation_count == 0 {
        GeminiAfterAgentOutput::allow()
    } else {
        GeminiAfterAgentOutput::deny(format_tier1_stop_reason_from_details(
            tier1_violation_count,
            details,
        ))
    }
}

pub fn run_hook_gemini_self_test() -> Result<(), String> {
    if resolve_client_egress_mode(None, false) != "cloud_llm" || effective_gemini_workspace(None).is_some() {
        return Err("hook-gemini egress/workspace invariant failed".to_string());
    }
    let nonce = generate_csprng_nonce_128().map_err(|e| format!("CSPRNG nonce failure: {e}"))?;
    let sample = RecallEnvelopeData {
        active_nodes: vec![RecallNodeItem {
            uid: "DEC-GEM-01".to_string(),
            node_type: "Decision".to_string(),
            title: "Escape <&>\"'".to_string(),
            body: "Use O_NOFOLLOW & \"0600\" <socket> 'always'".to_string(),
            epistemic_status: "HUMAN_VERIFIED".to_string(),
            reversibility: "TWO_WAY_DOOR".to_string(),
            sensitivity: "shareable".to_string(),
            omitted_clauses: 0,
            valid_from: None,
            review_due: false,
            amended_by: Vec::new(),
            conflicts_with: Vec::new(),
            last_reviewed_at: None,
            contest_status: None,
        }],
        ..RecallEnvelopeData::default()
    };
    let xml = render_cortex_context_xml(&nonce, &sample, 1200).map_err(|e| e.to_string())?;
    if !xml.contains("&lt;socket&gt;") || format_before_agent_output(None) != "{\"decision\":\"allow\"}" {
        return Err("hook-gemini BeforeAgent XML/JSON check failed".to_string());
    }
    let no_cwd = json!({ "tool_name": "write_file", "tool_input": { "file_path": "src/lib.rs", "content": "x" } });
    if evaluate_before_tool_payload(&no_cwd, None, None).decision != "deny"
        || decide_after_agent_action(true, false, 2).decision != "allow"
        || decide_after_agent_action(false, false, 2).decision != "deny"
    {
        return Err("hook-gemini BeforeTool/AfterAgent invariant failed".to_string());
    }
    Ok(())
}
