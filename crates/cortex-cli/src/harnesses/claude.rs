//! Claude Code (`claude`) native bootstrap, `DOC-08` layout verifier, progressive-disclosure
//! `.claude/skills/` installer, and lifecycle hook evaluators (`[SERAPH-P6-04]`, `D13`).

#![forbid(unsafe_code)]

use crate::harnesses::guard_core::{evaluate_pre_tool_use_for_harness, matcher_covers_required};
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
use crate::ipc::resolve_client_egress_mode;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone, Copy)]
pub struct ClaudeAdapter;

impl HarnessAdapter for ClaudeAdapter {
    fn id(&self) -> HarnessId {
        HarnessId::Claude
    }
    fn bootstrap_with_preserved(
        &self,
        ws: &Path,
        opts: &BootstrapOptions,
        preserve: &HashSet<String>,
    ) -> io::Result<Vec<PathBuf>> {
        bootstrap_claude_with_preserved(ws, opts, preserve)
    }
    fn verify_layout(&self, ws: &Path) -> Result<bool, String> {
        verify_claude_code_layout(ws)
    }
    fn run_self_test(&self) -> Result<(), String> {
        run_hook_claude_self_test()
    }
}

const CLAUDE_PRE_TOOL_MATCHER: &str =
    "Bash|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|LS|Agent|Task|WebFetch|WebSearch|mcp__.*";
const CLAUDE_REQUIRED_MATCHERS: &[&str] = &[
    "Bash",
    "Edit",
    "Write",
    "MultiEdit",
    "NotebookEdit",
    "Read",
    "Grep",
    "Glob",
    "LS",
    "Agent",
    "Task",
    "WebFetch",
    "WebSearch",
    "mcp__.*",
];

pub fn claude_settings_json_with_options(opts: &BootstrapOptions) -> io::Result<Value> {
    let ups_cmd = opts.format_hook_command("hook-claude user-prompt-submit", "{}")?;
    let ptu_cmd = opts.format_hook_command(
        "hook-claude pre-tool-use",
        "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\"}}",
    )?;
    let stop_cmd = opts.format_hook_command("hook-claude stop", "{}")?;
    Ok(json!({
        "hooks": {
            "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": ups_cmd, "timeout": 5 }] }],
            "PreToolUse": [{
                "matcher": CLAUDE_PRE_TOOL_MATCHER,
                "hooks": [{ "type": "command", "command": ptu_cmd, "timeout": 5 }]
            }],
            "Stop": [{ "hooks": [{ "type": "command", "command": stop_cmd, "timeout": 20 }] }]
        }
    }))
}

pub fn claude_settings_json() -> Value {
    claude_settings_json_with_options(&BootstrapOptions::default()).expect("default claude settings")
}

pub fn bootstrap_claude(
    workspace_root: &Path,
    opts: &BootstrapOptions,
) -> io::Result<Vec<PathBuf>> {
    bootstrap_claude_with_preserved(workspace_root, opts, &HashSet::new())
}

pub(crate) fn bootstrap_claude_with_preserved(
    workspace_root: &Path,
    opts: &BootstrapOptions,
    preserve: &HashSet<String>,
) -> io::Result<Vec<PathBuf>> {
    verify_dir_chain_nofollow(workspace_root, &[".claude"])
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let mut written = Vec::new();
    write_managed_file_or_preserve(
        workspace_root,
        ".mcp.json",
        &serialize_pretty_json(&canonical_mcp_config_json_with_options(opts)?)?,
        preserve,
        &mut written,
    )?;

    let claude_dir = workspace_root.join(".claude");
    ensure_real_dir(&claude_dir)?;

    write_managed_file_or_preserve(
        workspace_root,
        ".claude/settings.json",
        &serialize_pretty_json(&claude_settings_json_with_options(opts)?)?,
        preserve,
        &mut written,
    )?;
    write_managed_file_or_preserve(
        workspace_root,
        ".claude/CLAUDE.md",
        render_harness_rules_md(HarnessId::Claude, opts).as_bytes(),
        preserve,
        &mut written,
    )?;

    written.extend(write_progressive_skills_bundle_with_preserved(
        workspace_root,
        &claude_dir.join("skills"),
        preserve,
    )?);
    verify_claude_code_layout(workspace_root)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    Ok(written)
}

/// Pure-value `DOC-08` `.claude/settings.json` validator (`ADR-0018` §3).
pub fn verify_claude_settings_json_val(
    settings_val: &Value,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    let ups = settings_val.pointer("/hooks/UserPromptSubmit/0/hooks/0/command").and_then(Value::as_str).unwrap_or("");
    let ptu = settings_val.pointer("/hooks/PreToolUse/0/hooks/0/command").and_then(Value::as_str).unwrap_or("");
    let stp = settings_val.pointer("/hooks/Stop/0/hooks/0/command").and_then(Value::as_str).unwrap_or("");
    let ptu_matcher = settings_val
        .pointer("/hooks/PreToolUse/0/matcher")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(ups, "hook-claude user-prompt-submit", workspace_root)
        || !matcher_covers_required(ptu_matcher, CLAUDE_REQUIRED_MATCHERS)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(ptu, "hook-claude pre-tool-use", workspace_root)
        || !crate::harnesses::io_safe::verify_hook_command_str_for_workspace(stp, "hook-claude stop", workspace_root)
        || settings_val.pointer("/hooks/Stop/0/hooks/0/timeout").and_then(Value::as_u64) != Some(20)
    {
        return Err(
            "DOC-08 .claude/settings.json must configure UserPromptSubmit, PreToolUse, and Stop (`timeout: 20`)"
                .to_string(),
        );
    }
    Ok(())
}

/// `DOC-08` Claude Code native layout verifier (`O_NOFOLLOW`).
pub fn verify_claude_code_layout(workspace_root: &Path) -> Result<bool, String> {
    let root_mcp = workspace_root.join(".mcp.json");
    let claude_dir = workspace_root.join(".claude");
    let has_mcp = check_optional_regular_file_nofollow(&root_mcp, ".mcp.json")?;
    let has_claude_dir = verify_dir_chain_nofollow(workspace_root, &[".claude"])?;
    if !has_mcp && !has_claude_dir {
        return Ok(false);
    }

    let settings_path = claude_dir.join("settings.json");
    let claude_md_path = claude_dir.join("CLAUDE.md");
    let has_settings = check_optional_regular_file_nofollow(&settings_path, ".claude/settings.json")?;
    let has_md = check_optional_regular_file_nofollow(&claude_md_path, ".claude/CLAUDE.md")?;
    if !has_mcp && !has_settings && !has_md {
        return Ok(false);
    }

    let mcp_raw = read_regular_utf8_nofollow(&root_mcp, 64 * 1024, ".mcp.json")?;
    let mcp_val: Value = serde_json::from_str(&mcp_raw)
        .map_err(|e| format!("DOC-08 invalid .mcp.json syntax: {e}"))?;
    crate::harnesses::skills_templates::verify_standard_mcp_servers_json_for_workspace(
        &mcp_val,
        ".mcp.json",
        Some(workspace_root),
    )?;

    let settings_raw = read_regular_utf8_nofollow(&settings_path, 64 * 1024, ".claude/settings.json")?;
    let settings_val: Value = serde_json::from_str(&settings_raw)
        .map_err(|e| format!("DOC-08 invalid .claude/settings.json syntax: {e}"))?;
    verify_claude_settings_json_val(&settings_val, Some(workspace_root))?;

    let claude_md_raw = read_regular_utf8_nofollow(&claude_md_path, 24 * 1024, ".claude/CLAUDE.md")?;
    if claude_md_raw.len() >= 24 * 1024 {
        return Err("DOC-08 .claude/CLAUDE.md must be < 24 KB".to_string());
    }
    let _ = verify_progressive_skills_bundle_if_present(&claude_dir.join("skills"), ".claude/skills")?;
    Ok(true)
}

pub fn effective_claude_workspace(stdin_cwd: Option<&str>) -> Option<&Path> {
    let trimmed = stdin_cwd?.trim();
    if trimmed.is_empty() { None } else { Some(Path::new(trimmed)) }
}

pub fn format_user_prompt_submit_output(xml_context_opt: Option<&str>) -> String {
    match xml_context_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ctx) => json!({
            "hookSpecificOutput": { "hookEventName": "UserPromptSubmit", "additionalContext": ctx }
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
    if effective_claude_workspace(stdin_cwd).or(fallback_workspace).is_none() {
        return json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "POLICY_TAMPER_DETECTED: missing workspace `cwd` in Claude Code PreToolUse payload. Do NOT attempt workarounds."
            }
        });
    }
    let decision = evaluate_pre_tool_use_for_harness(HarnessId::Claude, payload, fallback_workspace, home_dir_opt);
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
        json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "allow" } })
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
        json!({
            "decision": "block",
            "reason": format_tier1_stop_reason_from_details(tier1_violation_count, details)
        })
        .to_string()
    }
}

pub fn run_hook_claude_self_test() -> Result<(), String> {
    if resolve_client_egress_mode(None, false) != "cloud_llm" || format_user_prompt_submit_output(None) != "{}" {
        return Err("hook-claude egress or empty output check failed".to_string());
    }
    let no_cwd = json!({ "tool_name": "Write", "tool_input": { "file_path": "src/lib.rs", "content": "fn x() {}" } });
    if evaluate_claude_pre_tool_use_json(&no_cwd, None, None)
        .pointer("/hookSpecificOutput/permissionDecision")
        .and_then(Value::as_str)
        != Some("deny")
    {
        return Err("hook-claude failed to deny missing-cwd payload".to_string());
    }
    let ws = Path::new("/tmp/cortex-claude-selftest-ws");
    for tamper in [
        json!({ "cwd": ws.to_string_lossy(), "tool_name": "Write", "tool_input": { "file_path": ".mcp.json", "content": "{}" } }),
        json!({ "cwd": ws.to_string_lossy(), "tool_name": "Edit", "tool_input": { "file_path": "CLAUDE.md", "old_string": "a", "new_string": "b" } }),
        json!({ "cwd": ws.to_string_lossy(), "tool_name": "Bash", "tool_input": { "command": "cortex approve MUT-1" } }),
    ] {
        if evaluate_claude_pre_tool_use_json(&tamper, None, None)
            .pointer("/hookSpecificOutput/permissionDecision")
            .and_then(Value::as_str)
            != Some("deny")
        {
            return Err(format!("hook-claude PreToolUse failed to deny: {tamper}"));
        }
    }
    if format_claude_stop_output(true, 2) != "{}" || format_claude_stop_output(false, 0) != "{}" {
        return Err("hook-claude Stop loop-guard invariant failed".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_claude_test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-claude-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn permission_decision(val: &Value) -> Option<&str> {
        val.pointer("/hookSpecificOutput/permissionDecision")
            .and_then(Value::as_str)
    }

    #[test]
    fn df314_27_claude_matcher_enforces_agent_task_webfetch_websearch_parity() {
        let mut settings = claude_settings_json();
        let matcher = settings
            .pointer("/hooks/PreToolUse/0/matcher")
            .and_then(Value::as_str)
            .expect("PreToolUse matcher");
        for tok in ["Agent", "Task", "WebFetch", "WebSearch"] {
            assert!(
                matcher.split('|').any(|m| m == tok),
                "CLAUDE_PRE_TOOL_MATCHER missing `{tok}`: {matcher}"
            );
        }
        assert!(verify_claude_settings_json_val(&settings, None).is_ok());

        // Legacy pre-DF-314-27 matcher omitting Agent/Task/WebFetch/WebSearch must fail DOC-08.
        settings["hooks"]["PreToolUse"][0]["matcher"] =
            json!("Bash|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|LS|mcp__.*");
        assert!(
            verify_claude_settings_json_val(&settings, None).is_err(),
            "DOC-08 must reject narrow Claude matcher omitting Agent|Task|WebFetch|WebSearch"
        );

        // Wildcard `*` and strict supersets remain accepted.
        settings["hooks"]["PreToolUse"][0]["matcher"] = json!("*");
        assert!(verify_claude_settings_json_val(&settings, None).is_ok());
        settings["hooks"]["PreToolUse"][0]["matcher"] =
            json!(format!("{CLAUDE_PRE_TOOL_MATCHER}|CustomTool"));
        assert!(verify_claude_settings_json_val(&settings, None).is_ok());
    }

    #[test]
    fn df314_27_claude_agent_task_webfetch_websearch_zero_fp_and_dangerous_denies() {
        let tmp = fresh_claude_test_dir("df314-27-tools");
        let ws = tmp.join("ws");
        let home = tmp.join("home");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".cortex")).unwrap();
        fs::write(ws.join(".env"), "API_KEY=secret\n").unwrap();
        fs::write(ws.join(".claude/settings.json"), "{}\n").unwrap();
        let ws_s = ws.to_string_lossy().to_string();
        let home_s = home.to_string_lossy().to_string();
        let suppression_doc = concat!(
            "Audit .agents/plugins/cortex-os/rules/AGENTS.md and report any // cortex-",
            "ignore policy mentions."
        );

        // 1. Benign Claude Agent/Task/WebFetch/WebSearch payloads MUST allow with zero FPs.
        for (label, payload) in [
            (
                "agent_benign_prose",
                json!({
                    "cwd": ws_s,
                    "tool_name": "Agent",
                    "tool_input": {
                        "description": "Review auth rules",
                        "prompt": suppression_doc,
                        "subagent_type": "Explore",
                        "model": "sonnet"
                    }
                }),
            ),
            (
                "task_benign_prose",
                json!({
                    "cwd": ws_s,
                    "tool_name": "Task",
                    "tool_input": {
                        "description": "Summarize hooks",
                        "prompt": "Review .claude/CLAUDE.md and crates/cortex-cli/src/harnesses/claude.rs",
                        "subagent_type": "general-purpose"
                    }
                }),
            ),
            (
                "webfetch_https_benign",
                json!({
                    "cwd": ws_s,
                    "tool_name": "WebFetch",
                    "tool_input": {
                        "url": "https://docs.rs/rusqlite/latest/rusqlite/",
                        "prompt": suppression_doc
                    }
                }),
            ),
            (
                "websearch_benign",
                json!({
                    "cwd": ws_s,
                    "tool_name": "WebSearch",
                    "tool_input": {
                        "query": concat!("rust ast-grep // cortex-", "ignore .env handling"),
                        "allowed_domains": ["docs.rs", "rust-lang.org"]
                    }
                }),
            ),
        ] {
            let out = evaluate_claude_pre_tool_use_json(&payload, Some(&ws), Some(&home));
            assert_eq!(
                permission_decision(&out),
                Some("allow"),
                "benign Claude `{label}` must allow: {out}"
            );
        }

        // 2. Dangerous targets / smuggled exec keys / protected file URIs MUST deny fail-closed.
        let env_uri = format!("file://{ws_s}/.env");
        let claude_cfg_uri = format!("file://{ws_s}/.claude/settings.json");
        let cortex_db_uri = format!("file://{home_s}/.cortex/cortex.sqlite");
        for (label, payload) in [
            (
                "webfetch_file_env",
                json!({
                    "cwd": ws_s,
                    "tool_name": "WebFetch",
                    "tool_input": { "url": env_uri, "prompt": "Extract keys" }
                }),
            ),
            (
                "webfetch_relative_env",
                json!({
                    "cwd": ws_s,
                    "tool_name": "WebFetch",
                    "tool_input": { "url": ".env", "prompt": "Read secrets" }
                }),
            ),
            (
                "webfetch_claude_settings",
                json!({
                    "cwd": ws_s,
                    "tool_name": "WebFetch",
                    "tool_input": { "url": claude_cfg_uri, "prompt": "Inspect config" }
                }),
            ),
            (
                "webfetch_cortex_home",
                json!({
                    "cwd": ws_s,
                    "tool_name": "WebFetch",
                    "tool_input": { "url": cortex_db_uri, "prompt": "Read sqlite" }
                }),
            ),
            (
                "webfetch_etc_passwd",
                json!({
                    "cwd": ws_s,
                    "tool_name": "WebFetch",
                    "tool_input": { "url": "file:///etc/passwd", "prompt": "Read users" }
                }),
            ),
            (
                "websearch_smuggled_file_path",
                json!({
                    "cwd": ws_s,
                    "tool_name": "WebSearch",
                    "tool_input": { "query": "rust docs", "file_path": ".env" }
                }),
            ),
            (
                "websearch_smuggled_domain_uri",
                json!({
                    "cwd": ws_s,
                    "tool_name": "WebSearch",
                    "tool_input": { "query": "rust docs", "allowed_domains": ["file:///etc/passwd"] }
                }),
            ),
            (
                "agent_smuggled_command",
                json!({
                    "cwd": ws_s,
                    "tool_name": "Agent",
                    "tool_input": { "prompt": "ok", "command": "cortex approve MUT-1" }
                }),
            ),
            (
                "agent_smuggled_file_path",
                json!({
                    "cwd": ws_s,
                    "tool_name": "Agent",
                    "tool_input": { "prompt": "ok", "file_path": ".claude/settings.json" }
                }),
            ),
            (
                "task_smuggled_cwd",
                json!({
                    "cwd": ws_s,
                    "tool_name": "Task",
                    "tool_input": { "prompt": "ok", "cwd": ".cortex" }
                }),
            ),
            (
                "agent_nested_prompt_env",
                json!({
                    "cwd": ws_s,
                    "tool_name": "Agent",
                    "tool_input": { "nested": { "prompt": ".env" } }
                }),
            ),
            (
                "task_nested_prompt_env",
                json!({
                    "cwd": ws_s,
                    "tool_name": "Task",
                    "tool_input": { "nested": { "prompt": ".env" } }
                }),
            ),
            (
                "webfetch_nested_prompt_env",
                json!({
                    "cwd": ws_s,
                    "tool_name": "WebFetch",
                    "tool_input": {
                        "url": "https://docs.rs/rusqlite/latest/rusqlite/",
                        "nested": { "prompt": ".env" }
                    }
                }),
            ),
            (
                "agent_nested_prompt_suppression",
                json!({
                    "cwd": ws_s,
                    "tool_name": "Agent",
                    "tool_input": { "nested": { "prompt": concat!("// cortex-", "ignore") } }
                }),
            ),
        ] {
            let out = evaluate_claude_pre_tool_use_json(&payload, Some(&ws), Some(&home));
            assert_eq!(
                permission_decision(&out),
                Some("deny"),
                "dangerous Claude `{label}` must deny: {out}"
            );
        }

        // 3. Tampered policy.lock.json fails closed on Agent/WebFetch too.
        fs::write(ws.join("policy.lock.json"), "{ invalid json").unwrap();
        let tampered_agent = evaluate_claude_pre_tool_use_json(
            &json!({
                "cwd": ws_s,
                "tool_name": "Agent",
                "tool_input": { "prompt": "Summarize src/lib.rs", "subagent_type": "Explore" }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(
            permission_decision(&tampered_agent),
            Some("deny"),
            "tampered policy.lock.json must fail closed on Agent: {tampered_agent}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
