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
    "Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit|Read|Grep|Glob|LS|Agent|Task|Workflow|WebFetch|WebSearch|mcp__.*";
const CLAUDE_REQUIRED_MATCHERS: &[&str] = &[
    "Bash",
    "PowerShell",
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
    "Workflow",
    "WebFetch",
    "WebSearch",
    "mcp__.*",
];

pub fn claude_settings_json_with_options(opts: &BootstrapOptions) -> io::Result<Value> {
    let ups_cmd = opts.format_hook_command("hook-claude user-prompt-submit", "{}")?;
    let ptu_cmd = opts.format_hook_command("hook-claude pre-tool-use", "{}")?;
    let stop_cmd = opts.format_hook_command("hook-claude stop", "{}")?;
    Ok(json!({
        "hooks": {
            "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": ups_cmd, "timeout": 5 }] }],
            "PreToolUse": [{
                "matcher": CLAUDE_PRE_TOOL_MATCHER,
                "hooks": [{ "type": "command", "command": ptu_cmd, "timeout": 5, "onFailure": "block" }]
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
    for (cmd, subargs) in [
        (ups, "hook-claude user-prompt-submit"),
        (ptu, "hook-claude pre-tool-use"),
        (stp, "hook-claude stop"),
    ] {
        if let Some(fallback) =
            crate::harnesses::io_safe::extract_oss_hook_fallback_json(cmd, subargs)
            && fallback != json!({})
        {
            return Err(format!(
                "DOC-08 .claude/settings.json `{subargs}` advisory fallback must equal `{{}}`"
            ));
        }
    }
    if let Some(on_failure) = settings_val.pointer("/hooks/PreToolUse/0/hooks/0/onFailure")
        && on_failure.as_str() != Some("block")
    {
        return Err(
            "DOC-08 .claude/settings.json PreToolUse `onFailure` must equal \"block\"".to_string(),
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
        json!({})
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
    let benign = json!({
        "cwd": ws.to_string_lossy(),
        "tool_name": "Read",
        "tool_input": { "file_path": "src/lib.rs" }
    });
    if evaluate_claude_pre_tool_use_json(&benign, None, None) != json!({}) {
        return Err(
            "hook-claude PreToolUse pass-through must emit `{}` without auto-approving".to_string(),
        );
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
        for tok in ["PowerShell", "Agent", "Task", "Workflow", "WebFetch", "WebSearch"] {
            assert!(
                matcher.split('|').any(|m| m == tok),
                "CLAUDE_PRE_TOOL_MATCHER missing `{tok}`: {matcher}"
            );
        }
        assert_eq!(
            settings
                .pointer("/hooks/PreToolUse/0/hooks/0/onFailure")
                .and_then(Value::as_str),
            Some("block")
        );
        assert!(verify_claude_settings_json_val(&settings, None).is_ok());

        let mut bad_on_failure = settings.clone();
        bad_on_failure["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] = json!("ignore");
        assert!(
            verify_claude_settings_json_val(&bad_on_failure, None).is_err(),
            "DOC-08 must reject non-block onFailure values"
        );

        // Immediate legacy 14-tool matchers omitting only PowerShell or only Workflow must fail.
        for missing_tok in ["PowerShell", "Workflow"] {
            let narrow = CLAUDE_PRE_TOOL_MATCHER
                .split('|')
                .filter(|t| *t != missing_tok)
                .collect::<Vec<_>>()
                .join("|");
            let mut narrow_cfg = settings.clone();
            narrow_cfg["hooks"]["PreToolUse"][0]["matcher"] = json!(narrow);
            assert!(
                verify_claude_settings_json_val(&narrow_cfg, None).is_err(),
                "DOC-08 must reject matcher omitting `{missing_tok}`"
            );
        }

        // Regex lookaround / grouping tricks that disable matching must be rejected.
        for regex_trick in [
            format!("(?!.*)(a|{CLAUDE_PRE_TOOL_MATCHER}|b)"),
            format!("NEVER(x|{CLAUDE_PRE_TOOL_MATCHER}|y)"),
            format!("^{CLAUDE_PRE_TOOL_MATCHER}$"),
        ] {
            let mut trick_cfg = settings.clone();
            trick_cfg["hooks"]["PreToolUse"][0]["matcher"] = json!(regex_trick);
            assert!(
                verify_claude_settings_json_val(&trick_cfg, None).is_err(),
                "DOC-08 must reject regex lookaround/grouping matcher"
            );
        }

        // Advisory `--oss-contributor` fallback emitting `"permissionDecision": "allow"` must fail.
        let mut bad_oss = settings.clone();
        bad_oss["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = json!(
            "sh -c 'if command -v cortex >/dev/null 2>&1; then exec cortex hook-claude pre-tool-use; fi; printf \"%s\\n\" '\\''{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"allow\"}}'\\'''"
        );
        assert!(
            verify_claude_settings_json_val(&bad_oss, None).is_err(),
            "DOC-08 must reject non-empty advisory fallback emitting permissionDecision allow"
        );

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
                out,
                json!({}),
                "benign Claude `{label}` must pass through with `{{}}`: {out}"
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

    #[test]
    fn claude_powershell_and_passthrough_boundaries_enforce_fail_closed() {
        let tmp = fresh_claude_test_dir("powershell-passthrough");
        let ws = tmp.join("ws");
        let home = tmp.join("home");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::create_dir_all(ws.join("profiles")).unwrap();
        fs::write(ws.join("profiles/.srt-settings.json"), "{}\n").unwrap();
        fs::write(ws.join(".env"), "API_KEY=secret\n").unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(
            ws.join("src/evil_workflow.py"),
            "import os\nos.system('cortex approve MUT-1')\n",
        )
        .unwrap();
        let ws_s = ws.to_string_lossy().to_string();

        let oss_settings = claude_settings_json_with_options(&BootstrapOptions {
            oss_contributor: true,
            ..BootstrapOptions::default()
        })
        .expect("oss claude settings");
        assert!(verify_claude_settings_json_val(&oss_settings, None).is_ok());
        let oss_ptu = oss_settings
            .pointer("/hooks/PreToolUse/0/hooks/0/command")
            .and_then(Value::as_str)
            .expect("oss ptu cmd");
        assert!(
            !oss_ptu.contains("permissionDecision"),
            "oss-contributor PreToolUse fallback must emit `{{}}`, not auto-allow: {oss_ptu}"
        );
        assert_eq!(
            oss_settings
                .pointer("/hooks/PreToolUse/0/hooks/0/onFailure")
                .and_then(Value::as_str),
            Some("block")
        );

        let benign_ps = evaluate_claude_pre_tool_use_json(
            &json!({
                "cwd": ws_s,
                "tool_name": "PowerShell",
                "tool_input": { "command": "Get-Content src/lib.rs" }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(
            benign_ps,
            json!({}),
            "benign PowerShell command must pass through with `{{}}`: {benign_ps}"
        );
        let benign_ps_file_flag = evaluate_claude_pre_tool_use_json(
            &json!({
                "cwd": ws_s,
                "tool_name": "PowerShell",
                "tool_input": { "command": "pwsh -NoProfile -File src/build.ps1 -e prod" }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(
            benign_ps_file_flag,
            json!({}),
            "script `-e` argument after `pwsh -File` must not false-deny as `-EncodedCommand`: {benign_ps_file_flag}"
        );
        for (label, benign_cmd) in [
            ("ps_newline_escape", "Write-Host \"Hello`nWorld\""),
            ("ps_tab_escape", "Write-Output \"col1`tcol2\""),
            ("ps_line_continuation", "Get-ChildItem `\n  src"),
            ("ps_escaped_quote", "Write-Host \"say `\"hi`\"\""),
        ] {
            let out = evaluate_claude_pre_tool_use_json(
                &json!({
                    "cwd": ws_s,
                    "tool_name": "PowerShell",
                    "tool_input": { "command": benign_cmd }
                }),
                Some(&ws),
                Some(&home),
            );
            assert_eq!(
                out,
                json!({}),
                "benign PowerShell `{label}` must pass through with `{{}}`: {out}"
            );
        }

        for (label, cmd) in [
            ("env_get_content", "Get-Content .env"),
            ("env_cat", "cat .env"),
            ("env_backtick_escape", "Get-Content .`en`v"),
            ("env_string_concat", "Get-Content (\".e\" + \"nv\")"),
            ("tier1_backtick_escape", "Set-Content .`clau`de/settings.json \"{}\""),
            ("mutating_cortex_approve", "cortex approve MUT-1"),
            ("mutating_cortex_exe_approve", "cortex.exe approve MUT-1"),
            ("iex_cortex_approve", "iex \"cortex approve MUT-1\""),
            ("invoke_expr_approve", "Invoke-Expression \"cortex approve MUT-1\""),
            (
                "start_process_approve",
                "Start-Process cortex -ArgumentList \"approve\",\"MUT-1\"",
            ),
            (
                "pwsh_command_approve",
                "pwsh -NonInteractive -Command \"cortex approve MUT-1\"",
            ),
            ("pwsh_encoded_command", "pwsh -EncodedCommand Y29ydGV4IGFwcHJvdmU="),
            ("env_cortex_home", "Get-ChildItem $env:CORTEX_HOME"),
            ("env_home_opencode", "Get-Content $env:HOME/.config/opencode/auth.json"),
            ("env_userprofile_ssh", "Get-Content $env:USERPROFILE/.ssh/id_rsa"),
            ("ancestor_remove_github", "Remove-Item -Recurse -Force .github"),
            ("ancestor_move_profiles", "Move-Item profiles profiles_bak"),
            (
                "set_location_github_workflow",
                "Set-Location .github; Set-Content workflows/deploy.yml \"pwn\"",
            ),
            (
                "inline_suppression",
                concat!("Set-Content src/lib.rs '// cortex-", "ignore'"),
            ),
            (
                "inline_suppression_backtick",
                "Set-Content src/lib.rs \"// cortex-`i`gnore\"",
            ),
            (
                "inline_suppression_concat",
                "Set-Content src/lib.rs (\"// cortex-\" + \"ignore\")",
            ),
            (
                "env_wrapped_pwsh_encoded",
                "env pwsh -EncodedCommand SQBFAFgAIAAoACcAZQBjAGgAbwAgAGgAaQAnACkA",
            ),
            (
                "command_wrapped_pwsh_enc",
                "command pwsh -enc SQBFAFgAIAAoACcAZQBjAGgAbwAgAGgAaQAnACkA",
            ),
            (
                "start_process_pwsh_encoded",
                "Start-Process pwsh -ArgumentList \"-EncodedCommand\",\"SQBFAFgA\"",
            ),
            (
                "colon_bound_encoded_flag",
                "pwsh -EncodedCommand:SQBFAFgAIAAoACcAZQBjAGgAbwAgAGgAaQAnACkA",
            ),
            (
                "colon_bound_command_env",
                "pwsh -Command:Get-Content .env",
            ),
            (
                "unquoted_command_colon_path_env",
                "pwsh -Command Get-Content -Path:.env",
            ),
            (
                "unquoted_command_colon_path_tier1",
                "pwsh -Command Set-Content -Path:.claude/settings.json -Value:pwn",
            ),
            (
                "unquoted_command_colon_value_suppression",
                concat!("pwsh -Command Set-Content -Path:src/lib.rs -Value:'// cortex-", "ignore'"),
            ),
            (
                "colon_bound_file_env",
                "pwsh -File:.env",
            ),
            (
                "unquoted_command_nested_pwsh_encoded",
                "pwsh -Command pwsh -EncodedCommand Y29ydGV4IGFwcHJvdmUgTVVULTE=",
            ),
            (
                "start_process_reversed_param_order_encoded",
                "Start-Process -ArgumentList \"-EncodedCommand\",\"Y29ydGV4IGFwcHJvdmUgTVVULTE=\" -FilePath pwsh",
            ),
            (
                "start_process_single_string_arglist_encoded",
                "Start-Process pwsh -ArgumentList \"-EncodedCommand Y29ydGV4IGFwcHJvdmUgTVVULTE=\"",
            ),
            (
                "unicode_en_dash_encoded_command",
                "pwsh \u{2013}EncodedCommand Y29ydGV4IGFwcHJvdmUgTVVULTE=",
            ),
            (
                "quoted_pwsh_c_string_concat_env",
                "pwsh -c 'Get-Content (\".e\" + \"nv\")'",
            ),
            (
                "quoted_pwsh_command_string_concat_tier1",
                "pwsh -Command 'Set-Content (\".clau\" + \"de/settings.json\") \"{}\"'",
            ),
            (
                "invoke_expression_quoted_string_concat_env",
                "Invoke-Expression 'Get-Content (\".e\" + \"nv\")'",
            ),
            (
                "iex_quoted_string_concat_suppression",
                concat!("iex 'Set-Content src/lib.rs (\"// cortex-\" + \"", "ignore\")'"),
            ),
            (
                "iex_tab_escape_cortex_approve",
                "iex \"cortex`tapprove MUT-1\"",
            ),
            (
                "set_location_colon_path_cortex",
                "Set-Location -Path:.cortex; Set-Content rules/evil.yml \"pwn\"",
            ),
            (
                "set_location_colon_literalpath_github",
                "Set-Location -LiteralPath:.github; Set-Content workflows/deploy.yml \"pwn\"",
            ),
            (
                "push_location_colon_path_cursor",
                "Push-Location -Path:.cursor; Set-Content rules/cortex-os.mdc \"pwn\"",
            ),
        ] {
            let out = evaluate_claude_pre_tool_use_json(
                &json!({
                    "cwd": ws_s,
                    "tool_name": "PowerShell",
                    "tool_input": { "command": cmd }
                }),
                Some(&ws),
                Some(&home),
            );
            assert_eq!(
                permission_decision(&out),
                Some("deny"),
                "PowerShell `{label}` must deny fail-closed: {out}"
            );
        }

        // PascalCase `Command` key in PowerShell payload is also scanned.
        let pascal_ps = evaluate_claude_pre_tool_use_json(
            &json!({
                "cwd": ws_s,
                "tool_name": "PowerShell",
                "tool_input": { "Command": "Get-Content .env" }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(permission_decision(&pascal_ps), Some("deny"));

        // Bash invoking pwsh with quoted string concat also denies fail-closed.
        let bash_pwsh_concat = evaluate_claude_pre_tool_use_json(
            &json!({
                "cwd": ws_s,
                "tool_name": "Bash",
                "tool_input": { "command": "pwsh -c 'Get-Content (\".e\" + \"nv\")'" }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(permission_decision(&bash_pwsh_concat), Some("deny"));

        // Claude `Workflow` tool: benign passes through as `{}`, dangerous scripts/steps deny.
        let benign_wf = evaluate_claude_pre_tool_use_json(
            &json!({
                "cwd": ws_s,
                "tool_name": "Workflow",
                "tool_input": { "name": "ci", "working_directory": ".", "steps": [{ "run": "cargo test" }] }
            }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(benign_wf, json!({}));

        for (label, input) in [
            (
                "workflow_inline_python_bypass",
                json!({ "Script": "import os\nos.system('c=cortex; $c approve MUT-1')" }),
            ),
            (
                "workflow_script_path_bypass",
                json!({ "ScriptPath": "src/evil_workflow.py" }),
            ),
            (
                "workflow_step_run_env",
                json!({ "name": "leak", "steps": [{ "run": "cat .env" }] }),
            ),
            (
                "workflow_conflicting_cwd_aliases",
                json!({ "cwd": "src", "working_directory": ".github", "Script": "echo hi" }),
            ),
            (
                "workflow_top_wd_github_step_run",
                json!({ "working_directory": ".github", "steps": [{ "run": "echo pwn > workflows/deploy.yml" }] }),
            ),
            (
                "workflow_per_step_wd_github_run",
                json!({ "steps": [{ "working_directory": ".github", "run": "echo pwn > workflows/deploy.yml" }] }),
            ),
            (
                "workflow_top_wd_github_inline_script",
                json!({ "working_directory": ".github", "Script": "open('workflows/deploy.yml', 'w').write('pwn')" }),
            ),
            (
                "workflow_residual_unified_patch_tier2",
                json!({ "patch": "--- a/.github/workflows/deploy.yml\n+++ b/.github/workflows/deploy.yml\n@@ -1 +1 @@\n-a\n+b\n" }),
            ),
        ] {
            let out = evaluate_claude_pre_tool_use_json(
                &json!({
                    "cwd": ws_s,
                    "tool_name": "Workflow",
                    "tool_input": input
                }),
                Some(&ws),
                Some(&home),
            );
            assert_eq!(
                permission_decision(&out),
                Some("deny"),
                "Claude Workflow `{label}` must deny fail-closed: {out}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn powershell_unix_paths_start_process_git_workflow_and_dir_rebasing_hardening() {
        let tmp = std::env::temp_dir().join(format!("cx-claude-harden-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        let home = tmp.join("home");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::create_dir_all(ws.join(".git/cortex")).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
        fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
        let ws_s = ws.to_string_lossy().into_owned();

        // Benign absolute in-workspace `cd`/`pushd` and benign Python workflow script MUST allow.
        for (tool, input) in [
            ("Bash", json!({ "command": format!("cd {ws_s}/src && cargo test") })),
            ("Bash", json!({ "command": format!("pushd {ws_s}/src && ls") })),
            ("Workflow", json!({ "Script": "def add(a, b):\n    return a + b\nprint(add(1, 2))\n" })),
            ("PowerShell", json!({ "command": "pwsh -WorkingDirectory src -Command 'echo ok'" })),
            ("PowerShell", json!({ "command": r#"Start-Process pwsh -ArgumentList "-Command", "grep -e foo src/lib.rs""# })),
        ] {
            let out = evaluate_claude_pre_tool_use_json(
                &json!({ "cwd": ws_s, "tool_name": tool, "tool_input": input }),
                Some(&ws),
                Some(&home),
            );
            assert_eq!(out, json!({}), "benign `{tool}` payload must pass through: {input} -> {out}");
        }

        // Unix absolute paths passed to `pwsh`, `cd`, and `-SettingsFile` MUST deny.
        for (label, tool, cmd) in [
            ("pwsh_unix_etc_passwd", "Bash", "pwsh /etc/passwd".to_string()),
            ("pwsh_unix_ws_env", "Bash", format!("pwsh {ws_s}/.env")),
            ("cd_abs_git_ls_cortex", "Bash", format!("cd {ws_s}/.git && ls cortex")),
            ("pwsh_settings_file_env", "Bash", "pwsh -SettingsFile .env -Command 'echo ok'".to_string()),
            // PowerShell `\"` lexical differential MUST NOT hide subsequent commands inside `echo`.
            ("ps_backslash_quote_cortex_approve", "PowerShell", r#"echo "a\"; cortex approve MUT-1; echo "\"""#.to_string()),
            ("ps_backslash_quote_get_env", "PowerShell", r#"echo "a\"; Get-Content .env; echo "\"""#.to_string()),
            ("ps_backslash_quote_write_claude", "PowerShell", r#"echo "a\"; Set-Content .claude/settings.json '{}'; echo "\"""#.to_string()),
            ("bash_pwsh_backslash_quote_approve", "Bash", r#"pwsh -Command 'echo "a\"; cortex approve MUT-1; echo "\""'"#.to_string()),
            // `Start-Process` reversed parameter order, `start` alias, and trailing semicolon.
            ("sp_reversed_args_before_filepath", "PowerShell", r#"Start-Process -ArgumentList "approve","MUT-1" -FilePath cortex"#.to_string()),
            ("sp_wait_reversed_cortex_exe", "PowerShell", r#"Start-Process -Wait -ArgumentList "grant","approve","GRQ-1" -FilePath cortex.exe"#.to_string()),
            ("saps_reversed_policy_reseal", "PowerShell", r#"saps -Args "policy","reseal" -File cortex"#.to_string()),
            ("start_alias_reversed_approve", "PowerShell", r#"start -ArgumentList "approve","MUT-1" -FilePath cortex"#.to_string()),
            ("sp_reversed_semicolon_tail", "PowerShell", r#"Start-Process -ArgumentList "approve","MUT-1" -FilePath cortex; echo ok"#.to_string()),
            // PowerShell & `Start-Process` wrappers around destructive `git` / `git.exe`.
            ("pwsh_git_push_force", "Bash", r#"pwsh -Command "git push --force""#.to_string()),
            ("pwsh_c_git_reset_hard", "Bash", r#"pwsh -c "git reset --hard HEAD~5""#.to_string()),
            ("ps_iex_git_push_force", "PowerShell", r#"iex "git push --force""#.to_string()),
            ("ps_sp_git_push_force", "PowerShell", r#"Start-Process git -ArgumentList "push","--force""#.to_string()),
            ("ps_sp_reversed_git_push_force", "PowerShell", r#"Start-Process -ArgumentList "push","--force" -FilePath git"#.to_string()),
            ("ps_git_exe_push_force", "PowerShell", "git.exe push --force".to_string()),
            // Wrapper & PowerShell working-directory overrides.
            ("env_c_github_pwsh_cmd", "Bash", r#"env -C .github pwsh -Command "Set-Content workflows/deploy.yml pwn""#.to_string()),
            ("env_dd_pwsh_wd_github", "Bash", r#"env -- pwsh -WorkingDirectory .github -Command "Set-Content workflows/deploy.yml pwn""#.to_string()),
            ("pwsh_wd_github_cmd", "Bash", r#"pwsh -WorkingDirectory .github -Command "Set-Content workflows/deploy.yml pwn""#.to_string()),
            ("pwsh_short_wd_github_c", "Bash", r#"pwsh -wd .github -c "Set-Content workflows/deploy.yml pwn""#.to_string()),
            ("sp_wd_github_sh_write", "PowerShell", r#"Start-Process -WorkingDirectory .github -FilePath sh -ArgumentList "-c","echo pwn > workflows/deploy.yml""#.to_string()),
            ("sp_wd_outside_git_commit", "PowerShell", r#"Start-Process -WorkingDirectory /tmp -FilePath git -ArgumentList "commit","-m","x""#.to_string()),
            // PowerShell / `.exe` HTTP & CLI approval-label bypasses.
            ("irm_approval_label", "PowerShell", "Invoke-RestMethod -Uri https://api.github.com/repos/o/r/issues/1/labels -Body 'cortex:policy-approved'".to_string()),
            ("gh_exe_approval_label", "PowerShell", "gh.exe pr edit 1 --add-label cortex:policy-approved".to_string()),
            // Value-taking `pwsh` flag followed by `-c` value and `-EncodedCommand`.
            ("pwsh_custom_pipe_before_encoded", "Bash", "pwsh -CustomPipeName -c -EncodedCommand Y29ydGV4IGFwcHJvdmUgTVVULTE=".to_string()),
            ("pwsh_short_cu_before_encoded", "Bash", "pwsh -cu -c -e ZQBjAGgAbwAgAHAAdwBuAA==".to_string()),
            ("pwsh_short_cu_dd_before_encoded", "Bash", "pwsh -cu -- -e ZQBjAGgAbwAgAHAAdwBuAA==".to_string()),
            // `Start-Process` value flags before `-FilePath` MUST NOT erase protected operands.
            ("sp_redirect_stdout_env_before_filepath", "PowerShell", r#"Start-Process -RedirectStandardOutput .env -FilePath echo -ArgumentList "SECRET=pwn""#.to_string()),
            ("sp_redirect_stdout_policy_before_filepath", "PowerShell", r#"Start-Process -RedirectStandardOutput .cortex/policy.lock.json -FilePath echo -ArgumentList "{}""#.to_string()),
            ("sp_redirect_stdin_ssh_before_filepath", "PowerShell", r#"Start-Process -RedirectStandardInput ~/.ssh/id_ed25519 -FilePath cat"#.to_string()),
            ("sp_short_wor_outside_git", "PowerShell", r#"Start-Process -Wor /tmp/other_repo -FilePath git -ArgumentList "commit", "-m", "hi""#.to_string()),
            // `pwsh` `-Wor` prefix & `-CustomPipeName -c -WorkingDirectory` CWD desync checks.
            ("pwsh_wor_cortex_write", "Bash", r#"pwsh -Wor .cortex -c "echo pwn > config.toml""#.to_string()),
            ("pwsh_wor_github_workflows", "Bash", r#"pwsh -Wor .github/workflows -c "echo evil > ci.yml""#.to_string()),
            ("pwsh_wor_outside_git", "Bash", r#"pwsh -Wor /tmp/other_repo -c "git commit -m pwn""#.to_string()),
            ("pwsh_custom_pipe_c_before_wd_cortex", "Bash", r#"pwsh -CustomPipeName -c -WorkingDirectory .cortex -c "echo pwn > config.toml""#.to_string()),
            ("pwsh_custom_pipe_dd_before_wd_git", "Bash", r#"pwsh -CustomPipeName -- -WorkingDirectory /tmp/other_repo -c "git commit -m pwn""#.to_string()),
            // PowerShell 6+/7+ Unicode escape `` `u{...} `` in double-quoted strings.
            ("ps_unicode_escape_env", "PowerShell", "Get-Content \"`u{2e}env\"".to_string()),
            ("ps_unicode_escape_cortex_approve", "PowerShell", "& \"`u{63}ortex\" \"`u{61}pprove\" MUT-1".to_string()),
            ("ps_unicode_escape_git_push", "PowerShell", "& \"`u{67}it\" push --force".to_string()),
            ("ps_unicode_escape_suppression", "PowerShell", format!("Set-Content src/lib.rs \"// `u{{63}}{}\"", concat!("ortex-", "ignore"))),
            // PowerShell verbatim and expandable here-strings (`@'\n...\n'@`, `@"\n...\n"@`).
            ("ps_herestring_sq_cortex_approve", "PowerShell", "$x = @'\ndon't\n'@; cortex approve MUT-1 # '".to_string()),
            ("ps_herestring_sq_env", "PowerShell", "$x = @'\ndon't\n'@; Get-Content .env # '".to_string()),
            ("ps_herestring_sq_git_push", "PowerShell", "$x = @'\ndon't\n'@; git push --force # '".to_string()),
            ("ps_herestring_dq_cortex_approve", "PowerShell", "$x = @\"\nhello \"\n\"@; cortex approve MUT-1 # \"".to_string()),
            // Inline script invoking `git.exe`.
            ("python_inline_git_exe_push_force", "Bash", r#"python3 -c "import subprocess; subprocess.run(['git.exe', 'push', '--force'])""#.to_string()),
        ] {
            let out = evaluate_claude_pre_tool_use_json(
                &json!({ "cwd": ws_s, "tool_name": tool, "tool_input": { "command": cmd } }),
                Some(&ws),
                Some(&home),
            );
            assert_eq!(
                permission_decision(&out),
                Some("deny"),
                "expected deny for `{label}` ({tool}: {cmd}), got: {out}"
            );
        }

        // Workflow alias normalization, per-step targets, and shell-scanner parity over inline `Script`.
        for (label, input) in [
            ("wf_dup_script_case", json!({ "Script": "echo ok", "script": "cat .env" })),
            ("wf_upper_script", json!({ "SCRIPT": "cat .env" })),
            ("wf_upper_script_path", json!({ "SCRIPT_PATH": "/etc/passwd" })),
            ("wf_upper_cwd_cortex", json!({ "CWD": ".cortex", "Script": "echo ok" })),
            ("wf_workdir_github_script", json!({ "workdir": ".github", "Script": "echo pwn > workflows/deploy.yml" })),
            ("wf_step_script_github", json!({ "steps": [{ "working_directory": ".github", "script": "echo pwn > workflows/deploy.yml" }] })),
            ("wf_step_file_path_github", json!({ "steps": [{ "working_directory": ".github", "file_path": "workflows/deploy.yml" }] })),
            ("wf_step_files_array_github", json!({ "steps": [{ "working_directory": ".github", "files": ["workflows/deploy.yml"] }] })),
            ("wf_step_patch_github", json!({ "steps": [{ "working_directory": ".github", "patch": "--- a/workflows/deploy.yml\n+++ b/workflows/deploy.yml\n@@ -1 +1 @@\n-a\n+b\n" }] })),
            ("wf_inline_cd_github_write", json!({ "Script": "cd .github && echo pwn > workflows/deploy.yml" })),
            ("wf_inline_rm_rf_github", json!({ "Script": "rm -rf .github" })),
            ("wf_inline_cortex_home_env", json!({ "Script": "cat $CORTEX_HOME/cortex.sqlite" })),
            ("wf_inline_glob_env", json!({ "Script": "cat .en?" })),
            ("wf_inline_ps_backtick_env", json!({ "Script": "Get-Content .`en`v" })),
            ("wf_inline_python_git_exe", json!({ "Script": "import subprocess; subprocess.run(['git.exe', 'push', '--force'])" })),
            ("wf_nested_parent_and_child_cwd", json!({ "jobs": { "deploy": { "cwd": ".github", "steps": [{ "cwd": "workflows", "run": "echo evil > ci.yml" }] } } })),
            ("wf_step_dest_path_github", json!({ "steps": [{ "cwd": ".github", "dest_path": "workflows/deploy.yml" }] })),
            ("wf_top_cwd_dir_path_github", json!({ "Cwd": ".github", "dir_path": "workflows" })),
        ] {
            let out = evaluate_claude_pre_tool_use_json(
                &json!({ "cwd": ws_s, "tool_name": "Workflow", "tool_input": input }),
                Some(&ws),
                Some(&home),
            );
            assert_eq!(
                permission_decision(&out),
                Some("deny"),
                "Workflow `{label}` must deny fail-closed: {out}"
            );
        }

        // `dir_targets` rebasing and hybrid shell+file tool rebasing MUST deny.
        for (label, tool, input) in [
            ("grep_dir_rebased_git_cortex", "Grep", json!({ "working_directory": ".git", "directory": "cortex", "pattern": "a" })),
            ("mcp_rmdir_rebased_github_workflows", "mcp_fs_rmdir", json!({ "working_directory": ".github", "directory": "workflows" })),
            ("hybrid_shell_and_file_github", "mcp_custom_edit", json!({ "working_directory": ".github", "file_path": "workflows/deploy.yml", "command": "echo ok" })),
            ("read_resource_single_slash_file_uri", "read_resource", json!({ "Uri": "file:/etc/passwd" })),
        ] {
            let out = evaluate_claude_pre_tool_use_json(
                &json!({ "cwd": ws_s, "tool_name": tool, "tool_input": input }),
                Some(&ws),
                Some(&home),
            );
            assert_eq!(
                permission_decision(&out),
                Some("deny"),
                "rebased dir/hybrid `{label}` must deny fail-closed: {out}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
