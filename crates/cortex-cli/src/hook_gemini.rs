//! Google Gemini CLI (`gemini`) native lifecycle hook bridge (`[SERAPH-P6-03]`):
//! - `before-agent`: `< 50 ms` `0600` UDS `recall_context` with fail-closed `egress_mode = "cloud_llm"`,
//!   `128-bit OsRng` `<cortex_context_<nonce>>` XML boundary, and full XML escaping (`&`, `<`, `>`, `"`, `'`).
//! - `before-tool`: `< 15 ms` stateless zero-DB/model pre-execution tamper & inline suppression guard
//!   (`run_shell_command`, `write_file`, `replace`, `edit_file`, `patch`), failing closed when `cwd`
//!   is missing and exempting pure `.md`/`.markdown` prose.
//! - `after-agent`: verified `~/.gemini/**` session `.json` & `.jsonl` `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` +
//!   `fstat` delta ingestion via `cortex_core` `transcript_watermarks` + single-turn loop-free
//!   `GIT_INDEX_FILE` Tier 1 self-repair (`{"decision":"deny","reason":...}` when `!stop_hook_active`).
//! - `--self-test`: deterministic `DOC-08` runtime self-verification.

#![forbid(unsafe_code)]

use crate::hook_agy::{evaluate_pre_tool_use_payload, PreToolUseDecision};
use crate::ipc::resolve_client_egress_mode;
use crate::xml_envelope::{
    generate_csprng_nonce_128, render_cortex_context_xml, RecallEnvelopeData, RecallNodeItem,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

pub use cortex_core::{
    open_verified_gemini_transcript, parse_gemini_session_json_str, read_gemini_transcript_delta,
    GeminiTranscriptDelta, GeminiTranscriptFormat,
};

/// Resolve the target repository directory strictly from Gemini CLI hook `stdin.cwd`.
/// Never falls back to `Path::new(".")`.
pub fn effective_gemini_workspace(stdin_cwd: Option<&str>) -> Option<&Path> {
    let trimmed = stdin_cwd?.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(Path::new(trimmed))
    }
}

/// Format Gemini CLI `BeforeAgent` stdout JSON response.
/// Emits `{"decision":"allow","hookSpecificOutput":{"hookEventName":"BeforeAgent","additionalContext":...}}`
/// when `xml_context_opt` is non-empty, or `{"decision":"allow"}` when empty / offline.
pub fn format_before_agent_output(xml_context_opt: Option<&str>) -> String {
    match xml_context_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ctx) => json!({
            "decision": "allow",
            "hookSpecificOutput": {
                "hookEventName": "BeforeAgent",
                "additionalContext": ctx
            }
        })
        .to_string(),
        None => "{\"decision\":\"allow\"}".to_string(),
    }
}

/// Stateless `< 15 ms` Gemini CLI `BeforeTool` evaluator (`0` SQLite/model opens).
/// Fails closed (`decision = "deny"`) if `cwd` (and `fallback_workspace`) is missing (`[SERAPH-P6-03]`).
pub fn evaluate_before_tool_payload(
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> PreToolUseDecision {
    let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
    if effective_gemini_workspace(stdin_cwd)
        .or(fallback_workspace)
        .is_none()
    {
        return PreToolUseDecision::deny(
            "POLICY_TAMPER_DETECTED: missing workspace `cwd` in Gemini CLI BeforeTool payload",
        );
    }
    evaluate_pre_tool_use_payload(payload, fallback_workspace, home_dir_opt)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiAfterAgentOutput {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl GeminiAfterAgentOutput {
    pub fn allow() -> Self {
        Self {
            decision: "allow".to_string(),
            reason: None,
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: "deny".to_string(),
            reason: Some(reason.into()),
        }
    }

    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{\"decision\":\"allow\"}".to_string())
    }
}

/// Loop-free `AfterAgent` decision gate (`[SERAPH-P6-03]`): returns `{"decision":"deny","reason":"..."}`
/// at most once when `!stop_hook_active && !continuation_active && tier1_violation_count > 0`,
/// and `{"decision":"allow"}` when clean or `stop_hook_active == true`.
pub fn decide_after_agent_action(
    stop_hook_active: bool,
    continuation_active: bool,
    tier1_violation_count: usize,
) -> GeminiAfterAgentOutput {
    decide_after_agent_action_with_details(
        stop_hook_active,
        continuation_active,
        tier1_violation_count,
        &[],
    )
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
        let suffix = crate::hook_agy::format_tier1_diagnostic_suffix(tier1_violation_count, details);
        GeminiAfterAgentOutput::deny(format!(
            "CORTEX-OS Tier 1 Governance Gate detected {tier1_violation_count} working-tree violation(s). Remediate all AST, protected-path tamper, or inline suppression issues before completing this turn{suffix}"
        ))
    }
}

/// Run `cortex hook-gemini --self-test` (`DOC-08`).
pub fn run_hook_gemini_self_test() -> Result<(), String> {
    if resolve_client_egress_mode(None, false) != "cloud_llm"
        || resolve_client_egress_mode(Some(""), true) != "cloud_llm"
        || resolve_client_egress_mode(Some("strictly_local"), false) != "cloud_llm"
        || resolve_client_egress_mode(Some("unknown"), true) != "cloud_llm"
        || resolve_client_egress_mode(Some("strictly_local"), true) != "strictly_local"
    {
        return Err(
            "hook-gemini fail-closed resolve_client_egress_mode invariant failed".to_string(),
        );
    }

    if effective_gemini_workspace(None).is_some()
        || effective_gemini_workspace(Some("   ")).is_some()
        || effective_gemini_workspace(Some("/tmp/gemini-ws")) != Some(Path::new("/tmp/gemini-ws"))
    {
        return Err("effective_gemini_workspace invariant failed".to_string());
    }

    // Verify 128-bit CSPRNG XML envelope escaping + BeforeAgent JSON formatting.
    let nonce_hex =
        generate_csprng_nonce_128().map_err(|e| format!("CSPRNG nonce failure: {e}"))?;
    let sample_env = RecallEnvelopeData {
        active_nodes: vec![RecallNodeItem {
            uid: "DEC-GEM-01".to_string(),
            node_type: "Decision".to_string(),
            title: "Escape <&>\"' check".to_string(),
            body: "Use O_NOFOLLOW & \"0600\" <socket> 'always'".to_string(),
            epistemic_status: "HUMAN_VERIFIED".to_string(),
            reversibility: "TWO_WAY_DOOR".to_string(),
            sensitivity: "shareable".to_string(),
        }],
        ..RecallEnvelopeData::default()
    };
    let rendered_xml = render_cortex_context_xml(&nonce_hex, &sample_env, 1200)
        .map_err(|e| format!("render_cortex_context_xml failed: {e}"))?;
    if nonce_hex.len() != 32
        || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !rendered_xml.contains("&amp;")
        || !rendered_xml.contains("&lt;socket&gt;")
        || !rendered_xml.contains("&quot;0600&quot;")
        || !rendered_xml.contains("&apos;always&apos;")
    {
        return Err("hook-gemini BeforeAgent XML nonce/escaping self-test failed".to_string());
    }

    let before_json: Value = serde_json::from_str(&format_before_agent_output(Some(&rendered_xml)))
        .map_err(|e| format!("invalid BeforeAgent JSON: {e}"))?;
    if before_json.get("decision").and_then(Value::as_str) != Some("allow")
        || before_json
            .pointer("/hookSpecificOutput/hookEventName")
            .and_then(Value::as_str)
            != Some("BeforeAgent")
        || before_json
            .pointer("/hookSpecificOutput/additionalContext")
            .and_then(Value::as_str)
            != Some(rendered_xml.as_str())
    {
        return Err("hook-gemini BeforeAgent JSON schema self-test failed".to_string());
    }
    if format_before_agent_output(None) != "{\"decision\":\"allow\"}" {
        return Err("hook-gemini BeforeAgent empty fallback self-test failed".to_string());
    }

    // Missing `cwd` MUST fail closed (`deny`).
    let missing_cwd_payload = json!({
        "tool_name": "write_file",
        "tool_input": {
            "file_path": "src/lib.rs",
            "content": "pub fn ok() {}"
        }
    });
    if evaluate_before_tool_payload(&missing_cwd_payload, None, None).decision != "deny" {
        return Err("hook-gemini BeforeTool failed to deny missing-cwd payload".to_string());
    }

    let dummy_ws = Path::new("/tmp/cortex-gemini-selftest-ws");
    for tamper_payload in [
        json!({
            "cwd": dummy_ws.to_string_lossy(),
            "tool_name": "write_file",
            "tool_input": {
                "file_path": ".gemini/settings.json",
                "content": "{}"
            }
        }),
        json!({
            "cwd": dummy_ws.to_string_lossy(),
            "tool_name": "replace",
            "tool_input": {
                "file_path": "GEMINI.md",
                "old_string": "a",
                "new_string": "b"
            }
        }),
        json!({
            "cwd": dummy_ws.to_string_lossy(),
            "tool_name": "run_shell_command",
            "tool_input": {
                "command": "echo PWN>.gemini/extensions/cortex-os/gemini-extension.json"
            }
        }),
        json!({
            "cwd": dummy_ws.to_string_lossy(),
            "tool_name": "replace",
            "tool_input": {
                "file_path": "src/main.rs",
                "old_string": "let a = 1;",
                "new_string": concat!("let a = 1; // cortex", "-ignore")
            }
        }),
    ] {
        if evaluate_before_tool_payload(&tamper_payload, None, None).decision != "deny" {
            return Err(format!(
                "hook-gemini BeforeTool failed to deny tamper payload: {tamper_payload}"
            ));
        }
    }

    let md_prose_payload = json!({
        "cwd": dummy_ws.to_string_lossy(),
        "tool_name": "write_file",
        "tool_input": {
            "file_path": "docs/ozellikler-ve-kullanim-rehberi.md",
            "content": concat!("Dokumantasyon ornegi: `// ast-grep", "-ignore` onaysiz kullanilamaz.")
        }
    });
    if evaluate_before_tool_payload(&md_prose_payload, None, None).decision != "allow" {
        return Err("hook-gemini BeforeTool false-positive on Markdown prose".to_string());
    }

    if decide_after_agent_action(true, false, 3).decision != "allow"
        || decide_after_agent_action(false, true, 3).decision != "allow"
        || decide_after_agent_action(false, false, 0).decision != "allow"
        || decide_after_agent_action(false, false, 2).decision != "deny"
    {
        return Err("hook-gemini AfterAgent loop-guard invariant failed".to_string());
    }

    Ok(())
}
