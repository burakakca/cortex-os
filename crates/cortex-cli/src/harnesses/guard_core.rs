//! Core stateless 5-harness protected-path guard and `< 15 ms` `PreToolUse` payload evaluator
//! (`MP-V33-07`, `GAP-02`, `GAP-07`, `GAP-09`, Seraph Hygiene Fix).

#![forbid(unsafe_code)]

use crate::harnesses::antigravity::is_verified_antigravity_artifact_target;
use crate::harnesses::patch_shell_scan::{
    ScanIntent, collect_file_targets_and_contents_with_cmds, detect_governance_bypass_parsed,
    parse_shell_command, scan_shell_targets_and_checks,
};
pub use crate::harnesses::patch_shell_scan::{
    contains_inline_suppression, contains_inline_suppression_comment,
    detect_forbidden_governance_shell_bypass, extract_run_command_string,
    extract_unified_patch_target_paths, find_protected_shell_command_target,
    scan_command_subtokens,
};
use crate::harnesses::path_policy::{
    PathContext, is_allowed_read_only_skill_path_ctx, is_protected_governance_path_ctx,
    is_secret_or_external_path_ctx, is_suppression_exempt_non_code_path_ctx,
};
pub use crate::harnesses::path_policy::{
    is_protected_governance_path, is_suppression_exempt_non_code_path,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

const MAX_MATCHED_TOKEN_CHARS: usize = 120;

fn truncate_token(tok: &str) -> String {
    let mut chars = tok.chars();
    let prefix: String = chars.by_ref().take(MAX_MATCHED_TOKEN_CHARS).collect();
    if chars.next().is_some() {
        let short: String = prefix.chars().take(MAX_MATCHED_TOKEN_CHARS - 3).collect();
        format!("{short}...")
    } else {
        prefix
    }
}

/// Extract `workspacePaths` string entries from a hook JSON payload.
pub(crate) fn extract_workspace_paths(payload: &Value) -> Vec<String> {
    payload
        .get("workspacePaths")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
        .unwrap_or_default()
}

/// Resolve the target repository directory from Antigravity hook JSON (`stdin.cwd` -> `workspacePaths[0]`).
/// Never falls back to `Path::new(".")`.
pub fn effective_hook_workspace<'a>(
    stdin_cwd: Option<&'a str>,
    workspace_paths: &'a [String],
) -> Option<&'a Path> {
    stdin_cwd
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| workspace_paths.iter().map(|s| s.trim()).find(|s| !s.is_empty()))
        .map(Path::new)
}

/// Return `true` iff `tool_name` names a known read-only inspection tool across harnesses.
pub(crate) fn is_read_only_tool_name(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "read" | "read_file" | "read_many_files" | "view_file" | "view_file_outline"
            | "view_code_item" | "grep" | "grep_search" | "glob" | "find" | "find_by_name"
            | "ls" | "list" | "list_dir" | "list_directory"
    )
}

/// Verify that a `PreToolUse` / `BeforeTool` matcher accepts `*`/`.*` or covers every required
/// tool/pattern alternative separated by `|` (`DOC-08`).
pub(crate) fn matcher_covers_required(actual: &str, required: &[&str]) -> bool {
    let trimmed = actual.trim();
    if matches!(trimmed, "*" | ".*") {
        return true;
    }
    if trimmed.is_empty() {
        return false;
    }
    let alts: Vec<&str> = trimmed.split('|').collect();
    if alts.iter().any(|a| a.is_empty()) {
        return false;
    }
    required.iter().all(|req| alts.contains(req))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreToolUseDecision {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_token: Option<String>,
}

impl PreToolUseDecision {
    pub fn allow() -> Self {
        Self { decision: "allow".to_string(), reason: None, rule_id: None, matched_token: None }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self { decision: "deny".to_string(), reason: Some(reason.into()), rule_id: None, matched_token: None }
    }

    pub fn deny_with_diag(
        rule_id: impl Into<String>,
        matched_token: Option<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            decision: "deny".to_string(),
            reason: Some(reason.into()),
            rule_id: Some(rule_id.into()),
            matched_token: matched_token.map(|t| truncate_token(&t)),
        }
    }
}

fn with_rule_prefix(rule_id: &str, reason: &str) -> String {
    if let Some(rest) = reason.strip_prefix("POLICY_TAMPER_DETECTED: ") {
        format!("POLICY_TAMPER_DETECTED: [rule={rule_id}] {rest}")
    } else if let Some(rest) = reason.strip_prefix("SUPPRESSION_BYPASS_REQUIRES_APPROVAL: ") {
        format!("SUPPRESSION_BYPASS_REQUIRES_APPROVAL: [rule={rule_id}] {rest}")
    } else {
        format!("[rule={rule_id}] {reason}")
    }
}

fn check_file_and_dir_targets(
    files: &[&str],
    dirs: &[&str],
    tool_name: &str,
    payload: &Value,
    has_shell_cmd: bool,
    read_only_tool: bool,
    ctx: &PathContext<'_>,
) -> Option<PreToolUseDecision> {
    let denied = |p: &str| {
        if read_only_tool {
            is_secret_or_external_path_ctx(p, ctx) && !is_allowed_read_only_skill_path_ctx(p, ctx)
        } else {
            is_protected_governance_path_ctx(p, ctx)
        }
    };
    for &t in files {
        if !has_shell_cmd && is_verified_antigravity_artifact_target(t, tool_name, payload, ctx.home_dir) {
            continue;
        }
        if denied(t) {
            let (shown, verb) = (truncate_token(t), if read_only_tool { "read" } else { "modified" });
            return Some(PreToolUseDecision::deny_with_diag(
                "guard.path.protected-file",
                Some(t.to_string()),
                format!("POLICY_TAMPER_DETECTED: [rule=guard.path.protected-file] protected governance or secret path '{shown}' cannot be {verb} by agent tools. Do NOT attempt shell, script, or symlink workarounds; stop and ask the human user to run the required command in their terminal."),
            ));
        }
    }
    for &d in dirs {
        if denied(d) {
            let shown = truncate_token(d);
            return Some(PreToolUseDecision::deny_with_diag(
                "guard.path.protected-dir",
                Some(d.to_string()),
                format!("POLICY_TAMPER_DETECTED: [rule=guard.path.protected-dir] protected governance directory '{shown}' cannot be targeted by agent tools. Do NOT attempt workarounds; ask the human user to run the command in their terminal."),
            ));
        }
    }
    None
}

fn check_shell_command(cmd_str: &str, tool_name: &str, ctx: &PathContext<'_>) -> Option<PreToolUseDecision> {
    let parsed = parse_shell_command(cmd_str);
    let scan = scan_shell_targets_and_checks(&parsed, ctx);
    if scan.suppression_hit {
        return Some(PreToolUseDecision::deny_with_diag(
            "guard.suppression.shell-comment",
            None,
            "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: [rule=guard.suppression.shell-comment] shell command attempts to inject an inline suppression comment. Do NOT attempt workarounds; fix the underlying code defect.",
        ));
    }
    if let Some(gov) = detect_governance_bypass_parsed(&parsed, cmd_str) {
        return Some(PreToolUseDecision::deny_with_diag(
            gov.rule_id,
            gov.matched_token,
            with_rule_prefix(gov.rule_id, &gov.reason),
        ));
    }
    if let Some(env_pat) = scan.home_env_hit {
        let shown = truncate_token(&env_pat);
        return Some(PreToolUseDecision::deny_with_diag(
            "guard.shell.home-env-ref",
            Some(env_pat),
            format!("POLICY_TAMPER_DETECTED: [rule=guard.shell.home-env-ref] shell command references a protected $HOME governance or secret directory ('{shown}'). Do NOT attempt workarounds; ask the human user to run the command in their terminal."),
        ));
    }
    if scan.target_hits_overflow {
        return Some(PreToolUseDecision::deny_with_diag(
            "guard.shell.max-targets-exceeded",
            scan.first_target_hit().map(|h| h.matched_token.clone()),
            format!("POLICY_TAMPER_DETECTED: [rule=guard.shell.max-targets-exceeded] command '{tool_name}' exceeds maximum protected target hit capacity. Do NOT attempt workarounds; stop and ask the human user to run the required command in their terminal."),
        ));
    }
    if let Some(hit) = scan.first_target_hit().cloned() {
        let shown = truncate_token(&hit.matched_token);
        let detail = match hit.rule_id {
            "guard.shell.malformed-syntax" => format!("contains malformed or unclosed shell quoting ('{shown}')"),
            "guard.shell.max-depth-exceeded" => "exceeds maximum nested shell scan depth".to_string(),
            "guard.shell.obfuscated-glob" => format!("contains obfuscated or overflowing brace/glob expansion ('{shown}')"),
            _ => match hit.intent {
                ScanIntent::ReadOnly => {
                    format!("attempts read-only access to protected secret or external path '{shown}'")
                }
                ScanIntent::WriteOrExec => {
                    format!("targets protected governance or secret path '{shown}'")
                }
            },
        };
        return Some(PreToolUseDecision::deny_with_diag(
            hit.rule_id,
            Some(hit.matched_token),
            format!("POLICY_TAMPER_DETECTED: [rule={}] command '{tool_name}' {detail}. Do NOT attempt workarounds; stop and ask the human user to run the required command in their terminal.", hit.rule_id),
        ));
    }
    None
}

/// Stateless `< 15 ms` `PreToolUse` evaluator (`0` SQLite/model opens).
pub fn evaluate_pre_tool_use_payload(
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> PreToolUseDecision {
    let ws_paths = extract_workspace_paths(payload);
    let Some(ws_root) = effective_hook_workspace(payload.get("cwd").and_then(Value::as_str), &ws_paths).or(fallback_workspace) else {
        return PreToolUseDecision::allow();
    };
    let ctx = PathContext::new(ws_root, home_dir_opt);
    let tool_obj = payload.get("toolCall").unwrap_or(payload);
    let tool_name = tool_obj.get("name").or_else(|| payload.get("toolName")).or_else(|| payload.get("tool_name")).and_then(Value::as_str).unwrap_or("");
    let args = tool_obj.get("args").or_else(|| tool_obj.get("arguments")).or_else(|| payload.get("toolInput")).or_else(|| payload.get("tool_input")).unwrap_or(tool_obj);

    let (mut targets, mut dir_targets, mut contents, mut patch_texts, mut shell_cmds) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    collect_file_targets_and_contents_with_cmds(
        args,
        std::ptr::eq(args, payload),
        &mut targets,
        &mut dir_targets,
        &mut contents,
        &mut patch_texts,
        &mut shell_cmds,
    );

    let mut extracted_patch_paths = Vec::new();
    for &p_txt in &patch_texts {
        match extract_unified_patch_target_paths(p_txt) {
            Ok(found) if found.is_empty() && targets.is_empty() => {
                return PreToolUseDecision::deny_with_diag(
                    "guard.patch.missing-target",
                    None,
                    "POLICY_TAMPER_DETECTED: [rule=guard.patch.missing-target] patch/diff payload missing target file headers. Do NOT attempt workarounds; ask the human user to apply changes in their terminal.",
                );
            }
            Ok(found) => extracted_patch_paths.extend(found),
            Err(reason) => {
                return PreToolUseDecision::deny_with_diag(
                    "guard.patch.quoted-header",
                    None,
                    with_rule_prefix("guard.patch.quoted-header", reason),
                );
            }
        }
    }

    let mut all_files: Vec<&str> = targets;
    all_files.extend(extracted_patch_paths.iter().map(String::as_str));

    let has_shell_cmd = !shell_cmds.is_empty();
    let read_only = is_read_only_tool_name(tool_name) && !has_shell_cmd && patch_texts.is_empty() && contents.is_empty();
    if let Some(dec) = check_file_and_dir_targets(&all_files, &dir_targets, tool_name, payload, has_shell_cmd, read_only, &ctx) {
        return dec;
    }

    let exempt = !all_files.is_empty() && all_files.iter().all(|t| is_suppression_exempt_non_code_path_ctx(t, &ctx));
    if !exempt && contents.iter().any(|c| contains_inline_suppression_comment(c)) {
        return PreToolUseDecision::deny_with_diag(
            "guard.suppression.inline-comment",
            None,
            concat!(
                "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: [rule=guard.suppression.inline-comment] inline // cortex-",
                "ignore and // ast-grep-",
                "ignore comments are forbidden without human approval. Do NOT attempt workarounds; fix the underlying code defect or ask the human user for review."
            ),
        );
    }

    for cmd_str in &shell_cmds {
        if let Some(dec) = check_shell_command(cmd_str, tool_name, &ctx) {
            return dec;
        }
    }
    PreToolUseDecision::allow()
}