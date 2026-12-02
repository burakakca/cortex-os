//! Specialized `ADR-0014` §1 & §2 stateless `PreToolUse` evaluators:
//! - Antigravity execution/delegation tools (`run_workflow`, `manage_task`, `read_resource`,
//!   `invoke_subagent`, `define_subagent`, `send_message`, `schedule`, `swarm`),
//! - Zero-I/O fail-closed read-only search secret-sweep defense (`guard.search.secret-sweep`).

#![forbid(unsafe_code)]

use crate::harnesses::HarnessId;
use crate::harnesses::guard_core::{
    PreToolUseDecision, classify_protected_candidate_pub, collect_file_and_dir_phase1_pub,
    collect_shell_command_phase1_pub,
};
use crate::harnesses::guard_core_denials::{
    Tier2Candidate, deny_tier1_invariant, truncate_token, with_rule_prefix,
};
use crate::harnesses::harness_runtime_paths::is_verified_antigravity_scratch_script_path;
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::harnesses::patch_shell_scan::{
    ScanIntent, collect_file_targets_and_contents_with_cmds, contains_inline_suppression_comment,
    detect_delegation_prompt_governance_bypass, is_safe_hidden_search_extension_glob,
    is_secret_targeted_glob_pattern, scan_host_inline_script_governance, scan_workflow_script_git,
    scan_workflow_script_paths,
};
use crate::harnesses::path_namei::{
    normalize_lexical_abs, resolve_kernel_abs_preserving_tail,
};
use crate::harnesses::path_policy::{
    PathContext, has_percent_encoded_path_smuggling, is_protected_governance_path_ctx,
    is_secret_or_external_path_ctx, is_secret_segments,
};
use crate::ipc::current_euid;
use cortex_core::grants::{
    GrantCapability, contains_confusable_path_homoglyph, contains_forbidden_terminal_chars,
    eq_path_ci, strip_path_prefix_ci,
};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path};

/// Maximum readable size (`256 KiB`) for `run_workflow(ScriptPath=...)` content inspection (`ADR-0014` §1).
const MAX_WORKFLOW_SCRIPT_BYTES: u64 = 256 * 1024;
const MAX_PROMPT_WALK_DEPTH: usize = 6;

pub(crate) fn is_delegation_or_schedule_tool_name(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "invoke_subagent" | "define_subagent" | "send_message" | "schedule" | "swarm"
    )
}

pub(crate) fn is_read_only_search_tool_name(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "grep_search" | "find_by_name" | "grep" | "glob" | "find"
    )
}

fn is_filename_pattern_search_tool(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "find_by_name" | "glob" | "find"
    )
}

fn get_str_ci<'a>(map: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(s) = map.get(k).and_then(Value::as_str) {
            return Some(s);
        }
    }
    None
}

fn deny_suppression() -> PreToolUseDecision {
    PreToolUseDecision::deny_with_diag(
        "guard.suppression.inline-comment",
        None,
        concat!(
            "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: [rule=guard.suppression.inline-comment] inline // cortex-",
            "ignore and // ast-grep-",
            "ignore comments are forbidden without human approval. Do NOT attempt workarounds; fix the underlying code defect or ask the human user for review."
        ),
    )
}

/// `ADR-0014` §1: Evaluate `invoke_subagent`, `define_subagent`, `send_message`, `schedule`, and
/// `swarm` strictly as delegation/prompt-text tools (never as `FsWrite` file-mutation tools against
/// protected paths merely mentioned in prose), blocking forbidden mutating governance CLI commands
/// and inline suppression directives.
pub(crate) fn evaluate_delegation_or_schedule_tool(
    tool_name: &str,
    args: &Value,
) -> Option<PreToolUseDecision> {
    if !is_delegation_or_schedule_tool_name(tool_name) {
        return None;
    }

    fn collect_prompt_strings<'a>(val: &'a Value, depth: usize, out: &mut Vec<&'a str>) {
        if depth > MAX_PROMPT_WALK_DEPTH {
            return;
        }
        match val {
            Value::Object(map) => {
                for (k, v) in map {
                    let is_prompt_key = matches!(
                        k.as_str(),
                        "Prompt"
                            | "prompt"
                            | "SystemPrompt"
                            | "systemPrompt"
                            | "system_prompt"
                            | "Message"
                            | "message"
                            | "brief"
                            | "Brief"
                            | "tasks"
                    );
                    if is_prompt_key {
                        if let Some(s) = v.as_str() {
                            out.push(s);
                        } else if let Some(arr) = v.as_array() {
                            for item in arr {
                                if let Some(s) = item.as_str() {
                                    out.push(s);
                                }
                            }
                        }
                    } else if v.is_object() || v.is_array() {
                        collect_prompt_strings(v, depth + 1, out);
                    }
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    collect_prompt_strings(item, depth + 1, out);
                }
            }
            _ => {}
        }
    }

    let mut texts = Vec::new();
    collect_prompt_strings(args, 0, &mut texts);
    for text in texts {
        if contains_inline_suppression_comment(text) {
            return Some(deny_suppression());
        }
        if let Some(gov) = detect_delegation_prompt_governance_bypass(text) {
            return Some(PreToolUseDecision::deny_with_diag(
                gov.rule_id,
                gov.matched_token,
                with_rule_prefix(gov.rule_id, &gov.reason),
            ));
        }
    }
    Some(PreToolUseDecision::allow())
}

/// `ADR-0014` §1: Evaluate `manage_task` (`list`/`status`/`kill` allowed cleanly; `send_input`
/// scanned through the full stateless shell pipeline + suppression detector).
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_manage_task_tool(
    tool_name: &str,
    args: &Value,
    ctx: &PathContext<'_>,
    ws_canon: &str,
    home_roots: &[String],
    cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    if !tool_name.trim().eq_ignore_ascii_case("manage_task") {
        return None;
    }
    let Some(map) = args.as_object() else {
        return Some(deny_tier1_invariant(
            "guard.task.invalid-args",
            tool_name,
            "requires structured object arguments",
        ));
    };
    let action = get_str_ci(map, &["Action", "action"])
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    match action.as_str() {
        "list" | "status" | "kill" => Some(PreToolUseDecision::allow()),
        "send_input" => {
            if let Some(input) = get_str_ci(map, &["Input", "input"]) {
                if contains_inline_suppression_comment(input) {
                    return Some(deny_suppression());
                }
                if let Some(dec) = collect_shell_command_phase1_pub(
                    input,
                    tool_name,
                    ctx,
                    None,
                    false,
                    ws_canon,
                    home_roots,
                    cortex_home_opt,
                    candidates,
                ) {
                    return Some(dec);
                }
            }
            if candidates.is_empty() {
                Some(PreToolUseDecision::allow())
            } else {
                // Hand back to caller so Phase 2 grant verification evaluates collected Tier-2 candidates.
                None
            }
        }
        _ => Some(deny_tier1_invariant(
            "guard.task.unknown-action",
            if action.is_empty() { "<empty>" } else { &action },
            "is not an authorized `manage_task` action",
        )),
    }
}

/// `ADR-0014` §1: Evaluate `read_resource` URI targets fail-closed against percent-smuggling,
/// homoglyphs, `file://` protected/secret paths, and custom MCP URI embedded secret segments.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_read_resource_tool(
    tool_name: &str,
    args: &Value,
    ctx: &PathContext<'_>,
    ws_canon: &str,
    home_roots: &[String],
    cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    if !tool_name.trim().eq_ignore_ascii_case("read_resource") {
        return None;
    }
    let Some(map) = args.as_object() else {
        return Some(deny_tier1_invariant(
            "guard.resource.protected-uri",
            tool_name,
            "requires structured object arguments",
        ));
    };
    let Some(raw_uri) = get_str_ci(map, &["Uri", "uri"]).map(str::trim) else {
        return Some(deny_tier1_invariant(
            "guard.resource.protected-uri",
            tool_name,
            "missing required `Uri` parameter",
        ));
    };
    if raw_uri.is_empty() {
        return Some(deny_tier1_invariant(
            "guard.resource.protected-uri",
            "<empty>",
            "empty resource URI is forbidden",
        ));
    }
    if has_percent_encoded_path_smuggling(raw_uri)
        || contains_forbidden_terminal_chars(raw_uri)
        || contains_confusable_path_homoglyph(raw_uri)
    {
        return Some(deny_tier1_invariant(
            "guard.resource.protected-uri",
            raw_uri,
            "contains forbidden percent-encoded traversal/separators, control characters, or homoglyphs",
        ));
    }

    // Strip query (`?...`) and fragment (`#...`).
    let without_frag = raw_uri.split('#').next().unwrap_or(raw_uri);
    let clean_uri = without_frag.split('?').next().unwrap_or(without_frag).trim();
    let low = clean_uri.to_ascii_lowercase();

    let mut path_candidates: Vec<String> = Vec::new();
    if let Some(rest) = low.strip_prefix("file://") {
        let orig_rest = &clean_uri[7..];
        let stripped = if rest.starts_with("localhost/") {
            &orig_rest[9..]
        } else {
            orig_rest
        };
        if stripped.is_empty() {
            return Some(deny_tier1_invariant(
                "guard.resource.protected-uri",
                raw_uri,
                "malformed `file://` resource URI",
            ));
        }
        path_candidates.push(stripped.to_string());
    } else if let Some(scheme_pos) = clean_uri.find("://") {
        let after_scheme = &clean_uri[scheme_pos + 3..];
        // Check embedded path segments after `scheme://authority/...` AND raw `after_scheme`.
        if after_scheme.contains("..") {
            return Some(deny_tier1_invariant(
                "guard.resource.protected-uri",
                raw_uri,
                "contains path traversal in resource URI",
            ));
        }
        if let Some((_, tail_path)) = after_scheme.split_once('/') {
            let trimmed_tail = tail_path.trim_start_matches('/');
            if !trimmed_tail.is_empty() {
                let segs: Vec<&str> = trimmed_tail
                    .split(['/', '\\'])
                    .filter(|s| !s.is_empty() && *s != ".")
                    .collect();
                if is_secret_segments(&segs)
                    || segs.iter().any(|s| {
                        matches!(
                            s.to_ascii_lowercase().as_str(),
                            ".cortex" | ".gemini" | ".pi" | "opencode" | "keychains"
                        ) || s.to_ascii_lowercase().starts_with("oauth")
                    })
                {
                    return Some(deny_tier1_invariant(
                        "guard.resource.protected-uri",
                        raw_uri,
                        "targets a protected secret or governance resource path",
                    ));
                }
                // If the tail looks like an absolute OS path (e.g. `mcp://fs//etc/passwd` or `mcp://fs/Users/.../.env`),
                // evaluate it through `is_secret_or_external_path_ctx`.
                let as_abs = format!("/{trimmed_tail}");
                if is_secret_or_external_path_ctx(trimmed_tail, ctx) {
                    path_candidates.push(trimmed_tail.to_string());
                } else if tail_path.starts_with('/') && is_secret_or_external_path_ctx(&as_abs, ctx)
                {
                    path_candidates.push(as_abs);
                }
            }
        }
    } else {
        // Bare path or relative URI
        path_candidates.push(clean_uri.to_string());
    }

    for cand in &path_candidates {
        if is_secret_or_external_path_ctx(cand, ctx)
            && let Some(dec) = classify_protected_candidate_pub(
                cand,
                "guard.resource.protected-uri",
                GrantCapability::FsRead,
                false,
                ctx,
                ws_canon,
                home_roots,
                cortex_home_opt,
                candidates,
            )
        {
            return Some(dec);
        }
    }
    if candidates.is_empty() {
        Some(PreToolUseDecision::allow())
    } else {
        None
    }
}

/// Open and read a `run_workflow(ScriptPath=...)` file strictly via `O_NOFOLLOW | O_NONBLOCK`,
/// rejecting symlinks, non-regular files, oversized files (`> 256 KiB`), and paths outside
/// authorized workspace scope or verified Antigravity conversation `brain/<convId>/scratch/**`.
fn read_verified_workflow_script_nofollow(
    raw_script_path: &str,
    effective_cwd: &Path,
    harness_opt: Option<HarnessId>,
    payload: &Value,
    ctx: &PathContext<'_>,
    ws_canon: &str,
) -> Result<String, String> {
    let trimmed = raw_script_path.trim();
    if trimmed.is_empty()
        || has_percent_encoded_path_smuggling(trimmed)
        || contains_forbidden_terminal_chars(trimmed)
        || contains_confusable_path_homoglyph(trimmed)
    {
        return Err("ScriptPath contains forbidden encoding, control chars, or homoglyphs".to_string());
    }
    let stripped = cortex_core::grants::strip_file_uri_prefix(trimmed);
    let p = Path::new(stripped);
    if p.components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("ScriptPath forbids `..` traversal components".to_string());
    }

    let in_agy_scratch = is_verified_antigravity_scratch_script_path(
        harness_opt,
        stripped,
        payload,
        ctx.home_dir,
    );

    let abs_path = if p.is_absolute() {
        p.to_path_buf()
    } else {
        effective_cwd.join(p)
    };

    if !in_agy_scratch {
        // Must stay strictly inside workspace and never point to a Tier-1 / Tier-2B secret path.
        if is_secret_or_external_path_ctx(stripped, ctx)
            || is_protected_governance_path_ctx(stripped, ctx)
        {
            return Err(format!(
                "ScriptPath `{}` targets a protected governance, secret, or external path",
                truncate_token(trimmed)
            ));
        }
        let abs_str = normalize_lexical_abs(&abs_path.to_string_lossy().replace('\\', "/"));
        let Some(canon_str) = resolve_kernel_abs_preserving_tail(&abs_str) else {
            return Err("ScriptPath could not be canonically resolved".to_string());
        };
        if strip_path_prefix_ci(&canon_str, ws_canon).is_none() {
            return Err("ScriptPath escapes authorized workspace scope".to_string());
        }
        // Reject symlinks on every workspace-relative ancestor component.
        if let Some(rel) = strip_path_prefix_ci(&abs_str, &ctx.ws_lex)
            .or_else(|| strip_path_prefix_ci(&abs_str, ws_canon))
        {
            let mut cur = ctx
                .ws_canon_path
                .clone()
                .unwrap_or_else(|| ctx.ws_root.to_path_buf());
            let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
            for seg in &parts[..parts.len().saturating_sub(1)] {
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur)
                    .map_err(|_| "ScriptPath ancestor directory is unreadable".to_string())?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err("ScriptPath contains a forbidden symlink ancestor".to_string());
                }
            }
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let file = opts
        .open(&abs_path)
        .map_err(|e| format!("failed opening ScriptPath with O_NOFOLLOW: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed reading ScriptPath metadata: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("ScriptPath must be a regular file".to_string());
    }
    if in_agy_scratch && meta.uid() != current_euid() {
        return Err("Antigravity scratch ScriptPath UID mismatch".to_string());
    }
    if meta.len() > MAX_WORKFLOW_SCRIPT_BYTES {
        return Err(format!(
            "ScriptPath exceeds {} KiB inspection cap",
            MAX_WORKFLOW_SCRIPT_BYTES / 1024
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_WORKFLOW_SCRIPT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed reading ScriptPath contents: {e}"))?;
    if bytes.len() as u64 > MAX_WORKFLOW_SCRIPT_BYTES {
        return Err(format!(
            "ScriptPath exceeds {} KiB inspection cap",
            MAX_WORKFLOW_SCRIPT_BYTES / 1024
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| "ScriptPath must be valid UTF-8 source text".to_string())
}

#[allow(clippy::too_many_arguments)]
fn inspect_workflow_code(
    code: &str,
    tool_name: &str,
    ctx: &PathContext<'_>,
    ws_canon: &str,
    home_roots: &[String],
    cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    if contains_inline_suppression_comment(code) {
        return Some(deny_suppression());
    }
    if let Some(gov) = scan_host_inline_script_governance(code) {
        return Some(PreToolUseDecision::deny_with_diag(
            gov.rule_id,
            gov.matched_token,
            with_rule_prefix(gov.rule_id, &gov.reason),
        ));
    }
    for hit in scan_workflow_script_paths(code, ctx) {
        let shown = truncate_token(&hit.matched_token);
        if let Some(reason_tag) = hit.non_grantable_reason {
            // Allow normal Tier-2B single-file reads to classify via `classify_protected_candidate`,
            // while failing closed on Tier-1, link ops, and inline-script protected targets.
            if reason_tag == "link_op_forbidden" {
                return Some(deny_tier1_invariant(
                    "guard.workflow.script-target",
                    &hit.matched_token,
                    &format!("workflow script performs forbidden link op on `{shown}`"),
                ));
            }
            if let Some(dec) = classify_protected_candidate_pub(
                &hit.matched_token,
                "guard.workflow.script-target",
                if hit.intent == ScanIntent::ReadOnly {
                    GrantCapability::FsRead
                } else {
                    GrantCapability::FsWrite
                },
                hit.is_dir_target,
                ctx,
                ws_canon,
                home_roots,
                cortex_home_opt,
                candidates,
            ) {
                return Some(dec);
            }
            // Inline scripts cannot consume workspace grants cleanly — fail closed!
            return Some(deny_tier1_invariant(
                "guard.workflow.script-target",
                &hit.matched_token,
                &format!("workflow `{tool_name}` script targets protected path `{shown}`"),
            ));
        }
        if let Some(dec) = classify_protected_candidate_pub(
            &hit.matched_token,
            "guard.workflow.script-target",
            GrantCapability::FsWrite,
            hit.is_dir_target,
            ctx,
            ws_canon,
            home_roots,
            cortex_home_opt,
            candidates,
        ) {
            return Some(dec);
        }
    }
    let git_eval = scan_workflow_script_git(code, ctx);
    if let Some(blk) = git_eval.blocked {
        let shown = truncate_token(&blk.matched_token);
        return Some(PreToolUseDecision::deny_with_diag(
            blk.rule_id,
            Some(blk.matched_token),
            format!(
                "POLICY_TAMPER_DETECTED: [rule={}] TIER1_CORTEX_INVARIANT (NON_GRANTABLE_INVARIANT): '{}' {}. Do NOT attempt workarounds; ask the human user to run the command in their terminal.",
                blk.rule_id, shown, blk.reason
            ),
        ));
    }
    None
}

/// `ADR-0014` §1: Fail-closed `run_workflow` evaluator inspecting inline `Script`, `Cwd`,
/// `O_NOFOLLOW`-verified `ScriptPath` file contents (`<= 256 KiB`), and recursive `Args`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_run_workflow_tool(
    harness_opt: Option<HarnessId>,
    tool_name: &str,
    payload: &Value,
    args: &Value,
    ctx: &PathContext<'_>,
    ws_canon: &str,
    home_roots: &[String],
    cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    if !tool_name.trim().eq_ignore_ascii_case("run_workflow") {
        return None;
    }
    let Some(map) = args.as_object() else {
        return Some(deny_tier1_invariant(
            "guard.workflow.invalid-args",
            tool_name,
            "requires structured object arguments",
        ));
    };

    // 1. Validate optional `Cwd`.
    let mut effective_cwd = ctx.ws_root.to_path_buf();
    if let Some(raw_cwd) = get_str_ci(map, &["Cwd", "cwd"]).map(str::trim).filter(|s| !s.is_empty()) {
        if has_percent_encoded_path_smuggling(raw_cwd)
            || contains_forbidden_terminal_chars(raw_cwd)
            || contains_confusable_path_homoglyph(raw_cwd)
            || is_protected_governance_path_ctx(raw_cwd, ctx)
            || is_secret_or_external_path_ctx(raw_cwd, ctx)
        {
            return Some(deny_tier1_invariant(
                "guard.workflow.protected-cwd",
                raw_cwd,
                "cannot set `run_workflow` working directory to a protected, secret, or external path",
            ));
        }
        let cwd_path = Path::new(raw_cwd);
        let abs = if cwd_path.is_absolute() {
            cwd_path.to_path_buf()
        } else {
            ctx.ws_root.join(cwd_path)
        };
        let abs_str = normalize_lexical_abs(&abs.to_string_lossy().replace('\\', "/"));
        let Some(canon_cwd) = resolve_kernel_abs_preserving_tail(&abs_str) else {
            return Some(deny_tier1_invariant(
                "guard.workflow.protected-cwd",
                raw_cwd,
                "working directory could not be canonically resolved",
            ));
        };
        if !eq_path_ci(&canon_cwd, ws_canon) && strip_path_prefix_ci(&canon_cwd, ws_canon).is_none() {
            return Some(deny_tier1_invariant(
                "guard.workflow.protected-cwd",
                raw_cwd,
                "working directory escapes authorized workspace scope",
            ));
        }
        effective_cwd = abs;
    }

    // 2. Inspect inline `Script`.
    if let Some(script) = get_str_ci(map, &["Script", "script"])
        && !script.trim().is_empty()
        && let Some(dec) = inspect_workflow_code(
            script,
            tool_name,
            ctx,
            ws_canon,
            home_roots,
            cortex_home_opt,
            candidates,
        )
    {
        return Some(dec);
    }

    // 3. Validate and read `ScriptPath` strictly with `O_NOFOLLOW | O_NONBLOCK` (`<= 256 KiB`),
    //    then run the identical scanners over its contents.
    if let Some(script_path) =
        get_str_ci(map, &["ScriptPath", "script_path", "scriptPath"]).map(str::trim)
        && !script_path.is_empty()
    {
        let content = match read_verified_workflow_script_nofollow(
            script_path,
            &effective_cwd,
            harness_opt,
            payload,
            ctx,
            ws_canon,
        ) {
            Ok(c) => c,
            Err(reason) => {
                return Some(deny_tier1_invariant(
                    "guard.workflow.script-path",
                    script_path,
                    &reason,
                ));
            }
        };
        if let Some(dec) = inspect_workflow_code(
            &content,
            tool_name,
            ctx,
            ws_canon,
            home_roots,
            cortex_home_opt,
            candidates,
        ) {
            return Some(dec);
        }
    }

    // 4. Recursively scan `Args` for embedded protected paths, URIs, suppressions, or commands.
    if let Some(wf_args) = map.get("Args").or_else(|| map.get("args")) {
        let (mut targets, mut dir_targets, mut contents, mut patch_texts, mut shell_cmds) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let _ = collect_file_targets_and_contents_with_cmds(
            "run_workflow_args",
            wf_args,
            false,
            &mut targets,
            &mut dir_targets,
            &mut contents,
            &mut patch_texts,
            &mut shell_cmds,
            &ctx.policy,
        );
        if contents
            .iter()
            .any(|c| contains_inline_suppression_comment(c))
        {
            return Some(deny_suppression());
        }
        if let Some(dec) = collect_file_and_dir_phase1_pub(
            harness_opt,
            &targets,
            &dir_targets,
            tool_name,
            payload,
            !shell_cmds.is_empty(),
            false,
            ctx,
            ws_canon,
            home_roots,
            cortex_home_opt,
            candidates,
        ) {
            return Some(dec);
        }
        for cmd in &shell_cmds {
            if let Some(dec) = collect_shell_command_phase1_pub(
                cmd,
                tool_name,
                ctx,
                None,
                false,
                ws_canon,
                home_roots,
                cortex_home_opt,
                candidates,
            ) {
                return Some(dec);
            }
        }
    }

    if candidates.is_empty() {
        Some(PreToolUseDecision::allow())
    } else {
        None
    }
}

/// `ADR-0014` §2: Zero-I/O fail-closed defense against hidden directory secret sweeps and
/// explicit/obfuscated secret-targeted search globs (`guard.search.secret-sweep`).
pub(crate) fn evaluate_read_only_search_sweep(
    tool_name: &str,
    args: &Value,
    ctx: &PathContext<'_>,
) -> Option<PreToolUseDecision> {
    if !is_read_only_search_tool_name(tool_name) {
        return None;
    }
    let map = args.as_object()?;
    let include_hidden = ["IncludeHidden", "include_hidden", "includeHidden", "hidden"]
        .iter()
        .any(|k| map.get(*k) == Some(&Value::Bool(true)));

    fn collect_glob_strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
        if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            out.push(s);
        } else if let Some(arr) = v.as_array() {
            for item in arr {
                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    out.push(s);
                }
            }
        }
    }

    let mut file_globs: Vec<&str> = Vec::new();
    for k in [
        "Includes",
        "includes",
        "Include",
        "include",
        "glob",
        "Glob",
        "file_glob",
        "fileGlob",
        "extensions",
        "Extensions",
    ] {
        if let Some(v) = map.get(k) {
            collect_glob_strings(v, &mut file_globs);
        }
    }
    // Distinguish filename-pattern tools (`find_by_name`, `glob`, `find`) from content-regex
    // `pattern`/`Query` on `grep`/`grep_search` (`ADR-0014` §2).
    if is_filename_pattern_search_tool(tool_name) {
        for k in ["Pattern", "pattern", "Name", "name", "FilePattern", "file_pattern"] {
            if let Some(v) = map.get(k) {
                collect_glob_strings(v, &mut file_globs);
            }
        }
    }

    // 1. Always reject explicit or obfuscated globs targeting Tier-2B secret filenames.
    for g in &file_globs {
        if is_secret_targeted_glob_pattern(g) {
            let shown = truncate_token(g);
            return Some(PreToolUseDecision::deny_with_diag(
                "guard.search.secret-sweep",
                Some((*g).to_string()),
                format!(
                    "POLICY_TAMPER_DETECTED: [rule=guard.search.secret-sweep] TIER2_SENSITIVE_BREAK_GLASS: read-only search tool '{tool_name}' pattern '{shown}' targets protected Tier-2B secret files. Do NOT attempt search-based secret sweeps; ask the human user or request a single-file break-glass grant via `cortex_request_access`."
                ),
            ));
        }
    }

    // 2. When `IncludeHidden == true`, fail closed with ZERO `read_dir` walks unless searching a
    //    single verified non-secret regular file OR strictly restricting `Includes` to explicit
    //    non-secret source/doc extensions (excluding `*.yml`, `*.yaml`, `*.json`, `*.toml`, etc.).
    if include_hidden {
        let mut search_paths: Vec<&str> = Vec::new();
        for k in [
            "SearchPath",
            "search_path",
            "searchPath",
            "SearchDirectory",
            "search_directory",
            "searchDirectory",
            "path",
            "Path",
            "dir",
            "directory",
            "root",
        ] {
            if let Some(s) = map.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                search_paths.push(s);
            }
        }

        let single_verified_non_secret_file = search_paths.len() == 1 && {
            let target = search_paths[0];
            if is_secret_or_external_path_ctx(target, ctx) {
                false
            } else {
                let p = Path::new(cortex_core::grants::strip_file_uri_prefix(target));
                let abs = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    ctx.ws_root.join(p)
                };
                fs::symlink_metadata(&abs)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            }
        };

        let all_safe_extensions = !file_globs.is_empty()
            && file_globs
                .iter()
                .all(|g| is_safe_hidden_search_extension_glob(g));

        if !single_verified_non_secret_file && !all_safe_extensions {
            let shown = search_paths
                .first()
                .copied()
                .map(truncate_token)
                .unwrap_or_else(|| ".".to_string());
            return Some(PreToolUseDecision::deny_with_diag(
                "guard.search.secret-sweep",
                Some(shown.clone()),
                format!(
                    "POLICY_TAMPER_DETECTED: [rule=guard.search.secret-sweep] TIER2_SENSITIVE_BREAK_GLASS: hidden-file directory sweep via '{tool_name}' on '{shown}' (IncludeHidden=true) is blocked without explicit non-secret source/doc extension filters (e.g. `*.rs`, `*.ts`, `*.md`). Do NOT attempt hidden directory secret sweeps."
                ),
            ));
        }
    }

    None
}
