//! Core stateless 5-harness protected-path guard and `< 15 ms` `PreToolUse` payload evaluator
//! (`MP-V33-07`, `GAP-02`, `GAP-07`, `GAP-09`, Seraph Hygiene Fix).

#![forbid(unsafe_code)]

use crate::harnesses::antigravity::is_verified_antigravity_artifact_target;
use crate::harnesses::patch_shell_scan::collect_file_targets_and_contents;
pub use crate::harnesses::patch_shell_scan::{
    contains_inline_suppression, detect_forbidden_governance_shell_bypass,
    extract_run_command_string, extract_unified_patch_target_paths,
    find_protected_shell_command_target, scan_command_subtokens,
};
use crate::harnesses::path_namei::{
    check_rel_with_ancestors, extract_abs_workspace_rel, normalize_lexical_abs,
    normalize_lexical_rel, rejects_raw_ancestor_symlinks_before_dotdot,
    resolve_kernel_abs_preserving_tail,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

const PROTECTED_DIRS: &[&str] = &[
    ".git",
    ".cortex",
    "_cortex",
    "_genesis",
    ".agents",
    ".agent",
    "_agents",
    "_agent",
    ".antigravity-plugin",
    ".gemini-plugin",
    ".claude-plugin",
    ".claude",
    ".cursor",
    ".opencode",
    ".pi",
    ".gemini",
    ".cortex-pack",
    ".container-use",
    "profiles",
    "scripts",
    "toolchains",
];

/// Resolve the target repository directory from Antigravity hook JSON (`stdin.cwd` -> `workspacePaths[0]`).
/// Never falls back to `Path::new(".")`.
pub fn effective_hook_workspace<'a>(
    stdin_cwd: Option<&'a str>,
    workspace_paths: &'a [String],
) -> Option<&'a Path> {
    if let Some(raw) = stdin_cwd {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(Path::new(trimmed));
        }
    }
    workspace_paths
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .map(Path::new)
}

fn is_protected_segments(segs: &[&str]) -> bool {
    if segs
        .iter()
        .any(|seg| PROTECTED_DIRS.iter().any(|p| seg.eq_ignore_ascii_case(p)))
    {
        return true;
    }
    if segs
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case(".github") && w[1].eq_ignore_ascii_case("workflows"))
    {
        return true;
    }
    if let Some(last) = segs.last() {
        let low = last.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "gemini.md"
                | "agents.md"
                | "claude.md"
                | ".mcp.json"
                | "opencode.json"
                | "opencode.jsonc"
                | "gemini-extension.json"
                | ".srt-settings.json"
                | "toolchains.lock.json"
                | ".env"
        ) || low.starts_with(".env.")
        {
            return true;
        }
    }
    false
}

fn is_protected_home_rel_segments(segs: &[String]) -> bool {
    let Some(first) = segs.first() else {
        return true;
    };
    if first.eq_ignore_ascii_case(".gemini")
        || first.eq_ignore_ascii_case(".cortex")
        || first.eq_ignore_ascii_case(".pi")
    {
        return true;
    }
    first.eq_ignore_ascii_case(".config")
        && segs
            .get(1)
            .is_some_and(|s| s.eq_ignore_ascii_case("opencode"))
}

fn check_canon_abs_against_workspace(abs_canon: &str, ws_canon: &str) -> bool {
    if abs_canon == ws_canon {
        return false;
    }
    let prefix = if ws_canon == "/" {
        "/".to_string()
    } else {
        format!("{ws_canon}/")
    };
    let Some(rel_after_ws) = abs_canon.strip_prefix(&prefix) else {
        return true;
    };
    let Some(canon_segs) = normalize_lexical_rel(rel_after_ws) else {
        return true;
    };
    let refs: Vec<&str> = canon_segs.iter().map(String::as_str).collect();
    is_protected_segments(&refs)
}

/// Detect protected governance, 5-harness config/plugin, `.env*`, `~/.gemini/**`, `~/.cortex/**`,
/// `~/.config/opencode/**`, `~/.pi/**`, symlink+`..` traversal, and out-of-workspace targets.
pub fn is_protected_governance_path(
    raw_target: &str,
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
) -> bool {
    let norm = raw_target.trim().replace('\\', "/");
    if norm.is_empty() {
        return false;
    }

    if norm == "~" || norm.starts_with("~/") {
        let after_tilde = norm.strip_prefix("~/").unwrap_or("");
        if after_tilde.is_empty() {
            return true;
        }
        let Some(segs) = normalize_lexical_rel(after_tilde) else {
            return true;
        };
        if is_protected_home_rel_segments(&segs) {
            return true;
        }
        let Some(home) = home_dir_opt else {
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            return is_protected_segments(&refs);
        };
        let mut expanded = normalize_lexical_abs(&home.to_string_lossy().replace('\\', "/"));
        expanded.push('/');
        expanded.push_str(after_tilde);
        return is_protected_governance_path(&expanded, workspace_root, home_dir_opt);
    }

    let ws_lex = normalize_lexical_abs(&workspace_root.to_string_lossy().replace('\\', "/"));
    let ws_canon = fs::canonicalize(workspace_root)
        .ok()
        .map(|c| normalize_lexical_abs(&c.to_string_lossy().replace('\\', "/")));

    if norm.starts_with('/') {
        let abs_lex = normalize_lexical_abs(&norm);
        let abs_canon = resolve_kernel_abs_preserving_tail(&norm);

        if let Some(home) = home_dir_opt {
            let mut home_roots =
                vec![normalize_lexical_abs(&home.to_string_lossy().replace('\\', "/"))];
            if let Ok(c) = fs::canonicalize(home) {
                home_roots.push(normalize_lexical_abs(&c.to_string_lossy().replace('\\', "/")));
            }
            for cand in [Some(&abs_lex), abs_canon.as_ref()].into_iter().flatten() {
                for hr in &home_roots {
                    let prefix = if hr == "/" {
                        "/".to_string()
                    } else {
                        format!("{hr}/")
                    };
                    if cand == hr {
                        return true;
                    }
                    if let Some(rest) = cand.strip_prefix(&prefix) {
                        let Some(segs) = normalize_lexical_rel(rest) else {
                            return true;
                        };
                        if is_protected_home_rel_segments(&segs) {
                            return true;
                        }
                    }
                }
            }
        }

        if let (Some(ac), Some(wc)) = (abs_canon.as_deref(), ws_canon.as_deref()) {
            if check_canon_abs_against_workspace(ac, wc) {
                return true;
            }
        }

        let Some((base_ws, rel_str)) = extract_abs_workspace_rel(
            &norm,
            &abs_lex,
            abs_canon.as_deref(),
            workspace_root,
            &ws_lex,
            ws_canon.as_deref(),
        ) else {
            return true;
        };
        let Some(segs) = normalize_lexical_rel(&rel_str) else {
            return true;
        };
        return check_rel_with_ancestors(base_ws, segs, 0, &is_protected_segments);
    }

    if rejects_raw_ancestor_symlinks_before_dotdot(workspace_root, &norm) {
        return true;
    }
    if let Some(wc) = ws_canon.as_deref() {
        let joined_abs = format!("{wc}/{}", norm.trim_start_matches('/'));
        if let Some(ac) = resolve_kernel_abs_preserving_tail(&joined_abs) {
            if check_canon_abs_against_workspace(&ac, wc) {
                return true;
            }
        }
    }
    let Some(segs) = normalize_lexical_rel(&norm) else {
        return true;
    };
    check_rel_with_ancestors(workspace_root, segs, 0, &is_protected_segments)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreToolUseDecision {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl PreToolUseDecision {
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
}

/// Stateless `< 15 ms` `PreToolUse` evaluator (`0` SQLite/model opens).
pub fn evaluate_pre_tool_use_payload(
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> PreToolUseDecision {
    let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
    let ws_paths: Vec<String> = payload
        .get("workspacePaths")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let Some(ws_root) = effective_hook_workspace(stdin_cwd, &ws_paths).or(fallback_workspace)
    else {
        return PreToolUseDecision::allow();
    };

    let tool_obj = payload.get("toolCall").unwrap_or(payload);
    let tool_name = tool_obj
        .get("name")
        .or_else(|| payload.get("toolName"))
        .or_else(|| payload.get("tool_name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let args = tool_obj
        .get("args")
        .or_else(|| tool_obj.get("arguments"))
        .or_else(|| payload.get("toolInput"))
        .or_else(|| payload.get("tool_input"))
        .unwrap_or(tool_obj);

    let mut targets = Vec::new();
    let mut dir_targets = Vec::new();
    let mut contents = Vec::new();
    let mut patch_texts = Vec::new();
    collect_file_targets_and_contents(
        args,
        &mut targets,
        &mut dir_targets,
        &mut contents,
        &mut patch_texts,
    );

    let mut extracted_patch_paths: Vec<String> = Vec::new();
    for &p_txt in &patch_texts {
        match extract_unified_patch_target_paths(p_txt) {
            Ok(found) => {
                if found.is_empty() && targets.is_empty() {
                    return PreToolUseDecision::deny(
                        "POLICY_TAMPER_DETECTED: patch/diff payload missing target file headers. Do NOT attempt workarounds; ask the human user to apply changes in their terminal.",
                    );
                }
                extracted_patch_paths.extend(found);
            }
            Err(reason) => return PreToolUseDecision::deny(reason),
        }
    }

    let mut all_file_targets: Vec<&str> = targets;
    for p in &extracted_patch_paths {
        all_file_targets.push(p.as_str());
    }

    let has_shell_cmd = extract_run_command_string(args).is_some();
    for &t in &all_file_targets {
        if !has_shell_cmd
            && is_verified_antigravity_artifact_target(t, tool_name, payload, home_dir_opt)
        {
            continue;
        }
        if is_protected_governance_path(t, ws_root, home_dir_opt) {
            return PreToolUseDecision::deny(format!(
                "POLICY_TAMPER_DETECTED: protected governance or secret path '{t}' cannot be modified by agent tools. Do NOT attempt shell, script, or symlink workarounds; stop and ask the human user to run the required command in their terminal."
            ));
        }
    }
    for &d in &dir_targets {
        if is_protected_governance_path(d, ws_root, home_dir_opt) {
            return PreToolUseDecision::deny(format!(
                "POLICY_TAMPER_DETECTED: protected governance directory '{d}' cannot be targeted by agent tools. Do NOT attempt workarounds; ask the human user to run the command in their terminal."
            ));
        }
    }

    let is_pure_markdown_prose = !all_file_targets.is_empty()
        && all_file_targets
            .iter()
            .all(|t| cortex_core::is_markdown_prose_path(t));

    if !is_pure_markdown_prose {
        for c in contents {
            if contains_inline_suppression(c) {
                return PreToolUseDecision::deny(concat!(
                    "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: inline // cortex",
                    "-ignore and // ast-grep",
                    "-ignore comments are forbidden without human approval. Do NOT attempt workarounds; fix the underlying code defect or ask the human user for review."
                ));
            }
        }
    }

    if let Some(cmd_str) = extract_run_command_string(args) {
        if contains_inline_suppression(cmd_str) {
            return PreToolUseDecision::deny(
                "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: shell command attempts to inject an inline suppression comment. Do NOT attempt workarounds; fix the underlying code defect.",
            );
        }
        if let Some(gov_reason) = detect_forbidden_governance_shell_bypass(cmd_str) {
            return PreToolUseDecision::deny(gov_reason);
        }
        let cmd_lower = cmd_str.to_ascii_lowercase();
        for env_pat in [
            "$home/.gemini",
            "${home}/.gemini",
            "$home/.cortex",
            "${home}/.cortex",
            "$home/.pi",
            "${home}/.pi",
            "$home/.config/opencode",
            "${home}/.config/opencode",
            "$xdg_config_home/opencode",
            "${xdg_config_home}/opencode",
        ] {
            if cmd_lower.contains(env_pat) {
                return PreToolUseDecision::deny(
                    "POLICY_TAMPER_DETECTED: shell command references a protected $HOME governance or harness directory. Do NOT attempt workarounds; ask the human user to run the command in their terminal.",
                );
            }
        }
        if let Some(hit) = find_protected_shell_command_target(cmd_str, ws_root, home_dir_opt) {
            return PreToolUseDecision::deny(format!(
                "POLICY_TAMPER_DETECTED: command '{tool_name}' targets protected governance path '{hit}'. Do NOT attempt workarounds; stop and ask the human user to run the required command in their terminal."
            ));
        }
    }

    PreToolUseDecision::allow()
}
