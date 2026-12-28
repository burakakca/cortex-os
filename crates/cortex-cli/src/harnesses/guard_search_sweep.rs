//! `ADR-0014` §2 zero-I/O fail-closed read-only search secret-sweep defense
//! (`guard.search.secret-sweep`).

#![forbid(unsafe_code)]

use crate::harnesses::guard_core::PreToolUseDecision;
use crate::harnesses::guard_core_denials::{DenialKind, deny_guardrail_guidance, truncate_token};
use crate::harnesses::patch_shell_scan::{
    is_safe_hidden_search_extension_glob, is_secret_targeted_glob_pattern,
};
use crate::harnesses::path_policy::{PathContext, is_secret_or_external_path_ctx};
use serde_json::Value;
use std::fs;
use std::path::Path;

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
            return Some(PreToolUseDecision::deny_typed(
                DenialKind::SecurityBlock {
                    blocked_by: "tier2_grant_required",
                    recommended_human_command: Some(
                        "cortex grant approve <REQUEST_ID> --ack-secret-risk",
                    ),
                },
                "guard.search.secret-sweep",
                Some((*g).to_string()),
                format!(
                    "TIER2_SENSITIVE_BREAK_GLASS: read-only search tool '{tool_name}' pattern '{shown}' targets protected Tier-2B secret files. Do NOT attempt search-based secret sweeps; ask the human user or request a single-file break-glass grant via `cortex_request_access`."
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
            if let Some(s) = map
                .get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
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
            return Some(deny_guardrail_guidance(
                "guard.search.secret-sweep",
                Some(shown.clone()),
                &format!(
                    "hidden-file directory search via '{tool_name}' on '{shown}' (IncludeHidden=true) requires explicit non-secret source/doc extension filters"
                ),
                "Set IncludeHidden=false, or restrict Includes to explicit source/doc extensions (e.g. '*.rs', '*.ts', '*.md').",
            ));
        }
    }

    None
}
