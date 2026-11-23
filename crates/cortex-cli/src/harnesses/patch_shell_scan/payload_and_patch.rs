//! Tool-argument target/content extraction, unified diff hunk header parser, and
//! boundary-aware single/multi-line inline suppression comment detection.

#![forbid(unsafe_code)]

use serde_json::Value;

const INLINE_SUPPRESS_TOK_CORTEX: &str = concat!("cortex-", "ignore");
const INLINE_SUPPRESS_TOK_AST_GREP: &str = concat!("ast-grep-", "ignore");
const MAX_JSON_COLLECT_DEPTH: usize = 8;

/// Extract the command line string from `run_command`-style tool arguments
/// (`"CommandLine" | "command" | "cmd" | "script"`).
pub fn extract_run_command_string(args: &Value) -> Option<&str> {
    ["CommandLine", "command", "cmd", "script"]
        .into_iter()
        .find_map(|k| args.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()))
}

/// Detect forbidden inline AST/policy suppression directives (case-insensitive).
pub fn contains_inline_suppression(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains(INLINE_SUPPRESS_TOK_CORTEX) || lower.contains(INLINE_SUPPRESS_TOK_AST_GREP)
}

/// Detect forbidden inline AST/policy suppression directives when inside a single-line comment
/// (`//`, `#`, `-- `) or multi-line block comment (`/* ... */`, `<!-- ... -->`) at syntactic
/// boundaries (ignoring `://` URL schemes and `--flag` options).
pub fn contains_inline_suppression_comment(text: &str) -> bool {
    cortex_core::text_has_inline_suppression_comment(text)
}

fn parse_patch_hunk_range_count(spec: &str) -> Option<usize> {
    if let Some((start, count)) = spec.split_once(',') {
        let _ = start.parse::<usize>().ok()?;
        count.parse::<usize>().ok()
    } else {
        let _ = spec.parse::<usize>().ok()?;
        Some(1)
    }
}

fn parse_patch_unified_hunk_counts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let end_idx = rest.find(" @@")?;
    let (old_spec, new_spec) = rest[..end_idx].split_once(" +")?;
    Some((parse_patch_hunk_range_count(old_spec)?, parse_patch_hunk_range_count(new_spec)?))
}

fn push_patch_path(paths: &mut Vec<String>, hdr: &str, allow_p1_strip: bool) {
    let trimmed = hdr.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return;
    }
    if !paths.iter().any(|p| p == trimmed) {
        paths.push(trimmed.to_string());
    }
    // Check `-p1` stripped path for ANY non-absolute `prefix/rest` on unified diff headers
    // (`--- `, `+++ `, `diff --git `) while keeping `*** Update File: ...` unstripped (`allow_p1_strip = false`).
    if allow_p1_strip
        && !trimmed.starts_with(['/', '~'])
        && let Some((_, rest)) = trimmed.split_once('/')
        && !rest.is_empty()
        && !paths.iter().any(|p| p == rest)
    {
        paths.push(rest.to_string());
    }
}

/// Extract hunk-aware file target paths from unified diff / patch payloads.
/// Denies quoted `"..."` path headers fail-closed (`POLICY_TAMPER_DETECTED`).
pub fn extract_unified_patch_target_paths(patch_text: &str) -> Result<Vec<String>, &'static str> {
    let mut paths = Vec::new();
    let (mut rem_old, mut rem_new) = (0usize, 0usize);

    for raw_line in patch_text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if rem_old > 0 || rem_new > 0 {
            if line.starts_with('\\') { continue; }
            if line.starts_with('+') && rem_new > 0 { rem_new -= 1; continue; }
            if line.starts_with('-') && rem_old > 0 { rem_old -= 1; continue; }
            if line.starts_with(' ') && rem_old > 0 && rem_new > 0 { rem_old -= 1; rem_new -= 1; continue; }
            if line.starts_with("diff --git ") || line.starts_with("@@ -") { rem_old = 0; rem_new = 0; }
        }
        if let Some((old_cnt, new_cnt)) = parse_patch_unified_hunk_counts(line) {
            rem_old = old_cnt;
            rem_new = new_cnt;
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ").or_else(|| line.strip_prefix("+++ ")) {
            let hdr = rest.split('\t').next().unwrap_or(rest);
            if hdr.contains('"') {
                return Err(
                    "POLICY_TAMPER_DETECTED: quoted file path header in unified patch/diff is forbidden. Do NOT attempt workarounds; ask the human user to apply governance changes in their terminal.",
                );
            }
            push_patch_path(&mut paths, hdr, true);
            if let Some(first_tok) = hdr.split_whitespace().next() && first_tok != hdr.trim() {
                push_patch_path(&mut paths, first_tok, true);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if rest.contains('"') {
                return Err(
                    "POLICY_TAMPER_DETECTED: quoted file path header in diff --git is forbidden. Do NOT attempt workarounds; ask the human user to apply governance changes in their terminal.",
                );
            }
            if let Some((left, right)) = rest.split_once(" b/") {
                push_patch_path(&mut paths, left, true);
                push_patch_path(&mut paths, right, true);
            } else {
                let mut parts = rest.split_whitespace();
                if let (Some(left), Some(right), None) = (parts.next(), parts.next(), parts.next()) {
                    push_patch_path(&mut paths, left, true);
                    push_patch_path(&mut paths, right, true);
                }
            }
            continue;
        }
        for prefix in [
            "rename from ", "rename to ", "copy from ", "copy to ",
            "*** Update File: ", "*** Add File: ", "*** Delete File: ", "*** Move to: ",
        ] {
            if let Some(rest) = line.strip_prefix(prefix) {
                if rest.contains('"') {
                    return Err(
                        "POLICY_TAMPER_DETECTED: quoted file path header in patch metadata is forbidden. Do NOT attempt workarounds; ask the human user to apply governance changes in their terminal.",
                    );
                }
                push_patch_path(&mut paths, rest, false);
            }
        }
    }
    Ok(paths)
}

fn collect_inner<'a>(
    val: &'a Value,
    depth: usize,
    targets: &mut Vec<&'a str>,
    dir_targets: &mut Vec<&'a str>,
    contents: &mut Vec<&'a str>,
    patch_texts: &mut Vec<&'a str>,
) {
    if depth > MAX_JSON_COLLECT_DEPTH {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_inner(item, depth + 1, targets, dir_targets, contents, patch_texts);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let ks = k.as_str();
                if let Some(s) = v.as_str() {
                    if matches!(
                        ks,
                        "Path" | "TargetFile" | "FilePath" | "file_path" | "target_file" | "path"
                            | "filePath" | "filename" | "file" | "notebook_path" | "AbsolutePath"
                            | "TargetPath" | "source" | "destination" | "dest" | "src_path"
                            | "dest_path" | "old_path" | "new_path" | "uri"
                    ) && !s.trim().is_empty()
                    {
                        targets.push(s);
                    }
                    if matches!(
                        ks,
                        "dir_path" | "directory" | "cwd_override" | "dirPath" | "folder"
                            | "SearchPath" | "DirectoryPath"
                    ) && !s.trim().is_empty()
                    {
                        dir_targets.push(s);
                    }
                    if matches!(
                        ks,
                        "Content" | "Replacement" | "ReplacementContent" | "content"
                            | "replacement" | "new_str" | "new_string" | "newString"
                            | "new_source" | "newText" | "CodeContent" | "patch" | "patchText"
                            | "diff" | "unified_diff"
                    ) {
                        contents.push(s);
                    }
                    if matches!(ks, "patch" | "patchText" | "diff" | "unified_diff")
                        && !s.trim().is_empty()
                    {
                        patch_texts.push(s);
                    }
                } else if let Value::Array(arr) = v {
                    if matches!(ks, "paths" | "files" | "file_paths" | "target_files") {
                        for item in arr {
                            if let Some(s) = item.as_str() && !s.trim().is_empty() {
                                targets.push(s);
                            }
                        }
                    }
                    collect_inner(v, depth + 1, targets, dir_targets, contents, patch_texts);
                } else if v.is_object() {
                    collect_inner(v, depth + 1, targets, dir_targets, contents, patch_texts);
                }
            }
        }
        _ => {}
    }
}

pub fn collect_file_targets_and_contents<'a>(
    args: &'a Value,
    targets: &mut Vec<&'a str>,
    dir_targets: &mut Vec<&'a str>,
    contents: &mut Vec<&'a str>,
    patch_texts: &mut Vec<&'a str>,
) {
    collect_inner(args, 0, targets, dir_targets, contents, patch_texts);
}