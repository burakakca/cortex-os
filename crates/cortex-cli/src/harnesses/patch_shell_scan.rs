//! Stateless shell subtoken scanner (`GAP-02` & `GAP-07`), unified patch hunk parser,
//! and inline suppression directive detector (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL`).

#![forbid(unsafe_code)]

use crate::harnesses::guard_core::is_protected_governance_path;
use serde_json::Value;
use std::path::Path;

const INLINE_SUPPRESS_TOK_CORTEX: &str = concat!("cortex", "-ignore");
const INLINE_SUPPRESS_TOK_AST_GREP: &str = concat!("ast-grep", "-ignore");

/// Extract the command line string from `run_command`-style tool arguments
/// (`"CommandLine" | "command" | "cmd" | "script"`).
pub fn extract_run_command_string(args: &Value) -> Option<&str> {
    for key in ["CommandLine", "command", "cmd", "script"] {
        if let Some(s) = args.get(key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

/// Detect forbidden inline AST/policy suppression directives (case-insensitive).
pub fn contains_inline_suppression(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains(INLINE_SUPPRESS_TOK_CORTEX) || lower.contains(INLINE_SUPPRESS_TOK_AST_GREP)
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
    let header_body = &rest[..end_idx];
    let (old_spec, new_spec) = header_body.split_once(" +")?;
    Some((
        parse_patch_hunk_range_count(old_spec)?,
        parse_patch_hunk_range_count(new_spec)?,
    ))
}

/// Extract hunk-aware file target paths from unified diff / patch payloads.
/// Denies quoted `"..."` path headers fail-closed (`POLICY_TAMPER_DETECTED`).
pub fn extract_unified_patch_target_paths(patch_text: &str) -> Result<Vec<String>, &'static str> {
    let mut paths = Vec::new();
    let mut remaining_hunk_old = 0usize;
    let mut remaining_hunk_new = 0usize;

    for raw_line in patch_text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if remaining_hunk_old > 0 || remaining_hunk_new > 0 {
            if line.starts_with('\\') {
                continue;
            }
            if line.starts_with('+') && remaining_hunk_new > 0 {
                remaining_hunk_new -= 1;
                continue;
            }
            if line.starts_with('-') && remaining_hunk_old > 0 {
                remaining_hunk_old -= 1;
                continue;
            }
            if line.starts_with(' ') && remaining_hunk_old > 0 && remaining_hunk_new > 0 {
                remaining_hunk_old -= 1;
                remaining_hunk_new -= 1;
                continue;
            }
            if line.starts_with("diff --git ") || line.starts_with("@@ -") {
                remaining_hunk_old = 0;
                remaining_hunk_new = 0;
            }
        }

        if let Some((old_cnt, new_cnt)) = parse_patch_unified_hunk_counts(line) {
            remaining_hunk_old = old_cnt;
            remaining_hunk_new = new_cnt;
            continue;
        }

        if let Some(rest) = line
            .strip_prefix("--- ")
            .or_else(|| line.strip_prefix("+++ "))
        {
            let hdr = rest.split('\t').next().unwrap_or(rest);
            if hdr.contains('"') {
                return Err(
                    "POLICY_TAMPER_DETECTED: quoted file path header in unified patch/diff is forbidden. Do NOT attempt workarounds; ask the human user to apply governance changes in their terminal.",
                );
            }
            if hdr.trim() != "/dev/null" && !hdr.trim().is_empty() {
                let cleaned = hdr
                    .strip_prefix("a/")
                    .or_else(|| hdr.strip_prefix("b/"))
                    .unwrap_or(hdr);
                paths.push(cleaned.to_string());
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
                let left_clean = left.strip_prefix("a/").unwrap_or(left);
                for cand in [left_clean, right] {
                    if cand.trim() != "/dev/null" && !cand.trim().is_empty() {
                        paths.push(cand.to_string());
                    }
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
                if rest.trim() != "/dev/null" && !rest.trim().is_empty() {
                    paths.push(rest.to_string());
                }
            }
        }
    }

    Ok(paths)
}

pub fn collect_file_targets_and_contents<'a>(
    args: &'a Value,
    targets: &mut Vec<&'a str>,
    dir_targets: &mut Vec<&'a str>,
    contents: &mut Vec<&'a str>,
    patch_texts: &mut Vec<&'a str>,
) {
    for key in [
        "Path", "TargetFile", "FilePath", "file_path", "target_file", "path", "filePath", "notebook_path",
    ] {
        if let Some(s) = args.get(key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                targets.push(s);
            }
        }
    }
    for key in ["dir_path", "directory", "cwd_override"] {
        if let Some(s) = args.get(key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                dir_targets.push(s);
            }
        }
    }
    for key in [
        "Content", "Replacement", "content", "replacement", "new_str", "new_string",
        "newString", "new_source", "newText", "CodeContent", "patch", "diff", "unified_diff",
    ] {
        if let Some(s) = args.get(key).and_then(Value::as_str) {
            contents.push(s);
        }
    }
    for key in ["patch", "diff", "unified_diff"] {
        if let Some(s) = args.get(key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                patch_texts.push(s);
            }
        }
    }
    for arr_key in ["ReplacementChunks", "edits", "changes", "files"] {
        if let Some(arr) = args.get(arr_key).and_then(Value::as_array) {
            for item in arr {
                collect_file_targets_and_contents(item, targets, dir_targets, contents, patch_texts);
            }
        }
    }
}

fn is_http_or_https_url(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    low.starts_with("http://") || low.starts_with("https://")
}

fn is_benign_system_token(cleaned: &str, is_command_pos: bool) -> bool {
    if cleaned.is_empty()
        || is_http_or_https_url(cleaned)
        || matches!(cleaned, "/dev/null" | "/dev/stdout" | "/dev/stderr")
    {
        return true;
    }
    if is_command_pos {
        for sys_prefix in ["/bin/", "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/", "/sbin/"] {
            if cleaned.starts_with(sys_prefix) && !cleaned.contains("..") {
                return true;
            }
        }
    }
    false
}

fn looks_like_shell_path_candidate(cleaned: &str) -> bool {
    if cleaned.contains('/')
        || cleaned.contains('\\')
        || cleaned.starts_with('.')
        || cleaned.starts_with('~')
        || cleaned.starts_with('_')
    {
        return true;
    }
    matches!(
        cleaned.to_ascii_lowercase().as_str(),
        "gemini.md" | "agents.md" | "claude.md" | ".mcp.json" | "opencode.json"
            | "opencode.jsonc" | "gemini-extension.json" | ".srt-settings.json"
            | "toolchains.lock.json" | "profiles" | "scripts" | "toolchains"
    )
}

/// Tokenize a shell/script `CommandLine` into `(subtoken, is_command_position)` pairs.
pub fn scan_command_subtokens(cmd_str: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut at_cmd_start = true;
    let mut next_is_redir = false;

    let flush = |buf: &mut String,
                 at_cmd_start: &mut bool,
                 next_is_redir: &mut bool,
                 is_env_lhs: bool,
                 out: &mut Vec<(String, bool)>| {
        if buf.is_empty() {
            return;
        }
        let tok = std::mem::take(buf);
        if is_env_lhs {
            out.push((tok, false));
            return;
        }
        let is_cmd = *at_cmd_start && !*next_is_redir;
        *next_is_redir = false;
        if is_cmd {
            let base = tok.rsplit('/').next().unwrap_or(tok.as_str());
            let keep_cmd_pos = matches!(
                base,
                "env" | "command" | "exec" | "nohup" | "time" | "nice" | "sudo"
            );
            *at_cmd_start = keep_cmd_pos;
        }
        out.push((tok, is_cmd));
    };

    for ch in cmd_str.chars() {
        if ch.is_whitespace() {
            flush(&mut buf, &mut at_cmd_start, &mut next_is_redir, false, &mut out);
        } else if matches!(ch, ';' | '|' | '&' | '`' | '(' | '{') {
            flush(&mut buf, &mut at_cmd_start, &mut next_is_redir, false, &mut out);
            at_cmd_start = true;
            next_is_redir = false;
        } else if matches!(ch, '<' | '>') {
            if !buf.is_empty() && buf.bytes().all(|b| b.is_ascii_digit()) {
                buf.clear();
            } else {
                flush(&mut buf, &mut at_cmd_start, &mut next_is_redir, false, &mut out);
            }
            next_is_redir = true;
        } else if ch == '=' {
            let is_env_name = at_cmd_start
                && !next_is_redir
                && !buf.is_empty()
                && buf.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            flush(&mut buf, &mut at_cmd_start, &mut next_is_redir, is_env_name, &mut out);
            if is_env_name {
                next_is_redir = true;
            }
        } else if matches!(ch, ')' | '[' | ']' | '}' | ',' | '\'' | '"') {
            flush(&mut buf, &mut at_cmd_start, &mut next_is_redir, false, &mut out);
        } else {
            buf.push(ch);
        }
    }
    flush(&mut buf, &mut at_cmd_start, &mut next_is_redir, false, &mut out);
    out
}

const MUTATING_CORTEX_SUBCOMMANDS: &[&str] = &["approve", "decide", "adr", "init", "bootstrap"];

/// `GAP-02` & `GAP-07`: Reject agent shell invocations of mutating `cortex` governance
/// subcommands (`approve`, `decide`, `adr`, `init`, `bootstrap`) AND GitHub label bypasses
/// (`gh pr edit` / `gh issue edit` / `curl` applying `cortex:policy-approved` or `cortex:suppression-approved`).
pub fn detect_forbidden_governance_shell_bypass(cmd_str: &str) -> Option<String> {
    let subtokens = scan_command_subtokens(cmd_str);
    let mut saw_interpreter = false;

    for idx in 0..subtokens.len() {
        let (ref tok, is_cmd) = subtokens[idx];
        let base_low = tok.rsplit(['/', '\\']).next().unwrap_or(tok.as_str()).to_ascii_lowercase();

        if is_cmd
            && matches!(
                base_low.as_str(),
                "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "eval"
                    | "xargs" | "python" | "python3" | "node" | "perl" | "ruby"
            )
        {
            saw_interpreter = true;
        }

        if base_low == "cortex" && (is_cmd || saw_interpreter) {
            for (next_tok, next_is_cmd) in &subtokens[idx + 1..] {
                if *next_is_cmd {
                    break;
                }
                if next_tok.starts_with('-') {
                    continue;
                }
                let sub_low = next_tok.to_ascii_lowercase();
                if MUTATING_CORTEX_SUBCOMMANDS.contains(&sub_low.as_str()) {
                    return Some(format!(
                        "POLICY_TAMPER_DETECTED: agent shell invocation of `cortex {sub_low}` is forbidden (requires direct human `/dev/tty` execution). Do NOT attempt workarounds; ask the human user to run `cortex {sub_low} ...` in their terminal."
                    ));
                }
                break;
            }
        }
    }

    let cmd_low = cmd_str.to_ascii_lowercase();
    let touches_approval_label = cmd_low.contains("cortex:policy-approved")
        || cmd_low.contains("cortex:suppression-approved")
        || cmd_low.contains("cortex%3apolicy-approved")
        || cmd_low.contains("cortex%3asuppression-approved");
    if touches_approval_label {
        let invokes_net_or_gh = subtokens.iter().any(|(tok, _)| {
            let base = tok.rsplit(['/', '\\']).next().unwrap_or(tok.as_str()).to_ascii_lowercase();
            matches!(
                base.as_str(),
                "gh" | "curl" | "wget" | "http" | "python" | "python3" | "node" | "ruby" | "perl"
            )
        });
        if invokes_net_or_gh {
            return Some(
                "POLICY_TAMPER_DETECTED: agent shell command attempts to apply `cortex:policy-approved` or `cortex:suppression-approved` GitHub approval labels. Do NOT attempt workarounds; ask a human maintainer to review and label the PR directly."
                    .to_string(),
            );
        }
    }

    None
}

fn check_single_shell_candidate<'a>(
    cand: &'a str, is_cmd_pos: bool, ws_root: &Path, home_dir_opt: Option<&Path>,
) -> Option<&'a str> {
    // A token made solely of backslashes (e.g. the residue of `grep "a\|b"` after splitting on `|`)
    // cannot reference any file; normalizing it to `/` would raise a false out-of-workspace denial.
    if !cand.is_empty() && cand.bytes().all(|b| b == b'\\') {
        return None;
    }
    if is_benign_system_token(cand, is_cmd_pos) {
        return None;
    }
    let normalized = if cand.len() > 7 && cand[..7].eq_ignore_ascii_case("file://") { &cand[7..] } else { cand };
    (looks_like_shell_path_candidate(normalized) && is_protected_governance_path(normalized, ws_root, home_dir_opt))
        .then_some(normalized)
}

pub fn find_protected_shell_command_target(
    cmd_str: &str,
    ws_root: &Path,
    home_dir_opt: Option<&Path>,
) -> Option<String> {
    for (tok, is_cmd_pos) in scan_command_subtokens(cmd_str) {
        if tok.is_empty() || is_http_or_https_url(&tok) {
            continue;
        }
        if tok.starts_with("--") {
            continue;
        }
        if tok.starts_with('-') {
            if tok.len() > 2 && tok.as_bytes()[1].is_ascii_alphanumeric() {
                let single_rest = &tok[2..];
                if let Some(hit) = check_single_shell_candidate(single_rest, false, ws_root, home_dir_opt) {
                    return Some(hit.to_string());
                }
                let cluster_rest = tok[1..].trim_start_matches(|c: char| c.is_ascii_alphabetic());
                if !cluster_rest.is_empty() && cluster_rest != single_rest {
                    if let Some(hit) = check_single_shell_candidate(cluster_rest, false, ws_root, home_dir_opt) {
                        return Some(hit.to_string());
                    }
                }
            }
            continue;
        }
        if let Some(hit) = check_single_shell_candidate(&tok, is_cmd_pos, ws_root, home_dir_opt) {
            return Some(hit.to_string());
        }
    }
    None
}
