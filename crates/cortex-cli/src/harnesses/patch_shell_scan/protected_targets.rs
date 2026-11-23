//! Unified single-pass shell target, `$HOME` env-ref, and inline-suppression scanner over
//! [`super::cmd_classifier::CommandCursor`] and [`crate::harnesses::path_policy::PathContext`].

#![forbid(unsafe_code)]

use super::MAX_SHELL_SCAN_DEPTH;
use super::cmd_classifier::{
    ArgRole, CommandCursor, cmd_base_lower, is_awk_cmd, is_bypass_interpreter,
    is_inline_code_interpreter, is_sed_cmd, is_shell_interpreter, summarize_commands,
};
use super::governance_bypass::outer_cmd_subst_span;
use super::home_env::{
    deobfuscate_variants, is_benign_system_token, is_benign_user_toolchain_rel, is_http_url,
    is_safe_dev_env_assign, match_home_env, normalize_home_env_token,
};
use super::payload_and_patch::contains_inline_suppression_comment;
use super::shell_lexer::{ParsedShell, ShellWord, parse_shell_command};
use super::shell_quotes::{extract_unquoted_heredoc_substs, scan_command_subtokens};
use crate::harnesses::path_policy::{
    PathContext, is_protected_governance_path_ctx, is_protected_segments,
    is_secret_or_external_path_ctx,
};
use std::path::Path;

#[derive(Debug, Clone)]
pub(crate) struct ShellTargetHit {
    pub(crate) rule_id: &'static str,
    pub(crate) matched_token: String,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct ShellScanOutcome {
    pub(crate) suppression_hit: bool,
    pub(crate) home_env_hit: Option<String>,
    pub(crate) target_hit: Option<ShellTargetHit>,
}

impl ShellScanOutcome {
    fn set_target(&mut self, rule_id: &'static str, tok: String) {
        if self.target_hit.is_none() { self.target_hit = Some(ShellTargetHit { rule_id, matched_token: tok }); }
    }

    fn set_home(&mut self, pat: String) {
        if self.home_env_hit.is_none() { self.home_env_hit = Some(pat); }
    }
}

fn looks_like_shell_path(s: &str) -> bool {
    s.contains(['/', '\\'])
        || s.starts_with(['.', '~', '_'])
        || matches!(
            s.to_ascii_lowercase().as_str(),
            "gemini.md" | "agents.md" | "claude.md" | "opencode.json" | "opencode.jsonc"
                | "gemini-extension.json" | "toolchains.lock.json" | "profiles" | "scripts"
                | "toolchains"
        )
}

fn strip_file_uri(cand: &str) -> &str {
    if cand.as_bytes().get(..7).is_some_and(|b| b.eq_ignore_ascii_case(b"file://")) {
        &cand[7..]
    } else {
        cand
    }
}

fn check_single<'a>(cand: &'a str, is_cmd: bool, ro: bool, ctx: &PathContext<'_>) -> Option<&'a str> {
    let trimmed = cand.trim();
    if (!trimmed.is_empty() && trimmed.bytes().all(|b| b == b'\\')) || is_benign_system_token(cand, is_cmd, ctx) {
        return None;
    }
    let norm = strip_file_uri(cand);
    if !looks_like_shell_path(norm) {
        return None;
    }
    let denied = if ro { is_secret_or_external_path_ctx(norm, ctx) } else { is_protected_governance_path_ctx(norm, ctx) };
    denied.then_some(norm)
}

fn check_val(val: &str, is_cmd: bool, ro: bool, ctx: &PathContext<'_>) -> Option<String> {
    if val.is_empty() || is_http_url(val) {
        return None;
    }
    if let Some(hit) = check_single(val, is_cmd, ro, ctx) { return Some(hit.to_string()); }
    if let Some(a) = val.strip_prefix('@').or_else(|| val.strip_prefix('<'))
        && let Some(hit) = check_single(a, false, ro, ctx)
    {
        return Some(hit.to_string());
    }
    if let Some((_, rhs)) = val.split_once('=') && let Some(hit) = check_val(rhs, false, ro, ctx) {
        return Some(hit);
    }
    if let Some((_, rhs)) = val.rsplit_once('@') && !rhs.is_empty()
        && let Some(hit) = check_single(rhs, false, ro, ctx)
    {
        return Some(hit.to_string());
    }
    None
}

fn check_token(tok: &str, is_cmd: bool, ro: bool, ctx: &PathContext<'_>) -> Option<String> {
    if tok.is_empty() || is_http_url(tok) { return None; }
    if tok.starts_with("--") {
        return tok.split_once('=').and_then(|(_, v)| check_val(v, false, ro, ctx));
    }
    if let Some(after_dash) = tok.strip_prefix('-') {
        if after_dash.len() > 1 && after_dash.as_bytes()[0].is_ascii_alphanumeric() {
            let single = &after_dash[1..];
            if let Some(hit) = check_val(single, false, ro, ctx) { return Some(hit); }
            let cluster = after_dash.trim_start_matches(|c: char| c.is_ascii_alphabetic());
            if !cluster.is_empty() && cluster != single
                && let Some(hit) = check_val(cluster, false, ro, ctx)
            {
                return Some(hit);
            }
        }
        return None;
    }
    check_val(tok, is_cmd, ro, ctx)
}

fn has_inner_shell_delims(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_whitespace()
            || matches!(c, ';' | '|' | '&' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | '\'' | '"' | '<' | '>')
    })
}

fn check_word(word: &ShellWord, ro: bool, cwd_home: bool, ctx: &PathContext<'_>) -> Option<String> {
    if cwd_home && !word.is_cmd_pos && !word.assembled.starts_with(['-', '/']) {
        let rel = format!("~/{}", word.assembled.trim_start_matches("./"));
        if is_secret_or_external_path_ctx(&rel, ctx) {
            return Some(word.assembled.clone());
        }
    }
    let norm_env = normalize_home_env_token(&word.assembled);
    for pfx in ["$home/", "${home}/"] {
        if let Some(rest) = norm_env.strip_prefix(pfx) {
            if word.is_cmd_pos && !rest.contains("..") && is_benign_user_toolchain_rel(rest) {
                return None;
            }
            if is_secret_or_external_path_ctx(&format!("~/{rest}"), ctx) {
                return Some(word.assembled.clone());
            }
        }
    }
    if let Some(hit) = check_token(&word.assembled, word.is_cmd_pos, ro, ctx) { return Some(hit); }
    if word.raw != word.assembled && let Some(hit) = check_token(&word.raw, word.is_cmd_pos, ro, ctx) {
        return Some(hit);
    }
    if let Some(hit) = deobfuscate_variants(&word.assembled)
        .into_iter()
        .find_map(|v| check_token(&v, word.is_cmd_pos, ro, ctx))
    {
        return Some(hit);
    }
    if !ro && !word.is_cmd_pos && has_inner_shell_delims(&word.assembled) {
        for (sub, _) in scan_command_subtokens(&word.assembled) {
            if let Some(hit) = check_token(&sub, false, false, ctx) {
                return Some(hit);
            }
        }
    }
    None
}

fn is_real_abs_in_script(abs: &str, ctx: &PathContext<'_>) -> bool {
    if abs.contains("..")
        || ctx.home_roots.iter().any(|h| abs == h || abs.starts_with(&format!("{h}/")))
        || abs == ctx.ws_lex
        || abs.starts_with(&format!("{}/", ctx.ws_lex.trim_end_matches('/')))
        || ctx.ws_canon.as_deref().is_some_and(|w| abs == w || abs.starts_with(&format!("{}/", w.trim_end_matches('/'))))
    {
        return true;
    }
    let segs: Vec<&str> = abs.split('/').filter(|s| !s.is_empty()).collect();
    is_protected_segments(&segs)
        || segs.first().is_some_and(|f| {
            matches!(*f, "etc" | "Users" | "home" | "root" | "var" | "tmp" | "private" | "proc" | "sys"
                | "dev" | "usr" | "bin" | "sbin" | "opt" | "lib" | "lib64" | "System" | "Library"
                | "Volumes" | "mnt" | "run" | "boot" | "srv")
        })
        || Path::new(abs).symlink_metadata().is_ok()
}

fn scan_inline_script_paths(script: &str, raw: Option<&str>, ctx: &PathContext<'_>) -> Option<String> {
    for text in std::iter::once(script).chain(raw.filter(|r| *r != script)) {
        for (sub, _) in scan_command_subtokens(text) {
            if matches!(sub.as_str(), "/" | "//") || is_http_url(&sub) { continue; }
            let norm = strip_file_uri(&sub);
            if norm.starts_with('/') && !is_real_abs_in_script(norm, ctx) { continue; }
            if let Some(hit) = check_token(&sub, false, false, ctx) { return Some(hit); }
        }
    }
    None
}

fn scan_inner(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
    depth: usize,
    strict_syntax: bool,
    out: &mut ShellScanOutcome,
) {
    if strict_syntax && parsed.unclosed_quote {
        out.set_target("guard.shell.malformed-syntax", "<unclosed-shell-quote>".to_string());
    } else if strict_syntax && parsed.undecodable_ansi_c {
        out.set_target("guard.shell.malformed-syntax", "<undecodable-ansi-c-escape>".to_string());
    }
    let metas = summarize_commands(parsed);
    let mut cursor = CommandCursor::new();
    let mut cwd_home = false;

    let recurse = |code: &str, d: usize, strict: bool, out: &mut ShellScanOutcome| {
        if d >= MAX_SHELL_SCAN_DEPTH {
            out.set_target("guard.shell.max-depth-exceeded", "max-depth".to_string());
        } else {
            scan_inner(&parse_shell_command(code), ctx, d + 1, strict, out);
        }
    };

    for word in &parsed.words {
        if word.cmd_idx != cursor.current_cmd_idx {
            if cursor.cd_targets_home() { cwd_home = true; }
            if !cursor.eval_args.is_empty() {
                let joined = cursor.eval_args.join(" ");
                cursor.eval_args.clear();
                recurse(&joined, depth, true, out);
            }
            cursor.current_cmd_idx = word.cmd_idx;
            cursor.reset_command_state();
        }
        for nested in &word.nested_cmds { recurse(nested, depth, true, out); }
        if word.had_cmd_subst
            && let Some(span) = outer_cmd_subst_span(&word.assembled)
            && !word.nested_cmds.iter().any(|n| n == span)
        {
            recurse(span, depth, true, out);
        }
        if word.is_herestring_operand {
            if contains_inline_suppression_comment(&word.assembled) { out.suppression_hit = true; }
            if let Some(p) = match_home_env(&word.assembled, false) { out.set_home(p); }
            recurse(&word.assembled, depth, false, out);
            continue;
        }
        if word.is_fd_dup { continue; }
        if word.is_redir_target || word.is_env_assign {
            if let Some(p) = match_home_env(&word.assembled, false) { out.set_home(p); }
            if !(word.is_env_assign && is_safe_dev_env_assign(&word.assembled, ctx))
                && let Some(hit) = check_word(word, false, cwd_home, ctx)
            {
                out.set_target("guard.shell.protected-target", hit);
            }
            continue;
        }
        if word.is_cmd_pos {
            if let Some(p) = match_home_env(&word.assembled, true) { out.set_home(p); }
            if let Some(hit) = check_word(word, false, cwd_home, ctx) {
                out.set_target("guard.shell.protected-target", hit);
            }
            cursor.enter_cmd_pos(cmd_base_lower(&word.assembled));
            continue;
        }
        let meta = &metas[word.cmd_idx];
        if meta.pipe_has_interpreter
            && cursor.active_cmd().is_some_and(|c| !is_bypass_interpreter(c) && !is_awk_cmd(c) && !is_sed_cmd(c))
        {
            recurse(&word.assembled, depth, meta.pipe_has_shell_interp, out);
        }
        match cursor.classify_arg(word, meta, depth > 0) {
            ArgRole::ShellCommand(inner) => recurse(inner, depth, true, out),
            ArgRole::InlineScript { code, raw, .. } => {
                if contains_inline_suppression_comment(code) || contains_inline_suppression_comment(&code.replace("\\/", "/")) {
                    out.suppression_hit = true;
                }
                if let Some(p) = match_home_env(code, false) { out.set_home(p); }
                if let Some(hit) = scan_inline_script_paths(code, raw, ctx) {
                    out.set_target("guard.shell.protected-target", hit);
                }
            }
            ArgRole::EvalPart(_) | ArgRole::FlagOnly => {}
            ArgRole::PatternOperand | ArgRole::MessageOrDelimOperand => {
                if word.had_cmd_subst {
                    if let Some(p) = match_home_env(&word.assembled, false) { out.set_home(p); }
                    if let Some(hit) = check_word(word, false, cwd_home, ctx) {
                        out.set_target("guard.shell.protected-target", hit);
                    }
                }
            }
            ArgRole::Operand => {
                if contains_inline_suppression_comment(&word.assembled) { out.suppression_hit = true; }
                if let Some(p) = match_home_env(&word.assembled, false) { out.set_home(p); }
                let ro = cursor.is_read_only_safe(meta);
                if let Some(hit) = check_word(word, ro, cwd_home, ctx) {
                    out.set_target("guard.shell.protected-target", hit);
                }
                if cursor.active_cmd().is_some_and(is_bypass_interpreter)
                    && has_inner_shell_delims(&word.assembled)
                {
                    recurse(&word.assembled, depth, false, out);
                }
            }
        }
    }
    if !cursor.eval_args.is_empty() {
        recurse(&cursor.eval_args.join(" "), depth, true, out);
    }
    for hd in &parsed.heredoc_bodies {
        if contains_inline_suppression_comment(&hd.body) { out.suppression_hit = true; }
        if let Some(p) = match_home_env(&hd.body, false) { out.set_home(p); }
        if !hd.delim_quoted {
            let (substs, unclosed) = extract_unquoted_heredoc_substs(&hd.body);
            if unclosed {
                out.set_target("guard.shell.malformed-syntax", "<unclosed-heredoc-subst>".to_string());
            }
            for s in &substs { recurse(s, depth, true, out); }
            if let Some(span) = outer_cmd_subst_span(&hd.body) && !substs.iter().any(|s| s == span) {
                recurse(span, depth, false, out);
            }
        }
        let hd_meta = metas.get(hd.cmd_idx);
        let hd_cmd = hd_meta.and_then(|m| m.cmd_base.as_deref());
        if hd_cmd.is_some_and(is_shell_interpreter) || hd_meta.is_some_and(|m| m.pipe_has_shell_interp) {
            recurse(&hd.body, depth, true, out);
        } else if (hd_cmd.is_some_and(|c| is_inline_code_interpreter(c) || is_awk_cmd(c) || is_sed_cmd(c))
            || hd_meta.is_some_and(|m| m.pipe_has_interpreter))
            && let Some(hit) = scan_inline_script_paths(&hd.body, None, ctx)
        {
            out.set_target("guard.shell.protected-target", hit);
        }
    }
}

pub(crate) fn scan_shell_targets_and_checks(parsed: &ParsedShell, ctx: &PathContext<'_>) -> ShellScanOutcome {
    let mut out = ShellScanOutcome::default();
    scan_inner(parsed, ctx, 0, true, &mut out);
    out
}

pub fn find_protected_shell_command_target(
    cmd_str: &str,
    ws_root: &Path,
    home_dir_opt: Option<&Path>,
) -> Option<String> {
    let parsed = parse_shell_command(cmd_str);
    let ctx = PathContext::new(ws_root, home_dir_opt);
    scan_shell_targets_and_checks(&parsed, &ctx)
        .target_hit
        .map(|h| h.matched_token)
}
