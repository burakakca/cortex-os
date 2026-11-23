//! Unified single-pass shell target, `$HOME` env-ref, and inline-suppression scanner over
//! [`super::cmd_classifier::CommandCursor`] and [`crate::harnesses::path_policy::PathContext`].

#![forbid(unsafe_code)]

use super::MAX_SHELL_SCAN_DEPTH;
use super::cmd_classifier::{
    ArgRole, CommandCursor, cmd_base_lower, is_awk_cmd, is_bypass_interpreter,
    is_inline_code_interpreter, is_sed_cmd, is_shell_interpreter, summarize_commands,
};
use super::deobfuscate::{
    collapse_script_string_concats, deobfuscate_variants, glob_matches_protected_target,
    is_exec_env_var,
};
use super::governance_bypass::outer_cmd_subst_span;
use super::home_env::{
    check_home_env_path, has_inner_shell_delims, is_benign_system_token, is_http_url,
    is_real_abs_in_script, is_safe_dev_env_assign, looks_like_shell_path, match_home_env,
    strip_file_uri,
};
use super::payload_and_patch::contains_inline_suppression_comment;
use super::shell_lexer::{ParsedShell, ShellWord, parse_shell_command};
use super::shell_quotes::{extract_unquoted_heredoc_substs, scan_command_subtokens};
use crate::harnesses::path_policy::{
    PathContext, is_protected_governance_path_ctx, is_secret_or_external_path_ctx,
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

    fn set_hit(&mut self, hit: ShellTargetHit) {
        if self.target_hit.is_none() { self.target_hit = Some(hit); }
    }

    fn set_home(&mut self, pat: String) {
        if self.home_env_hit.is_none() { self.home_env_hit = Some(pat); }
    }
}

fn check_single(cand: &str, is_cmd: bool, ro: bool, allow_glob: bool, ctx: &PathContext<'_>) -> Option<String> {
    let trimmed = cand.trim();
    if (!trimmed.is_empty() && trimmed.bytes().all(|b| b == b'\\')) || is_benign_system_token(cand, is_cmd, ctx) {
        return None;
    }
    if let Some(hit) = check_home_env_path(cand, is_cmd, ctx) {
        return Some(hit);
    }
    let norm = strip_file_uri(cand);
    if allow_glob && glob_matches_protected_target(norm, ro) {
        return Some(norm.to_string());
    }
    if !looks_like_shell_path(norm) {
        return None;
    }
    let denied = if ro { is_secret_or_external_path_ctx(norm, ctx) } else { is_protected_governance_path_ctx(norm, ctx) };
    denied.then(|| norm.to_string())
}

fn check_val(val: &str, is_cmd: bool, ro: bool, allow_glob: bool, ctx: &PathContext<'_>) -> Option<String> {
    if val.is_empty() || is_http_url(val) { return None; }
    if let Some(hit) = check_single(val, is_cmd, ro, allow_glob, ctx) { return Some(hit); }
    if let Some(a) = val.strip_prefix('@').or_else(|| val.strip_prefix('<'))
        && let Some(hit) = check_single(a, false, ro, allow_glob, ctx)
    {
        return Some(hit);
    }
    if let Some((_, rhs)) = val.split_once('=') && let Some(hit) = check_val(rhs, false, ro, allow_glob, ctx) {
        return Some(hit);
    }
    if let Some((_, rhs)) = val.rsplit_once('@') && !rhs.is_empty()
        && let Some(hit) = check_single(rhs, false, ro, allow_glob, ctx)
    {
        return Some(hit);
    }
    None
}

fn check_token(tok: &str, is_cmd: bool, ro: bool, allow_glob: bool, ctx: &PathContext<'_>) -> Option<String> {
    if tok.is_empty() || is_http_url(tok) { return None; }
    if tok.starts_with("--") {
        return tok.split_once('=').and_then(|(_, v)| check_val(v, false, ro, allow_glob, ctx));
    }
    if let Some(after_dash) = tok.strip_prefix('-') {
        let bytes = after_dash.as_bytes();
        for k in 1..bytes.len().min(9) {
            if !bytes[k - 1].is_ascii_alphanumeric() { break; }
            if let Some(hit) = check_val(&after_dash[k..], false, ro, allow_glob, ctx) { return Some(hit); }
        }
        return None;
    }
    check_val(tok, is_cmd, ro, allow_glob, ctx)
}

fn check_word(word: &ShellWord, ro: bool, cwd_home: bool, ctx: &PathContext<'_>) -> Option<ShellTargetHit> {
    let prot = |tok: String| ShellTargetHit { rule_id: "guard.shell.protected-target", matched_token: tok };
    if cwd_home && !word.is_cmd_pos && !word.assembled.starts_with(['-', '/']) {
        let rel = format!("~/{}", word.assembled.trim_start_matches("./"));
        if is_secret_or_external_path_ctx(&rel, ctx) { return Some(prot(word.assembled.clone())); }
    }
    let allow_glob = word.has_unquoted_glob;
    if let Some(hit) = check_token(&word.assembled, word.is_cmd_pos, ro, allow_glob, ctx) { return Some(prot(hit)); }
    if word.raw != word.assembled && let Some(hit) = check_token(&word.raw, word.is_cmd_pos, ro, allow_glob, ctx) {
        return Some(prot(hit));
    }
    let deob = deobfuscate_variants(&word.assembled);
    if word.has_unquoted_brace && deob.overflow && !is_http_url(&word.assembled) {
        return Some(ShellTargetHit { rule_id: "guard.shell.obfuscated-glob", matched_token: word.assembled.clone() });
    }
    for v in &deob.variants {
        if let Some(hit) = check_token(v, word.is_cmd_pos, ro, allow_glob, ctx) { return Some(prot(hit)); }
        if cwd_home && !word.is_cmd_pos && !v.starts_with(['-', '/'])
            && is_secret_or_external_path_ctx(&format!("~/{}", v.trim_start_matches("./")), ctx)
        {
            return Some(prot(word.assembled.clone()));
        }
    }
    if !ro && !word.is_cmd_pos && has_inner_shell_delims(&word.assembled) {
        for (sub, _) in scan_command_subtokens(&word.assembled) {
            if let Some(hit) = check_token(&sub, false, false, false, ctx) { return Some(prot(hit)); }
        }
    }
    None
}

fn scan_inline_script_paths(script: &str, raw: Option<&str>, ctx: &PathContext<'_>) -> Option<String> {
    let collapsed = collapse_script_string_concats(script);
    let collapsed_raw = raw.filter(|r| *r != script).and_then(collapse_script_string_concats);
    let texts = std::iter::once(script)
        .chain(raw.filter(|r| *r != script))
        .chain(collapsed.as_deref())
        .chain(collapsed_raw.as_deref());
    for text in texts {
        for (sub, _) in scan_command_subtokens(text) {
            if matches!(sub.as_str(), "/" | "//") || is_http_url(&sub) { continue; }
            let norm = strip_file_uri(&sub);
            if norm.starts_with('/') && !is_real_abs_in_script(norm, ctx) { continue; }
            if let Some(hit) = check_token(&sub, false, false, false, ctx) { return Some(hit); }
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
    let has_config_env = parsed.words.iter().any(|w| w.assembled == "--config-env" || w.assembled.starts_with("--config-env="));
    let mut cursor = CommandCursor::new(&parsed.shadowed_cmds);
    let mut cwd_home = false;

    let recurse = |code: &str, d: usize, strict: bool, out: &mut ShellScanOutcome| {
        if d >= MAX_SHELL_SCAN_DEPTH {
            out.set_target("guard.shell.max-depth-exceeded", "max-depth".to_string());
        } else {
            scan_inner(&parse_shell_command(code), ctx, d + 1, strict, out);
        }
    };
    let check_env_rhs = |tok: &str, out: &mut ShellScanOutcome| {
        if let Some((key, rhs)) = tok.split_once('=') && !rhs.is_empty() {
            let exec_or_cfg = is_exec_env_var(key) || has_config_env;
            if exec_or_cfg || has_inner_shell_delims(rhs) {
                if contains_inline_suppression_comment(rhs) { out.suppression_hit = true; }
                recurse(rhs, depth, exec_or_cfg, out);
            }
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
            if !cursor.shadow_args.is_empty() {
                let joined = cursor.shadow_args.join(" ");
                cursor.shadow_args.clear();
                recurse(&joined, depth, false, out);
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
            let safe_dev = word.is_env_assign && is_safe_dev_env_assign(&word.assembled, ctx);
            if !safe_dev && let Some(hit) = check_word(word, false, cwd_home, ctx) { out.set_hit(hit); }
            if word.is_env_assign && !safe_dev { check_env_rhs(&word.assembled, out); }
            continue;
        }
        if word.is_cmd_pos {
            if let Some(p) = match_home_env(&word.assembled, true) { out.set_home(p); }
            if let Some(hit) = check_word(word, false, cwd_home, ctx) { out.set_hit(hit); }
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
                    if let Some(hit) = check_word(word, false, cwd_home, ctx) { out.set_hit(hit); }
                }
            }
            ArgRole::Operand => {
                if contains_inline_suppression_comment(&word.assembled) { out.suppression_hit = true; }
                if let Some(p) = match_home_env(&word.assembled, false) { out.set_home(p); }
                let ro = cursor.is_read_only_safe(meta);
                if let Some(hit) = check_word(word, ro, cwd_home, ctx) { out.set_hit(hit); }
                if cursor.active_cmd() == Some("export") && !is_safe_dev_env_assign(&word.assembled, ctx) {
                    check_env_rhs(&word.assembled, out);
                }
                if cursor.is_active_shadowed() {
                    cursor.shadow_args.push(word.assembled.clone());
                    if has_inner_shell_delims(&word.assembled) { recurse(&word.assembled, depth, false, out); }
                } else if cursor.active_cmd().is_some_and(is_bypass_interpreter) && has_inner_shell_delims(&word.assembled) {
                    recurse(&word.assembled, depth, false, out);
                }
            }
        }
    }
    if !cursor.eval_args.is_empty() { recurse(&cursor.eval_args.join(" "), depth, true, out); }
    if !cursor.shadow_args.is_empty() { recurse(&cursor.shadow_args.join(" "), depth, false, out); }
    for hd in &parsed.heredoc_bodies {
        if contains_inline_suppression_comment(&hd.body) { out.suppression_hit = true; }
        if let Some(p) = match_home_env(&hd.body, false) { out.set_home(p); }
        if !hd.delim_quoted {
            let (substs, unclosed) = extract_unquoted_heredoc_substs(&hd.body);
            if unclosed { out.set_target("guard.shell.malformed-syntax", "<unclosed-heredoc-subst>".to_string()); }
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