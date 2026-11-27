//! Unified single-pass shell target, `$HOME` env-ref, and inline-suppression scanner over
//! [`super::cmd_classifier::CommandCursor`] and [`crate::harnesses::path_policy::PathContext`].

#![forbid(unsafe_code)]

use super::MAX_SHELL_SCAN_DEPTH;
use super::cmd_classifier::{
    ArgRole, CmdMeta, CommandCursor, cmd_base_lower, extract_sed_exec_commands, is_awk_cmd,
    is_bypass_interpreter, is_inline_code_interpreter, is_python_cmd, is_sed_cmd,
    is_shell_interpreter, summarize_commands,
};
use super::deobfuscate::{
    collapse_script_string_concats, deobfuscate_variants, expand_ifs_splits, expand_known_vars,
    glob_matches_protected_target, is_exec_env_var,
};
use super::governance_bypass::outer_cmd_subst_span;
use super::home_env::{
    HomeEnvMatch, check_home_env_path, detect_script_home_env_access, has_inner_shell_delims,
    is_benign_system_token, is_http_url, is_real_abs_in_script, is_safe_dev_env_assign,
    looks_like_shell_path, match_home_env, match_home_env_classified, strip_file_uri,
};
use super::payload_and_patch::contains_inline_suppression_comment;
use super::shell_lexer::{ParsedShell, ShellWord, parse_shell_command};
use super::shell_quotes::{extract_unquoted_heredoc_substs, scan_command_subtokens};
use super::wrappers::{
    check_workspace_root_sweep, collect_combined_emitter_streams, decode_printf_escapes,
    heredoc_is_executed_or_written,
};
use crate::harnesses::path_policy::{
    PathContext, is_allowed_read_only_skill_path_ctx, is_allowed_skill_validator_script_ctx,
    is_bare_backslash_escape, is_protected_governance_path_ctx, is_secret_or_external_path_ctx,
};
use std::collections::HashMap;
use std::path::Path;

pub(crate) const MAX_SHELL_TARGET_HITS: usize = 64;

/// Structured read vs write/exec intent for scanner hits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanIntent {
    ReadOnly,
    WriteOrExec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShellTargetHit {
    pub(crate) rule_id: &'static str,
    pub(crate) matched_token: String,
    pub(crate) intent: ScanIntent,
    pub(crate) non_grantable_reason: Option<&'static str>,
    pub(crate) is_dir_target: bool,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct ShellScanOutcome {
    pub(crate) suppression_hit: bool,
    pub(crate) home_env_hit: Option<String>,
    pub(crate) target_hits: Vec<ShellTargetHit>,
    pub(crate) target_hits_overflow: bool,
}

impl ShellScanOutcome {
    pub(crate) fn first_target_hit(&self) -> Option<&ShellTargetHit> {
        self.target_hits.first()
    }

    pub(crate) fn push_target(
        &mut self,
        rule_id: &'static str,
        tok: String,
        intent: ScanIntent,
        non_grantable_reason: Option<&'static str>,
    ) {
        self.push_hit(ShellTargetHit {
            rule_id,
            matched_token: tok,
            intent,
            non_grantable_reason,
            is_dir_target: false,
        });
    }

    pub(crate) fn push_hit(&mut self, hit: ShellTargetHit) {
        if let Some(existing) = self.target_hits.iter_mut().find(|h| {
            h.matched_token == hit.matched_token
                && h.non_grantable_reason == hit.non_grantable_reason
                && h.is_dir_target == hit.is_dir_target
        }) {
            if hit.intent == ScanIntent::WriteOrExec {
                existing.intent = ScanIntent::WriteOrExec;
            }
            return;
        }
        if self.target_hits.len() >= MAX_SHELL_TARGET_HITS {
            self.target_hits_overflow = true;
            return;
        }
        self.target_hits.push(hit);
    }

    fn set_home(&mut self, pat: String) {
        if self.home_env_hit.is_none() { self.home_env_hit = Some(pat); }
    }
}

fn is_rfc3986_uri_prefix(lhs: &str, rhs: &str) -> bool {
    rhs.starts_with("//")
        && !lhs.is_empty()
        && lhs.as_bytes()[0].is_ascii_alphabetic()
        && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn ends_with_git_dir(tok: &str) -> bool {
    let norm = tok.trim().replace('\\', "/");
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    segs.last().is_some_and(|s| s.eq_ignore_ascii_case(".git"))
}

fn check_single(
    cand: &str,
    is_cmd: bool,
    intent: ScanIntent,
    allow_glob: bool,
    ctx: &PathContext<'_>,
) -> Option<String> {
    let ro = intent == ScanIntent::ReadOnly;
    let trimmed = cand.trim();
    if (!trimmed.is_empty() && trimmed.bytes().all(|b| b == b'\\'))
        || is_bare_backslash_escape(trimmed)
        || is_benign_system_token(cand, is_cmd, ctx)
    {
        return None;
    }
    if let Some(hit) = check_home_env_path(cand, is_cmd, ro, ctx) {
        return Some(hit);
    }
    let norm = strip_file_uri(cand);
    if allow_glob && glob_matches_protected_target(norm, ro) {
        return Some(norm.to_string());
    }
    if !looks_like_shell_path(norm) {
        return None;
    }
    let denied = if ro {
        is_secret_or_external_path_ctx(norm, ctx) && !is_allowed_read_only_skill_path_ctx(norm, ctx)
    } else {
        is_protected_governance_path_ctx(norm, ctx)
    };
    denied.then(|| norm.to_string())
}

fn check_val(
    val: &str,
    is_cmd: bool,
    intent: ScanIntent,
    allow_glob: bool,
    ctx: &PathContext<'_>,
) -> Option<String> {
    if val.is_empty() || is_http_url(val) { return None; }
    if let Some(hit) = check_single(val, is_cmd, intent, allow_glob, ctx) { return Some(hit); }
    if let Some(a) = val.strip_prefix('@').or_else(|| val.strip_prefix('<'))
        && let Some(hit) = check_single(a, false, intent, allow_glob, ctx)
    {
        return Some(hit);
    }
    if let Some((_, rhs)) = val.split_once('=')
        && let Some(hit) = check_val(rhs, false, intent, allow_glob, ctx)
    {
        return Some(hit);
    }
    if let Some((lhs, rhs)) = val.split_once(':') && !rhs.is_empty() && !is_rfc3986_uri_prefix(lhs, rhs) {
        if let Some(hit) = check_single(rhs, false, intent, allow_glob, ctx) {
            return Some(hit);
        }
        if let Some((_, tail)) = rhs.rsplit_once(':') && !tail.is_empty()
            && let Some(hit) = check_single(tail, false, intent, allow_glob, ctx)
        {
            return Some(hit);
        }
    }
    if let Some((_, rhs)) = val.rsplit_once('@') && !rhs.is_empty()
        && let Some(hit) = check_single(rhs, false, intent, allow_glob, ctx)
    {
        return Some(hit);
    }
    None
}

fn check_token(
    tok: &str,
    is_cmd: bool,
    intent: ScanIntent,
    allow_glob: bool,
    ctx: &PathContext<'_>,
) -> Option<String> {
    if tok.is_empty() || is_http_url(tok) { return None; }
    if tok.starts_with("--") {
        return tok.split_once('=').and_then(|(_, v)| check_val(v, false, intent, allow_glob, ctx));
    }
    if let Some(after_dash) = tok.strip_prefix('-') {
        let bytes = after_dash.as_bytes();
        for k in 1..bytes.len() {
            if !bytes[k - 1].is_ascii_alphanumeric() { break; }
            if let Some(hit) = check_val(&after_dash[k..], false, intent, allow_glob, ctx) { return Some(hit); }
        }
        return None;
    }
    check_val(tok, is_cmd, intent, allow_glob, ctx)
}

fn push_unique_hit(hits: &mut Vec<ShellTargetHit>, hit: ShellTargetHit) {
    if !hits.iter().any(|existing| existing == &hit) {
        hits.push(hit);
    }
}

fn check_word_hits(
    word: &ShellWord,
    ro: bool,
    cwd_home: bool,
    link_op: bool,
    eval_tainted: bool,
    vars: &HashMap<String, String>,
    ctx: &PathContext<'_>,
) -> Vec<ShellTargetHit> {
    let mut hits = Vec::new();
    let intent = if ro { ScanIntent::ReadOnly } else { ScanIntent::WriteOrExec };
    let default_reason = if link_op {
        Some("link_op_forbidden")
    } else if eval_tainted {
        Some("eval_tainted")
    } else {
        None
    };
    let prot = |tok: String| ShellTargetHit {
        rule_id: "guard.shell.protected-target",
        matched_token: tok,
        intent,
        non_grantable_reason: default_reason,
        is_dir_target: false,
    };
    if cwd_home && !word.is_cmd_pos && !word.assembled.starts_with(['-', '/']) {
        let rel = format!("~/{}", word.assembled.trim_start_matches("./"));
        if is_secret_or_external_path_ctx(&rel, ctx) {
            push_unique_hit(&mut hits, prot(word.assembled.clone()));
        }
    }
    let allow_glob = word.has_unquoted_glob;
    if let Some(hit) = check_token(&word.assembled, word.is_cmd_pos, intent, allow_glob, ctx) {
        push_unique_hit(&mut hits, prot(hit));
    }
    if word.raw != word.assembled
        && let Some(hit) = check_token(&word.raw, word.is_cmd_pos, intent, allow_glob, ctx)
    {
        push_unique_hit(&mut hits, prot(hit));
    }
    if let Some(exp) = expand_known_vars(&word.assembled, vars) {
        if let Some(hit) = check_token(&exp, word.is_cmd_pos, intent, allow_glob, ctx) {
            push_unique_hit(&mut hits, prot(hit));
        }
        if cwd_home && !word.is_cmd_pos && !exp.starts_with(['-', '/'])
            && is_secret_or_external_path_ctx(&format!("~/{}", exp.trim_start_matches("./")), ctx)
        {
            push_unique_hit(&mut hits, prot(exp));
        }
    }
    let deob = deobfuscate_variants(&word.assembled);
    if word.has_unquoted_brace && deob.overflow && !is_http_url(&word.assembled) {
        push_unique_hit(
            &mut hits,
            ShellTargetHit {
                rule_id: "guard.shell.obfuscated-glob",
                matched_token: word.assembled.clone(),
                intent: ScanIntent::WriteOrExec,
                non_grantable_reason: Some(if link_op { "link_op_forbidden" } else { "obfuscated_glob" }),
                is_dir_target: false,
            },
        );
    }
    for v in &deob.variants {
        if let Some(hit) = check_token(v, word.is_cmd_pos, intent, allow_glob, ctx) {
            push_unique_hit(&mut hits, prot(hit));
        }
        if cwd_home && !word.is_cmd_pos && !v.starts_with(['-', '/'])
            && is_secret_or_external_path_ctx(&format!("~/{}", v.trim_start_matches("./")), ctx)
        {
            push_unique_hit(&mut hits, prot(word.assembled.clone()));
        }
    }
    if !ro && !word.is_cmd_pos && has_inner_shell_delims(&word.assembled) {
        for (sub, _) in scan_command_subtokens(&word.assembled) {
            if let Some(hit) = check_token(&sub, false, ScanIntent::WriteOrExec, false, ctx) {
                push_unique_hit(&mut hits, prot(hit));
            }
        }
    }
    hits
}

fn check_inline_script_single(cand: &str, ctx: &PathContext<'_>) -> Option<String> {
    let trimmed = cand.trim();
    if trimmed.is_empty()
        || matches!(trimmed, "/" | "//")
        || is_http_url(trimmed)
        || trimmed.bytes().all(|b| b == b'\\')
        || is_bare_backslash_escape(trimmed)
    {
        return None;
    }
    let norm = strip_file_uri(trimmed);
    if norm.starts_with('/') && !is_real_abs_in_script(norm, ctx) {
        return None;
    }
    check_single(norm, false, ScanIntent::WriteOrExec, false, ctx)
}

fn check_inline_script_val(val: &str, ctx: &PathContext<'_>) -> Option<String> {
    if val.is_empty() || is_http_url(val) {
        return None;
    }
    if let Some(hit) = check_inline_script_single(val, ctx) {
        return Some(hit);
    }
    if let Some(a) = val.strip_prefix('@').or_else(|| val.strip_prefix('<'))
        && let Some(hit) = check_inline_script_single(a, ctx)
    {
        return Some(hit);
    }
    if let Some((_, rhs)) = val.split_once('=')
        && let Some(hit) = check_inline_script_val(rhs, ctx)
    {
        return Some(hit);
    }
    if let Some((lhs, rhs)) = val.split_once(':')
        && !rhs.is_empty()
        && !is_rfc3986_uri_prefix(lhs, rhs)
    {
        if let Some(hit) = check_inline_script_single(rhs, ctx) {
            return Some(hit);
        }
        if let Some((_, tail)) = rhs.rsplit_once(':')
            && !tail.is_empty()
            && let Some(hit) = check_inline_script_single(tail, ctx)
        {
            return Some(hit);
        }
    }
    if let Some((_, rhs)) = val.rsplit_once('@')
        && !rhs.is_empty()
        && let Some(hit) = check_inline_script_single(rhs, ctx)
    {
        return Some(hit);
    }
    None
}

fn check_inline_script_subtoken(tok: &str, ctx: &PathContext<'_>) -> Option<String> {
    if tok.is_empty() || is_http_url(tok) {
        return None;
    }
    if tok.starts_with("--") {
        return tok.split_once('=').and_then(|(_, v)| check_inline_script_val(v, ctx));
    }
    if let Some(after_dash) = tok.strip_prefix('-') {
        let bytes = after_dash.as_bytes();
        for k in 1..bytes.len() {
            if !bytes[k - 1].is_ascii_alphanumeric() {
                break;
            }
            if let Some(hit) = check_inline_script_val(&after_dash[k..], ctx) {
                return Some(hit);
            }
        }
        return None;
    }
    check_inline_script_val(tok, ctx)
}

fn script_contains_link_op(text: &str) -> bool {
    let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let lower = compact.to_ascii_lowercase();
    [
        "os.link",
        "os.symlink",
        "fs.linksync",
        "fs.symlinksync",
        ".linksync",
        ".symlinksync",
        "linksync(",
        "symlinksync(",
        "fs.promises.link",
        "fs.promises.symlink",
        "fspromises.link",
        "fspromises.symlink",
        ".symlink_to",
        ".hardlink_to",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
}

fn scan_inline_script_paths(
    script: &str,
    raw: Option<&str>,
    cwd_home: bool,
    link_op_tainted: bool,
    ctx: &PathContext<'_>,
) -> Vec<ShellTargetHit> {
    let collapsed = collapse_script_string_concats(script);
    let collapsed_raw = raw.filter(|r| *r != script).and_then(collapse_script_string_concats);
    let link_op = link_op_tainted
        || script_contains_link_op(script)
        || raw.is_some_and(script_contains_link_op)
        || collapsed.as_deref().is_some_and(script_contains_link_op)
        || collapsed_raw.as_deref().is_some_and(script_contains_link_op);
    let reason = Some(if link_op { "link_op_forbidden" } else { "inline_script" });
    let mut hits = Vec::new();
    let texts = std::iter::once(script)
        .chain(raw.filter(|r| *r != script))
        .chain(collapsed.as_deref())
        .chain(collapsed_raw.as_deref());
    for text in texts {
        if let Some(env_pat) = detect_script_home_env_access(text) {
            push_unique_hit(
                &mut hits,
                ShellTargetHit {
                    rule_id: "guard.shell.protected-target",
                    matched_token: env_pat,
                    intent: ScanIntent::WriteOrExec,
                    non_grantable_reason: reason,
                    is_dir_target: false,
                },
            );
        }
        for (sub, _) in scan_command_subtokens(text) {
            if matches!(sub.as_str(), "/" | "//")
                || is_http_url(&sub)
                || is_bare_backslash_escape(&sub)
            {
                continue;
            }
            let norm = strip_file_uri(&sub);
            if norm.starts_with('/') && !is_real_abs_in_script(norm, ctx) { continue; }
            if cwd_home
                && !norm.starts_with(['-', '/'])
                && !is_bare_backslash_escape(norm)
                && (looks_like_shell_path(norm) || norm.contains('.'))
            {
                let rel = format!("~/{}", norm.trim_start_matches("./"));
                if is_secret_or_external_path_ctx(&rel, ctx) {
                    push_unique_hit(
                        &mut hits,
                        ShellTargetHit {
                            rule_id: "guard.shell.protected-target",
                            matched_token: norm.to_string(),
                            intent: ScanIntent::WriteOrExec,
                            non_grantable_reason: reason,
                            is_dir_target: false,
                        },
                    );
                }
            }
            if let Some(hit) = check_inline_script_subtoken(&sub, ctx) {
                push_unique_hit(
                    &mut hits,
                    ShellTargetHit {
                        rule_id: "guard.shell.protected-target",
                        matched_token: hit,
                        intent: ScanIntent::WriteOrExec,
                        non_grantable_reason: reason,
                        is_dir_target: false,
                    },
                );
            }
        }
    }
    hits
}

use super::{merge_shadowed, record_var_assign};

fn is_safe_validator_pipe_filter(base: &str) -> bool {
    matches!(
        base,
        "head" | "tail" | "grep" | "egrep" | "fgrep" | "rg" | "wc" | "sort" | "uniq" | "cat"
            | "jq" | "cut" | "tr"
    )
}

fn is_safe_validator_interp(base: &str) -> bool {
    matches!(base, "python3" | "python" | "node" | "bash" | "sh") || is_python_cmd(base)
}

fn is_safe_validator_skill_arg(tok: &str, ctx: &PathContext<'_>) -> bool {
    if is_allowed_read_only_skill_path_ctx(tok, ctx) {
        return true;
    }
    if tok.starts_with("--")
        && let Some((_, val)) = tok.split_once('=')
    {
        return is_allowed_read_only_skill_path_ctx(val, ctx);
    }
    false
}

fn safe_validator_script_word_idx(
    parsed: &ParsedShell,
    metas: &[CmdMeta],
    cmd_idx: usize,
    shadowed: &[String],
    ctx: &PathContext<'_>,
) -> Option<usize> {
    let meta = metas.get(cmd_idx)?;
    let base = meta.cmd_base.as_deref()?;
    if !is_safe_validator_interp(base) || shadowed.iter().any(|s| s == base) {
        return None;
    }
    if meta.has_file_redir || meta.has_heredoc {
        return None;
    }

    let mut cmd_pg = None;
    let mut cmd_word_ok = false;
    let mut first_arg_idx: Option<usize> = None;
    for (idx, w) in parsed.words.iter().enumerate() {
        if w.cmd_idx != cmd_idx {
            continue;
        }
        cmd_pg = Some(w.pipe_group);
        if w.is_herestring_operand {
            return None;
        }
        if w.is_env_assign {
            if !is_safe_dev_env_assign(&w.assembled, ctx) {
                return None;
            }
            continue;
        }
        if w.is_cmd_pos {
            if w.had_cmd_subst || w.has_unquoted_glob || w.has_unquoted_brace || !w.nested_cmds.is_empty() {
                return None;
            }
            cmd_word_ok = true;
            continue;
        }
        if w.is_redir_target || w.is_fd_dup {
            continue;
        }
        if first_arg_idx.is_none() {
            first_arg_idx = Some(idx);
        }
    }
    if !cmd_word_ok {
        return None;
    }
    if meta.is_piped {
        let pg = cmd_pg?;
        if parsed.group_edges.iter().any(|e| {
            e.piped_to_pipe_group == Some(pg)
                || e.piped_from_pipe_group == Some(pg)
                || (cmd_idx >= e.start_cmd_idx && cmd_idx <= e.end_cmd_idx)
        }) {
            return None;
        }
        let mut other_cmds: Vec<usize> = parsed
            .words
            .iter()
            .filter(|w| w.pipe_group == pg && w.cmd_idx != cmd_idx)
            .map(|w| w.cmd_idx)
            .collect();
        other_cmds.sort_unstable();
        other_cmds.dedup();
        for other_idx in other_cmds {
            if other_idx <= cmd_idx {
                return None;
            }
            let om = metas.get(other_idx)?;
            let ob = om.cmd_base.as_deref()?;
            if !is_safe_validator_pipe_filter(ob)
                || om.has_file_redir
                || om.has_heredoc
                || shadowed.iter().any(|s| s == ob)
            {
                return None;
            }
        }
    }
    let script_idx = first_arg_idx?;
    let sw = &parsed.words[script_idx];
    if sw.had_cmd_subst
        || sw.has_unquoted_glob
        || sw.has_unquoted_brace
        || !sw.nested_cmds.is_empty()
        || sw.assembled.starts_with('-')
        || has_inner_shell_delims(&sw.assembled)
        || !is_allowed_skill_validator_script_ctx(&sw.assembled, ctx)
    {
        return None;
    }
    Some(script_idx)
}

#[allow(clippy::too_many_arguments)]
fn scan_inner(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
    depth: usize,
    strict_syntax: bool,
    cwd_home: &mut bool,
    shadowed: &mut Vec<String>,
    eval_tainted: &mut bool,
    link_op_tainted: bool,
    vars: &mut HashMap<String, String>,
    out: &mut ShellScanOutcome,
) {
    if strict_syntax && parsed.unclosed_quote {
        out.push_target("guard.shell.malformed-syntax", "<unclosed-shell-quote>".to_string(), ScanIntent::WriteOrExec, Some("malformed_syntax"));
    } else if strict_syntax && parsed.undecodable_ansi_c {
        out.push_target("guard.shell.malformed-syntax", "<undecodable-ansi-c-escape>".to_string(), ScanIntent::WriteOrExec, Some("malformed_syntax"));
    }
    merge_shadowed(shadowed, &parsed.shadowed_cmds);
    let metas = summarize_commands(parsed);
    for sweep_hit in check_workspace_root_sweep(parsed, &metas, ctx) {
        out.push_hit(sweep_hit);
    }
    let has_config_env = parsed.words.iter().any(|w| w.assembled == "--config-env" || w.assembled.starts_with("--config-env="));
    let mut cursor = CommandCursor::new();
    let mut active_validator_script_idx: Option<usize> = None;

    #[allow(clippy::too_many_arguments)]
    fn recurse_child(
        code: &str,
        ctx: &PathContext<'_>,
        d: usize,
        strict: bool,
        cwd_home_in: bool,
        shadowed_in: &[String],
        eval_tainted_in: bool,
        link_op_in: bool,
        vars_in: &HashMap<String, String>,
        out: &mut ShellScanOutcome,
    ) {
        if d >= MAX_SHELL_SCAN_DEPTH {
            out.push_target("guard.shell.max-depth-exceeded", "max-depth".to_string(), ScanIntent::WriteOrExec, Some("max_depth_exceeded"));
        } else {
            let mut ch = cwd_home_in;
            let mut sh = shadowed_in.to_vec();
            let mut et = eval_tainted_in;
            let mut vs = vars_in.clone();
            scan_inner(&parse_shell_command(code), ctx, d + 1, strict, &mut ch, &mut sh, &mut et, link_op_in, &mut vs, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn recurse_in_place(
        code: &str,
        ctx: &PathContext<'_>,
        d: usize,
        strict: bool,
        cwd_home: &mut bool,
        shadowed: &mut Vec<String>,
        eval_tainted: &mut bool,
        link_op_in: bool,
        vars: &mut HashMap<String, String>,
        out: &mut ShellScanOutcome,
    ) {
        if d >= MAX_SHELL_SCAN_DEPTH {
            out.push_target("guard.shell.max-depth-exceeded", "max-depth".to_string(), ScanIntent::WriteOrExec, Some("max_depth_exceeded"));
        } else {
            scan_inner(&parse_shell_command(code), ctx, d + 1, strict, cwd_home, shadowed, eval_tainted, link_op_in, vars, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_env_rhs(
        tok: &str,
        has_config_env: bool,
        ctx: &PathContext<'_>,
        depth: usize,
        cwd_home: bool,
        shadowed: &[String],
        eval_tainted: bool,
        link_op_in: bool,
        vars: &HashMap<String, String>,
        out: &mut ShellScanOutcome,
    ) {
        if let Some((key, rhs)) = tok.split_once('=') && !rhs.is_empty() {
            let exec_or_cfg = is_exec_env_var(key) || has_config_env;
            if exec_or_cfg || has_inner_shell_delims(rhs) {
                if contains_inline_suppression_comment(rhs) { out.suppression_hit = true; }
                let effective = if key.starts_with("GIT_CONFIG_") {
                    rhs.strip_prefix('!').unwrap_or(rhs)
                } else {
                    rhs
                };
                recurse_child(effective, ctx, depth, exec_or_cfg, cwd_home, shadowed, eval_tainted, link_op_in, vars, out);
                if key == "GIT_CONFIG_PARAMETERS" {
                    for part in rhs.split(['\'', '"']) {
                        if let Some((_, v)) = part.split_once('=') && !v.is_empty() {
                            let inner = v.strip_prefix('!').unwrap_or(v);
                            recurse_child(inner, ctx, depth, true, cwd_home, shadowed, eval_tainted, link_op_in, vars, out);
                        }
                    }
                }
            }
        }
    }

    for (word_idx, word) in parsed.words.iter().enumerate() {
        if word.cmd_idx != cursor.current_cmd_idx {
            if cursor.cd_targets_home() {
                *cwd_home = true;
                out.push_target(
                    "guard.shell.protected-target",
                    "~".to_string(),
                    ScanIntent::WriteOrExec,
                    if *eval_tainted { Some("eval_tainted") } else { None },
                );
            }
            if !cursor.eval_args.is_empty() {
                let joined = cursor.eval_args.join(" ");
                cursor.eval_args.clear();
                *eval_tainted = true;
                recurse_in_place(&joined, ctx, depth, true, cwd_home, shadowed, eval_tainted, link_op_tainted, vars, out);
            }
            if !cursor.shadow_args.is_empty() {
                let joined = cursor.shadow_args.join(" ");
                cursor.shadow_args.clear();
                recurse_in_place(&joined, ctx, depth, false, cwd_home, shadowed, eval_tainted, link_op_tainted, vars, out);
            }
            cursor.current_cmd_idx = word.cmd_idx;
            cursor.reset_command_state();
            active_validator_script_idx = if depth == 0 && !*cwd_home && !*eval_tainted {
                safe_validator_script_word_idx(parsed, &metas, word.cmd_idx, shadowed, ctx)
            } else {
                None
            };
        }
        let word_link_op = link_op_tainted || metas.get(word.cmd_idx).is_some_and(|m| m.is_link_op);
        for nested in &word.nested_cmds {
            recurse_child(nested, ctx, depth, true, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
        }
        if word.had_cmd_subst
            && let Some(span) = outer_cmd_subst_span(&word.assembled)
            && !word.nested_cmds.iter().any(|n| n == span)
        {
            recurse_child(span, ctx, depth, true, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
        }
        if word.is_herestring_operand {
            if contains_inline_suppression_comment(&word.assembled) { out.suppression_hit = true; }
            if let Some(p) = match_home_env(&word.assembled, false) { out.set_home(p); }
            recurse_child(&word.assembled, ctx, depth, false, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
            continue;
        }
        if word.is_fd_dup { continue; }
        if word.is_redir_target || word.is_env_assign {
            if word.is_redir_target {
                if let Some(m) = match_home_env_classified(&word.assembled, false) {
                    match m {
                        HomeEnvMatch::Tier1Invariant(p) => out.set_home(p),
                        HomeEnvMatch::Tier2BExpandable { expanded_tilde, is_dir_hint, matched_pat } => {
                            if ctx.home_dir.is_some()
                                && !word.has_unquoted_glob
                                && !word.has_unquoted_brace
                                && !word.had_cmd_subst
                                && !*eval_tainted
                                && !word_link_op
                            {
                                out.push_hit(ShellTargetHit {
                                    rule_id: "guard.shell.home-env-ref",
                                    matched_token: expanded_tilde,
                                    intent: ScanIntent::WriteOrExec,
                                    non_grantable_reason: None,
                                    is_dir_target: is_dir_hint,
                                });
                            } else {
                                out.set_home(matched_pat);
                            }
                        }
                    }
                }
            } else if let Some(p) = match_home_env(&word.assembled, false) {
                out.set_home(p);
            }
            let safe_dev = word.is_env_assign && is_safe_dev_env_assign(&word.assembled, ctx);
            if !safe_dev {
                for hit in check_word_hits(word, false, *cwd_home, word_link_op, *eval_tainted, vars, ctx) {
                    out.push_hit(hit);
                }
            }
            if word.is_env_assign {
                record_var_assign(&word.assembled, vars);
                if !safe_dev {
                    check_env_rhs(&word.assembled, has_config_env, ctx, depth, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
                }
            } else if let Some(ifs) = expand_ifs_splits(&word.assembled) {
                recurse_child(&ifs, ctx, depth, false, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
            }
            continue;
        }
        if word.is_cmd_pos {
            if let Some(p) = match_home_env(&word.assembled, true) { out.set_home(p); }
            for hit in check_word_hits(word, false, *cwd_home, link_op_tainted, *eval_tainted, vars, ctx) {
                out.push_hit(hit);
            }
            if let Some(ifs) = expand_ifs_splits(&word.assembled) {
                recurse_child(&ifs, ctx, depth, false, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
            }
            let base = cmd_base_lower(&word.assembled);
            if matches!(base.as_str(), "eval" | "source" | ".") {
                *eval_tainted = true;
            }
            cursor.enter_cmd_pos(base);
            continue;
        }
        let meta = &metas[word.cmd_idx];
        if (meta.pipe_has_interpreter || meta.in_proc_subst || meta.has_custom_fd_dup)
            && cursor.active_cmd().is_some_and(|c| !is_bypass_interpreter(c) && !is_awk_cmd(c) && !is_sed_cmd(c))
        {
            let scan_inline = meta.pipe_has_inline_interp || meta.in_proc_subst || meta.has_custom_fd_dup;
            recurse_child(&word.assembled, ctx, depth, meta.pipe_has_shell_interp, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
            if scan_inline {
                for hit in scan_inline_script_paths(&word.assembled, Some(&word.raw), *cwd_home, word_link_op, ctx) {
                    out.push_hit(hit);
                }
            }
            if let Some(decoded) = decode_printf_escapes(&word.assembled) {
                if contains_inline_suppression_comment(&decoded) { out.suppression_hit = true; }
                recurse_child(&decoded, ctx, depth, meta.pipe_has_shell_interp, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
                if scan_inline {
                    for hit in scan_inline_script_paths(&decoded, None, *cwd_home, word_link_op, ctx) {
                        out.push_hit(hit);
                    }
                }
            }
        }
        match cursor.classify_arg(word, meta, depth > 0 || meta.in_proc_subst, shadowed, *eval_tainted) {
            ArgRole::ShellCommand(inner) => {
                recurse_child(inner, ctx, depth, true, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
            }
            ArgRole::InlineScript { code, raw, is_sed, .. } => {
                if contains_inline_suppression_comment(code) || contains_inline_suppression_comment(&code.replace("\\/", "/")) {
                    out.suppression_hit = true;
                }
                if let Some(p) = match_home_env(code, false) { out.set_home(p); }
                for hit in scan_inline_script_paths(code, raw, *cwd_home, word_link_op, ctx) {
                    out.push_hit(hit);
                }
                if is_sed {
                    for sed_cmd in extract_sed_exec_commands(code) {
                        recurse_child(&sed_cmd, ctx, depth, false, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
                    }
                }
            }
            ArgRole::EvalPart(_) | ArgRole::FlagOnly => {}
            ArgRole::PatternOperand | ArgRole::MessageOrDelimOperand => {
                if word.had_cmd_subst || word.in_proc_subst || word.has_proc_subst_arg {
                    if let Some(p) = match_home_env(&word.assembled, false) { out.set_home(p); }
                    for hit in check_word_hits(word, false, *cwd_home, word_link_op, *eval_tainted, vars, ctx) {
                        out.push_hit(hit);
                    }
                }
            }
            ArgRole::Operand => {
                if contains_inline_suppression_comment(&word.assembled) { out.suppression_hit = true; }
                let ro = cursor.is_read_only_safe(meta, shadowed, *eval_tainted)
                    && !(cursor.is_recursive_grep() && ends_with_git_dir(&word.assembled));
                let is_safe_validator_arg = if let Some(script_idx) = active_validator_script_idx {
                    word_idx == script_idx
                        || (!word.had_cmd_subst
                            && !word.has_unquoted_glob
                            && !word.has_unquoted_brace
                            && word.nested_cmds.is_empty()
                            && is_safe_validator_skill_arg(&word.assembled, ctx))
                } else {
                    false
                };
                let ro_skill_ok = ro
                    && !word.had_cmd_subst
                    && !word.has_unquoted_glob
                    && !word.has_unquoted_brace
                    && word.nested_cmds.is_empty()
                    && is_allowed_read_only_skill_path_ctx(&word.assembled, ctx);
                let skip_skill_arg = is_safe_validator_arg || ro_skill_ok;
                if !skip_skill_arg && let Some(m) = match_home_env_classified(&word.assembled, false) {
                    match m {
                        HomeEnvMatch::Tier1Invariant(p) => out.set_home(p),
                        HomeEnvMatch::Tier2BExpandable { expanded_tilde, is_dir_hint, matched_pat } => {
                            if ctx.home_dir.is_some()
                                && !word.has_unquoted_glob
                                && !word.has_unquoted_brace
                                && !word.had_cmd_subst
                                && !*eval_tainted
                                && !word_link_op
                            {
                                out.push_hit(ShellTargetHit {
                                    rule_id: "guard.shell.home-env-ref",
                                    matched_token: expanded_tilde,
                                    intent: if ro { ScanIntent::ReadOnly } else { ScanIntent::WriteOrExec },
                                    non_grantable_reason: None,
                                    is_dir_target: is_dir_hint,
                                });
                            } else {
                                out.set_home(matched_pat);
                            }
                        }
                    }
                }
                if let Some(ifs) = expand_ifs_splits(&word.assembled) {
                    recurse_child(&ifs, ctx, depth, false, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
                }
                if !skip_skill_arg {
                    for hit in check_word_hits(word, ro, *cwd_home, word_link_op, *eval_tainted, vars, ctx) {
                        out.push_hit(hit);
                    }
                }
                if matches!(cursor.active_cmd(), Some("export" | "local" | "declare" | "typeset" | "readonly")) {
                    record_var_assign(&word.assembled, vars);
                    if cursor.active_cmd() == Some("export") && !is_safe_dev_env_assign(&word.assembled, ctx) {
                        check_env_rhs(&word.assembled, has_config_env, ctx, depth, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
                    }
                }
                if cursor.is_active_shadowed(shadowed, *eval_tainted) {
                    cursor.shadow_args.push(word.assembled.clone());
                    if has_inner_shell_delims(&word.assembled) {
                        recurse_child(&word.assembled, ctx, depth, false, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
                    }
                } else if !is_safe_validator_arg
                    && cursor.active_cmd().is_some_and(is_bypass_interpreter)
                    && has_inner_shell_delims(&word.assembled)
                {
                    recurse_child(&word.assembled, ctx, depth, false, *cwd_home, shadowed, *eval_tainted, word_link_op, vars, out);
                }
            }
        }
    }
    if cursor.cd_targets_home() {
        *cwd_home = true;
        out.push_target(
            "guard.shell.protected-target",
            "~".to_string(),
            ScanIntent::WriteOrExec,
            if *eval_tainted { Some("eval_tainted") } else { None },
        );
    }
    if !cursor.eval_args.is_empty() {
        *eval_tainted = true;
        recurse_in_place(&cursor.eval_args.join(" "), ctx, depth, true, cwd_home, shadowed, eval_tainted, link_op_tainted, vars, out);
    }
    if !cursor.shadow_args.is_empty() {
        recurse_in_place(&cursor.shadow_args.join(" "), ctx, depth, false, cwd_home, shadowed, eval_tainted, link_op_tainted, vars, out);
    }
    for stream in collect_combined_emitter_streams(parsed, &metas, link_op_tainted) {
        if contains_inline_suppression_comment(&stream.payload) { out.suppression_hit = true; }
        recurse_child(&stream.payload, ctx, depth, stream.strict_sh, *cwd_home, shadowed, *eval_tainted, stream.link_flag, vars, out);
        if stream.scan_inline {
            for hit in scan_inline_script_paths(&stream.payload, None, *cwd_home, stream.link_flag, ctx) {
                out.push_hit(hit);
            }
        }
    }
    for hd in &parsed.heredoc_bodies {
        if contains_inline_suppression_comment(&hd.body) { out.suppression_hit = true; }
        if let Some(p) = match_home_env(&hd.body, false) { out.set_home(p); }
        let hd_meta = metas.get(hd.cmd_idx);
        let hd_link_op = link_op_tainted || hd_meta.is_some_and(|m| m.is_link_op);
        if !hd.delim_quoted {
            let (substs, unclosed) = extract_unquoted_heredoc_substs(&hd.body);
            if unclosed {
                out.push_target("guard.shell.malformed-syntax", "<unclosed-heredoc-subst>".to_string(), ScanIntent::WriteOrExec, Some("malformed_syntax"));
            }
            for s in &substs {
                recurse_child(s, ctx, depth, true, *cwd_home, shadowed, *eval_tainted, hd_link_op, vars, out);
            }
            if let Some(span) = outer_cmd_subst_span(&hd.body) && !substs.iter().any(|s| s == span) {
                recurse_child(span, ctx, depth, false, *cwd_home, shadowed, *eval_tainted, hd_link_op, vars, out);
            }
        }
        let hd_cmd = hd_meta.and_then(|m| m.cmd_base.as_deref());
        if hd_cmd.is_some_and(is_shell_interpreter) || hd_meta.is_some_and(|m| m.pipe_has_shell_interp) {
            recurse_child(&hd.body, ctx, depth, true, *cwd_home, shadowed, *eval_tainted, hd_link_op, vars, out);
        } else if hd_cmd.is_some_and(|c| is_inline_code_interpreter(c) || is_awk_cmd(c) || is_sed_cmd(c))
            || hd_meta.is_some_and(|m| m.pipe_has_interpreter)
        {
            for hit in scan_inline_script_paths(&hd.body, None, *cwd_home, hd_link_op, ctx) {
                out.push_hit(hit);
            }
        } else if heredoc_is_executed_or_written(parsed, &metas, hd.cmd_idx) {
            recurse_child(&hd.body, ctx, depth, false, *cwd_home, shadowed, *eval_tainted, hd_link_op, vars, out);
            for hit in scan_inline_script_paths(&hd.body, None, *cwd_home, hd_link_op, ctx) {
                out.push_hit(hit);
            }
        }
    }
}

pub(crate) fn scan_shell_targets_and_checks(parsed: &ParsedShell, ctx: &PathContext<'_>) -> ShellScanOutcome {
    let mut out = ShellScanOutcome::default();
    let (mut cwd_home, mut shadowed, mut eval_tainted, mut vars) = (false, Vec::new(), false, HashMap::new());
    scan_inner(parsed, ctx, 0, true, &mut cwd_home, &mut shadowed, &mut eval_tainted, false, &mut vars, &mut out);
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
        .first_target_hit()
        .map(|h| h.matched_token.clone())
}