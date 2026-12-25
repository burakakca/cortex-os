//! Unified single-pass shell target, `$HOME` env-ref, and inline-suppression scanner over
//! [`super::cmd_classifier::CommandCursor`] and [`crate::harnesses::path_policy::PathContext`].

#![forbid(unsafe_code)]

use super::MAX_SHELL_SCAN_DEPTH;
use super::cmd_classifier::{
    ArgRole, CmdMeta, CommandCursor, cmd_base_lower, extract_sed_exec_commands, is_awk_cmd,
    is_bypass_interpreter, is_inline_code_interpreter, is_python_cmd, is_sed_cmd,
    is_shell_interpreter, summarize_commands,
};
use super::cmd_flag_rules::parse_env_chdir_arg;
use super::cortex_cli_policy::{CortexRoScanMode, check_cortex_ro_confined_arg, classify_cortex_cmd_for_scan};
use super::deobfuscate::{collapse_script_string_concats, expand_ifs_splits, is_exec_env_var};
use super::governance_bypass::outer_cmd_subst_span;
use super::home_env::{
    HomeEnvMatch, detect_script_home_env_access, has_inner_shell_delims, is_http_url,
    is_ignorable_script_root_or_escape, is_safe_dev_env_assign, looks_like_shell_path, match_home_env,
    match_home_env_classified, strip_file_uri,
};
use super::payload_and_patch::contains_inline_suppression_comment;
use super::powershell::PwshWorkdirTracker;
use super::shell_cwd::{
    PendingCwdOp, ShellCwdState, SingleHit, check_single, check_word_hits,
    is_ancestor_destructive_cmd, is_rfc3986_uri_prefix, push_unique_hit,
    script_contains_destructive_dir_op,
};
use super::shell_lexer::{ParsedShell, ShellWord, parse_shell_command};
use super::shell_quotes::{extract_unquoted_heredoc_substs, scan_command_subtokens};
use super::wrappers::{
    check_workspace_root_sweep, collect_combined_emitter_streams, decode_printf_escapes,
    heredoc_is_executed_or_written,
};
use crate::harnesses::path_policy::{
    PathContext, is_allowed_read_only_skill_path_ctx, is_allowed_skill_validator_script_ctx,
    is_bare_backslash_escape, is_secret_or_external_path_ctx,
};
use std::cmp::Reverse;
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

fn check_inline_script_single(
    cand: &str,
    ancestor_guard: bool,
    cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
) -> Option<SingleHit> {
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
    if is_ignorable_script_root_or_escape(norm, ctx) {
        return None;
    }
    check_single(norm, false, ScanIntent::WriteOrExec, false, ancestor_guard, cwd, ctx)
}

fn check_inline_script_val(
    val: &str,
    ancestor_guard: bool,
    cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
) -> Option<SingleHit> {
    if val.is_empty() || is_http_url(val) {
        return None;
    }
    if let Some(hit) = check_inline_script_single(val, ancestor_guard, cwd, ctx) {
        return Some(hit);
    }
    if let Some(a) = val.strip_prefix('@').or_else(|| val.strip_prefix('<'))
        && let Some(hit) = check_inline_script_single(a, ancestor_guard, cwd, ctx)
    {
        return Some(hit);
    }
    if let Some((_, rhs)) = val.split_once('=')
        && let Some(hit) = check_inline_script_val(rhs, ancestor_guard, cwd, ctx)
    {
        return Some(hit);
    }
    if let Some((lhs, rhs)) = val.split_once(':')
        && !rhs.is_empty()
        && !is_rfc3986_uri_prefix(lhs, rhs)
    {
        if let Some(hit) = check_inline_script_single(rhs, ancestor_guard, cwd, ctx) {
            return Some(hit);
        }
        if let Some((_, tail)) = rhs.rsplit_once(':')
            && !tail.is_empty()
            && let Some(hit) = check_inline_script_single(tail, ancestor_guard, cwd, ctx)
        {
            return Some(hit);
        }
    }
    if let Some((_, rhs)) = val.rsplit_once('@')
        && !rhs.is_empty()
        && let Some(hit) = check_inline_script_single(rhs, ancestor_guard, cwd, ctx)
    {
        return Some(hit);
    }
    None
}

fn check_inline_script_subtoken(
    tok: &str,
    ancestor_guard: bool,
    cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
) -> Option<SingleHit> {
    if tok.is_empty() || is_http_url(tok) {
        return None;
    }
    if tok.starts_with("--") {
        return tok
            .split_once('=')
            .and_then(|(_, v)| check_inline_script_val(v, ancestor_guard, cwd, ctx));
    }
    if let Some(after_dash) = tok.strip_prefix('-') {
        let bytes = after_dash.as_bytes();
        for k in 1..bytes.len() {
            if !bytes[k - 1].is_ascii_alphanumeric() {
                break;
            }
            if let Some(hit) = check_inline_script_val(&after_dash[k..], ancestor_guard, cwd, ctx) {
                return Some(hit);
            }
        }
        return None;
    }
    check_inline_script_val(tok, ancestor_guard, cwd, ctx)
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
    cwd: &ShellCwdState,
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
    let destructive_dir_op = script_contains_destructive_dir_op(script)
        || raw.is_some_and(script_contains_destructive_dir_op)
        || collapsed.as_deref().is_some_and(script_contains_destructive_dir_op)
        || collapsed_raw.as_deref().is_some_and(script_contains_destructive_dir_op);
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
            if is_ignorable_script_root_or_escape(norm, ctx) { continue; }
            if cwd.cwd_home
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
            if let Some(hit) = check_inline_script_subtoken(&sub, destructive_dir_op, cwd, ctx) {
                let shell_hit = match hit {
                    SingleHit::Protected(tok) => ShellTargetHit {
                        rule_id: "guard.shell.protected-target",
                        matched_token: tok,
                        intent: ScanIntent::WriteOrExec,
                        non_grantable_reason: reason,
                        is_dir_target: false,
                    },
                    SingleHit::ProtectedAncestor(tok) => ShellTargetHit {
                        rule_id: "guard.shell.protected-ancestor",
                        matched_token: tok,
                        intent: ScanIntent::WriteOrExec,
                        non_grantable_reason: Some(if link_op {
                            "link_op_forbidden"
                        } else {
                            "protected_ancestor"
                        }),
                        is_dir_target: true,
                    },
                };
                push_unique_hit(&mut hits, shell_hit);
            }
        }
    }
    if hits.is_empty() && cwd.cwd_tainted {
        push_unique_hit(
            &mut hits,
            ShellTargetHit {
                rule_id: "guard.shell.tainted-cwd",
                matched_token: "<inline-script-tainted-cwd>".to_string(),
                intent: ScanIntent::WriteOrExec,
                non_grantable_reason: Some("tainted_cwd"),
                is_dir_target: false,
            },
        );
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

struct ShellScanCtx<'a, 'b> {
    ctx: &'a PathContext<'a>,
    depth: usize,
    has_config_env: bool,
    link_op_tainted: bool,
    cwd: &'b mut ShellCwdState,
    shadowed: &'b mut Vec<String>,
    eval_tainted: &'b mut bool,
    vars: &'b mut HashMap<String, String>,
    out: &'b mut ShellScanOutcome,
}

struct ShellLoopState {
    cursor: CommandCursor,
    active_validator_script_idx: Option<usize>,
    active_ro_cortex: Option<CortexRoScanMode>,
    subshell_edges: Vec<(usize, usize)>,
    entered_subshells: Vec<bool>,
    subshell_stack: Vec<(usize, ShellCwdState)>,
    pending_cwd: PendingCwdOp,
    cmd_cwd_override: Option<ShellCwdState>,
    env_expect_chdir: bool,
    env_saw_dd: bool,
    pwsh_wd: PwshWorkdirTracker,
    record_heredoc_cwds: bool,
    cmd_cwds: HashMap<usize, ShellCwdState>,
}

impl ShellLoopState {
    fn new(parsed: &ParsedShell) -> Self {
        let mut subshell_edges: Vec<(usize, usize)> = parsed
            .group_edges
            .iter()
            .filter(|e| e.is_subshell)
            .map(|e| (e.start_cmd_idx, e.end_cmd_idx))
            .collect();
        subshell_edges.sort_by_key(|&(start, end)| (start, Reverse(end)));
        let entered_subshells = vec![false; subshell_edges.len()];
        Self {
            cursor: CommandCursor::new(),
            active_validator_script_idx: None,
            active_ro_cortex: None,
            subshell_edges,
            entered_subshells,
            subshell_stack: Vec::new(),
            pending_cwd: PendingCwdOp::None,
            cmd_cwd_override: None,
            env_expect_chdir: false,
            env_saw_dd: false,
            pwsh_wd: PwshWorkdirTracker::default(),
            record_heredoc_cwds: !parsed.heredoc_bodies.is_empty(),
            cmd_cwds: HashMap::new(),
        }
    }
}

impl ShellScanCtx<'_, '_> {
    fn recurse_child(&mut self, code: &str, strict: bool, cwd_in: &ShellCwdState, link_op_in: bool) {
        if self.depth >= MAX_SHELL_SCAN_DEPTH {
            self.out.push_target("guard.shell.max-depth-exceeded", "max-depth".to_string(), ScanIntent::WriteOrExec, Some("max_depth_exceeded"));
        } else {
            let mut ch = cwd_in.clone();
            let mut sh = self.shadowed.clone();
            let mut et = *self.eval_tainted;
            let mut vs = self.vars.clone();
            scan_inner(&parse_shell_command(code), self.ctx, self.depth + 1, strict, &mut ch, &mut sh, &mut et, link_op_in, &mut vs, self.out);
            for norm in [
                super::powershell_norm::normalize_powershell_command(code),
                super::powershell_norm::expand_powershell_whitespace_escapes(code),
            ]
            .into_iter()
            .flatten()
            {
                let mut norm_et = *self.eval_tainted;
                scan_inner(
                    &parse_shell_command(&norm),
                    self.ctx,
                    self.depth + 1,
                    false,
                    &mut cwd_in.clone(),
                    &mut self.shadowed.clone(),
                    &mut norm_et,
                    link_op_in,
                    &mut self.vars.clone(),
                    self.out,
                );
            }
        }
    }

    fn recurse_in_place(&mut self, code: &str, strict: bool) {
        if self.depth >= MAX_SHELL_SCAN_DEPTH {
            self.out.push_target("guard.shell.max-depth-exceeded", "max-depth".to_string(), ScanIntent::WriteOrExec, Some("max_depth_exceeded"));
        } else {
            scan_inner(&parse_shell_command(code), self.ctx, self.depth + 1, strict, self.cwd, self.shadowed, self.eval_tainted, self.link_op_tainted, self.vars, self.out);
        }
    }

    fn check_env_rhs(&mut self, tok: &str, cwd_in: &ShellCwdState, link_op_in: bool) {
        if let Some((key, rhs)) = tok.split_once('=')
            && !rhs.is_empty()
        {
            let exec_or_cfg = is_exec_env_var(key) || self.has_config_env;
            if exec_or_cfg || has_inner_shell_delims(rhs) {
                if contains_inline_suppression_comment(rhs) {
                    self.out.suppression_hit = true;
                }
                let effective = if key.starts_with("GIT_CONFIG_") {
                    rhs.strip_prefix('!').unwrap_or(rhs)
                } else {
                    rhs
                };
                self.recurse_child(effective, exec_or_cfg, cwd_in, link_op_in);
                if key == "GIT_CONFIG_PARAMETERS" {
                    for part in rhs.split(['\'', '"']) {
                        if let Some((_, v)) = part.split_once('=')
                            && !v.is_empty()
                        {
                            let inner = v.strip_prefix('!').unwrap_or(v);
                            self.recurse_child(inner, true, cwd_in, link_op_in);
                        }
                    }
                }
            }
        }
    }

    fn record_home_env_classified(
        &mut self,
        text: &str,
        word: &ShellWord,
        intent: ScanIntent,
        word_link_op: bool,
    ) {
        if let Some(m) = match_home_env_classified(text, false) {
            match m {
                HomeEnvMatch::Tier1Invariant(p) => self.out.set_home(p),
                HomeEnvMatch::Tier2BExpandable { expanded_tilde, is_dir_hint, matched_pat } => {
                    if self.ctx.home_dir.is_some()
                        && !word.has_unquoted_glob
                        && !word.has_unquoted_brace
                        && !word.had_cmd_subst
                        && !*self.eval_tainted
                        && !word_link_op
                    {
                        self.out.push_hit(ShellTargetHit {
                            rule_id: "guard.shell.home-env-ref",
                            matched_token: expanded_tilde,
                            intent,
                            non_grantable_reason: None,
                            is_dir_target: is_dir_hint,
                        });
                    } else {
                        self.out.set_home(matched_pat);
                    }
                }
            }
        }
    }

    fn flush_cmd_boundary(
        &mut self,
        parsed: &ParsedShell,
        metas: &[super::cmd_classifier::CmdMeta],
        st: &mut ShellLoopState,
        next_cmd_idx: usize,
    ) {
        if st.cursor.cd_targets_home() && !st.pending_cwd.saw_cd_dash() {
            self.cwd.enter_home();
            self.out.push_target(
                "guard.shell.protected-target",
                "~".to_string(),
                ScanIntent::WriteOrExec,
                if *self.eval_tainted { Some("eval_tainted") } else { None },
            );
        }
        st.pending_cwd.apply(self.cwd, self.vars, self.ctx);
        if !st.cursor.pwsh_cmd_args.is_empty() {
            let j = std::mem::take(&mut st.cursor.pwsh_cmd_args).join(" ");
            let eff = st.cmd_cwd_override.as_ref().unwrap_or(self.cwd).clone();
            self.recurse_child(&j, !j.contains('`'), &eff, self.link_op_tainted);
        }
        st.cmd_cwd_override = None;
        (st.env_expect_chdir, st.env_saw_dd) = (false, false);
        st.pwsh_wd.reset();
        if !st.cursor.eval_args.is_empty() {
            let joined = st.cursor.eval_args.join(" ");
            st.cursor.eval_args.clear();
            *self.eval_tainted = true;
            self.recurse_in_place(&joined, true);
        }
        if !st.cursor.shadow_args.is_empty() {
            let joined = st.cursor.shadow_args.join(" ");
            st.cursor.shadow_args.clear();
            self.recurse_in_place(&joined, false);
        }
        while st.subshell_stack.last().is_some_and(|&(end, _)| next_cmd_idx > end) {
            if let Some((_, saved)) = st.subshell_stack.pop() {
                *self.cwd = saved;
            }
        }
        for (i, &(start, end)) in st.subshell_edges.iter().enumerate() {
            if !st.entered_subshells[i] && next_cmd_idx >= start && next_cmd_idx <= end {
                st.entered_subshells[i] = true;
                st.subshell_stack.push((end, self.cwd.clone()));
            }
        }
        st.cursor.current_cmd_idx = next_cmd_idx;
        st.cursor.reset_command_state();
        if st.record_heredoc_cwds {
            st.cmd_cwds.entry(next_cmd_idx).or_insert_with(|| self.cwd.clone());
        }
        st.active_validator_script_idx = if self.depth == 0 && !self.cwd.cwd_home && !self.cwd.cwd_tainted && !*self.eval_tainted {
            safe_validator_script_word_idx(parsed, metas, next_cmd_idx, self.shadowed, self.ctx)
        } else {
            None
        };
        st.active_ro_cortex = (!self.shadowed.iter().any(|s| s == "cortex"))
            .then(|| classify_cortex_cmd_for_scan(parsed, &metas[next_cmd_idx], next_cmd_idx))
            .flatten();
    }

    fn handle_redir_or_env_word(&mut self, word: &ShellWord, eff_cwd: &ShellCwdState, word_link_op: bool) {
        if word.is_redir_target {
            self.record_home_env_classified(&word.assembled, word, ScanIntent::WriteOrExec, word_link_op);
        } else if let Some(p) = match_home_env(&word.assembled, false) {
            self.out.set_home(p);
        }
        let safe_dev = word.is_env_assign && is_safe_dev_env_assign(&word.assembled, self.ctx);
        if !safe_dev {
            for hit in check_word_hits(word, false, word.is_redir_target, eff_cwd, word_link_op, *self.eval_tainted, self.vars, self.ctx) {
                self.out.push_hit(hit);
            }
        }
        if word.is_env_assign {
            record_var_assign(&word.assembled, self.vars);
            if !safe_dev {
                self.check_env_rhs(&word.assembled, eff_cwd, word_link_op);
            }
        } else if let Some(ifs) = expand_ifs_splits(&word.assembled) {
            self.recurse_child(&ifs, false, eff_cwd, word_link_op);
        }
    }

    fn handle_chdir_token(&mut self, chdir_tok: &str, word: &ShellWord, st: &mut ShellLoopState, word_link_op: bool) {
        self.record_home_env_classified(chdir_tok, word, ScanIntent::ReadOnly, word_link_op);
        let base_cwd = st.cmd_cwd_override.as_ref().unwrap_or(self.cwd);
        if let Some(SingleHit::Protected(hit)) = check_single(
            chdir_tok,
            false,
            ScanIntent::ReadOnly,
            word.has_unquoted_glob,
            false,
            base_cwd,
            self.ctx,
        ) {
            self.out.push_target(
                "guard.shell.protected-target",
                hit,
                ScanIntent::ReadOnly,
                if *self.eval_tainted { Some("eval_tainted") } else { None },
            );
        }
        let dyn_glob = word.had_cmd_subst
            || word.has_unquoted_glob
            || word.has_unquoted_brace
            || !word.nested_cmds.is_empty();
        let mut next_cwd = st.cmd_cwd_override.clone().unwrap_or_else(|| self.cwd.clone());
        next_cwd.apply_chdir_token(chdir_tok, dyn_glob, self.vars, self.ctx, false);
        if st.record_heredoc_cwds {
            st.cmd_cwds.insert(word.cmd_idx, next_cwd.clone());
        }
        st.cmd_cwd_override = Some(next_cwd);
    }

    fn handle_operand_word(
        &mut self,
        word_idx: usize,
        word: &ShellWord,
        meta: &super::cmd_classifier::CmdMeta,
        eff_cwd: &ShellCwdState,
        word_link_op: bool,
        st: &mut ShellLoopState,
    ) {
        if contains_inline_suppression_comment(&word.assembled) {
            self.out.suppression_hit = true;
        }
        if st.pending_cwd.is_dir_nav_cmd() {
            st.pending_cwd.record_arg(word);
        }
        let is_safe_dir_nav = st.pending_cwd.is_dir_nav_cmd()
            && !meta.has_file_redir
            && !meta.has_heredoc
            && !meta.pipe_has_interpreter
            && !st.cursor.is_active_shadowed(self.shadowed, *self.eval_tainted)
            && !word.had_cmd_subst;
        let ro_cortex = st.active_ro_cortex.as_ref().is_some_and(|m| m.is_ro_operand(word_idx, eff_cwd, *self.eval_tainted));
        let ro = (st.cursor.is_read_only_safe(meta, self.shadowed, *self.eval_tainted) || is_safe_dir_nav || ro_cortex)
            && !st.cursor.denies_git_dir_inspection(&word.assembled);
        let ancestor_guard = !ro && is_ancestor_destructive_cmd(st.cursor.active_cmd(), meta);
        let is_safe_validator_arg = if let Some(script_idx) = st.active_validator_script_idx {
            word_idx == script_idx
                || (!word.had_cmd_subst
                    && !word.has_unquoted_glob
                    && !word.has_unquoted_brace
                    && word.nested_cmds.is_empty()
                    && is_safe_validator_skill_arg(&word.assembled, self.ctx))
        } else {
            false
        };
        let ro_skill_ok = ro
            && !word.had_cmd_subst
            && !word.has_unquoted_glob
            && !word.has_unquoted_brace
            && word.nested_cmds.is_empty()
            && is_allowed_read_only_skill_path_ctx(&word.assembled, self.ctx);
        let skip_skill_arg = is_safe_validator_arg || ro_skill_ok;
        if !skip_skill_arg {
            let intent = if ro { ScanIntent::ReadOnly } else { ScanIntent::WriteOrExec };
            self.record_home_env_classified(&word.assembled, word, intent, word_link_op);
        }
        if let Some(ifs) = expand_ifs_splits(&word.assembled) {
            self.recurse_child(&ifs, false, eff_cwd, word_link_op);
        }
        let mut had_word_hit = false;
        if !skip_skill_arg {
            for hit in check_word_hits(word, ro, ancestor_guard, eff_cwd, word_link_op, *self.eval_tainted, self.vars, self.ctx) {
                had_word_hit = true;
                self.out.push_hit(hit);
            }
        }
        if !had_word_hit
            && let Some(hit) = st.active_ro_cortex.as_ref().and_then(|m| check_cortex_ro_confined_arg(m, word_idx, word, eff_cwd, self.ctx))
        {
            self.out.push_hit(hit);
        }
        if matches!(st.cursor.active_cmd(), Some("export" | "local" | "declare" | "typeset" | "readonly")) {
            record_var_assign(&word.assembled, self.vars);
            if st.cursor.active_cmd() == Some("export") && !is_safe_dev_env_assign(&word.assembled, self.ctx) {
                self.check_env_rhs(&word.assembled, eff_cwd, word_link_op);
            }
        }
        if st.cursor.is_active_shadowed(self.shadowed, *self.eval_tainted) {
            st.cursor.shadow_args.push(word.assembled.clone());
            if has_inner_shell_delims(&word.assembled) {
                self.recurse_child(&word.assembled, false, eff_cwd, word_link_op);
            }
        } else if !is_safe_validator_arg
            && st.cursor.active_cmd().is_some_and(is_bypass_interpreter)
            && has_inner_shell_delims(&word.assembled)
        {
            self.recurse_child(&word.assembled, false, eff_cwd, word_link_op);
        }
    }

    fn scan_heredoc_bodies(
        &mut self,
        parsed: &ParsedShell,
        metas: &[super::cmd_classifier::CmdMeta],
        cmd_cwds: &HashMap<usize, ShellCwdState>,
    ) {
        for hd in &parsed.heredoc_bodies {
            if contains_inline_suppression_comment(&hd.body) {
                self.out.suppression_hit = true;
            }
            if let Some(p) = match_home_env(&hd.body, false) {
                self.out.set_home(p);
            }
            let hd_meta = metas.get(hd.cmd_idx);
            let hd_link_op = self.link_op_tainted || hd_meta.is_some_and(|m| m.is_link_op);
            let hd_cwd = cmd_cwds.get(&hd.cmd_idx).unwrap_or(self.cwd).clone();
            if !hd.delim_quoted {
                let (substs, unclosed) = extract_unquoted_heredoc_substs(&hd.body);
                if unclosed {
                    self.out.push_target("guard.shell.malformed-syntax", "<unclosed-heredoc-subst>".to_string(), ScanIntent::WriteOrExec, Some("malformed_syntax"));
                }
                for s in &substs {
                    self.recurse_child(s, true, &hd_cwd, hd_link_op);
                }
                if let Some(span) = outer_cmd_subst_span(&hd.body) && !substs.iter().any(|s| s == span) {
                    self.recurse_child(span, false, &hd_cwd, hd_link_op);
                }
            }
            let hd_cmd = hd_meta.and_then(|m| m.cmd_base.as_deref());
            if hd_cmd.is_some_and(is_shell_interpreter) || hd_meta.is_some_and(|m| m.pipe_has_shell_interp) {
                self.recurse_child(&hd.body, true, &hd_cwd, hd_link_op);
            } else if hd_cmd.is_some_and(|c| is_inline_code_interpreter(c) || is_awk_cmd(c) || is_sed_cmd(c))
                || hd_meta.is_some_and(|m| m.pipe_has_interpreter)
            {
                for hit in scan_inline_script_paths(&hd.body, None, &hd_cwd, hd_link_op, self.ctx) {
                    self.out.push_hit(hit);
                }
            } else if heredoc_is_executed_or_written(parsed, metas, hd.cmd_idx) {
                self.recurse_child(&hd.body, false, &hd_cwd, hd_link_op);
                for hit in scan_inline_script_paths(&hd.body, None, &hd_cwd, hd_link_op, self.ctx) {
                    self.out.push_hit(hit);
                }
            }
        }
    }
    fn handle_non_cmd_word_arg(
        &mut self,
        word_idx: usize,
        word: &ShellWord,
        meta: &super::cmd_classifier::CmdMeta,
        word_link_op: bool,
        st: &mut ShellLoopState,
    ) {
        let chdir_opt = if st.cursor.active_cmd() == Some("env") {
            parse_env_chdir_arg(&mut st.env_expect_chdir, &mut st.env_saw_dd, &word.assembled)
        } else {
            st.pwsh_wd.feed(st.cursor.active_cmd(), &word.assembled)
        };
        if let Some(chdir_tok) = chdir_opt {
            self.handle_chdir_token(chdir_tok, word, st, word_link_op);
        }
        let eff_cwd = st.cmd_cwd_override.as_ref().unwrap_or(self.cwd).clone();
        if (meta.pipe_has_interpreter || meta.in_proc_subst || meta.has_custom_fd_dup)
            && st.cursor.active_cmd().is_some_and(|c| !is_bypass_interpreter(c) && !is_awk_cmd(c) && !is_sed_cmd(c))
        {
            let scan_inline = meta.pipe_has_inline_interp || meta.in_proc_subst || meta.has_custom_fd_dup;
            self.recurse_child(&word.assembled, meta.pipe_has_shell_interp, &eff_cwd, word_link_op);
            if scan_inline {
                for hit in scan_inline_script_paths(&word.assembled, Some(&word.raw), &eff_cwd, word_link_op, self.ctx) {
                    self.out.push_hit(hit);
                }
            }
            if let Some(decoded) = decode_printf_escapes(&word.assembled) {
                if contains_inline_suppression_comment(&decoded) {
                    self.out.suppression_hit = true;
                }
                self.recurse_child(&decoded, meta.pipe_has_shell_interp, &eff_cwd, word_link_op);
                if scan_inline {
                    for hit in scan_inline_script_paths(&decoded, None, &eff_cwd, word_link_op, self.ctx) {
                        self.out.push_hit(hit);
                    }
                }
            }
        }
        let was_env = st.cursor.active_cmd() == Some("env");
        let role = st.cursor.classify_arg(word, meta, self.depth > 0 || meta.in_proc_subst, self.shadowed, *self.eval_tainted);
        if was_env && st.cursor.active_cmd() != Some("env") {
            st.pwsh_wd.reset();
        }
        match role {
            ArgRole::ShellCommand(inner) => self.recurse_child(inner, true, &eff_cwd, word_link_op),
            ArgRole::InlineScript { code, raw, is_sed, .. } => {
                if contains_inline_suppression_comment(code) || contains_inline_suppression_comment(&code.replace("\\/", "/")) {
                    self.out.suppression_hit = true;
                }
                if let Some(p) = match_home_env(code, false) {
                    self.out.set_home(p);
                }
                if !(is_sed && meta.sed_ro_safe) {
                    for hit in scan_inline_script_paths(code, raw, &eff_cwd, word_link_op, self.ctx) {
                        self.out.push_hit(hit);
                    }
                }
                if is_sed {
                    for sed_cmd in extract_sed_exec_commands(code) {
                        self.recurse_child(&sed_cmd, false, &eff_cwd, word_link_op);
                    }
                }
            }
            ArgRole::EvalPart(_) | ArgRole::FlagOnly => {}
            ArgRole::PatternOperand | ArgRole::MessageOrDelimOperand => {
                if word.had_cmd_subst || word.in_proc_subst || word.has_proc_subst_arg {
                    if let Some(p) = match_home_env(&word.assembled, false) {
                        self.out.set_home(p);
                    }
                    for hit in check_word_hits(word, false, false, &eff_cwd, word_link_op, *self.eval_tainted, self.vars, self.ctx) {
                        self.out.push_hit(hit);
                    }
                }
            }
            ArgRole::Operand => self.handle_operand_word(word_idx, word, meta, &eff_cwd, word_link_op, st),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_inner(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
    depth: usize,
    strict_syntax: bool,
    cwd: &mut ShellCwdState,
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
    let mut st = ShellLoopState::new(parsed);
    let mut state = ShellScanCtx {
        ctx,
        depth,
        has_config_env,
        link_op_tainted,
        cwd,
        shadowed,
        eval_tainted,
        vars,
        out,
    };

    for (word_idx, word) in parsed.words.iter().enumerate() {
        if word.cmd_idx != st.cursor.current_cmd_idx {
            state.flush_cmd_boundary(parsed, &metas, &mut st, word.cmd_idx);
        }
        let word_link_op = link_op_tainted || metas.get(word.cmd_idx).is_some_and(|m| m.is_link_op);
        let eff_cwd = st.cmd_cwd_override.as_ref().unwrap_or(state.cwd).clone();
        for nested in &word.nested_cmds {
            state.recurse_child(nested, strict_syntax, &eff_cwd, word_link_op);
        }
        if word.had_cmd_subst
            && let Some(span) = outer_cmd_subst_span(&word.assembled)
            && !word.nested_cmds.iter().any(|n| n == span)
        {
            state.recurse_child(span, strict_syntax, &eff_cwd, word_link_op);
        }
        if word.is_herestring_operand {
            if contains_inline_suppression_comment(&word.assembled) { state.out.suppression_hit = true; }
            if let Some(p) = match_home_env(&word.assembled, false) { state.out.set_home(p); }
            state.recurse_child(&word.assembled, false, &eff_cwd, word_link_op);
            continue;
        }
        if word.is_fd_dup { continue; }
        if word.is_redir_target || word.is_env_assign {
            state.handle_redir_or_env_word(word, &eff_cwd, word_link_op);
            continue;
        }
        if word.is_cmd_pos {
            if contains_inline_suppression_comment(&word.assembled) { state.out.suppression_hit = true; }
            if let Some(p) = match_home_env(&word.assembled, true) { state.out.set_home(p); }
            for hit in check_word_hits(word, false, false, &eff_cwd, link_op_tainted, *state.eval_tainted, state.vars, state.ctx) {
                state.out.push_hit(hit);
            }
            if let Some(ifs) = expand_ifs_splits(&word.assembled) {
                state.recurse_child(&ifs, false, &eff_cwd, word_link_op);
            }
            let base = cmd_base_lower(&word.assembled);
            if matches!(base.as_str(), "eval" | "source" | ".") {
                *state.eval_tainted = true;
            }
            (st.env_expect_chdir, st.env_saw_dd) = (false, false);
            st.pwsh_wd.reset();
            st.pending_cwd.enter_cmd(&base);
            st.cursor.enter_cmd_pos(base);
            continue;
        }
        state.handle_non_cmd_word_arg(word_idx, word, &metas[word.cmd_idx], word_link_op, &mut st);
    }

    if st.cursor.cd_targets_home() && !st.pending_cwd.saw_cd_dash() {
        state.cwd.enter_home();
        state.out.push_target(
            "guard.shell.protected-target",
            "~".to_string(),
            ScanIntent::WriteOrExec,
            if *state.eval_tainted { Some("eval_tainted") } else { None },
        );
    }
    st.pending_cwd.apply(state.cwd, state.vars, state.ctx);
    if !st.cursor.eval_args.is_empty() {
        *state.eval_tainted = true;
        state.recurse_in_place(&st.cursor.eval_args.join(" "), true);
    }
    if !st.cursor.pwsh_cmd_args.is_empty() {
        let j = std::mem::take(&mut st.cursor.pwsh_cmd_args).join(" ");
        let eff = st.cmd_cwd_override.as_ref().unwrap_or(state.cwd).clone();
        state.recurse_child(&j, !j.contains('`'), &eff, link_op_tainted);
    }
    if !st.cursor.shadow_args.is_empty() {
        state.recurse_in_place(&st.cursor.shadow_args.join(" "), false);
    }
    for stream in collect_combined_emitter_streams(parsed, &metas, link_op_tainted) {
        if contains_inline_suppression_comment(&stream.payload) { state.out.suppression_hit = true; }
        let cur_cwd = state.cwd.clone();
        state.recurse_child(&stream.payload, stream.strict_sh, &cur_cwd, stream.link_flag);
        if stream.scan_inline {
            for hit in scan_inline_script_paths(&stream.payload, None, state.cwd, stream.link_flag, state.ctx) {
                state.out.push_hit(hit);
            }
        }
    }
    state.scan_heredoc_bodies(parsed, &metas, &st.cmd_cwds);
}

pub(crate) fn scan_shell_targets_and_checks_with_mode(
    parsed: &ParsedShell, ctx: &PathContext<'_>, initial_cwd_rel: Option<&[String]>,
    initial_cwd_tainted: bool, strict_syntax: bool,
) -> ShellScanOutcome {
    let mut out = ShellScanOutcome::default();
    let (mut cwd, mut shadowed, mut eval_tainted, mut vars) = (
        ShellCwdState::from_initial(initial_cwd_rel, initial_cwd_tainted),
        Vec::new(),
        false,
        HashMap::new(),
    );
    scan_inner(parsed, ctx, 0, strict_syntax, &mut cwd, &mut shadowed, &mut eval_tainted, false, &mut vars, &mut out);
    out
}

pub(crate) fn scan_shell_targets_and_checks_with_cwd(
    parsed: &ParsedShell, ctx: &PathContext<'_>, initial_cwd_rel: Option<&[String]>, initial_cwd_tainted: bool,
) -> ShellScanOutcome {
    scan_shell_targets_and_checks_with_mode(parsed, ctx, initial_cwd_rel, initial_cwd_tainted, true)
}

pub(crate) fn scan_shell_targets_and_checks(parsed: &ParsedShell, ctx: &PathContext<'_>) -> ShellScanOutcome {
    scan_shell_targets_and_checks_with_cwd(parsed, ctx, None, false)
}

/// Scan an inline workflow script (e.g., Antigravity `run_workflow` `Script` or `ScriptPath` file
/// contents, `ADR-0014` §1) for protected/secret paths, link ops, and `$HOME` env access.
pub(crate) fn scan_workflow_script_paths_with_cwd(
    code: &str,
    ctx: &PathContext<'_>,
    initial_cwd_rel: Option<&[String]>,
    initial_cwd_tainted: bool,
) -> Vec<ShellTargetHit> {
    let cwd = ShellCwdState::from_initial(initial_cwd_rel, initial_cwd_tainted);
    scan_inline_script_paths(code, None, &cwd, false, ctx)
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