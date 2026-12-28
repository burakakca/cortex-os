//! Unified single-pass shell target, `$HOME` env-ref, and inline-suppression scanner over
//! [`super::cmd_classifier::CommandCursor`] and [`crate::harnesses::path_policy::PathContext`]
//! (`ADR-0020`, `ADR-20261228-A1E4E5`).

#![forbid(unsafe_code)]

use super::MAX_SHELL_SCAN_DEPTH;
use super::cmd_classifier::{
    ArgRole, CmdMeta, CommandCursor, cmd_base_lower, is_awk_cmd, is_ps_dispatch_cmd,
    is_python_cmd, is_sed_cmd, is_shell_dispatch_cmd, summarize_commands,
};
use super::cmd_flag_rules::{
    awk_script_has_write_or_pipe_redir, extract_sed_script_file_targets, is_strict_ro_sed_script,
    parse_env_chdir_arg,
};
use super::cortex_cli_policy::{
    CortexRoScanMode, check_cortex_ro_confined_arg, classify_cortex_cmd_for_scan,
};
use super::governance_bypass::outer_cmd_subst_span;
use super::home_env::{
    HomeEnvMatch, has_inner_shell_delims, is_http_url, is_ignorable_script_root_or_escape,
    is_safe_dev_env_assign, looks_like_shell_path, match_home_env, match_home_env_classified,
    normalize_home_env_token, strip_file_uri,
};
use super::payload_and_patch::contains_inline_suppression_comment;
use super::record_var_assign;
use super::secret_globs::{is_exec_env_var, is_safe_ambiguous_ws_glob};
use super::shell_cwd::{
    PendingCwdOp, ShellCwdState, SingleHit, check_single, check_word_hits,
    is_ancestor_destructive_cmd, is_guidance_safe_cmd, push_unique_hit,
    shell_has_mutation_or_interp,
};
use super::shell_lexer::{ParsedShell, ShellWord, parse_shell_command, parse_shell_command_ps};
use super::shell_quotes::{extract_unquoted_heredoc_substs, scan_command_subtokens};
use super::wrappers::check_workspace_root_sweep;
use crate::harnesses::path_namei::{
    normalize_lexical_abs, normalize_lexical_rel, resolve_kernel_abs_preserving_tail,
};
use crate::harnesses::path_policy::{
    PathContext, is_allowed_read_only_skill_path_ctx, is_allowed_skill_validator_script_ctx,
    is_bare_backslash_escape, is_other_user_tilde_path, is_secret_segments, is_windows_drive_path,
};
use cortex_core::grants::tiers::{
    classify_canonical_path_for_op, classify_home_rel_segments_for_op, is_tier1b_any_depth,
    is_tier2b_any_depth,
};
use cortex_core::grants::{GrantTier, OperationKind, strip_path_prefix_ci};
use cortex_core::path_policy_glob::RepoPathPolicy;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::fs;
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
    pub(crate) allow_glob_guidance: bool,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct ShellScanOutcome {
    pub(crate) suppression_hit: bool,
    pub(crate) home_env_hit: Option<String>,
    pub(crate) target_hits: Vec<ShellTargetHit>,
    pub(crate) target_hits_overflow: bool,
    pub(crate) overflow_saw_non_guidance_hit: bool,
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
            allow_glob_guidance: false,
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
            existing.allow_glob_guidance &= hit.allow_glob_guidance;
            return;
        }
        if self.target_hits.len() >= MAX_SHELL_TARGET_HITS {
            self.target_hits_overflow = true;
            if !hit.allow_glob_guidance {
                self.overflow_saw_non_guidance_hit = true;
            }
            return;
        }
        self.target_hits.push(hit);
    }

    fn set_home(&mut self, pat: String) {
        if self.home_env_hit.is_none() {
            self.home_env_hit = Some(pat);
        }
    }
}

fn is_inline_secret_tier(tier: GrantTier) -> bool {
    matches!(tier, GrantTier::Tier1CortexInvariant | GrantTier::Tier2SensitiveBreakGlass)
}

fn check_inline_home_rel_secret(rel: &str, hands_off: &RepoPathPolicy) -> bool {
    let Some(segs) = normalize_lexical_rel(rel) else {
        return true;
    };
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    !refs.is_empty()
        && (is_secret_segments(&refs)
            || is_inline_secret_tier(classify_home_rel_segments_for_op(
                &refs,
                hands_off,
                OperationKind::Read,
            )))
}

fn check_inline_abs_secret(
    abs_lex: &str,
    ctx: &PathContext<'_>,
    hands_off: &RepoPathPolicy,
) -> bool {
    let ws_canon = ctx.ws_resolved();
    let ws_for_lex = if strip_path_prefix_ci(abs_lex, &ws_canon).is_some() {
        ws_canon.as_str()
    } else {
        ctx.ws_lex.as_str()
    };
    if is_inline_secret_tier(classify_canonical_path_for_op(
        abs_lex,
        ws_for_lex,
        &ctx.home_roots,
        &ctx.cortex_home_roots,
        &[],
        hands_off,
        OperationKind::Read,
    )) {
        return true;
    }
    resolve_kernel_abs_preserving_tail(abs_lex).is_some_and(|canon| {
        is_inline_secret_tier(classify_canonical_path_for_op(
            &canon,
            &ws_canon,
            &ctx.home_roots,
            &ctx.cortex_home_roots,
            &[],
            hands_off,
            OperationKind::Read,
        ))
    })
}

fn check_inline_script_secret_token(
    raw: &str,
    cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
) -> Option<String> {
    let trimmed = raw.trim();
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
    let hands_off = RepoPathPolicy::empty();
    let env_norm = normalize_home_env_token(norm);
    if env_norm == "$cortex_home"
        || env_norm == "${cortex_home}"
        || env_norm.starts_with("$cortex_home/")
        || env_norm.starts_with("${cortex_home}/")
    {
        return Some(norm.to_string());
    }
    if let Some(rest) = env_norm
        .strip_prefix("$home/")
        .or_else(|| env_norm.strip_prefix("${home}/"))
    {
        return (!is_allowed_read_only_skill_path_ctx(norm, ctx)
            && check_inline_home_rel_secret(rest, &hands_off))
        .then(|| norm.to_string());
    }
    if let Some(rest) = env_norm
        .strip_prefix("$xdg_config_home/")
        .or_else(|| env_norm.strip_prefix("${xdg_config_home}/"))
    {
        return check_inline_home_rel_secret(&format!(".config/{rest}"), &hands_off)
            .then(|| norm.to_string());
    }
    if norm.starts_with("\\\\") || is_windows_drive_path(norm) {
        return Some(norm.to_string());
    }
    let slash_norm = norm.replace('\\', "/");
    if slash_norm.contains('/') && is_other_user_tilde_path(&slash_norm) {
        return Some(norm.to_string());
    }
    if let Some(after) = slash_norm.strip_prefix("~/") {
        return (!is_allowed_read_only_skill_path_ctx(norm, ctx)
            && check_inline_home_rel_secret(after, &hands_off))
        .then(|| norm.to_string());
    }
    if slash_norm.starts_with('/') {
        if is_allowed_read_only_skill_path_ctx(norm, ctx) {
            return None;
        }
        let abs_lex = normalize_lexical_abs(&slash_norm);
        return check_inline_abs_secret(&abs_lex, ctx, &hands_off).then(|| norm.to_string());
    }
    if cwd.cwd_home
        && !norm.starts_with('-')
        && (looks_like_shell_path(norm) || norm.contains('.'))
        && check_inline_home_rel_secret(norm.trim_start_matches("./"), &hands_off)
    {
        return Some(norm.to_string());
    }
    let rebased = if !cwd.cwd_tainted && !cwd.cwd_home {
        cwd.rebase_rel(&slash_norm).unwrap_or_else(|| slash_norm.clone())
    } else {
        slash_norm.clone()
    };
    for cand in [rebased.as_str(), slash_norm.as_str()] {
        let segs: Vec<&str> = cand.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if is_secret_segments(&segs) || is_tier1b_any_depth(&segs) || is_tier2b_any_depth(&segs) {
            return Some(norm.to_string());
        }
    }
    if rebased.contains("..") {
        if rebased.split('/').any(|s| !matches!(s, "" | "." | "..")) {
            let abs_lex =
                normalize_lexical_abs(&ctx.ws_root.join(&rebased).to_string_lossy().replace('\\', "/"));
            if check_inline_abs_secret(&abs_lex, ctx, &hands_off) {
                return Some(norm.to_string());
            }
        }
    } else if !rebased.starts_with('-') {
        let candidate = ctx.ws_root.join(&rebased);
        let exists = if rebased.contains('/') || looks_like_shell_path(&rebased) {
            fs::symlink_metadata(&candidate).is_ok() || fs::metadata(&candidate).is_ok()
        } else {
            fs::symlink_metadata(&candidate).is_ok_and(|m| m.file_type().is_symlink())
        };
        if exists {
            let cand_abs = normalize_lexical_abs(&candidate.to_string_lossy().replace('\\', "/"));
            if check_inline_abs_secret(&cand_abs, ctx, &hands_off) {
                return Some(norm.to_string());
            }
        }
    }
    None
}

/// Narrow secret-only inline-script guardrail (`ADR-20261228-A1E4E5` §1.6): flags only direct
/// Tier-1B/2B secret path literals (`.env*` excl. templates, `~/.ssh`, `~/.aws`, `~/.cortex`,
/// `$CORTEX_HOME`, `*.pem`, `*.key`, `ws_cap.token`, etc.) and never tags quoted Tier-1A paths
/// or ordinary workspace paths as `WriteOrExec`.
fn scan_inline_script_secrets(
    script: &str,
    cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
) -> Vec<ShellTargetHit> {
    let mut hits = Vec::new();
    for (sub, _) in scan_command_subtokens(script) {
        if let Some(tok) = check_inline_script_secret_token(&sub, cwd, ctx) {
            push_unique_hit(
                &mut hits,
                ShellTargetHit {
                    rule_id: "guard.shell.protected-target",
                    matched_token: tok,
                    intent: ScanIntent::ReadOnly,
                    non_grantable_reason: Some("inline_script"),
                    is_dir_target: false,
                    allow_glob_guidance: false,
                },
            );
        }
    }
    hits
}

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
    ctx: &PathContext<'_>,
) -> Option<usize> {
    let meta = metas.get(cmd_idx)?;
    let base = meta.cmd_base.as_deref()?;
    if !is_safe_validator_interp(base) {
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
            if w.had_cmd_subst
                || w.has_unquoted_glob
                || w.has_unquoted_brace
                || !w.nested_cmds.is_empty()
            {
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
            if !is_safe_validator_pipe_filter(ob) || om.has_file_redir || om.has_heredoc {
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
    ps_mode: bool,
    has_config_env: bool,
    link_op_tainted: bool,
    cwd: &'b mut ShellCwdState,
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
    record_heredoc_cwds: bool,
    cmd_cwds: HashMap<usize, ShellCwdState>,
    shell_has_mutation: bool,
}

impl ShellLoopState {
    fn new(parsed: &ParsedShell, shell_has_mutation: bool) -> Self {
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
            record_heredoc_cwds: !parsed.heredoc_bodies.is_empty(),
            cmd_cwds: HashMap::new(),
            shell_has_mutation,
        }
    }
}

impl ShellScanCtx<'_, '_> {
    fn recurse_child(&mut self, code: &str, strict: bool, cwd_in: &ShellCwdState, link_op_in: bool) {
        self.recurse_child_mode(code, self.ps_mode, strict, cwd_in, link_op_in);
    }

    fn recurse_child_mode(
        &mut self,
        code: &str,
        ps_mode: bool,
        strict: bool,
        cwd_in: &ShellCwdState,
        link_op_in: bool,
    ) {
        let parsed = if ps_mode { parse_shell_command_ps(code) } else { parse_shell_command(code) };
        self.recurse_child_parsed(&parsed, strict, cwd_in, link_op_in);
    }

    fn recurse_child_parsed(
        &mut self,
        parsed: &ParsedShell,
        strict: bool,
        cwd_in: &ShellCwdState,
        link_op_in: bool,
    ) {
        if self.depth >= MAX_SHELL_SCAN_DEPTH {
            return;
        }
        let mut ch = cwd_in.clone();
        let mut vs = self.vars.clone();
        scan_inner(
            parsed,
            self.ctx,
            self.depth + 1,
            strict,
            &mut ch,
            link_op_in,
            &mut vs,
            self.out,
        );
    }

    fn scan_xargs_stdin_tokens(
        &mut self,
        text: &str,
        meta: &CmdMeta,
        eff_cwd: &ShellCwdState,
        link_op: bool,
    ) {
        let is_ro = meta.has_xargs
            && !meta.pipe_has_xargs
            && matches!(
                meta.cmd_base.as_deref(),
                Some("cat" | "head" | "tail" | "wc" | "stat" | "file" | "ls" | "grep" | "rg")
            );
        let ancestor_guard = !is_ro
            && (is_ancestor_destructive_cmd(meta.cmd_base.as_deref(), meta) || meta.pipe_has_xargs);
        let intent = if is_ro { ScanIntent::ReadOnly } else { ScanIntent::WriteOrExec };
        let non_grant = link_op.then_some("link_op_forbidden");
        for (sub, _) in scan_command_subtokens(text) {
            if is_http_url(&sub) {
                continue;
            }
            match check_single(&sub, false, intent, true, ancestor_guard, eff_cwd, self.ctx) {
                Some(SingleHit::Protected(tok)) => {
                    self.out.push_target("guard.shell.protected-target", tok, intent, non_grant);
                }
                Some(SingleHit::ProtectedAncestor(tok)) => {
                    self.out.push_target(
                        "guard.shell.protected-ancestor",
                        tok,
                        ScanIntent::WriteOrExec,
                        Some("protected_ancestor"),
                    );
                }
                None => {}
            }
        }
    }

    fn scan_script_write_targets(
        &mut self,
        code: &str,
        is_sed: bool,
        eff_cwd: &ShellCwdState,
        link_op: bool,
    ) {
        let non_grant = link_op.then_some("link_op_forbidden");
        let tokens: Vec<String> = if is_sed {
            extract_sed_script_file_targets(code)
        } else {
            scan_command_subtokens(code).into_iter().map(|(s, _)| s).collect()
        };
        for sub in tokens {
            if is_http_url(&sub) {
                continue;
            }
            match check_single(&sub, false, ScanIntent::WriteOrExec, false, false, eff_cwd, self.ctx) {
                Some(SingleHit::Protected(tok)) => {
                    self.out.push_target(
                        "guard.shell.protected-target",
                        tok,
                        ScanIntent::WriteOrExec,
                        non_grant,
                    );
                }
                Some(SingleHit::ProtectedAncestor(tok)) => {
                    self.out.push_target(
                        "guard.shell.protected-ancestor",
                        tok,
                        ScanIntent::WriteOrExec,
                        Some("protected_ancestor"),
                    );
                }
                None => {}
            }
        }
    }

    fn recurse_in_place(&mut self, code: &str, strict: bool) {
        if self.depth >= MAX_SHELL_SCAN_DEPTH {
            return;
        }
        let parsed = if self.ps_mode { parse_shell_command_ps(code) } else { parse_shell_command(code) };
        scan_inner(
            &parsed,
            self.ctx,
            self.depth + 1,
            strict,
            self.cwd,
            self.link_op_tainted,
            self.vars,
            self.out,
        );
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
                HomeEnvMatch::Tier2BExpandable {
                    expanded_tilde,
                    is_dir_hint,
                    matched_pat,
                } => {
                    if self.ctx.home_dir.is_some()
                        && !word.has_unquoted_glob
                        && !word.has_unquoted_brace
                        && !word.had_cmd_subst
                        && !word_link_op
                    {
                        self.out.push_hit(ShellTargetHit {
                            rule_id: "guard.shell.home-env-ref",
                            matched_token: expanded_tilde,
                            intent,
                            non_grantable_reason: None,
                            is_dir_target: is_dir_hint,
                            allow_glob_guidance: false,
                        });
                    } else {
                        self.out.set_home(matched_pat);
                    }
                }
            }
        }
    }

    fn flush_pending_cmd_actions(&mut self, metas: &[CmdMeta], st: &mut ShellLoopState) {
        if st.cursor.cd_targets_home() && !st.pending_cwd.saw_cd_dash() {
            self.cwd.enter_home();
            self.out.push_target(
                "guard.shell.protected-target",
                "~".to_string(),
                ScanIntent::WriteOrExec,
                None,
            );
        }
        st.pending_cwd.apply(self.cwd, self.vars, self.ctx);
        if !st.cursor.pwsh_cmd_args.is_empty() {
            let j = std::mem::take(&mut st.cursor.pwsh_cmd_args).join(" ");
            let eff = st.cmd_cwd_override.as_ref().unwrap_or(self.cwd).clone();
            self.recurse_child_mode(&j, true, true, &eff, self.link_op_tainted);
        }
        if let Some(j) = st.cursor.take_joined_pipe_shell_args() {
            let eff = st.cmd_cwd_override.as_ref().unwrap_or(self.cwd).clone();
            let ps = metas
                .get(st.cursor.current_cmd_idx)
                .is_some_and(|m| m.uses_ps_mode(self.ps_mode));
            self.recurse_child_mode(&j, ps, true, &eff, self.link_op_tainted);
        }
        st.cmd_cwd_override = None;
        (st.env_expect_chdir, st.env_saw_dd) = (false, false);
        if !st.cursor.eval_args.is_empty() {
            let joined = std::mem::take(&mut st.cursor.eval_args).join(" ");
            self.recurse_in_place(&joined, true);
        }
    }

    fn flush_cmd_boundary(
        &mut self,
        parsed: &ParsedShell,
        metas: &[CmdMeta],
        st: &mut ShellLoopState,
        next_cmd_idx: usize,
    ) {
        self.flush_pending_cmd_actions(metas, st);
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
        st.active_validator_script_idx = if self.depth == 0 && !self.cwd.cwd_home && !self.cwd.cwd_tainted {
            safe_validator_script_word_idx(parsed, metas, next_cmd_idx, self.ctx)
        } else {
            None
        };
        st.active_ro_cortex = classify_cortex_cmd_for_scan(parsed, &metas[next_cmd_idx], next_cmd_idx);
    }

    fn handle_redir_or_env_word(&mut self, word: &ShellWord, eff_cwd: &ShellCwdState, word_link_op: bool) {
        if word.is_redir_target {
            self.record_home_env_classified(&word.assembled, word, ScanIntent::WriteOrExec, word_link_op);
        } else if let Some(p) = match_home_env(&word.assembled, false) {
            self.out.set_home(p);
        }
        let safe_dev = word.is_env_assign && is_safe_dev_env_assign(&word.assembled, self.ctx);
        if !safe_dev {
            for hit in check_word_hits(word, false, word.is_redir_target, eff_cwd, word_link_op, self.vars, self.ctx) {
                self.out.push_hit(hit);
            }
        }
        if word.is_env_assign {
            record_var_assign(&word.assembled, self.vars);
            if !safe_dev {
                self.check_env_rhs(&word.assembled, eff_cwd, word_link_op);
            }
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
                None,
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
        meta: &CmdMeta,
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
            && !word.had_cmd_subst;
        let ro_cortex = st.active_ro_cortex.as_ref().is_some_and(|m| m.is_ro_operand(word_idx, eff_cwd));
        let ro = (st.cursor.is_read_only_safe(meta) || is_safe_dir_nav || ro_cortex)
            && !st.cursor.denies_git_dir_inspection(&word.assembled);
        let ancestor_guard =
            !ro && (is_ancestor_destructive_cmd(st.cursor.active_cmd(), meta) || meta.pipe_has_xargs);
        let allow_glob_guidance = self.depth == 0
            && !ro
            && !ancestor_guard
            && !word.is_redir_target
            && !st.shell_has_mutation
            && is_guidance_safe_cmd(st.cursor.active_cmd());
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
        let mut had_word_hit = false;
        if !skip_skill_arg {
            for mut hit in check_word_hits(word, ro, ancestor_guard, eff_cwd, word_link_op, self.vars, self.ctx) {
                if allow_glob_guidance
                    && hit.rule_id == "guard.shell.protected-target"
                    && hit.non_grantable_reason.is_none()
                    && is_safe_ambiguous_ws_glob(&hit.matched_token, self.ctx)
                {
                    hit.allow_glob_guidance = true;
                }
                had_word_hit = true;
                self.out.push_hit(hit);
            }
        }
        if !had_word_hit
            && let Some(hit) = st
                .active_ro_cortex
                .as_ref()
                .and_then(|m| check_cortex_ro_confined_arg(m, word_idx, word, eff_cwd, self.ctx))
        {
            self.out.push_hit(hit);
        }
        if matches!(st.cursor.active_cmd(), Some("export" | "local" | "declare" | "typeset" | "readonly")) {
            record_var_assign(&word.assembled, self.vars);
            if st.cursor.active_cmd() == Some("export") && !is_safe_dev_env_assign(&word.assembled, self.ctx) {
                self.check_env_rhs(&word.assembled, eff_cwd, word_link_op);
            }
        }
        if !is_safe_validator_arg
            && st.cursor.active_cmd().is_some_and(is_shell_dispatch_cmd)
            && has_inner_shell_delims(&word.assembled)
        {
            let ps = self.ps_mode || st.cursor.active_cmd().is_some_and(is_ps_dispatch_cmd);
            self.recurse_child_mode(&word.assembled, ps, false, eff_cwd, word_link_op);
        }
    }

    fn scan_stdin_body_for_meta(
        &mut self,
        body: &str,
        meta_opt: Option<&CmdMeta>,
        strict_shell: bool,
        eff_cwd: &ShellCwdState,
        link_op: bool,
    ) {
        if meta_opt.is_some_and(CmdMeta::is_shell_exec_target) {
            let ps = meta_opt.is_some_and(|m| m.uses_ps_mode(self.ps_mode));
            self.recurse_child_mode(body, ps, strict_shell, eff_cwd, link_op);
        } else if let Some(m) = meta_opt.filter(|m| m.is_xargs_target()) {
            self.scan_xargs_stdin_tokens(body, m, eff_cwd, link_op);
        } else if let Some(m) = meta_opt.filter(|m| m.is_inline_script_target()) {
            if m.cmd_base.as_deref().is_some_and(is_sed_cmd) && !is_strict_ro_sed_script(body) {
                self.scan_script_write_targets(body, true, eff_cwd, link_op);
            } else if m.cmd_base.as_deref().is_some_and(is_awk_cmd)
                && awk_script_has_write_or_pipe_redir(body)
            {
                self.scan_script_write_targets(body, false, eff_cwd, link_op);
            }
            for hit in scan_inline_script_secrets(body, eff_cwd, self.ctx) {
                self.out.push_hit(hit);
            }
        }
    }

    fn scan_heredoc_bodies(
        &mut self,
        parsed: &ParsedShell,
        metas: &[CmdMeta],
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
                    self.out.push_target(
                        "guard.shell.malformed-syntax",
                        "<unclosed-heredoc-subst>".to_string(),
                        ScanIntent::WriteOrExec,
                        Some("malformed_syntax"),
                    );
                }
                for s in &substs {
                    self.recurse_child(s, true, &hd_cwd, hd_link_op);
                }
                if let Some(span) = outer_cmd_subst_span(&hd.body) && !substs.iter().any(|s| s == span) {
                    self.recurse_child(span, false, &hd_cwd, hd_link_op);
                }
            }
            self.scan_stdin_body_for_meta(&hd.body, hd_meta, true, &hd_cwd, hd_link_op);
        }
    }

    fn handle_non_cmd_word_arg(
        &mut self,
        word_idx: usize,
        word: &ShellWord,
        meta: &CmdMeta,
        word_link_op: bool,
        st: &mut ShellLoopState,
    ) {
        if st.cursor.active_cmd() == Some("env")
            && let Some(chdir_tok) = parse_env_chdir_arg(&mut st.env_expect_chdir, &mut st.env_saw_dd, &word.assembled)
        {
            self.handle_chdir_token(chdir_tok, word, st, word_link_op);
        }
        let eff_cwd = st.cmd_cwd_override.as_ref().unwrap_or(self.cwd).clone();
        if meta.feeds_shell_pipe(st.cursor.active_cmd()) {
            st.cursor.record_pipe_shell_arg(&word.assembled);
            let ps = meta.uses_ps_mode(self.ps_mode);
            self.recurse_child_mode(&word.assembled, ps, true, &eff_cwd, word_link_op);
        }
        let role = st.cursor.classify_arg(word, meta, self.depth > 0 || meta.in_proc_subst);
        match role {
            ArgRole::ShellCommand(inner) => self.recurse_child(inner, true, &eff_cwd, word_link_op),
            ArgRole::InlineScript { code, is_sed } => {
                if contains_inline_suppression_comment(code) || contains_inline_suppression_comment(&code.replace("\\/", "/")) {
                    self.out.suppression_hit = true;
                }
                let sed_ro_script = is_sed && is_strict_ro_sed_script(code);
                let is_awk_write = !is_sed
                    && st.cursor.active_cmd().is_some_and(is_awk_cmd)
                    && awk_script_has_write_or_pipe_redir(code);
                if (is_sed && !sed_ro_script) || is_awk_write {
                    self.scan_script_write_targets(code, is_sed, &eff_cwd, word_link_op);
                }
                if !sed_ro_script {
                    for hit in scan_inline_script_secrets(code, &eff_cwd, self.ctx) {
                        self.out.push_hit(hit);
                    }
                }
            }
            ArgRole::EvalPart(_) | ArgRole::FlagOnly => {}
            ArgRole::PatternOperand | ArgRole::MessageOrDelimOperand => {
                if word.had_cmd_subst || word.in_proc_subst || word.has_proc_subst_arg {
                    if let Some(p) = match_home_env(&word.assembled, false) {
                        self.out.set_home(p);
                    }
                    for hit in check_word_hits(word, false, false, &eff_cwd, word_link_op, self.vars, self.ctx) {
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
    link_op_tainted: bool,
    vars: &mut HashMap<String, String>,
    out: &mut ShellScanOutcome,
) {
    if strict_syntax && parsed.unclosed_quote {
        out.push_target(
            "guard.shell.malformed-syntax",
            "<unclosed-shell-quote>".to_string(),
            ScanIntent::WriteOrExec,
            Some("malformed_syntax"),
        );
    } else if strict_syntax && parsed.undecodable_ansi_c {
        out.push_target(
            "guard.shell.malformed-syntax",
            "<undecodable-ansi-c-escape>".to_string(),
            ScanIntent::WriteOrExec,
            Some("malformed_syntax"),
        );
    }
    let metas = summarize_commands(parsed);
    let shell_has_mutation = shell_has_mutation_or_interp(parsed, &metas);
    for sweep_hit in check_workspace_root_sweep(parsed, &metas, ctx) {
        out.push_hit(sweep_hit);
    }
    let has_config_env = parsed
        .words
        .iter()
        .any(|w| w.assembled == "--config-env" || w.assembled.starts_with("--config-env="));
    let mut st = ShellLoopState::new(parsed, shell_has_mutation);
    let mut state = ShellScanCtx {
        ctx,
        depth,
        ps_mode: parsed.ps_mode,
        has_config_env,
        link_op_tainted,
        cwd,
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
            if contains_inline_suppression_comment(&word.assembled) {
                state.out.suppression_hit = true;
            }
            if let Some(p) = match_home_env(&word.assembled, false) {
                state.out.set_home(p);
            }
            state.scan_stdin_body_for_meta(
                &word.assembled,
                metas.get(word.cmd_idx),
                false,
                &eff_cwd,
                word_link_op,
            );
            continue;
        }
        if word.is_fd_dup {
            continue;
        }
        if word.is_redir_target || word.is_env_assign {
            state.handle_redir_or_env_word(word, &eff_cwd, word_link_op);
            continue;
        }
        if word.is_cmd_pos {
            if contains_inline_suppression_comment(&word.assembled) {
                state.out.suppression_hit = true;
            }
            if let Some(p) = match_home_env(&word.assembled, true) {
                state.out.set_home(p);
            }
            for hit in check_word_hits(word, false, false, &eff_cwd, link_op_tainted, state.vars, state.ctx) {
                state.out.push_hit(hit);
            }
            let base = cmd_base_lower(&word.assembled);
            (st.env_expect_chdir, st.env_saw_dd) = (false, false);
            st.pending_cwd.enter_cmd(&base);
            st.cursor.enter_cmd_pos(base);
            continue;
        }
        state.handle_non_cmd_word_arg(word_idx, word, &metas[word.cmd_idx], word_link_op, &mut st);
    }

    state.flush_pending_cmd_actions(&metas, &mut st);
    state.scan_heredoc_bodies(parsed, &metas, &st.cmd_cwds);
}

pub(crate) fn scan_shell_targets_and_checks_with_cwd(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
    initial_cwd_rel: Option<&[String]>,
    initial_cwd_tainted: bool,
) -> ShellScanOutcome {
    let mut out = ShellScanOutcome::default();
    let (mut cwd, mut vars) = (
        ShellCwdState::from_initial(initial_cwd_rel, initial_cwd_tainted),
        HashMap::new(),
    );
    scan_inner(parsed, ctx, 0, true, &mut cwd, false, &mut vars, &mut out);
    out
}

pub(crate) fn scan_shell_targets_and_checks(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
) -> ShellScanOutcome {
    scan_shell_targets_and_checks_with_cwd(parsed, ctx, None, false)
}

/// Scan an inline workflow `Script` (Antigravity `run_workflow` / Claude `Workflow`) strictly for
/// direct Tier-1B/2B secret path references (`ADR-20261228-A1E4E5` §1.6).
pub(crate) fn scan_workflow_script_paths_with_cwd(
    code: &str,
    ctx: &PathContext<'_>,
    initial_cwd_rel: Option<&[String]>,
    initial_cwd_tainted: bool,
) -> Vec<ShellTargetHit> {
    let cwd = ShellCwdState::from_initial(initial_cwd_rel, initial_cwd_tainted);
    scan_inline_script_secrets(code, &cwd, ctx)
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
