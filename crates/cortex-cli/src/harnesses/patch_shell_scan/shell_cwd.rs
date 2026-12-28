//! Shell working-directory state (`cd`/`pushd`/`popd`/`env -C`/subshells), operand rebasing,
//! token/word target classification, and destructive-command Protected-Ancestor Guard (`ADR-0010`).

#![forbid(unsafe_code)]

use super::cmd_classifier::{CmdMeta, cmd_base_lower, is_null_device};
use super::home_env::{
    check_home_env_path, has_inner_shell_delims, is_benign_system_token, is_http_url,
    looks_like_shell_path, looks_like_shell_path_with_policy, strip_file_uri,
};
use super::protected_targets::{ScanIntent, ShellTargetHit};
use super::secret_globs::{
    expand_comma_braces, expand_known_vars, glob_matches_protected_target_with_policy,
};
use super::shell_lexer::{ParsedShell, ShellWord};
use super::shell_quotes::scan_command_subtokens;
use crate::harnesses::path_namei::{
    MAX_PATH_SEGMENT_DEPTH, rejects_raw_ancestor_symlinks_before_dotdot,
};
use crate::harnesses::path_policy::{
    PathContext, extract_ws_rel_segments_ctx, is_allowed_read_only_skill_path_ctx,
    is_bare_backslash_escape, is_other_user_tilde_path, is_protected_ancestor_dir_ctx,
    is_protected_governance_path_ctx, is_secret_or_external_path_ctx, is_windows_drive_path,
};
use std::collections::HashMap;

const MAX_DIR_STACK_DEPTH: usize = 64;

/// Tracks shell working-directory state across chained commands, `pushd`/`popd`, `env -C`,
/// subshells `(...)`, and tool `args.cwd` (`ADR-0010` §2.2).
#[derive(Debug, Default, Clone)]
pub(super) struct ShellCwdState {
    pub(super) cwd_home: bool,
    pub(super) cwd_rel: Vec<String>,
    pub(super) dir_stack: Vec<Vec<String>>,
    pub(super) cwd_tainted: bool,
}

impl ShellCwdState {
    pub(super) fn from_initial(initial_cwd_rel: Option<&[String]>, initial_tainted: bool) -> Self {
        Self {
            cwd_home: false,
            cwd_rel: initial_cwd_rel.map(ToOwned::to_owned).unwrap_or_default(),
            dir_stack: Vec::new(),
            cwd_tainted: initial_tainted,
        }
    }

    pub(super) fn enter_home(&mut self) {
        self.cwd_home = true;
    }

    pub(super) fn apply_chdir_token(
        &mut self,
        raw_tok: &str,
        dynamic_or_glob: bool,
        vars: &HashMap<String, String>,
        ctx: &PathContext<'_>,
        push_stack: bool,
    ) {
        if push_stack {
            if self.dir_stack.len() >= MAX_DIR_STACK_DEPTH {
                self.cwd_tainted = true;
                return;
            }
            self.dir_stack.push(self.cwd_rel.clone());
        }
        let expanded = expand_known_vars(raw_tok, vars);
        let tok = expanded.as_deref().unwrap_or(raw_tok).trim();
        if tok.is_empty() || tok == "-" || dynamic_or_glob {
            self.cwd_tainted = true;
            return;
        }
        let low = tok.to_ascii_lowercase();
        if tok == "~"
            || tok.starts_with("~/")
            || is_other_user_tilde_path(tok)
            || low == "$home"
            || low.starts_with("$home/")
            || low.starts_with("${home")
        {
            self.cwd_home = true;
            self.cwd_tainted = true;
            return;
        }
        if tok.contains('$') || tok.contains(['*', '?', '[', '{']) {
            self.cwd_tainted = true;
            return;
        }
        let norm = strip_file_uri(tok).replace('\\', "/");
        if norm.starts_with('/') {
            if let Some(segs) = extract_ws_rel_segments_ctx(&norm, ctx) {
                self.cwd_rel = segs;
                self.cwd_home = false;
                self.cwd_tainted = false;
            } else {
                self.cwd_tainted = true;
            }
            return;
        }
        if self.cwd_tainted {
            return;
        }
        let pre_fold = if self.cwd_rel.is_empty() {
            norm.clone()
        } else {
            format!("{}/{norm}", self.cwd_rel.join("/"))
        };
        if rejects_raw_ancestor_symlinks_before_dotdot(
            ctx.ws_root,
            ctx.ws_canon_path.as_deref(),
            &pre_fold,
        ) {
            self.cwd_tainted = true;
            return;
        }
        let mut next = self.cwd_rel.clone();
        for seg in norm.split('/') {
            if matches!(seg, "" | ".") {
                continue;
            }
            if seg == ".." {
                if next.pop().is_none() {
                    self.cwd_tainted = true;
                    return;
                }
            } else {
                if next.len() >= MAX_PATH_SEGMENT_DEPTH {
                    self.cwd_tainted = true;
                    return;
                }
                next.push(seg.to_string());
            }
        }
        if !next.is_empty() {
            let joined_abs = format!("{}/{}", ctx.ws_resolved().trim_end_matches('/'), next.join("/"));
            if let Some(canon_segs) = extract_ws_rel_segments_ctx(&joined_abs, ctx) {
                self.cwd_rel = canon_segs;
            } else {
                self.cwd_tainted = true;
            }
        } else {
            self.cwd_rel.clear();
        }
    }

    pub(super) fn apply_popd(&mut self) {
        if let Some(prev) = self.dir_stack.pop() {
            self.cwd_rel = prev;
        } else {
            self.cwd_tainted = true;
        }
    }

    pub(super) fn apply_pushd_no_arg(&mut self) {
        if let Some(top) = self.dir_stack.last_mut() {
            std::mem::swap(&mut self.cwd_rel, top);
        } else {
            self.cwd_tainted = true;
        }
    }

    /// Rebase a relative shell path (including `"."` / `"./"`) against `self.cwd_rel`.
    pub(super) fn rebase_rel(&self, cand: &str) -> Option<String> {
        if self.cwd_rel.is_empty() {
            return None;
        }
        let trimmed = cand.trim();
        if trimmed.is_empty()
            || is_http_url(trimmed)
            || is_null_device(trimmed)
            || is_bare_backslash_escape(trimmed)
        {
            return None;
        }
        let stripped = strip_file_uri(trimmed);
        if stripped.is_empty()
            || stripped.starts_with(['/', '~', '$'])
            || is_windows_drive_path(stripped)
        {
            return None;
        }
        let norm = stripped.replace('\\', "/");
        if norm.starts_with('/') {
            return None;
        }
        let mut tail = norm.as_str();
        while let Some(rest) = tail.strip_prefix("./") {
            tail = rest;
        }
        let base = self.cwd_rel.join("/");
        if tail.is_empty() || tail == "." {
            Some(base)
        } else {
            Some(format!("{base}/{tail}"))
        }
    }

    pub(super) fn is_relative_write_target(&self, cand: &str) -> bool {
        let trimmed = cand.trim();
        if trimmed.is_empty()
            || is_http_url(trimmed)
            || is_null_device(trimmed)
            || is_bare_backslash_escape(trimmed)
        {
            return false;
        }
        let stripped = strip_file_uri(trimmed);
        !stripped.is_empty()
            && !stripped.starts_with(['/', '~'])
            && !is_windows_drive_path(stripped)
    }
}

/// Per-command tracker for `cd` / `pushd` / `popd` transitions (applied at command boundary).
#[derive(Debug, Default)]
pub(super) enum PendingCwdOp {
    #[default]
    None,
    Cd {
        saw_dd: bool,
        arg: Option<(String, bool)>,
        saw_dash: bool,
    },
    Pushd {
        saw_dd: bool,
        arg: Option<(String, bool)>,
    },
    Popd,
}

fn extract_pwsh_cwd_flag_arg(tok: &str) -> Option<Option<&str>> {
    let rest = tok.trim().strip_prefix('-').filter(|r| !r.is_empty())?;
    if let Some((flag, rhs)) = rest.split_once([':', '=']) {
        let f_low = flag.to_ascii_lowercase();
        if matches!(f_low.as_str(), "path" | "literalpath") {
            return Some(Some(rhs));
        }
        return None;
    }
    let low = rest.to_ascii_lowercase();
    matches!(low.as_str(), "path" | "literalpath").then_some(None)
}

impl PendingCwdOp {
    pub(super) fn enter_cmd(&mut self, base: &str) {
        *self = match base {
            "cd" | "chdir" | "set-location" | "sl" => {
                Self::Cd { saw_dd: false, arg: None, saw_dash: false }
            }
            "pushd" | "push-location" => Self::Pushd { saw_dd: false, arg: None },
            "popd" | "pop-location" => Self::Popd,
            _ => Self::None,
        };
    }

    pub(super) fn record_arg(&mut self, word: &ShellWord) {
        let dyn_glob = word.had_cmd_subst
            || word.has_unquoted_glob
            || word.has_unquoted_brace
            || !word.nested_cmds.is_empty();
        match self {
            Self::Cd { saw_dd, arg, saw_dash } => {
                if arg.is_some() {
                    // 2-argument `cd old new` (zsh) is dynamic -> taint fail-closed.
                    *arg = Some((word.assembled.clone(), true));
                    return;
                }
                if !*saw_dd && word.assembled == "--" {
                    *saw_dd = true;
                    return;
                }
                if word.assembled == "-" {
                    *saw_dash = true;
                    *arg = Some(("-".to_string(), true));
                    return;
                }
                if !*saw_dd {
                    if matches!(word.assembled.as_str(), "-L" | "-P" | "-e" | "-@" | "-LP" | "-PL") {
                        return;
                    }
                    if let Some(pwsh_val) = extract_pwsh_cwd_flag_arg(&word.assembled) {
                        if let Some(rhs) = pwsh_val {
                            let tainted = dyn_glob || rhs.trim().is_empty();
                            *arg = Some((rhs.to_string(), tainted));
                        }
                        return;
                    }
                    if word.assembled.trim().starts_with('-') && word.assembled.trim().len() > 1 {
                        *arg = Some((word.assembled.clone(), true));
                        return;
                    }
                }
                *arg = Some((word.assembled.clone(), dyn_glob));
            }
            Self::Pushd { saw_dd, arg } => {
                if !*saw_dd && word.assembled == "--" {
                    *saw_dd = true;
                    return;
                }
                if !*saw_dd {
                    if word.assembled == "-n" {
                        return;
                    }
                    if let Some(pwsh_val) = extract_pwsh_cwd_flag_arg(&word.assembled) {
                        if let Some(rhs) = pwsh_val && arg.is_none() {
                            let tainted = dyn_glob || rhs.trim().is_empty();
                            *arg = Some((rhs.to_string(), tainted));
                        }
                        return;
                    }
                    if word.assembled.trim().starts_with('-')
                        && word.assembled.trim().len() > 1
                        && arg.is_none()
                    {
                        *arg = Some((word.assembled.clone(), true));
                        return;
                    }
                }
                if arg.is_none() {
                    *arg = Some((word.assembled.clone(), dyn_glob));
                }
            }
            Self::Popd | Self::None => {}
        }
    }

    pub(super) fn saw_cd_dash(&self) -> bool {
        matches!(self, Self::Cd { saw_dash: true, .. })
    }

    pub(super) fn is_dir_nav_cmd(&self) -> bool {
        matches!(self, Self::Cd { .. } | Self::Pushd { .. } | Self::Popd)
    }

    pub(super) fn apply(
        &mut self,
        cwd: &mut ShellCwdState,
        vars: &HashMap<String, String>,
        ctx: &PathContext<'_>,
    ) {
        match std::mem::take(self) {
            Self::Cd { arg: Some((tok, dyn_glob)), .. } => {
                cwd.apply_chdir_token(&tok, dyn_glob, vars, ctx, false);
            }
            Self::Pushd { arg: Some((tok, dyn_glob)), .. } => {
                cwd.apply_chdir_token(&tok, dyn_glob, vars, ctx, true);
            }
            Self::Pushd { arg: None, .. } => cwd.apply_pushd_no_arg(),
            Self::Popd => cwd.apply_popd(),
            Self::Cd { arg: None, .. } | Self::None => {}
        }
    }
}

/// Return `true` iff `cmd_base` / `meta` performs destructive, move/rename, link, permission,
/// archive-extraction, or `find -delete`/`-exec` operations subject to the Protected-Ancestor Guard.
pub(super) fn is_ancestor_destructive_cmd(cmd_base: Option<&str>, meta: &CmdMeta) -> bool {
    if meta.is_link_op {
        return true;
    }
    match cmd_base {
        Some(
            "rm" | "rmdir" | "unlink" | "shred" | "truncate" | "wipe"
            | "mv" | "rename" | "cp" | "rsync" | "install" | "dd"
            | "ln" | "link"
            | "chmod" | "chown" | "chgrp" | "chattr" | "chflags" | "setfacl" | "xattr"
            | "tar" | "unzip" | "bsdtar" | "gtar" | "cpio" | "pax" | "7z" | "7za"
            | "unrar" | "ar"
            | "remove-item" | "ri" | "del" | "rd" | "erase"
            | "move-item" | "mi" | "move"
            | "rename-item" | "rni" | "ren"
            | "copy-item" | "ci" | "copy"
            | "new-item" | "ni" | "set-acl" | "expand-archive",
        ) => true,
        Some("find") => meta.has_find_exec,
        _ => false,
    }
}

/// Closed allowlist of non-mutating inspection, loop-syntax, and build-check commands eligible
/// for workflow guidance when a repo-custom workspace glob overlaps a protected path.
pub(super) fn is_guidance_safe_cmd(cmd_base: Option<&str>) -> bool {
    matches!(
        cmd_base,
        Some(
            "for" | "do" | "done" | "ls" | "cat" | "head" | "tail" | "wc" | "stat" | "file"
                | "rg" | "grep" | "egrep" | "fgrep" | "find" | "diff" | "cmp" | "comm" | "test"
                | "[" | "[[" | "readlink" | "realpath" | "echo" | "printf" | "basename"
                | "dirname" | "true" | "false" | "du" | "tree" | "cargo"
        )
    )
}

fn has_mutating_cargo_subcmd(parsed: &ParsedShell, metas: &[CmdMeta]) -> bool {
    for (cmd_idx, meta) in metas.iter().enumerate() {
        if meta.cmd_base.as_deref() != Some("cargo") {
            continue;
        }
        let mut subcmd: Option<&str> = None;
        for w in parsed.words.iter().filter(|w| w.cmd_idx == cmd_idx && !w.is_cmd_pos) {
            let t = w.assembled.as_str();
            if t == "--fix" || t.starts_with("--fix=") {
                return true;
            }
            if subcmd.is_none() && !t.starts_with('-') && !t.starts_with('+') {
                subcmd = Some(t);
            }
        }
        if !matches!(
            subcmd,
            Some(
                "check" | "clippy" | "metadata" | "tree" | "pkgid" | "locate-project"
                    | "verify-project" | "version"
            )
        ) {
            return true;
        }
    }
    false
}

/// Return `true` iff any command in the parsed shell performs a file redirection, heredoc,
/// command/process substitution, link op, `xargs`/interpreter pipe, env assignment, mutating
/// `cargo` subcommand, or invokes any command outside [`is_guidance_safe_cmd`].
pub(super) fn shell_has_mutation_or_interp(parsed: &ParsedShell, metas: &[CmdMeta]) -> bool {
    metas.iter().any(|m| {
        m.has_file_redir
            || m.has_custom_fd_dup
            || m.has_heredoc
            || m.in_proc_subst
            || m.has_proc_subst_arg
            || m.is_link_op
            || m.has_xargs
            || m.pipe_has_xargs
            || m.pipe_has_interpreter
            || m.pipe_has_inline_interp
            || m.unsafe_ro_indirect_flag.is_some()
            || m.has_find_unsafe_ro_flag
            || m.has_find_symlink_follow
            || is_ancestor_destructive_cmd(m.cmd_base.as_deref(), m)
            || (m.cmd_base.is_some() && !is_guidance_safe_cmd(m.cmd_base.as_deref()))
    }) || parsed.words.iter().any(|w| {
        w.had_cmd_subst
            || !w.nested_cmds.is_empty()
            || w.is_herestring_operand
            || w.is_env_assign
            || (w.is_cmd_pos
                && !is_guidance_safe_cmd(Some(cmd_base_lower(&w.assembled).as_str())))
    }) || has_mutating_cargo_subcmd(parsed, metas)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SingleHit {
    Protected(String),
    ProtectedAncestor(String),
}

pub(super) fn is_rfc3986_uri_prefix(lhs: &str, rhs: &str) -> bool {
    rhs.starts_with("//")
        && !lhs.is_empty()
        && lhs.as_bytes()[0].is_ascii_alphabetic()
        && lhs
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

pub(super) fn ends_with_git_dir(tok: &str) -> bool {
    let norm = tok.trim().replace('\\', "/");
    let segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    segs.last().is_some_and(|s| s.eq_ignore_ascii_case(".git"))
}

pub(super) fn check_single(
    cand: &str,
    is_cmd: bool,
    intent: ScanIntent,
    allow_glob: bool,
    ancestor_guard: bool,
    cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
) -> Option<SingleHit> {
    let ro = intent == ScanIntent::ReadOnly;
    let trimmed = cand.trim();
    if (!trimmed.is_empty() && trimmed.bytes().all(|b| b == b'\\'))
        || is_bare_backslash_escape(trimmed)
        || is_benign_system_token(cand, is_cmd, ctx)
    {
        return None;
    }
    if let Some(hit) = check_home_env_path(cand, is_cmd, ro, ctx) {
        return Some(SingleHit::Protected(hit));
    }
    let norm = strip_file_uri(cand);
    let should_rebase = !is_cmd || norm.contains(['/', '\\']);
    let rebased = should_rebase.then(|| cwd.rebase_rel(norm)).flatten();
    let eff = rebased.as_deref().unwrap_or(norm);

    if allow_glob && glob_matches_protected_target_with_policy(eff, ro, ctx) {
        return Some(SingleHit::Protected(eff.to_string()));
    }
    if ancestor_guard && !ro && is_protected_ancestor_dir_ctx(eff, ctx) {
        return Some(SingleHit::ProtectedAncestor(eff.to_string()));
    }
    let custom_write_cand = !ro
        && (!is_cmd || eff.contains(['/', '\\']))
        && looks_like_shell_path_with_policy(eff, &ctx.policy);
    let managed_write_cand = !ro
        && (ctx.managed_lock_tampered
            || (!ctx.managed_entries.is_empty() && ctx.matches_managed_segments(&[eff])));
    if !managed_write_cand && !custom_write_cand && !looks_like_shell_path(eff) {
        return None;
    }
    let denied = if ro {
        is_secret_or_external_path_ctx(eff, ctx) && !is_allowed_read_only_skill_path_ctx(eff, ctx)
    } else {
        is_protected_governance_path_ctx(eff, ctx)
    };
    denied.then(|| SingleHit::Protected(eff.to_string()))
}

#[allow(clippy::too_many_arguments)]
fn check_val(
    val: &str,
    is_cmd: bool,
    intent: ScanIntent,
    allow_glob: bool,
    ancestor_guard: bool,
    cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
) -> Option<SingleHit> {
    if val.is_empty() || is_http_url(val) {
        return None;
    }
    if let Some(hit) = check_single(val, is_cmd, intent, allow_glob, ancestor_guard, cwd, ctx) {
        return Some(hit);
    }
    if let Some(a) = val.strip_prefix('@').or_else(|| val.strip_prefix('<'))
        && let Some(hit) = check_single(a, false, intent, allow_glob, ancestor_guard, cwd, ctx)
    {
        return Some(hit);
    }
    if let Some((_, rhs)) = val.split_once('=')
        && let Some(hit) = check_val(rhs, false, intent, allow_glob, ancestor_guard, cwd, ctx)
    {
        return Some(hit);
    }
    if let Some((lhs, rhs)) = val.split_once(':')
        && !rhs.is_empty()
        && !is_rfc3986_uri_prefix(lhs, rhs)
    {
        if let Some(hit) = check_single(rhs, false, intent, allow_glob, ancestor_guard, cwd, ctx) {
            return Some(hit);
        }
        if let Some((_, tail)) = rhs.rsplit_once(':')
            && !tail.is_empty()
            && let Some(hit) =
                check_single(tail, false, intent, allow_glob, ancestor_guard, cwd, ctx)
        {
            return Some(hit);
        }
    }
    if let Some((_, rhs)) = val.rsplit_once('@')
        && !rhs.is_empty()
        && let Some(hit) = check_single(rhs, false, intent, allow_glob, ancestor_guard, cwd, ctx)
    {
        return Some(hit);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn check_token(
    tok: &str,
    is_cmd: bool,
    intent: ScanIntent,
    allow_glob: bool,
    ancestor_guard: bool,
    cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
) -> Option<SingleHit> {
    if tok.is_empty() || is_http_url(tok) {
        return None;
    }
    if tok.starts_with("--") {
        return tok.split_once('=').and_then(|(_, v)| {
            check_val(v, false, intent, allow_glob, ancestor_guard, cwd, ctx)
        });
    }
    if let Some(after_dash) = tok.strip_prefix('-') {
        let bytes = after_dash.as_bytes();
        for k in 1..bytes.len() {
            if !bytes[k - 1].is_ascii_alphanumeric() {
                break;
            }
            if let Some(hit) =
                check_val(&after_dash[k..], false, intent, allow_glob, ancestor_guard, cwd, ctx)
            {
                return Some(hit);
            }
        }
        return None;
    }
    check_val(tok, is_cmd, intent, allow_glob, ancestor_guard, cwd, ctx)
}

pub(super) fn push_unique_hit(hits: &mut Vec<ShellTargetHit>, hit: ShellTargetHit) {
    if !hits.iter().any(|existing| existing == &hit) {
        hits.push(hit);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_word_hits(
    word: &ShellWord,
    ro: bool,
    ancestor_guard: bool,
    cwd: &ShellCwdState,
    link_op: bool,
    vars: &HashMap<String, String>,
    ctx: &PathContext<'_>,
) -> Vec<ShellTargetHit> {
    let mut hits = Vec::new();
    let intent = if ro {
        ScanIntent::ReadOnly
    } else {
        ScanIntent::WriteOrExec
    };
    let default_reason = link_op.then_some("link_op_forbidden");
    let to_hit = |sh: SingleHit| match sh {
        SingleHit::Protected(tok) => ShellTargetHit {
            rule_id: "guard.shell.protected-target",
            matched_token: tok,
            intent,
            non_grantable_reason: default_reason,
            is_dir_target: false,
            allow_glob_guidance: false,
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
            allow_glob_guidance: false,
        },
    };
    let prot = |tok: String| to_hit(SingleHit::Protected(tok));

    if cwd.cwd_home && !word.is_cmd_pos && !word.assembled.starts_with(['-', '/']) {
        let rel = format!("~/{}", word.assembled.trim_start_matches("./"));
        if is_secret_or_external_path_ctx(&rel, ctx) {
            push_unique_hit(&mut hits, prot(word.assembled.clone()));
        }
    }
    let allow_glob = word.has_unquoted_glob;
    if let Some(hit) =
        check_token(&word.assembled, word.is_cmd_pos, intent, allow_glob, ancestor_guard, cwd, ctx)
    {
        push_unique_hit(&mut hits, to_hit(hit));
    }
    if word.raw != word.assembled
        && let Some(hit) =
            check_token(&word.raw, word.is_cmd_pos, intent, allow_glob, ancestor_guard, cwd, ctx)
    {
        push_unique_hit(&mut hits, to_hit(hit));
    }
    if let Some(exp) = expand_known_vars(&word.assembled, vars) {
        if let Some(hit) =
            check_token(&exp, word.is_cmd_pos, intent, allow_glob, ancestor_guard, cwd, ctx)
        {
            push_unique_hit(&mut hits, to_hit(hit));
        }
        if cwd.cwd_home
            && !word.is_cmd_pos
            && !exp.starts_with(['-', '/'])
            && is_secret_or_external_path_ctx(&format!("~/{}", exp.trim_start_matches("./")), ctx)
        {
            push_unique_hit(&mut hits, prot(exp));
        }
    }
    if word.has_unquoted_brace {
        let (expanded, overflow) = expand_comma_braces(&word.assembled);
        if overflow && !is_http_url(&word.assembled) {
            push_unique_hit(
                &mut hits,
                ShellTargetHit {
                    rule_id: "guard.shell.obfuscated-glob",
                    matched_token: word.assembled.clone(),
                    intent: ScanIntent::WriteOrExec,
                    non_grantable_reason: Some(if link_op {
                        "link_op_forbidden"
                    } else {
                        "obfuscated_glob"
                    }),
                    is_dir_target: false,
                    allow_glob_guidance: false,
                },
            );
        }
        for v in &expanded {
            if let Some(hit) =
                check_token(v, word.is_cmd_pos, intent, allow_glob, ancestor_guard, cwd, ctx)
            {
                push_unique_hit(&mut hits, to_hit(hit));
            }
            if cwd.cwd_home
                && !word.is_cmd_pos
                && !v.starts_with(['-', '/'])
                && is_secret_or_external_path_ctx(&format!("~/{}", v.trim_start_matches("./")), ctx)
            {
                push_unique_hit(&mut hits, prot(word.assembled.clone()));
            }
        }
    }
    if !ro && !word.is_cmd_pos && has_inner_shell_delims(&word.assembled) {
        for (sub, _) in scan_command_subtokens(&word.assembled) {
            if let Some(hit) =
                check_token(&sub, false, ScanIntent::WriteOrExec, false, ancestor_guard, cwd, ctx)
            {
                push_unique_hit(&mut hits, to_hit(hit));
            }
        }
    }
    if hits.is_empty() && !ro && cwd.cwd_tainted && !word.is_env_assign {
        let tainted_tok: Option<&str> = if word.is_redir_target {
            cwd.is_relative_write_target(&word.assembled)
                .then_some(word.assembled.as_str())
        } else if word.is_cmd_pos {
            (word.assembled.contains(['/', '\\']) && cwd.is_relative_write_target(&word.assembled))
                .then_some(word.assembled.as_str())
        } else if let Some((_, v)) = word.assembled.starts_with("--").then(|| word.assembled.split_once('=')).flatten() {
            cwd.is_relative_write_target(v).then_some(v)
        } else if !word.assembled.starts_with('-') {
            cwd.is_relative_write_target(&word.assembled)
                .then_some(word.assembled.as_str())
        } else {
            None
        };
        if let Some(tok) = tainted_tok {
            push_unique_hit(
                &mut hits,
                ShellTargetHit {
                    rule_id: "guard.shell.tainted-cwd",
                    matched_token: tok.to_string(),
                    intent: ScanIntent::WriteOrExec,
                    non_grantable_reason: Some("tainted_cwd"),
                    is_dir_target: false,
                    allow_glob_guidance: false,
                },
            );
        }
    }
    hits
}
