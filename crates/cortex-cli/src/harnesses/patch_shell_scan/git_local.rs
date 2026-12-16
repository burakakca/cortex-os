//! Bounded `GitLocalWrite` shell command lexer & evaluator (`ADR-0002`, `TM-15`).
//!
//! Enforces strict fail-closed semantics for all `git` invocations inside agent shell commands:
//! - Pure read-only `git` commands (`status`, `diff`, `log`, `show`, `rev-parse`, `branch --show-current`,
//!   `stash list`, `grep`, etc.) remain allowed without requiring a grant (still subject to
//!   `protected_targets.rs` path scanning).
//! - Unconditionally BLOCKS (Phase 1, zero grant consumption, even when `GitLocalWrite` is active):
//!   - Global bypass/RCE flags: `-c`, `--config-env`, `--exec-path`, `--git-dir`, `--work-tree`,
//!     `-C <outside_ws>`, `--bare`, `--namespace`, `--super-prefix`.
//!   - Env overrides: `GIT_CONFIG`, `GIT_CONFIG_*`, `GIT_EXEC_PATH`, `GIT_EXTERNAL_DIFF`,
//!     `GIT_SSH_COMMAND`, `GIT_SSH`, `GIT_INDEX_FILE`, `GIT_DIR`, `GIT_WORK_TREE`,
//!     `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`,
//!     `GIT_TEMPLATE_DIR`, `GIT_ASKPASS`, `GIT_PROXY_COMMAND`.
//!   - Hook-skip & destructive flags/subcommands: `--no-verify`, `-n` (on `commit`/`merge`),
//!     `--force`, `-f`, `--hard`, `--amend`, `reset`, `clean`, `push`, `remote`, `config`,
//!     `submodule`, `filter-branch`, `filter-repo`, `hook`, `branch -D`/`-M`/`-C`, `stash clear`,
//!     and any unrecognized/custom git alias subcommands.
//! - Bounded local write subcommands (`add`, `commit`, mutating `branch`, flag-free
//!   `switch -c` / `--create`, mutating `stash`) require an active non-permanent `GitLocalWrite`
//!   grant covering EVERY required [`GitLocalAction`] (`ADR-0002`, `ADR-0011 §4`).

#![forbid(unsafe_code)]

use super::MAX_SHELL_SCAN_DEPTH;
use super::cmd_classifier::{
    ArgRole, CommandCursor, cmd_base_lower, extract_sed_exec_commands, is_awk_cmd,
    is_bypass_interpreter, is_sed_cmd, summarize_commands,
};
use super::deobfuscate::{
    deobfuscate_variants, expand_ifs_splits, expand_known_vars, glob_matches_git, is_exec_env_var,
};
use super::git_local_inline::{
    apply_git_dash_c_dir, evaluate_git_branch_subcommand, evaluate_git_stash_subcommand,
    evaluate_git_switch_subcommand, scan_inline_script_for_git,
};
use super::git_local_worktree::{
    GitCwdTracker, check_git_pathspec_operands, check_staged_index_paths, is_git_magic_pathspec,
    is_pathspec_from_file_flag, is_unsafe_mutating_git_cwd,
};
use super::governance_bypass::{outer_cmd_subst_span, resolve_simple_echo_subst_word};
use super::shell_cwd::ShellCwdState;
use super::shell_lexer::{ParsedShell, ShellWord, parse_shell_command};
use super::shell_quotes::{extract_unquoted_heredoc_substs, is_long_abbrev};
use super::wrappers::{
    collect_combined_emitter_streams, decode_printf_escapes, heredoc_is_executed_or_written,
    unwrap_command_wrappers,
};
use crate::harnesses::path_policy::PathContext;
use cortex_core::grants::GitLocalAction;
use std::collections::HashMap;
use std::path::Path;

pub use super::git_local_inline::is_safe_git_switch_branch_name;

/// Phase 1 unconditional denial produced by [`evaluate_git_local_write_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLocalBlock {
    pub rule_id: &'static str,
    pub matched_token: String,
    pub reason: String,
}

/// Evaluation outcome of all `git` invocations in a parsed shell command (`TM-15`, `ADR-0021`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GitLocalEvalOutcome {
    /// If `Some`, the shell command MUST be denied in Phase 1 with zero grant consumption.
    pub blocked: Option<GitLocalBlock>,
    /// Deduplicated set of bounded local git write actions requiring an active `GitLocalWrite` grant.
    pub required_actions: Vec<GitLocalAction>,
    /// Deduplicated workspace-relative Tier-2A paths that would be staged, committed, or stashed
    /// by this git command (fed into Phase 1C batch `FsWrite` grant conjunction).
    pub dirty_or_staged_tier2a_paths: Vec<String>,
}

impl GitLocalEvalOutcome {
    pub(super) fn set_block(
        &mut self,
        rule_id: &'static str,
        token: impl Into<String>,
        reason: impl Into<String>,
    ) {
        if self.blocked.is_none() {
            self.blocked = Some(GitLocalBlock {
                rule_id,
                matched_token: token.into(),
                reason: reason.into(),
            });
        }
    }

    pub(super) fn push_action(&mut self, action: GitLocalAction) {
        if !self.required_actions.contains(&action) {
            self.required_actions.push(action);
        }
    }

    pub(super) fn push_tier2a_path(&mut self, path: impl Into<String>) {
        let p = path.into();
        if !p.is_empty() && !self.dirty_or_staged_tier2a_paths.iter().any(|x| x == &p) {
            self.dirty_or_staged_tier2a_paths.push(p);
        }
    }
}

/// Return `true` iff `w` contains shell command substitution, brace expansion, or an unresolved
/// unquoted/double-quoted `$` expansion that could smuggle Git flags (`ADR-0021`).
pub(super) fn is_dynamic_git_token(w: &ShellWord) -> bool {
    w.had_cmd_subst
        || !w.nested_cmds.is_empty()
        || w.has_unquoted_brace
        || w.has_unquoted_dollar_or_subst
        || (w.assembled.contains('$') && w.has_expandable_dollar)
}

/// Return `true` iff `w` is a quoted inline `--message=...` or `-*m...` message flag with NO
/// unquoted IFS-splitting expansion (`ADR-0021`).
pub(super) fn is_quoted_inline_message_flag(w: &ShellWord) -> bool {
    if is_unsafe_dynamic_git_value(w) {
        return false;
    }
    let tok = w.assembled.as_str();
    (tok.contains('=') && matches_git_long_flag(tok, "--message", 4))
        || (tok.starts_with('-') && !tok.starts_with("--") && tok.len() > 2 && tok[1..].contains('m'))
}

/// Return `true` iff a separate `-m`/`--message`/etc. value word could word-split or brace-expand
/// into extra Git flags (`ADR-0021`).
pub(super) fn is_unsafe_dynamic_git_value(w: &ShellWord) -> bool {
    w.has_unquoted_brace || w.has_unquoted_dollar_or_subst
}

fn tail_needs_unexpanded_recheck(tail: &[&ShellWord]) -> bool {
    let mut expect_c = false;
    for w in tail {
        let tok = w.assembled.as_str();
        if expect_c {
            expect_c = false;
            if tok.contains('$') { return true; }
            continue;
        }
        if tok == "-C" { expect_c = true; continue; }
        if tok.starts_with('-') {
            if tok.contains('$') { return true; }
            continue;
        }
        return tok.contains('$') || tok.eq_ignore_ascii_case("switch");
    }
    false
}

/// Return `true` iff `key` is a forbidden `GIT_*` or editor/pager execution/config environment
/// override (`TM-15`, `ADR-0021`).
pub fn is_forbidden_git_env_var(key: &str) -> bool {
    let up = key.trim().to_ascii_uppercase();
    up == "GIT_CONFIG"
        || up.starts_with("GIT_CONFIG_")
        || matches!(
            up.as_str(),
            "GIT_EXEC_PATH" | "GIT_EXTERNAL_DIFF" | "GIT_SSH_COMMAND" | "GIT_SSH"
                | "GIT_INDEX_FILE" | "GIT_DIR" | "GIT_WORK_TREE" | "GIT_COMMON_DIR"
                | "GIT_OBJECT_DIRECTORY" | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
                | "GIT_TEMPLATE_DIR" | "GIT_ASKPASS" | "GIT_PROXY_COMMAND" | "GIT_EDITOR"
                | "GIT_SEQUENCE_EDITOR" | "GIT_PAGER" | "GIT_ATTR_SOURCE"
                | "GIT_DISCOVERY_ACROSS_FILESYSTEM" | "GIT_CEILING_DIRECTORIES"
                | "PAGER" | "EDITOR" | "VISUAL"
        )
}

fn check_env_assignment_token(tok: &str, out: &mut GitLocalEvalOutcome) {
    if let Some((key, _)) = tok.split_once('=')
        && is_forbidden_git_env_var(key)
    {
        out.set_block(
            "guard.git.unsafe-env",
            key.to_string(),
            format!("environment override `{key}` is unconditionally blocked for git commands (TM-15)"),
        );
    }
}

pub(super) fn is_pure_read_only_git_subcmd(sub: &str) -> bool {
    matches!(
        sub,
        "status" | "diff" | "log" | "show" | "rev-parse" | "describe" | "blame" | "shortlog"
            | "grep" | "ls-files" | "ls-tree" | "cat-file" | "rev-list" | "merge-base"
            | "name-rev" | "show-ref" | "for-each-ref" | "version" | "help" | "check-ignore"
            | "diff-tree" | "diff-index" | "diff-files" | "count-objects" | "whatchanged" | "fsck"
    )
}

fn is_explicitly_blocked_git_subcmd(sub: &str) -> bool {
    matches!(
        sub,
        "push" | "remote" | "config" | "submodule" | "filter-branch" | "filter-repo" | "hook"
            | "clean" | "reset" | "rebase" | "update-ref" | "update-index" | "am" | "apply"
            | "replace" | "gc" | "prune" | "repack" | "fast-import" | "credential"
            | "credential-store" | "credential-cache" | "daemon" | "http-backend"
            | "receive-pack" | "upload-pack" | "shell" | "worktree" | "init" | "clone"
            | "pull" | "fetch" | "cherry-pick" | "revert" | "tag" | "notes" | "rm" | "mv"
            | "merge" | "checkout" | "restore"
    )
}

pub(super) fn matches_git_long_flag(tok: &str, full: &str, min_prefix: usize) -> bool {
    is_long_abbrev(tok, full, min_prefix)
        || tok
            .split_once('=')
            .is_some_and(|(lhs, _)| is_long_abbrev(lhs, full, min_prefix))
}

pub(super) fn is_safe_git_read_only_global_flag(tok: &str) -> bool {
    matches!(
        tok,
        "-P" | "--no-pager" | "--no-optional-locks" | "--version" | "-v" | "--help" | "-h"
            | "--literal-pathspecs" | "--glob-pathspecs" | "--noglob-pathspecs"
            | "--icase-pathspecs"
    )
}

pub(super) fn is_blocked_read_only_git_subflag(sub: &str, tok: &str) -> bool {
    matches_git_long_flag(tok, "--output", 3)
        || matches_git_long_flag(tok, "--ext-diff", 4)
        || matches_git_long_flag(tok, "--textconv", 5)
        || (sub == "grep"
            && (matches_git_long_flag(tok, "--open-files-in-pager", 6)
                || short_cluster_contains_before(tok, b'O', &[])))
}

pub(super) fn short_cluster_contains_before(tok: &str, needle: u8, stop_chars: &[u8]) -> bool {
    if !tok.starts_with('-') || tok.starts_with("--") || tok.len() < 2 {
        return false;
    }
    for &b in &tok.as_bytes()[1..] {
        if b == needle {
            return true;
        }
        if stop_chars.contains(&b) || !b.is_ascii_alphabetic() {
            return false;
        }
    }
    false
}

pub(super) fn short_cluster_ends_with_opt(tok: &str, opt_chars: &[u8]) -> bool {
    if !tok.starts_with('-') || tok.starts_with("--") || tok.len() < 2 {
        return false;
    }
    let bytes = &tok.as_bytes()[1..];
    for (idx, &b) in bytes.iter().enumerate() {
        if opt_chars.contains(&b) {
            return idx + 1 == bytes.len();
        }
        if !b.is_ascii_alphabetic() {
            return false;
        }
    }
    false
}

fn reject_unsafe_mutating_cwd(
    sub: &str,
    git_cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
    out: &mut GitLocalEvalOutcome,
) -> bool {
    if is_unsafe_mutating_git_cwd(git_cwd, ctx) {
        out.set_block(
            "guard.git.unsafe-cwd",
            format!("git {sub}"),
            "mutating git command refused outside workspace or under tainted working directory (ADR-0021)",
        );
        return true;
    }
    false
}

fn evaluate_single_git_invocation(
    args: &[&ShellWord],
    eff_cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
    out: &mut GitLocalEvalOutcome,
) {
    // Phase A: Parse git global flags BEFORE the subcommand.
    let mut git_cwd = eff_cwd.clone();
    let mut idx = 0usize;
    let mut expect_safe_c_dir = false;
    while idx < args.len() {
        let word = args[idx];
        let tok = word.assembled.as_str();
        if expect_safe_c_dir {
            expect_safe_c_dir = false;
            if word.had_cmd_subst || !apply_git_dash_c_dir(tok, &mut git_cwd, ctx) {
                out.set_block(
                    "guard.git.unsafe-global-flag",
                    format!("-C {tok}"),
                    format!(
                        "git `-C {tok}` targets a directory outside the workspace or via symlinks (TM-15)"
                    ),
                );
                return;
            }
            idx += 1;
            continue;
        }

        if tok == "--" {
            idx += 1;
            break;
        }
        if tok == "-c"
            || (tok.starts_with("-c") && tok.len() > 2)
            || tok == "--config-env"
            || tok.starts_with("--config-env=")
        {
            out.set_block(
                "guard.git.unsafe-global-flag",
                tok,
                format!("git global flag `{tok}` is unconditionally blocked (TM-15)"),
            );
            return;
        }
        if tok == "--exec-path"
            || tok.starts_with("--exec-path=")
            || tok == "--git-dir"
            || tok.starts_with("--git-dir=")
            || tok == "--work-tree"
            || tok.starts_with("--work-tree=")
            || tok == "--bare"
            || tok == "--namespace"
            || tok.starts_with("--namespace=")
            || tok == "--super-prefix"
            || tok.starts_with("--super-prefix=")
        {
            out.set_block(
                "guard.git.unsafe-global-flag",
                tok,
                format!("git global flag `{tok}` is unconditionally blocked (TM-15)"),
            );
            return;
        }
        if tok == "-C" {
            expect_safe_c_dir = true;
            idx += 1;
            continue;
        }
        if let Some(inline_dir) = tok.strip_prefix("-C")
            && !inline_dir.is_empty()
        {
            if word.had_cmd_subst || !apply_git_dash_c_dir(inline_dir, &mut git_cwd, ctx) {
                out.set_block(
                    "guard.git.unsafe-global-flag",
                    tok,
                    format!(
                        "git `{tok}` targets a directory outside the workspace or via symlinks (TM-15)"
                    ),
                );
                return;
            }
            idx += 1;
            continue;
        }
        if tok.starts_with('-') {
            if is_safe_git_read_only_global_flag(tok) {
                idx += 1;
                continue;
            }
            // Any other unknown global flag before the subcommand fails closed.
            out.set_block(
                "guard.git.unsafe-global-flag",
                tok,
                format!("unsupported git global flag `{tok}` is blocked (TM-15)"),
            );
            return;
        }
        break;
    }

    if expect_safe_c_dir {
        out.set_block(
            "guard.git.unsafe-global-flag",
            "-C",
            "git `-C` is missing its target directory (TM-15)",
        );
        return;
    }

    let Some(sub_word) = args.get(idx) else {
        // Bare `git`, `git --version`, `git --help`
        return;
    };
    if sub_word.had_cmd_subst
        || sub_word.has_unquoted_glob
        || sub_word.has_unquoted_brace
        || sub_word.assembled.contains('$')
    {
        out.set_block(
            "guard.git.blocked-subcommand",
            sub_word.assembled.clone(),
            "dynamic/obfuscated git subcommand is unconditionally blocked (TM-15)",
        );
        return;
    }

    let sub = sub_word.assembled.to_ascii_lowercase();
    let sub_args = &args[idx + 1..];

    // Phase B: Subcommand dispatch.
    if is_pure_read_only_git_subcmd(&sub) {
        let mut saw_dd = false;
        for w in sub_args {
            let tok = w.assembled.as_str();
            if !saw_dd && tok == "--" {
                saw_dd = true;
                continue;
            }
            if saw_dd {
                continue;
            }
            if is_blocked_read_only_git_subflag(&sub, tok) {
                out.set_block(
                    "guard.git.unsafe-flag",
                    tok,
                    format!("git `{sub}` flag `{tok}` is unconditionally blocked (TM-15)"),
                );
                return;
            }
        }
        return;
    }

    if sub == "symbolic-ref" {
        let mut saw_dd = false;
        let mut positional = 0usize;
        for w in sub_args {
            let tok = w.assembled.as_str();
            if !saw_dd && tok == "--" {
                saw_dd = true;
                continue;
            }
            if !saw_dd && tok.starts_with('-') {
                if matches_git_long_flag(tok, "--delete", 3)
                    || short_cluster_contains_before(tok, b'd', b"m")
                {
                    out.set_block(
                        "guard.git.unsafe-flag",
                        tok,
                        "mutating `git symbolic-ref` is unconditionally blocked (TM-15)",
                    );
                    return;
                }
                continue;
            }
            positional += 1;
        }
        if positional > 1 {
            out.set_block(
                "guard.git.blocked-subcommand",
                "git symbolic-ref",
                "mutating `git symbolic-ref` is unconditionally blocked (TM-15)",
            );
        }
        return;
    }

    match sub.as_str() {
        "add" => {
            if reject_unsafe_mutating_cwd("add", &git_cwd, ctx, out) {
                return;
            }
            let (mut saw_dd, mut all_flag, mut update_flag) = (false, false, false);
            let mut operands: Vec<&ShellWord> = Vec::new();
            for &w in sub_args {
                let tok = w.assembled.as_str();
                if !saw_dd && tok == "--" {
                    saw_dd = true;
                    continue;
                }
                if !saw_dd && is_dynamic_git_token(w) {
                    out.set_block(
                        "guard.git.unsafe-flag",
                        tok,
                        format!("dynamic git add token `{tok}` is unconditionally blocked (ADR-0021)"),
                    );
                    return;
                }
                if saw_dd || !tok.starts_with('-') {
                    if is_git_magic_pathspec(tok) {
                        out.set_block(
                            "guard.git.unsafe-flag",
                            tok,
                            format!("git add magic pathspec `{tok}` is unconditionally blocked (ADR-0021)"),
                        );
                        return;
                    }
                    operands.push(w);
                    continue;
                }
                if matches_git_long_flag(tok, "--force", 2)
                    || matches_git_long_flag(tok, "--no-verify", 4)
                    || matches_git_long_flag(tok, "--hard", 3)
                    || matches_git_long_flag(tok, "--amend", 3)
                    || matches_git_long_flag(tok, "--chmod", 3)
                    || matches_git_long_flag(tok, "--edit", 2)
                    || matches_git_long_flag(tok, "--interactive", 5)
                    || matches_git_long_flag(tok, "--patch", 4)
                    || is_pathspec_from_file_flag(tok)
                    || short_cluster_contains_before(tok, b'f', &[])
                    || short_cluster_contains_before(tok, b'e', &[])
                    || short_cluster_contains_before(tok, b'i', &[])
                    || short_cluster_contains_before(tok, b'p', &[])
                {
                    out.set_block(
                        "guard.git.unsafe-flag",
                        tok,
                        format!("git add flag `{tok}` is unconditionally blocked (TM-15)"),
                    );
                    return;
                }
                if matches_git_long_flag(tok, "--all", 3)
                    || matches_git_long_flag(tok, "--no-ignore-removal", 6)
                    || short_cluster_contains_before(tok, b'A', &[])
                {
                    all_flag = true;
                }
                if matches_git_long_flag(tok, "--update", 3)
                    || short_cluster_contains_before(tok, b'u', &[])
                {
                    update_flag = true;
                }
            }
            check_git_pathspec_operands(
                &operands,
                &git_cwd,
                ctx,
                operands.is_empty(),
                update_flag && !all_flag,
                out,
            );
            if out.blocked.is_none() {
                out.push_action(GitLocalAction::Add);
            }
        }
        "commit" => {
            if reject_unsafe_mutating_cwd("commit", &git_cwd, ctx, out) {
                return;
            }
            let (mut saw_dd, mut expect_val, mut all_flag) = (false, false, false);
            let mut operands: Vec<&ShellWord> = Vec::new();
            for &w in sub_args {
                let tok = w.assembled.as_str();
                if expect_val {
                    if is_unsafe_dynamic_git_value(w) {
                        out.set_block(
                            "guard.git.unsafe-flag",
                            tok,
                            format!("unquoted dynamic git commit value `{tok}` is unconditionally blocked (ADR-0021)"),
                        );
                        return;
                    }
                    expect_val = false;
                    continue;
                }
                if !saw_dd && tok == "--" {
                    saw_dd = true;
                    continue;
                }
                if !saw_dd && is_dynamic_git_token(w) && !is_quoted_inline_message_flag(w) {
                    out.set_block(
                        "guard.git.unsafe-flag",
                        tok,
                        format!("dynamic git commit token `{tok}` is unconditionally blocked (ADR-0021)"),
                    );
                    return;
                }
                if saw_dd || !tok.starts_with('-') {
                    if is_git_magic_pathspec(tok) {
                        out.set_block(
                            "guard.git.unsafe-flag",
                            tok,
                            format!("git commit magic pathspec `{tok}` is unconditionally blocked (ADR-0021)"),
                        );
                        return;
                    }
                    operands.push(w);
                    continue;
                }
                if matches_git_long_flag(tok, "--no-verify", 4)
                    || matches_git_long_flag(tok, "--amend", 3)
                    || matches_git_long_flag(tok, "--force", 2)
                    || matches_git_long_flag(tok, "--hard", 3)
                    || matches_git_long_flag(tok, "--fixup", 3)
                    || matches_git_long_flag(tok, "--squash", 3)
                    || matches_git_long_flag(tok, "--file", 3)
                    || matches_git_long_flag(tok, "--template", 3)
                    || matches_git_long_flag(tok, "--edit", 2)
                    || matches_git_long_flag(tok, "--reedit-message", 4)
                    || matches_git_long_flag(tok, "--reuse-message", 4)
                    || matches_git_long_flag(tok, "--interactive", 4)
                    || matches_git_long_flag(tok, "--patch", 3)
                    || is_pathspec_from_file_flag(tok)
                    || short_cluster_contains_before(tok, b'n', b"mSu")
                    || short_cluster_contains_before(tok, b'f', b"mSu")
                    || short_cluster_contains_before(tok, b'F', b"mSu")
                    || short_cluster_contains_before(tok, b't', b"mSu")
                    || short_cluster_contains_before(tok, b'e', b"mSu")
                    || short_cluster_contains_before(tok, b'c', b"mSu")
                    || short_cluster_contains_before(tok, b'C', b"mSu")
                    || short_cluster_contains_before(tok, b'p', b"mSu")
                {
                    out.set_block(
                        "guard.git.unsafe-flag",
                        tok,
                        format!("git commit flag `{tok}` is unconditionally blocked (ADR-0021, TM-15)"),
                    );
                    return;
                }
                if tok == "--all" || short_cluster_contains_before(tok, b'a', b"mSu") {
                    all_flag = true;
                }
                if (!tok.contains('=')
                    && (matches_git_long_flag(tok, "--message", 4)
                        || matches_git_long_flag(tok, "--author", 4)
                        || matches_git_long_flag(tok, "--date", 4)
                        || matches_git_long_flag(tok, "--cleanup", 4)
                        || matches_git_long_flag(tok, "--trailer", 4)))
                    || short_cluster_ends_with_opt(tok, b"m")
                {
                    expect_val = true;
                }
            }
            check_staged_index_paths(ctx, out);
            if out.blocked.is_some() {
                return;
            }
            if all_flag || !operands.is_empty() {
                check_git_pathspec_operands(&operands, &git_cwd, ctx, all_flag, false, out);
            }
            if out.blocked.is_none() {
                out.push_action(GitLocalAction::Commit);
            }
        }
        "branch" => evaluate_git_branch_subcommand(sub_args, &git_cwd, ctx, out),
        "switch" => {
            if !reject_unsafe_mutating_cwd("switch", &git_cwd, ctx, out) {
                evaluate_git_switch_subcommand(sub_args, out);
            }
        }
        "stash" => evaluate_git_stash_subcommand(sub_args, &git_cwd, ctx, out),
        other => {
            // Unconditionally blocked destructive/remote/config/hook/unrecognized subcommands.
            let mut saw_dd = false;
            for w in sub_args {
                let tok = w.assembled.as_str();
                if !saw_dd && tok == "--" {
                    saw_dd = true;
                    continue;
                }
                if !saw_dd
                    && (matches_git_long_flag(tok, "--no-verify", 4)
                        || matches_git_long_flag(tok, "--force", 3)
                        || matches_git_long_flag(tok, "--hard", 3)
                        || matches_git_long_flag(tok, "--amend", 3)
                        || (other == "merge" && short_cluster_contains_before(tok, b'n', b"m"))
                        || short_cluster_contains_before(tok, b'f', &[]))
                {
                    out.set_block(
                        "guard.git.unsafe-flag",
                        format!("git {other} {tok}"),
                        format!(
                            "destructive/unsafe git command `git {other} {tok}` is unconditionally blocked (TM-15)"
                        ),
                    );
                    return;
                }
            }
            let detail = if is_explicitly_blocked_git_subcmd(other) {
                format!(
                    "git subcommand `git {other}` is unconditionally blocked (only bounded `add|commit|branch|stash` are grantable via `GitLocalWrite`; TM-15)"
                )
            } else {
                format!(
                    "unrecognized git subcommand/alias `git {other}` is blocked fail-closed (TM-15)"
                )
            };
            out.set_block("guard.git.blocked-subcommand", format!("git {other}"), detail);
        }
    }
}

use super::{merge_shadowed, record_var_assign};

fn is_git_bin(base_low: &str) -> bool {
    matches!(base_low, "git" | "git.exe")
}

fn is_git_cmd_word(word: &ShellWord, vars: &HashMap<String, String>) -> bool {
    if is_git_bin(&cmd_base_lower(&word.assembled)) {
        return true;
    }
    if expand_known_vars(&word.assembled, vars).is_some_and(|e| is_git_bin(&cmd_base_lower(&e))) {
        return true;
    }
    if word.has_unquoted_glob && glob_matches_git(&word.assembled) {
        return true;
    }
    if word.had_cmd_subst
        && resolve_simple_echo_subst_word(&word.assembled)
            .is_some_and(|s| is_git_bin(&cmd_base_lower(&s)))
    {
        return true;
    }
    deobfuscate_variants(&word.assembled).variants.iter().any(|v| {
        is_git_bin(&cmd_base_lower(v)) || (word.has_unquoted_glob && glob_matches_git(v))
    })
}

#[allow(clippy::too_many_arguments)]
fn eval_parsed_inner(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
    depth: usize,
    cwd: &mut ShellCwdState,
    shadowed: &mut Vec<String>,
    eval_tainted: &mut bool,
    vars: &mut HashMap<String, String>,
    out: &mut GitLocalEvalOutcome,
) {
    if out.blocked.is_some() {
        return;
    }
    merge_shadowed(shadowed, &parsed.shadowed_cmds);
    if shadowed.iter().any(|s| is_git_bin(s)) {
        out.set_block(
            "guard.git.shadowed-command",
            "git()",
            "shadowing `git` via shell function or alias is unconditionally blocked (TM-15)",
        );
        return;
    }
    let metas = summarize_commands(parsed);
    let mut cursor = CommandCursor::new();
    let max_cmd = metas.len();
    let mut cmd_words: Vec<Vec<&ShellWord>> = vec![Vec::new(); max_cmd];
    let mut cwd_tracker = GitCwdTracker::new(parsed, max_cmd, cwd);

    let recurse = |code: &str,
                   d: usize,
                   cwd_in: &ShellCwdState,
                   sh: &[String],
                   et: bool,
                   vs: &HashMap<String, String>,
                   out: &mut GitLocalEvalOutcome| {
        if d >= MAX_SHELL_SCAN_DEPTH {
            out.set_block(
                "guard.git.max-depth-exceeded",
                "max-depth",
                "shell command exceeds maximum nested git scan depth (TM-15)",
            );
            return;
        }
        let (mut cwd_c, mut sh_c, mut et_c, mut vs_c) = (cwd_in.clone(), sh.to_vec(), et, vs.clone());
        eval_parsed_inner(&parse_shell_command(code), ctx, d + 1, &mut cwd_c, &mut sh_c, &mut et_c, &mut vs_c, out);
        for norm in [
            super::powershell_norm::normalize_powershell_command(code),
            super::powershell_norm::expand_powershell_whitespace_escapes(code),
        ]
        .into_iter()
        .flatten()
        {
            if out.blocked.is_some() {
                break;
            }
            let (mut c2, mut s2, mut e2, mut v2) = (cwd_in.clone(), sh.to_vec(), et, vs.clone());
            eval_parsed_inner(&parse_shell_command(&norm), ctx, d + 1, &mut c2, &mut s2, &mut e2, &mut v2, out);
        }
    };

    for word in &parsed.words {
        if word.cmd_idx != cursor.current_cmd_idx {
            if !cursor.pwsh_cmd_args.is_empty() {
                let joined = std::mem::take(&mut cursor.pwsh_cmd_args).join(" ");
                recurse(&joined, depth, cwd_tracker.effective_cwd(cwd), shadowed, *eval_tainted, vars, out);
            }
            cwd_tracker.on_cmd_transition(word.cmd_idx, cursor.cd_targets_home(), cwd, vars, ctx);
            if !cursor.eval_args.is_empty() {
                let joined = cursor.eval_args.join(" ");
                cursor.eval_args.clear();
                *eval_tainted = true;
                if depth >= MAX_SHELL_SCAN_DEPTH {
                    out.set_block("guard.git.max-depth-exceeded", "max-depth", "shell command exceeds maximum nested git scan depth (TM-15)");
                    return;
                }
                eval_parsed_inner(&parse_shell_command(&joined), ctx, depth + 1, cwd, shadowed, eval_tainted, vars, out);
            }
            if !cursor.shadow_args.is_empty() {
                let joined = cursor.shadow_args.join(" ");
                cursor.shadow_args.clear();
                if depth >= MAX_SHELL_SCAN_DEPTH {
                    out.set_block("guard.git.max-depth-exceeded", "max-depth", "shell command exceeds maximum nested git scan depth (TM-15)");
                    return;
                }
                eval_parsed_inner(&parse_shell_command(&joined), ctx, depth + 1, cwd, shadowed, eval_tainted, vars, out);
            }
            cursor.current_cmd_idx = word.cmd_idx;
            cursor.reset_command_state();
        }
        if out.blocked.is_some() {
            return;
        }
        for nested in &word.nested_cmds {
            recurse(nested, depth, cwd_tracker.effective_cwd(cwd), shadowed, *eval_tainted, vars, out);
        }
        if word.had_cmd_subst
            && let Some(span) = outer_cmd_subst_span(&word.assembled)
            && !word.nested_cmds.iter().any(|n| n == span)
        {
            recurse(span, depth, cwd_tracker.effective_cwd(cwd), shadowed, *eval_tainted, vars, out);
        }
        if word.is_env_assign {
            check_env_assignment_token(&word.assembled, out);
            record_var_assign(&word.assembled, vars);
            if let Some((k, rhs)) = word.assembled.split_once('=')
                && !rhs.is_empty()
                && (is_exec_env_var(k) || is_forbidden_git_env_var(k))
            {
                recurse(rhs.strip_prefix('!').unwrap_or(rhs), depth, cwd_tracker.effective_cwd(cwd), shadowed, *eval_tainted, vars, out);
            }
            continue;
        }
        if word.is_herestring_operand {
            recurse(&word.assembled, depth, cwd_tracker.effective_cwd(cwd), shadowed, *eval_tainted, vars, out);
            scan_inline_script_for_git(&word.assembled, ctx, out);
            continue;
        }
        if word.is_fd_dup || word.is_redir_target {
            continue;
        }
        if word.is_cmd_pos {
            if let Some(bucket) = cmd_words.get_mut(word.cmd_idx) {
                bucket.push(word);
            }
            if cwd_tracker.consume_pending_wrapper_chdir(word, cwd, vars, ctx) {
                continue;
            }
            if let Some(ifs) = expand_ifs_splits(&word.assembled) {
                recurse(&ifs, depth, cwd_tracker.effective_cwd(cwd), shadowed, *eval_tainted, vars, out);
            }
            let base = cmd_base_lower(&word.assembled);
            if matches!(base.as_str(), "eval" | "source" | ".") {
                *eval_tainted = true;
            }
            if matches!(base.as_str(), "read" | "mapfile" | "readarray" | "unset") {
                vars.clear();
            }
            cwd_tracker.on_cmd_pos(&base, word.cmd_idx, cwd);
            cursor.enter_cmd_pos(base);
            continue;
        }
        if let Some(bucket) = cmd_words.get_mut(word.cmd_idx) {
            bucket.push(word);
        }
        cwd_tracker.on_wrapper_arg(cursor.active_cmd(), word, cwd, vars, ctx);
        if cursor.active_cmd() == Some("printf") && word.assembled.starts_with("-v") {
            vars.clear();
        }
        let meta = &metas[word.cmd_idx];
        if (meta.pipe_has_interpreter || meta.in_proc_subst || meta.has_custom_fd_dup)
            && cursor.active_cmd().is_some_and(|c| !is_bypass_interpreter(c) && !is_awk_cmd(c) && !is_sed_cmd(c))
        {
            let eff_cwd = cwd_tracker.effective_cwd(cwd);
            recurse(&word.assembled, depth, eff_cwd, shadowed, *eval_tainted, vars, out);
            scan_inline_script_for_git(&word.assembled, ctx, out);
            if let Some(decoded) = decode_printf_escapes(&word.assembled) {
                recurse(&decoded, depth, eff_cwd, shadowed, *eval_tainted, vars, out);
                scan_inline_script_for_git(&decoded, ctx, out);
            }
        }
        match cursor.classify_arg(word, meta, depth > 0 || meta.in_proc_subst, shadowed, *eval_tainted) {
            ArgRole::ShellCommand(inner) => {
                recurse(inner, depth, cwd_tracker.effective_cwd(cwd), shadowed, *eval_tainted, vars, out);
            }
            ArgRole::InlineScript { code, raw, is_sed, .. } => {
                scan_inline_script_for_git(code, ctx, out);
                if let Some(r) = raw.filter(|r| *r != code) {
                    scan_inline_script_for_git(r, ctx, out);
                }
                if is_sed {
                    let eff_cwd = cwd_tracker.effective_cwd(cwd);
                    for sed_cmd in extract_sed_exec_commands(code) {
                        recurse(&sed_cmd, depth, eff_cwd, shadowed, *eval_tainted, vars, out);
                    }
                }
            }
            ArgRole::Operand => {
                cwd_tracker.on_operand(word);
                let eff_cwd = cwd_tracker.effective_cwd(cwd);
                if let Some(ifs) = expand_ifs_splits(&word.assembled) {
                    recurse(&ifs, depth, eff_cwd, shadowed, *eval_tainted, vars, out);
                }
                if matches!(
                    cursor.active_cmd(),
                    Some("export" | "local" | "declare" | "typeset" | "readonly" | "env")
                ) {
                    check_env_assignment_token(&word.assembled, out);
                    record_var_assign(&word.assembled, vars);
                }
                if cursor.is_active_shadowed(shadowed, *eval_tainted) {
                    cursor.shadow_args.push(word.assembled.clone());
                    recurse(&word.assembled, depth, eff_cwd, shadowed, *eval_tainted, vars, out);
                } else if cursor.active_cmd().is_some_and(is_bypass_interpreter) {
                    recurse(&word.assembled, depth, eff_cwd, shadowed, *eval_tainted, vars, out);
                }
            }
            _ => {}
        }
    }

    if !cursor.pwsh_cmd_args.is_empty() {
        let joined = std::mem::take(&mut cursor.pwsh_cmd_args).join(" ");
        recurse(&joined, depth, cwd_tracker.effective_cwd(cwd), shadowed, *eval_tainted, vars, out);
    }
    cwd_tracker.finish(cursor.cd_targets_home(), cwd, vars, ctx);
    if !cursor.eval_args.is_empty() {
        *eval_tainted = true;
        let joined = cursor.eval_args.join(" ");
        if depth >= MAX_SHELL_SCAN_DEPTH {
            out.set_block("guard.git.max-depth-exceeded", "max-depth", "shell command exceeds maximum nested git scan depth (TM-15)");
            return;
        }
        eval_parsed_inner(&parse_shell_command(&joined), ctx, depth + 1, cwd, shadowed, eval_tainted, vars, out);
    }
    if !cursor.shadow_args.is_empty() {
        let joined = cursor.shadow_args.join(" ");
        if depth >= MAX_SHELL_SCAN_DEPTH {
            out.set_block("guard.git.max-depth-exceeded", "max-depth", "shell command exceeds maximum nested git scan depth (TM-15)");
            return;
        }
        eval_parsed_inner(&parse_shell_command(&joined), ctx, depth + 1, cwd, shadowed, eval_tainted, vars, out);
    }
    for stream in collect_combined_emitter_streams(parsed, &metas, false) {
        if out.blocked.is_some() {
            return;
        }
        recurse(&stream.payload, depth, cwd, shadowed, *eval_tainted, vars, out);
        scan_inline_script_for_git(&stream.payload, ctx, out);
    }

    for hd in &parsed.heredoc_bodies {
        if out.blocked.is_some() {
            return;
        }
        let hd_cwd = cwd_tracker.cwd_for_cmd(hd.cmd_idx, cwd);
        if !hd.delim_quoted {
            let (substs, _) = extract_unquoted_heredoc_substs(&hd.body);
            for s in &substs {
                recurse(s, depth, hd_cwd, shadowed, *eval_tainted, vars, out);
            }
        }
        if heredoc_is_executed_or_written(parsed, &metas, hd.cmd_idx) {
            recurse(&hd.body, depth, hd_cwd, shadowed, *eval_tainted, vars, out);
            scan_inline_script_for_git(&hd.body, ctx, out);
        }
    }

    // Evaluate each simple command segment for direct, wrapper-prefixed, or var-expanded `git` invocations.
    for (cmd_idx, words) in cmd_words.iter().enumerate() {
        if out.blocked.is_some() {
            return;
        }
        if words.is_empty() {
            continue;
        }
        let unwrap = unwrap_command_wrappers(words, |env_tok| check_env_assignment_token(env_tok, out));
        if out.blocked.is_some() {
            return;
        }
        let mut cmd_pos = unwrap.cmd_pos;
        if cmd_pos > 0
            && cmd_pos + 1 < words.len()
            && !is_git_cmd_word(words[cmd_pos], vars)
            && words[cmd_pos - 1].assembled == "-D"
            && cmd_base_lower(&words[0].assembled) == "sudo"
        {
            cmd_pos += 1;
        }
        if cmd_pos < words.len()
            && matches!(
                cmd_base_lower(&words[cmd_pos].assembled).as_str(),
                "start-process" | "saps" | "start"
            )
            && let Some(git_rel) = words[cmd_pos + 1..].iter().position(|w| is_git_cmd_word(w, vars))
        {
            let git_idx = cmd_pos + 1 + git_rel;
            let cmd_cwd = cwd_tracker.cwd_for_cmd(cmd_idx, cwd);
            if git_rel > 0 {
                let mut reordered: Vec<&ShellWord> = Vec::with_capacity(words.len());
                reordered.extend(&words[git_idx + 1..]);
                let mut skip_wd_val = false;
                for w in &words[cmd_pos + 1..git_idx] {
                    if skip_wd_val {
                        skip_wd_val = false;
                        continue;
                    }
                    if let Some(rest) = super::powershell::strip_powershell_dash_prefix(&w.assembled) {
                        let low = rest.to_ascii_lowercase();
                        if !low.contains([':', '='])
                            && super::powershell::is_pwsh_workdir_flag_head(&low)
                        {
                            skip_wd_val = true;
                        }
                        continue;
                    }
                    reordered.push(w);
                }
                evaluate_single_git_invocation(&reordered, cmd_cwd, ctx, out);
            } else {
                evaluate_single_git_invocation(&words[git_idx + 1..], cmd_cwd, ctx, out);
            }
        }
        if cmd_pos < words.len() && is_git_cmd_word(words[cmd_pos], vars) {
            if unwrap.saw_xargs {
                out.set_block(
                    "guard.git.blocked-subcommand",
                    "xargs git",
                    "dynamic `xargs git` invocation is unconditionally blocked (TM-15)",
                );
                return;
            }
            let cmd_cwd = cwd_tracker.cwd_for_cmd(cmd_idx, cwd);
            let tail = &words[cmd_pos + 1..];
            let has_expandable_var = !vars.is_empty() && tail.iter().any(|w| w.assembled.contains('$'));
            if has_expandable_var {
                let expanded_words: Vec<ShellWord> = tail
                    .iter()
                    .map(|w| {
                        let mut c = (*w).clone();
                        if let Some(exp) = expand_known_vars(&c.assembled, vars) {
                            c.assembled = exp;
                        }
                        c
                    })
                    .collect();
                let refs: Vec<&ShellWord> = expanded_words.iter().collect();
                evaluate_single_git_invocation(&refs, cmd_cwd, ctx, out);
                // Re-evaluate unexpanded form only when pre-subcommand/subcommand is dynamic or `switch` (`ADR-0011` §4).
                if tail_needs_unexpanded_recheck(tail) {
                    evaluate_single_git_invocation(tail, cmd_cwd, ctx, out);
                }
            } else {
                evaluate_single_git_invocation(tail, cmd_cwd, ctx, out);
            }
        }
    }
}

/// Evaluate all `git` invocations in a parsed shell command with explicit initial `cwd` state
/// (`TM-15`, `ADR-0021` §1.6).
pub(crate) fn evaluate_git_local_write_command_with_cwd(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
    initial_cwd_rel: Option<&[String]>,
    initial_cwd_tainted: bool,
) -> GitLocalEvalOutcome {
    let mut out = GitLocalEvalOutcome::default();
    let mut cwd = ShellCwdState::from_initial(initial_cwd_rel, initial_cwd_tainted);
    let (mut shadowed, mut eval_tainted, mut vars) = (Vec::new(), false, HashMap::new());
    eval_parsed_inner(parsed, ctx, 0, &mut cwd, &mut shadowed, &mut eval_tainted, &mut vars, &mut out);
    out
}

/// Evaluate all `git` invocations in a parsed shell command (`TM-15`).
pub(crate) fn evaluate_git_local_write_command(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
) -> GitLocalEvalOutcome {
    super::evaluate_git_local_write_command_with_cwd(parsed, ctx, None, false)
}

/// Public entry point to evaluate all `git` invocations in a raw shell command string (`TM-15`).
pub fn evaluate_git_local_write_shell_str(
    cmd_str: &str,
    ws_root: &Path,
    home_dir_opt: Option<&Path>,
) -> GitLocalEvalOutcome {
    let parsed = parse_shell_command(cmd_str);
    let ctx = PathContext::new(ws_root, home_dir_opt);
    super::evaluate_git_local_write_command(&parsed, &ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScopedRepo {
        root: PathBuf,
        ws: PathBuf,
        home: PathBuf,
    }

    impl Drop for ScopedRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn git_run(dir: &Path, args: &[&str]) {
        let mut cmd = Command::new("git");
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
                cmd.env_remove(&k);
            }
        }
        let out = cmd
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn fresh_repo(tag: &str) -> ScopedRepo {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("cx-git-local-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("ws");
        let home = root.join("home");
        fs::create_dir_all(ws.join("src/sub")).unwrap();
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(ws.join("src/sub/mod.rs"), "pub fn sub() {}\n").unwrap();
        fs::write(ws.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
        fs::write(ws.join(".cortex/rules/r.yml"), "id: r\n").unwrap();
        git_run(&ws, &["init", "-q"]);
        git_run(&ws, &["config", "user.email", "test@cortex.local"]);
        git_run(&ws, &["config", "user.name", "Cortex Test"]);
        git_run(&ws, &["add", "-A"]);
        git_run(&ws, &["commit", "-q", "-m", "initial"]);
        ScopedRepo { root, ws, home }
    }

    fn eval(repo: &ScopedRepo, cmd: &str) -> GitLocalEvalOutcome {
        let parsed = parse_shell_command(cmd);
        let ctx = PathContext::new(&repo.ws, Some(&repo.home));
        evaluate_git_local_write_command_with_cwd(&parsed, &ctx, None, false)
    }

    #[test]
    fn fix1_optional_value_expect_val_exploits_blocked() {
        let repo = fresh_repo("fix1");
        for blocked in [
            r#"git commit -u --no-verify -m "x""#,
            r#"git commit --untracked-files --no-verify -m "x""#,
            r#"git commit -u -n -m "x""#,
            r#"git commit -u --amend -m "x""#,
            "git branch --merged -D main",
            "git branch --no-merged -D main",
            "git branch --contains -D main",
            "git branch --no-contains -d feat",
            "git branch --points-at -m old new",
            "git branch --abbrev -D main",
            "git branch --merged main -D evil",
        ] {
            let out = eval(&repo, blocked);
            assert!(out.blocked.is_some(), "optional-value exploit MUST block: `{blocked}` -> {out:?}");
        }

        // Safe attached/equals optional values & read-only branch filters stay allowed.
        let commit_uno = eval(&repo, r#"git commit -uno -m "x""#);
        assert!(commit_uno.blocked.is_none());
        assert_eq!(commit_uno.required_actions, vec![GitLocalAction::Commit]);
        let commit_eq = eval(&repo, r#"git commit --untracked-files=no -m "x""#);
        assert!(commit_eq.blocked.is_none());
        assert_eq!(commit_eq.required_actions, vec![GitLocalAction::Commit]);

        for ro_branch in [
            "git branch --merged",
            "git branch --merged main",
            "git branch --contains HEAD",
            "git branch --format='%(refname:short)'",
            "git branch --show-current",
        ] {
            let out = eval(&repo, ro_branch);
            assert!(out.blocked.is_none() && out.required_actions.is_empty(), "RO branch `{ro_branch}` -> {out:?}");
        }
    }

    #[test]
    fn fix2_git_add_magic_pathspecs_indirect_files_and_worktree_checks() {
        let repo = fresh_repo("fix2");
        for blocked in [
            "git add :/",
            "git add ':/*'",
            "git add ':(top)'",
            "git add ':(glob)*.env'",
            "git add -- :/",
            "git add -- ':(top).'",
            "git add ':!src'",
            "git add --pathspec-from-file=list.txt",
            "git add --pathspec-from-file list.txt",
            "git add --pathspec-file-nul",
            "git add --pathsp=list.txt",
            "git add .env",
            "git add .cortex/rules/r.yml",
            "git add ../outside.txt",
        ] {
            let out = eval(&repo, blocked);
            assert!(out.blocked.is_some(), "git add exploit MUST block: `{blocked}` -> {out:?}");
        }

        // Clean repo: explicit file & wildcards succeed cleanly.
        for ok in ["git add src/lib.rs", "git add -A", "git add .", "git add -u", "git add src/"] {
            let out = eval(&repo, ok);
            assert!(out.blocked.is_none(), "clean `{ok}` blocked: {out:?}");
            assert_eq!(out.required_actions, vec![GitLocalAction::Add]);
            assert!(out.dirty_or_staged_tier2a_paths.is_empty());
        }

        // Explicit Tier-2A operand records path in dirty_or_staged_tier2a_paths.
        let t2a_explicit = eval(&repo, "git add .github/workflows/ci.yml");
        assert!(t2a_explicit.blocked.is_none());
        assert_eq!(t2a_explicit.required_actions, vec![GitLocalAction::Add]);
        assert_eq!(t2a_explicit.dirty_or_staged_tier2a_paths, vec![".github/workflows/ci.yml"]);

        // Dirty Tier-2A worktree file emitted on `git add -A` / `git add .` / `git add -u`, NOT on `git add src/`.
        fs::write(repo.ws.join(".github/workflows/ci.yml"), "name: modified\n").unwrap();
        for sweep in ["git add -A", "git add .", "git add -u"] {
            let out = eval(&repo, sweep);
            assert!(out.blocked.is_none(), "Tier-2A `{sweep}` must emit candidate not hard block: {out:?}");
            assert_eq!(out.dirty_or_staged_tier2a_paths, vec![".github/workflows/ci.yml"]);
        }
        let scoped_src = eval(&repo, "git add src/");
        assert!(scoped_src.blocked.is_none() && scoped_src.dirty_or_staged_tier2a_paths.is_empty());

        // Untracked `.env` blocks `git add -A` and `git add .`, while `git add src/` stays clean.
        fs::write(repo.ws.join(".env"), "SECRET=1\n").unwrap();
        assert!(eval(&repo, "git add -A").blocked.is_some());
        assert!(eval(&repo, "git add .").blocked.is_some());
        assert!(eval(&repo, "git add src/").blocked.is_none());
        fs::remove_file(repo.ws.join(".env")).unwrap();

        // Tracked modified Tier-1 `.cortex/rules/r.yml` blocks `-u`, `-A`, and `.`.
        fs::write(repo.ws.join(".cortex/rules/r.yml"), "id: tampered\n").unwrap();
        assert!(eval(&repo, "git add -u").blocked.is_some());
        assert!(eval(&repo, "git add -A").blocked.is_some());
        assert!(eval(&repo, "git add .").blocked.is_some());
    }

    #[test]
    fn fix3_git_commit_flags_staged_index_and_dirty_worktree_checks() {
        let repo = fresh_repo("fix3");
        for blocked in [
            "git commit -F msg.txt",
            "git commit --file=msg.txt",
            "git commit -t tmpl.txt",
            "git commit --template tmpl.txt",
            r#"git commit -e -m "x""#,
            "git commit --edit",
            "git commit -c HEAD",
            "git commit --reedit-message=HEAD",
            "git commit -C HEAD",
            "git commit --reuse-message HEAD",
            "git commit --interactive",
            "git commit -p",
            "git commit --patch",
            r#"git commit --amend -m "x""#,
            "git commit --fixup=HEAD",
            "git commit --squash=HEAD",
            r#"git commit --no-verify -m "x""#,
            r#"git commit -anm "x""#,
            r#"git commit -aFm msg.txt"#,
            r#"git commit --pathspec-from-file=list.txt -m "x""#,
            r#"git commit --pathspec-file-nul -m "x""#,
            r#"git commit -m "x" :/"#,
            r#"git commit -m "x" -- ':(top)'"#,
        ] {
            let out = eval(&repo, blocked);
            assert!(out.blocked.is_some(), "git commit exploit MUST block: `{blocked}` -> {out:?}");
        }

        // Benign commit messages mentioning blocked flags remain allowed.
        for ok in [
            r#"git commit -m "fix -F -t -e -c -C -p --no-verify docs""#,
            r#"git commit -s -m "feat: dco""#,
            r#"git commit -am "feat: all clean""#,
        ] {
            let out = eval(&repo, ok);
            assert!(out.blocked.is_none(), "benign `{ok}` blocked: {out:?}");
            assert_eq!(out.required_actions, vec![GitLocalAction::Commit]);
        }

        // Staged Tier-2A emitted on commit; dirty Tier-2A emitted on `commit -a`.
        fs::write(repo.ws.join(".github/workflows/ci.yml"), "name: ci2\n").unwrap();
        let commit_a_t2a = eval(&repo, r#"git commit -a -m "ci""#);
        assert!(commit_a_t2a.blocked.is_none());
        assert_eq!(commit_a_t2a.dirty_or_staged_tier2a_paths, vec![".github/workflows/ci.yml"]);

        git_run(&repo.ws, &["add", ".github/workflows/ci.yml"]);
        let commit_staged_t2a = eval(&repo, r#"git commit -m "ci""#);
        assert!(commit_staged_t2a.blocked.is_none());
        assert_eq!(commit_staged_t2a.dirty_or_staged_tier2a_paths, vec![".github/workflows/ci.yml"]);

        // Dirty Tier-1 blocks `git commit -a` and `git commit -m x .`; staged Tier-2B blocks plain `git commit -m`.
        fs::write(repo.ws.join(".cortex/rules/r.yml"), "id: evil\n").unwrap();
        assert!(eval(&repo, r#"git commit -a -m "evil""#).blocked.is_some());
        assert!(eval(&repo, r#"git commit -m "evil" ."#).blocked.is_some());
        git_run(&repo.ws, &["checkout", "--", ".cortex/rules/r.yml"]);

        fs::write(repo.ws.join(".env"), "KEY=1\n").unwrap();
        git_run(&repo.ws, &["add", ".env"]);
        assert_eq!(
            eval(&repo, r#"git commit -m "leak""#).blocked.as_ref().map(|b| b.rule_id),
            Some("guard.git.protected-target")
        );
    }

    #[test]
    fn fix4_and_fix5_branch_tightening_and_stash_allowlist() {
        let repo = fresh_repo("fix45");
        for blocked_branch in [
            "git branch -d feat",
            "git branch --delete feat",
            "git branch -D main",
            "git branch -m a b",
            "git branch --move a b",
            "git branch -M a b",
            "git branch -c a b",
            "git branch --copy a b",
            "git branch -C a b",
            "git branch -f main",
            "git branch -u origin/main",
            "git branch --edit-description",
        ] {
            let out = eval(&repo, blocked_branch);
            assert!(out.blocked.is_some(), "branch exploit MUST block: `{blocked_branch}` -> {out:?}");
        }
        let ok_branch = eval(&repo, "git branch feat/new");
        assert!(ok_branch.blocked.is_none() && ok_branch.required_actions == vec![GitLocalAction::Branch]);

        for blocked_stash in [
            "git stash drop",
            "git stash pop",
            "git stash apply",
            "git stash clear",
            "git stash branch feat",
            "git stash store deadbeef",
            "git stash create",
            "git stash bogus",
            "git stash -a",
            "git stash --all",
            "git stash -u",
            "git stash --include-untracked",
            "git stash -p",
            "git stash --patch",
            "git stash push -a",
            "git stash push -u",
            "git stash push -p",
            r#"git stash save -u "wip""#,
            "git stash -a list",
            "git stash -p show",
            "git stash push --pathspec-from-file=list.txt",
            "git stash push -- :/",
            "git stash push -- ':(top)'",
            "git stash show --textconv",
            "git stash show --ext-diff",
            "git stash show --output=/tmp/pwn",
        ] {
            let out = eval(&repo, blocked_stash);
            assert!(out.blocked.is_some(), "stash exploit MUST block: `{blocked_stash}` -> {out:?}");
        }

        for ro_stash in ["git stash list", "git stash show", "git stash show -p"] {
            let out = eval(&repo, ro_stash);
            assert!(out.blocked.is_none() && out.required_actions.is_empty(), "RO `{ro_stash}` -> {out:?}");
        }
        for ok_stash in [
            "git stash",
            "git stash push",
            r#"git stash push -m "wip""#,
            r#"git stash save "wip""#,
            r#"git stash -m "drop all -a -u""#,
        ] {
            let out = eval(&repo, ok_stash);
            assert!(out.blocked.is_none() && out.required_actions == vec![GitLocalAction::Stash], "ok `{ok_stash}` -> {out:?}");
        }

        // Tracked dirty Tier-1 blocks bare/push/save stash, EXCEPT explicit Normal Workspace pathspec after `--`!
        fs::write(repo.ws.join(".cortex/rules/r.yml"), "id: dirty\n").unwrap();
        assert!(eval(&repo, "git stash").blocked.is_some());
        assert!(eval(&repo, r#"git stash push -m "wip""#).blocked.is_some());
        assert!(eval(&repo, r#"git stash save "wip""#).blocked.is_some());
        assert!(eval(&repo, "git stash push src/lib.rs").blocked.is_some());
        let explicit_dd = eval(&repo, "git stash push -- src/lib.rs");
        assert!(explicit_dd.blocked.is_none() && explicit_dd.required_actions == vec![GitLocalAction::Stash]);
        assert!(eval(&repo, "git stash push -- .cortex/rules/r.yml").blocked.is_some());
        git_run(&repo.ws, &["checkout", "--", ".cortex/rules/r.yml"]);

        // Tracked dirty Tier-2A emits path into dirty_or_staged_tier2a_paths.
        fs::write(repo.ws.join(".github/workflows/ci.yml"), "name: dirty\n").unwrap();
        let stash_t2a = eval(&repo, "git stash");
        assert!(stash_t2a.blocked.is_none());
        assert_eq!(stash_t2a.required_actions, vec![GitLocalAction::Stash]);
        assert_eq!(stash_t2a.dirty_or_staged_tier2a_paths, vec![".github/workflows/ci.yml"]);
    }

    #[test]
    fn fix6_env_vars_paginate_textconv_and_cwd_confinement() {
        let repo = fresh_repo("fix6");
        for env_var in [
            "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "PAGER", "EDITOR", "VISUAL",
            "GIT_ATTR_SOURCE", "GIT_DISCOVERY_ACROSS_FILESYSTEM", "GIT_CEILING_DIRECTORIES",
        ] {
            assert!(is_forbidden_git_env_var(env_var), "{env_var} must be forbidden");
            let out = eval(&repo, &format!("{env_var}=evil git status"));
            assert_eq!(out.blocked.as_ref().map(|b| b.rule_id), Some("guard.git.unsafe-env"), "env `{env_var}`");
        }

        // Global `-p`/`--paginate` and subcommand `--textconv` blocked; `-P`/`--no-pager`/`log -p`/`diff --text` allowed.
        for blocked in ["git -p status", "git --paginate log", "git diff --textconv", "git diff --textc", "git show --textconv"] {
            assert!(eval(&repo, blocked).blocked.is_some(), "MUST block `{blocked}`");
        }
        for ok in ["git -P status", "git --no-pager log", "git log -p -n 2", "git diff --text"] {
            let out = eval(&repo, ok);
            assert!(out.blocked.is_none() && out.required_actions.is_empty(), "benign `{ok}` -> {out:?}");
        }

        // ShellCwdState confinement blocks mutating git outside ws or under tainted cwd.
        for blocked_cwd in [
            r#"cd ~/other_repo && git commit -m "x""#,
            "cd /tmp/other_repo && git add foo.rs",
            "cd .. && git branch feat/x",
            "cd && git switch -c feat/x",
            "pushd /tmp/other_repo && git stash",
            r#"env -C /tmp/other_repo git commit -m "x""#,
            "env --chdir ~/other_repo git add .",
            r#"sudo -D /tmp/other_repo git commit -m "x""#,
            r#"sudo --chdir /tmp/other_repo git commit -m "x""#,
            r#"sudo --chdir=/tmp/other_repo git commit -m "x""#,
            r#"cd ~/other_repo && git -C . commit -m "x""#,
            r#"(cd ~/other_repo && git commit -m "x")"#,
            r#"cd .cortex && git commit -m "x""#,
            r#"cd ~/other_repo && sh -c 'git commit -m x'"#,
        ] {
            let out = eval(&repo, blocked_cwd);
            assert!(out.blocked.is_some(), "unsafe cwd MUST block: `{blocked_cwd}` -> {out:?}");
        }

        // Subshell restore & read-only git under external cwd stay allowed; initial_cwd_tainted blocks mutating git.
        let subshell_restored = eval(&repo, r#"(cd ~/other_repo); git commit -m "x""#);
        assert!(subshell_restored.blocked.is_none() && subshell_restored.required_actions == vec![GitLocalAction::Commit]);
        let ro_external = eval(&repo, "cd ~/other_repo && git status");
        assert!(ro_external.blocked.is_none() && ro_external.required_actions.is_empty());

        let parsed_commit = parse_shell_command(r#"git commit -m "x""#);
        let ctx = PathContext::new(&repo.ws, Some(&repo.home));
        let tainted_init = evaluate_git_local_write_command_with_cwd(&parsed_commit, &ctx, None, true);
        assert_eq!(tainted_init.blocked.as_ref().map(|b| b.rule_id), Some("guard.git.unsafe-cwd"));

        let sub_cwd = vec!["src".to_string()];
        let ok_rel = evaluate_git_local_write_command_with_cwd(&parse_shell_command("git add lib.rs"), &ctx, Some(&sub_cwd), false);
        assert!(ok_rel.blocked.is_none() && ok_rel.required_actions == vec![GitLocalAction::Add]);
        let bad_rel = evaluate_git_local_write_command_with_cwd(&parse_shell_command("git add ../.env"), &ctx, Some(&sub_cwd), false);
        assert!(bad_rel.blocked.is_some());
    }
}
