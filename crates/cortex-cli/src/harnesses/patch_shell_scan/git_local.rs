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
//! - Bounded local write subcommands (`add`, `commit`, mutating `branch`, mutating `stash`) require
//!   an active non-permanent `GitLocalWrite` grant covering EVERY required [`GitLocalAction`].

#![forbid(unsafe_code)]

use super::MAX_SHELL_SCAN_DEPTH;
use super::cmd_classifier::{
    ArgRole, CommandCursor, cmd_base_lower, extract_sed_exec_commands, is_awk_cmd,
    is_bypass_interpreter, is_sed_cmd, summarize_commands,
};
use super::deobfuscate::{
    collapse_script_string_concats, deobfuscate_variants, expand_ifs_splits, expand_known_vars,
    glob_matches_git, is_exec_env_var,
};
use super::governance_bypass::{outer_cmd_subst_span, resolve_simple_echo_subst_word};
use super::shell_lexer::{ParsedShell, ShellWord, parse_shell_command};
use super::shell_quotes::{extract_unquoted_heredoc_substs, is_long_abbrev, scan_command_subtokens};
use super::wrappers::{
    collect_combined_emitter_streams, decode_printf_escapes, heredoc_is_executed_or_written,
    unwrap_command_wrappers,
};
use crate::harnesses::path_namei::{normalize_lexical_abs, resolve_kernel_abs_preserving_tail};
use crate::harnesses::path_policy::PathContext;
use cortex_core::grants::{GitLocalAction, eq_path_ci, strip_path_prefix_ci};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Phase 1 unconditional denial produced by [`evaluate_git_local_write_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLocalBlock {
    pub rule_id: &'static str,
    pub matched_token: String,
    pub reason: String,
}

/// Evaluation outcome of all `git` invocations in a parsed shell command (`TM-15`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GitLocalEvalOutcome {
    /// If `Some`, the shell command MUST be denied in Phase 1 with zero grant consumption.
    pub blocked: Option<GitLocalBlock>,
    /// Deduplicated set of bounded local git write actions requiring an active `GitLocalWrite` grant.
    pub required_actions: Vec<GitLocalAction>,
}

impl GitLocalEvalOutcome {
    fn set_block(&mut self, rule_id: &'static str, token: impl Into<String>, reason: impl Into<String>) {
        if self.blocked.is_none() {
            self.blocked = Some(GitLocalBlock {
                rule_id,
                matched_token: token.into(),
                reason: reason.into(),
            });
        }
    }

    fn push_action(&mut self, action: GitLocalAction) {
        if !self.required_actions.contains(&action) {
            self.required_actions.push(action);
        }
    }
}

/// Return `true` iff `key` is a forbidden `GIT_*` config/hook/path/SSH environment override (`TM-15`).
pub fn is_forbidden_git_env_var(key: &str) -> bool {
    let up = key.trim().to_ascii_uppercase();
    up == "GIT_CONFIG"
        || up.starts_with("GIT_CONFIG_")
        || matches!(
            up.as_str(),
            "GIT_EXEC_PATH"
                | "GIT_EXTERNAL_DIFF"
                | "GIT_SSH_COMMAND"
                | "GIT_SSH"
                | "GIT_INDEX_FILE"
                | "GIT_DIR"
                | "GIT_WORK_TREE"
                | "GIT_COMMON_DIR"
                | "GIT_OBJECT_DIRECTORY"
                | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
                | "GIT_TEMPLATE_DIR"
                | "GIT_ASKPASS"
                | "GIT_PROXY_COMMAND"
        )
}

fn check_env_assignment_token(tok: &str, out: &mut GitLocalEvalOutcome) {
    if let Some((key, _)) = tok.split_once('=')
        && is_forbidden_git_env_var(key)
    {
        out.set_block(
            "guard.git.unsafe-env",
            key.to_string(),
            format!(
                "environment override `{key}` is unconditionally blocked for git commands (TM-15)"
            ),
        );
    }
}

/// Verify that a `git -C <dir>` directory resolves strictly inside `ctx.ws_root` without
/// symlinks, `~`, `$`, or `..` escape (`TM-15`).
fn is_safe_git_dash_c_dir(raw_dir: &str, ctx: &PathContext<'_>) -> bool {
    let trimmed = raw_dir.trim();
    if trimmed.is_empty()
        || trimmed.contains(['$', '`', '~', '\0', '\n', '\r'])
        || trimmed.split(['/', '\\']).any(|s| s == "..")
    {
        return false;
    }
    if matches!(trimmed, "." | "./") {
        return true;
    }
    let ws_canon = fs::canonicalize(ctx.ws_root)
        .map(|p| normalize_lexical_abs(&p.to_string_lossy().replace('\\', "/")))
        .unwrap_or_else(|_| {
            normalize_lexical_abs(&ctx.ws_root.to_string_lossy().replace('\\', "/"))
        });

    let norm = trimmed.replace('\\', "/");
    let candidate_abs = if norm.starts_with('/') {
        normalize_lexical_abs(&norm)
    } else {
        normalize_lexical_abs(&format!("{ws_canon}/{}", norm.trim_start_matches("./")))
    };

    // Reject any symlink component on the path (except macOS /tmp /var /etc OS mounts).
    let mut cur = PathBuf::from("/");
    for part in candidate_abs.split('/').filter(|s| !s.is_empty() && *s != ".") {
        cur.push(part);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            #[cfg(target_os = "macos")]
            let is_macos_mount = matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc"));
            #[cfg(not(target_os = "macos"))]
            let is_macos_mount = false;
            if !is_macos_mount {
                return false;
            }
        }
    }

    let Some(resolved) = resolve_kernel_abs_preserving_tail(&candidate_abs) else {
        return false;
    };
    eq_path_ci(&resolved, &ws_canon) || strip_path_prefix_ci(&resolved, &ws_canon).is_some()
}

fn is_pure_read_only_git_subcmd(sub: &str) -> bool {
    matches!(
        sub,
        "status"
            | "diff"
            | "log"
            | "show"
            | "rev-parse"
            | "describe"
            | "blame"
            | "shortlog"
            | "grep"
            | "ls-files"
            | "ls-tree"
            | "cat-file"
            | "rev-list"
            | "merge-base"
            | "name-rev"
            | "show-ref"
            | "for-each-ref"
            | "version"
            | "help"
            | "check-ignore"
            | "diff-tree"
            | "diff-index"
            | "diff-files"
            | "count-objects"
            | "whatchanged"
            | "fsck"
    )
}

fn is_explicitly_blocked_git_subcmd(sub: &str) -> bool {
    matches!(
        sub,
        "push"
            | "remote"
            | "config"
            | "submodule"
            | "filter-branch"
            | "filter-repo"
            | "hook"
            | "clean"
            | "reset"
            | "rebase"
            | "update-ref"
            | "update-index"
            | "am"
            | "apply"
            | "replace"
            | "gc"
            | "prune"
            | "repack"
            | "fast-import"
            | "credential"
            | "credential-store"
            | "credential-cache"
            | "daemon"
            | "http-backend"
            | "receive-pack"
            | "upload-pack"
            | "shell"
            | "worktree"
            | "init"
            | "clone"
            | "pull"
            | "fetch"
            | "cherry-pick"
            | "revert"
            | "tag"
            | "notes"
            | "rm"
            | "mv"
            | "merge"
            | "checkout"
            | "switch"
            | "restore"
    )
}

fn matches_git_long_flag(tok: &str, full: &str, min_prefix: usize) -> bool {
    is_long_abbrev(tok, full, min_prefix)
        || tok
            .split_once('=')
            .is_some_and(|(lhs, _)| is_long_abbrev(lhs, full, min_prefix))
}

fn is_safe_git_read_only_global_flag(tok: &str) -> bool {
    matches!(
        tok,
        "-p" | "--paginate"
            | "-P"
            | "--no-pager"
            | "--no-optional-locks"
            | "--version"
            | "-v"
            | "--help"
            | "-h"
            | "--literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs"
    )
}

fn is_blocked_read_only_git_subflag(sub: &str, tok: &str) -> bool {
    matches_git_long_flag(tok, "--output", 3)
        || matches_git_long_flag(tok, "--ext-diff", 4)
        || (sub == "grep"
            && (matches_git_long_flag(tok, "--open-files-in-pager", 6)
                || short_cluster_contains_before(tok, b'O', &[])))
}

fn short_cluster_contains_before(tok: &str, needle: u8, stop_chars: &[u8]) -> bool {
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

fn short_cluster_ends_with_opt(tok: &str, opt_chars: &[u8]) -> bool {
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

fn evaluate_single_git_invocation(
    args: &[&ShellWord],
    ctx: &PathContext<'_>,
    out: &mut GitLocalEvalOutcome,
) {
    // Phase A: Parse git global flags BEFORE the subcommand.
    let mut idx = 0usize;
    let mut expect_safe_c_dir = false;
    while idx < args.len() {
        let word = args[idx];
        let tok = word.assembled.as_str();
        if expect_safe_c_dir {
            expect_safe_c_dir = false;
            if word.had_cmd_subst || !is_safe_git_dash_c_dir(tok, ctx) {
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
            if word.had_cmd_subst || !is_safe_git_dash_c_dir(inline_dir, ctx) {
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
                if matches_git_long_flag(tok, "--force", 2)
                    || matches_git_long_flag(tok, "--no-verify", 4)
                    || matches_git_long_flag(tok, "--hard", 3)
                    || matches_git_long_flag(tok, "--amend", 3)
                    || matches_git_long_flag(tok, "--chmod", 3)
                    || matches_git_long_flag(tok, "--edit", 2)
                    || matches_git_long_flag(tok, "--interactive", 5)
                    || matches_git_long_flag(tok, "--patch", 4)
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
            }
            out.push_action(GitLocalAction::Add);
        }
        "commit" => {
            let mut saw_dd = false;
            let mut expect_val = false;
            for w in sub_args {
                let tok = w.assembled.as_str();
                if expect_val {
                    expect_val = false;
                    continue;
                }
                if !saw_dd && tok == "--" {
                    saw_dd = true;
                    continue;
                }
                if saw_dd {
                    continue;
                }
                if matches_git_long_flag(tok, "--no-verify", 4)
                    || matches_git_long_flag(tok, "--amend", 3)
                    || matches_git_long_flag(tok, "--force", 2)
                    || matches_git_long_flag(tok, "--hard", 3)
                    || matches_git_long_flag(tok, "--fixup", 3)
                    || matches_git_long_flag(tok, "--squash", 3)
                    || short_cluster_contains_before(tok, b'n', b"mFCctu")
                    || short_cluster_contains_before(tok, b'f', b"mFCctu")
                {
                    out.set_block(
                        "guard.git.unsafe-flag",
                        tok,
                        format!("git commit flag `{tok}` is unconditionally blocked (TM-15)"),
                    );
                    return;
                }
                if matches!(
                    tok,
                    "--message" | "--file" | "--author" | "--date" | "--reuse-message"
                        | "--reedit-message" | "--template" | "--cleanup" | "--untracked-files"
                        | "--trailer"
                ) || short_cluster_ends_with_opt(tok, b"mFCctu")
                {
                    expect_val = true;
                }
            }
            out.push_action(GitLocalAction::Commit);
        }
        "branch" => {
            let mut saw_dd = false;
            let mut expect_val = false;
            let mut explicit_list = false;
            let mut explicit_write = false;
            let mut positional_count = 0usize;
            for w in sub_args {
                let tok = w.assembled.as_str();
                if expect_val {
                    expect_val = false;
                    continue;
                }
                if !saw_dd && tok == "--" {
                    saw_dd = true;
                    continue;
                }
                if !saw_dd && tok.starts_with('-') {
                    let is_format_opt = matches_git_long_flag(tok, "--format", 4);
                    if (!is_format_opt && matches_git_long_flag(tok, "--force", 3))
                        || matches_git_long_flag(tok, "--no-verify", 4)
                        || matches_git_long_flag(tok, "--hard", 3)
                        || matches_git_long_flag(tok, "--amend", 3)
                        || matches_git_long_flag(tok, "--set-upstream-to", 5)
                        || matches_git_long_flag(tok, "--unset-upstream", 5)
                        || matches_git_long_flag(tok, "--edit-description", 4)
                        || short_cluster_contains_before(tok, b'D', &[])
                        || short_cluster_contains_before(tok, b'f', &[])
                        || short_cluster_contains_before(tok, b'M', &[])
                        || short_cluster_contains_before(tok, b'C', &[])
                        || short_cluster_contains_before(tok, b'u', &[])
                    {
                        out.set_block(
                            "guard.git.unsafe-flag",
                            tok,
                            format!("git branch flag `{tok}` is unconditionally blocked (TM-15)"),
                        );
                        return;
                    }
                    if matches!(tok, "--list" | "-l") {
                        explicit_list = true;
                    }
                    if matches_git_long_flag(tok, "--delete", 3)
                        || matches_git_long_flag(tok, "--move", 3)
                        || matches_git_long_flag(tok, "--copy", 3)
                        || short_cluster_contains_before(tok, b'd', &[])
                        || short_cluster_contains_before(tok, b'm', &[])
                        || short_cluster_contains_before(tok, b'c', &[])
                    {
                        explicit_write = true;
                    }
                    if matches!(
                        tok,
                        "--merged" | "--no-merged" | "--contains" | "--no-contains"
                            | "--points-at" | "--sort" | "--format" | "--abbrev"
                    ) {
                        expect_val = true;
                    }
                    continue;
                }
                positional_count += 1;
            }
            let is_read_only = !explicit_write && (positional_count == 0 || explicit_list);
            if !is_read_only {
                out.push_action(GitLocalAction::Branch);
            }
        }
        "stash" => {
            let mut saw_dd = false;
            let mut expect_msg = false;
            let mut stash_sub: Option<String> = None;
            for w in sub_args {
                let tok = w.assembled.as_str();
                if expect_msg {
                    expect_msg = false;
                    continue;
                }
                if !saw_dd && tok == "--" {
                    saw_dd = true;
                    continue;
                }
                if !saw_dd && tok.starts_with('-') {
                    if matches_git_long_flag(tok, "--force", 3)
                        || matches_git_long_flag(tok, "--hard", 3)
                        || matches_git_long_flag(tok, "--no-verify", 4)
                        || matches_git_long_flag(tok, "--amend", 3)
                        || short_cluster_contains_before(tok, b'f', b"m")
                    {
                        out.set_block(
                            "guard.git.unsafe-flag",
                            tok,
                            format!("git stash flag `{tok}` is unconditionally blocked (TM-15)"),
                        );
                        return;
                    }
                    if matches!(tok, "-m" | "--message")
                        || short_cluster_ends_with_opt(tok, b"m")
                    {
                        expect_msg = true;
                    }
                    continue;
                }
                if stash_sub.is_none() && !saw_dd {
                    stash_sub = Some(tok.to_ascii_lowercase());
                }
            }
            match stash_sub.as_deref() {
                Some("list" | "show") => {}
                Some("clear") => {
                    out.set_block(
                        "guard.git.unsafe-flag",
                        "stash clear",
                        "destructive `git stash clear` is unconditionally blocked (TM-15)",
                    );
                }
                _ => out.push_action(GitLocalAction::Stash),
            }
        }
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

fn scan_inline_script_for_git(code: &str, ctx: &PathContext<'_>, out: &mut GitLocalEvalOutcome) {
    if out.blocked.is_some() {
        return;
    }
    let collapsed = collapse_script_string_concats(code);
    for text in std::iter::once(code).chain(collapsed.as_deref()) {
        let subtokens = scan_command_subtokens(text);
        for idx in 0..subtokens.len() {
            let (ref tok, _) = subtokens[idx];
            if let Some((k, _)) = tok.split_once('=')
                && is_forbidden_git_env_var(k)
            {
                out.set_block("guard.git.unsafe-env", k, format!("inline script sets forbidden git env override `{k}` (TM-15)"));
                return;
            }
            if is_forbidden_git_env_var(tok) {
                out.set_block("guard.git.unsafe-env", tok.clone(), format!("inline script references forbidden git env override `{tok}` (TM-15)"));
                return;
            }
            if cmd_base_lower(tok) != "git" {
                continue;
            }
            let mut saw_unsafe_global = false;
            let mut expect_c_dir = false;
            let mut sub_opt: Option<String> = None;
            let mut sub_tail: Vec<&str> = Vec::new();
            for (next_tok, next_is_cmd) in subtokens[idx + 1..].iter().take(24) {
                if *next_is_cmd && sub_opt.is_some() {
                    break;
                }
                if expect_c_dir {
                    expect_c_dir = false;
                    if !is_safe_git_dash_c_dir(next_tok, ctx) {
                        saw_unsafe_global = true;
                        break;
                    }
                    continue;
                }
                if sub_opt.is_none() {
                    if next_tok == "-C" {
                        expect_c_dir = true;
                        continue;
                    }
                    if let Some(inline_dir) = next_tok.strip_prefix("-C") && !inline_dir.is_empty() {
                        if !is_safe_git_dash_c_dir(inline_dir, ctx) {
                            saw_unsafe_global = true;
                            break;
                        }
                        continue;
                    }
                    if next_tok == "-c"
                        || (next_tok.starts_with("-c") && next_tok.len() > 2)
                        || matches_git_long_flag(next_tok, "--config-env", 3)
                        || matches_git_long_flag(next_tok, "--exec-path", 3)
                        || matches_git_long_flag(next_tok, "--git-dir", 3)
                        || matches_git_long_flag(next_tok, "--work-tree", 3)
                        || matches_git_long_flag(next_tok, "--bare", 3)
                        || matches_git_long_flag(next_tok, "--namespace", 3)
                        || matches_git_long_flag(next_tok, "--super-prefix", 3)
                    {
                        saw_unsafe_global = true;
                        break;
                    }
                    if next_tok.starts_with('-') {
                        if !is_safe_git_read_only_global_flag(next_tok) {
                            saw_unsafe_global = true;
                            break;
                        }
                        continue;
                    }
                    sub_opt = Some(next_tok.to_ascii_lowercase());
                } else {
                    sub_tail.push(next_tok.as_str());
                }
            }
            if saw_unsafe_global || expect_c_dir {
                out.set_block("guard.git.inline-script", "git <unsafe-global-flag>", "inline script invokes git with blocked global configuration/path flags (TM-15)");
                return;
            }
            if let Some(sub) = sub_opt {
                if !is_pure_read_only_git_subcmd(&sub) {
                    out.set_block("guard.git.inline-script", format!("git {sub}"), format!("inline script invokes non-read-only git subcommand `git {sub}` (TM-15)"));
                    return;
                }
                if let Some(&bad_flag) = sub_tail.iter().find(|t| is_blocked_read_only_git_subflag(&sub, t)) {
                    out.set_block("guard.git.inline-script", format!("git {sub} {bad_flag}"), format!("inline script invokes blocked git flag `{bad_flag}` (TM-15)"));
                    return;
                }
            }
        }
    }
}

fn is_git_cmd_word(word: &ShellWord, vars: &HashMap<String, String>) -> bool {
    if cmd_base_lower(&word.assembled) == "git" {
        return true;
    }
    if expand_known_vars(&word.assembled, vars).is_some_and(|e| cmd_base_lower(&e) == "git") {
        return true;
    }
    if word.has_unquoted_glob && glob_matches_git(&word.assembled) {
        return true;
    }
    if word.had_cmd_subst
        && resolve_simple_echo_subst_word(&word.assembled)
            .is_some_and(|s| cmd_base_lower(&s) == "git")
    {
        return true;
    }
    deobfuscate_variants(&word.assembled).variants.iter().any(|v| {
        cmd_base_lower(v) == "git" || (word.has_unquoted_glob && glob_matches_git(v))
    })
}

#[allow(clippy::too_many_arguments)]
fn eval_parsed_inner(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
    depth: usize,
    shadowed: &mut Vec<String>,
    eval_tainted: &mut bool,
    vars: &mut HashMap<String, String>,
    out: &mut GitLocalEvalOutcome,
) {
    if out.blocked.is_some() {
        return;
    }
    merge_shadowed(shadowed, &parsed.shadowed_cmds);
    if shadowed.iter().any(|s| s == "git") {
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

    let recurse = |code: &str,
                   d: usize,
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
        let mut sh_c = sh.to_vec();
        let mut et_c = et;
        let mut vs_c = vs.clone();
        eval_parsed_inner(&parse_shell_command(code), ctx, d + 1, &mut sh_c, &mut et_c, &mut vs_c, out);
    };

    for word in &parsed.words {
        if word.cmd_idx != cursor.current_cmd_idx {
            if !cursor.eval_args.is_empty() {
                let joined = cursor.eval_args.join(" ");
                cursor.eval_args.clear();
                *eval_tainted = true;
                if depth >= MAX_SHELL_SCAN_DEPTH {
                    out.set_block("guard.git.max-depth-exceeded", "max-depth", "shell command exceeds maximum nested git scan depth (TM-15)");
                    return;
                }
                eval_parsed_inner(&parse_shell_command(&joined), ctx, depth + 1, shadowed, eval_tainted, vars, out);
            }
            if !cursor.shadow_args.is_empty() {
                let joined = cursor.shadow_args.join(" ");
                cursor.shadow_args.clear();
                if depth >= MAX_SHELL_SCAN_DEPTH {
                    out.set_block("guard.git.max-depth-exceeded", "max-depth", "shell command exceeds maximum nested git scan depth (TM-15)");
                    return;
                }
                eval_parsed_inner(&parse_shell_command(&joined), ctx, depth + 1, shadowed, eval_tainted, vars, out);
            }
            cursor.current_cmd_idx = word.cmd_idx;
            cursor.reset_command_state();
        }
        if out.blocked.is_some() {
            return;
        }
        for nested in &word.nested_cmds {
            recurse(nested, depth, shadowed, *eval_tainted, vars, out);
        }
        if word.had_cmd_subst
            && let Some(span) = outer_cmd_subst_span(&word.assembled)
            && !word.nested_cmds.iter().any(|n| n == span)
        {
            recurse(span, depth, shadowed, *eval_tainted, vars, out);
        }
        if word.is_env_assign {
            check_env_assignment_token(&word.assembled, out);
            record_var_assign(&word.assembled, vars);
            if let Some((k, rhs)) = word.assembled.split_once('=')
                && !rhs.is_empty()
                && (is_exec_env_var(k) || is_forbidden_git_env_var(k))
            {
                recurse(rhs.strip_prefix('!').unwrap_or(rhs), depth, shadowed, *eval_tainted, vars, out);
            }
            continue;
        }
        if word.is_herestring_operand {
            recurse(&word.assembled, depth, shadowed, *eval_tainted, vars, out);
            scan_inline_script_for_git(&word.assembled, ctx, out);
            continue;
        }
        if word.is_fd_dup || word.is_redir_target {
            continue;
        }
        if word.is_cmd_pos {
            if let Some(ifs) = expand_ifs_splits(&word.assembled) {
                recurse(&ifs, depth, shadowed, *eval_tainted, vars, out);
            }
            let base = cmd_base_lower(&word.assembled);
            if matches!(base.as_str(), "eval" | "source" | ".") {
                *eval_tainted = true;
            }
            cursor.enter_cmd_pos(base);
            if let Some(bucket) = cmd_words.get_mut(word.cmd_idx) {
                bucket.push(word);
            }
            continue;
        }
        if let Some(bucket) = cmd_words.get_mut(word.cmd_idx) {
            bucket.push(word);
        }
        let meta = &metas[word.cmd_idx];
        if (meta.pipe_has_interpreter || meta.in_proc_subst || meta.has_custom_fd_dup)
            && cursor.active_cmd().is_some_and(|c| !is_bypass_interpreter(c) && !is_awk_cmd(c) && !is_sed_cmd(c))
        {
            recurse(&word.assembled, depth, shadowed, *eval_tainted, vars, out);
            scan_inline_script_for_git(&word.assembled, ctx, out);
            if let Some(decoded) = decode_printf_escapes(&word.assembled) {
                recurse(&decoded, depth, shadowed, *eval_tainted, vars, out);
                scan_inline_script_for_git(&decoded, ctx, out);
            }
        }
        match cursor.classify_arg(word, meta, depth > 0 || meta.in_proc_subst, shadowed, *eval_tainted) {
            ArgRole::ShellCommand(inner) => {
                recurse(inner, depth, shadowed, *eval_tainted, vars, out);
            }
            ArgRole::InlineScript { code, raw, is_sed, .. } => {
                scan_inline_script_for_git(code, ctx, out);
                if let Some(r) = raw.filter(|r| *r != code) {
                    scan_inline_script_for_git(r, ctx, out);
                }
                if is_sed {
                    for sed_cmd in extract_sed_exec_commands(code) {
                        recurse(&sed_cmd, depth, shadowed, *eval_tainted, vars, out);
                    }
                }
            }
            ArgRole::Operand => {
                if let Some(ifs) = expand_ifs_splits(&word.assembled) {
                    recurse(&ifs, depth, shadowed, *eval_tainted, vars, out);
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
                    recurse(&word.assembled, depth, shadowed, *eval_tainted, vars, out);
                }
            }
            _ => {}
        }
    }

    if !cursor.eval_args.is_empty() {
        *eval_tainted = true;
        let joined = cursor.eval_args.join(" ");
        if depth >= MAX_SHELL_SCAN_DEPTH {
            out.set_block("guard.git.max-depth-exceeded", "max-depth", "shell command exceeds maximum nested git scan depth (TM-15)");
            return;
        }
        eval_parsed_inner(&parse_shell_command(&joined), ctx, depth + 1, shadowed, eval_tainted, vars, out);
    }
    if !cursor.shadow_args.is_empty() {
        let joined = cursor.shadow_args.join(" ");
        if depth >= MAX_SHELL_SCAN_DEPTH {
            out.set_block("guard.git.max-depth-exceeded", "max-depth", "shell command exceeds maximum nested git scan depth (TM-15)");
            return;
        }
        eval_parsed_inner(&parse_shell_command(&joined), ctx, depth + 1, shadowed, eval_tainted, vars, out);
    }
    for stream in collect_combined_emitter_streams(parsed, &metas, false) {
        if out.blocked.is_some() {
            return;
        }
        recurse(&stream.payload, depth, shadowed, *eval_tainted, vars, out);
        scan_inline_script_for_git(&stream.payload, ctx, out);
    }

    for hd in &parsed.heredoc_bodies {
        if out.blocked.is_some() {
            return;
        }
        if !hd.delim_quoted {
            let (substs, _) = extract_unquoted_heredoc_substs(&hd.body);
            for s in &substs {
                recurse(s, depth, shadowed, *eval_tainted, vars, out);
            }
        }
        if heredoc_is_executed_or_written(parsed, &metas, hd.cmd_idx) {
            recurse(&hd.body, depth, shadowed, *eval_tainted, vars, out);
            scan_inline_script_for_git(&hd.body, ctx, out);
        }
    }

    // Evaluate each simple command segment for direct, wrapper-prefixed, or var-expanded `git` invocations.
    for words in &cmd_words {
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
        if unwrap.cmd_pos < words.len() && is_git_cmd_word(words[unwrap.cmd_pos], vars) {
            if unwrap.saw_xargs {
                out.set_block(
                    "guard.git.blocked-subcommand",
                    "xargs git",
                    "dynamic `xargs git` invocation is unconditionally blocked (TM-15)",
                );
                return;
            }
            let tail = &words[unwrap.cmd_pos + 1..];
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
                evaluate_single_git_invocation(&refs, ctx, out);
                // Also evaluate unexpanded form so `$CMD` dynamic subcommands still fail closed.
                evaluate_single_git_invocation(tail, ctx, out);
            } else {
                evaluate_single_git_invocation(tail, ctx, out);
            }
        }
    }
}

/// Evaluate all `git` invocations in a parsed shell command (`TM-15`).
pub(crate) fn evaluate_git_local_write_command(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
) -> GitLocalEvalOutcome {
    let mut out = GitLocalEvalOutcome::default();
    let (mut shadowed, mut eval_tainted, mut vars) = (Vec::new(), false, HashMap::new());
    eval_parsed_inner(parsed, ctx, 0, &mut shadowed, &mut eval_tainted, &mut vars, &mut out);
    out
}

/// Public entry point to evaluate all `git` invocations in a raw shell command string (`TM-15`).
pub fn evaluate_git_local_write_shell_str(
    cmd_str: &str,
    ws_root: &Path,
    home_dir_opt: Option<&Path>,
) -> GitLocalEvalOutcome {
    let parsed = parse_shell_command(cmd_str);
    let ctx = PathContext::new(ws_root, home_dir_opt);
    evaluate_git_local_write_command(&parsed, &ctx)
}
