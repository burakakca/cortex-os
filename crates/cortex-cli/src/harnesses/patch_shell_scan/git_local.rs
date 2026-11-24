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
    ArgRole, CommandCursor, cmd_base_lower, is_shell_interpreter, summarize_commands,
};
use super::governance_bypass::outer_cmd_subst_span;
use super::shell_lexer::{ParsedShell, ShellWord, parse_shell_command};
use super::shell_quotes::{extract_unquoted_heredoc_substs, is_long_abbrev};
use crate::harnesses::path_namei::{normalize_lexical_abs, resolve_kernel_abs_preserving_tail};
use crate::harnesses::path_policy::PathContext;
use cortex_core::grants::{GitLocalAction, eq_path_ci, strip_path_prefix_ci};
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
            if matches!(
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
            ) {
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
            if tok == "--output"
                || tok.starts_with("--output=")
                || tok == "--ext-diff"
                || (sub == "grep"
                    && (is_long_abbrev(tok, "--open-files-in-pager", 6)
                        || tok.starts_with("--open-files-in-pager=")
                        || short_cluster_contains_before(tok, b'O', &[])))
            {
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
                if matches!(tok, "-d" | "--delete") {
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
                if tok == "--force"
                    || tok == "--no-verify"
                    || tok == "--hard"
                    || tok == "--amend"
                    || tok == "--chmod"
                    || tok.starts_with("--chmod=")
                    || tok == "--edit"
                    || tok == "--interactive"
                    || tok == "--patch"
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
                if tok == "--no-verify"
                    || tok == "--amend"
                    || tok == "--force"
                    || tok == "--hard"
                    || tok.starts_with("--fixup=")
                    || tok.starts_with("--squash=")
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
                    "--message"
                        | "--file"
                        | "--author"
                        | "--date"
                        | "--reuse-message"
                        | "--reedit-message"
                        | "--template"
                        | "--cleanup"
                        | "--untracked-files"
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
                    if tok == "--force"
                        || tok == "--no-verify"
                        || tok == "--hard"
                        || tok == "--amend"
                        || tok == "--set-upstream-to"
                        || tok.starts_with("--set-upstream-to=")
                        || tok == "--unset-upstream"
                        || tok == "--edit-description"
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
                    if matches!(tok, "-d" | "--delete" | "-m" | "--move" | "-c" | "--copy")
                        || short_cluster_contains_before(tok, b'd', &[])
                        || short_cluster_contains_before(tok, b'm', &[])
                        || short_cluster_contains_before(tok, b'c', &[])
                    {
                        explicit_write = true;
                    }
                    if matches!(
                        tok,
                        "--merged"
                            | "--no-merged"
                            | "--contains"
                            | "--no-contains"
                            | "--points-at"
                            | "--sort"
                            | "--format"
                            | "--abbrev"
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
                    if tok == "--force"
                        || tok == "--hard"
                        || tok == "--no-verify"
                        || tok == "--amend"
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
                    && (tok == "--no-verify"
                        || tok == "--force"
                        || tok == "--hard"
                        || tok == "--amend"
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

fn eval_parsed_inner(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
    depth: usize,
    out: &mut GitLocalEvalOutcome,
) {
    if out.blocked.is_some() {
        return;
    }
    let metas = summarize_commands(parsed);
    let mut cursor = CommandCursor::new();
    let max_cmd = metas.len();
    let mut cmd_words: Vec<Vec<&ShellWord>> = vec![Vec::new(); max_cmd];

    for word in &parsed.words {
        if word.cmd_idx != cursor.current_cmd_idx {
            if !cursor.eval_args.is_empty() {
                let joined = cursor.eval_args.join(" ");
                cursor.eval_args.clear();
                if depth < MAX_SHELL_SCAN_DEPTH {
                    eval_parsed_inner(&parse_shell_command(&joined), ctx, depth + 1, out);
                }
            }
            cursor.current_cmd_idx = word.cmd_idx;
            cursor.reset_command_state();
        }
        if out.blocked.is_some() {
            return;
        }
        for nested in &word.nested_cmds {
            if depth < MAX_SHELL_SCAN_DEPTH {
                eval_parsed_inner(&parse_shell_command(nested), ctx, depth + 1, out);
            }
        }
        if word.had_cmd_subst
            && let Some(span) = outer_cmd_subst_span(&word.assembled)
            && !word.nested_cmds.iter().any(|n| n == span)
            && depth < MAX_SHELL_SCAN_DEPTH
        {
            eval_parsed_inner(&parse_shell_command(span), ctx, depth + 1, out);
        }
        if word.is_env_assign {
            check_env_assignment_token(&word.assembled, out);
            continue;
        }
        if word.is_fd_dup || word.is_redir_target || word.is_herestring_operand {
            continue;
        }
        if word.is_cmd_pos {
            let base = cmd_base_lower(&word.assembled);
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
        match cursor.classify_arg(word, meta, depth > 0, &[], false) {
            ArgRole::ShellCommand(inner) => {
                if depth < MAX_SHELL_SCAN_DEPTH {
                    eval_parsed_inner(&parse_shell_command(inner), ctx, depth + 1, out);
                }
            }
            ArgRole::Operand => {
                if matches!(
                    cursor.active_cmd(),
                    Some("export" | "local" | "declare" | "typeset" | "readonly" | "env")
                ) {
                    check_env_assignment_token(&word.assembled, out);
                }
            }
            _ => {}
        }
    }

    if !cursor.eval_args.is_empty() && depth < MAX_SHELL_SCAN_DEPTH {
        let joined = cursor.eval_args.join(" ");
        eval_parsed_inner(&parse_shell_command(&joined), ctx, depth + 1, out);
    }

    for hd in &parsed.heredoc_bodies {
        if out.blocked.is_some() {
            return;
        }
        if !hd.delim_quoted {
            let (substs, _) = extract_unquoted_heredoc_substs(&hd.body);
            for s in &substs {
                if depth < MAX_SHELL_SCAN_DEPTH {
                    eval_parsed_inner(&parse_shell_command(s), ctx, depth + 1, out);
                }
            }
        }
        let hd_meta = metas.get(hd.cmd_idx);
        let hd_cmd = hd_meta.and_then(|m| m.cmd_base.as_deref());
        if (hd_cmd.is_some_and(is_shell_interpreter)
            || hd_meta.is_some_and(|m| m.pipe_has_shell_interp))
            && depth < MAX_SHELL_SCAN_DEPTH
        {
            eval_parsed_inner(&parse_shell_command(&hd.body), ctx, depth + 1, out);
        }
    }

    // Evaluate each simple command segment for direct or wrapper-prefixed `git` invocations.
    for words in &cmd_words {
        if out.blocked.is_some() {
            return;
        }
        if words.is_empty() {
            continue;
        }
        let mut pos = 0usize;
        // Unwrap transparent wrappers (`env`, `command`, `nohup`, `nice`, `time`, `builtin`).
        while pos < words.len() {
            let base = cmd_base_lower(&words[pos].assembled);
            if matches!(base.as_str(), "command" | "nohup" | "time" | "builtin") {
                pos += 1;
                while pos < words.len() && words[pos].assembled.starts_with('-') {
                    if words[pos].assembled == "--" {
                        pos += 1;
                        break;
                    }
                    pos += 1;
                }
                continue;
            }
            if base == "env" {
                pos += 1;
                while pos < words.len() {
                    let t = words[pos].assembled.as_str();
                    if t == "--" {
                        pos += 1;
                        break;
                    }
                    if t.starts_with('-') {
                        if matches!(t, "-u" | "--unset" | "-C" | "--chdir") {
                            pos += 2;
                        } else {
                            pos += 1;
                        }
                        continue;
                    }
                    if t.contains('=') {
                        check_env_assignment_token(t, out);
                        pos += 1;
                        continue;
                    }
                    break;
                }
                continue;
            }
            break;
        }
        if out.blocked.is_some() {
            return;
        }
        if pos < words.len() && cmd_base_lower(&words[pos].assembled) == "git" {
            evaluate_single_git_invocation(&words[pos + 1..], ctx, out);
        }
    }
}

/// Evaluate all `git` invocations in a parsed shell command (`TM-15`).
pub(crate) fn evaluate_git_local_write_command(
    parsed: &ParsedShell,
    ctx: &PathContext<'_>,
) -> GitLocalEvalOutcome {
    let mut out = GitLocalEvalOutcome::default();
    eval_parsed_inner(parsed, ctx, 0, &mut out);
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
