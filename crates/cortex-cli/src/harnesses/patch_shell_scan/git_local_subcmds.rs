//! Direct local Git subcommand evaluators (`-C`, `switch -c`, `branch`, `stash`) for
//! [`super::git_local`] (`ADR-0011`, `ADR-0021`, `ADR-20261228-A1E4E5`).

#![forbid(unsafe_code)]

use super::git_local::{
    GitLocalEvalOutcome, is_blocked_read_only_git_subflag, is_dynamic_git_token,
    is_quoted_inline_message_flag, is_unsafe_dynamic_git_value, matches_git_long_flag,
    short_cluster_contains_before, short_cluster_ends_with_opt,
};
use super::git_local_worktree::{
    check_git_pathspec_operands, is_git_magic_pathspec, is_pathspec_from_file_flag,
    is_unsafe_mutating_git_cwd,
};
use super::shell_cwd::ShellCwdState;
use super::shell_lexer::ShellWord;
use crate::harnesses::path_namei::{normalize_lexical_abs, resolve_kernel_abs_preserving_tail};
use crate::harnesses::path_policy::PathContext;
use cortex_core::grants::{GitLocalAction, eq_path_ci, strip_path_prefix_ci};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

fn is_valid_git_dash_c_token(trimmed: &str) -> bool {
    !trimmed.is_empty()
        && !trimmed.contains(['$', '`', '~', '\0', '\n', '\r'])
        && !trimmed.split(['/', '\\']).any(|s| s == "..")
}

/// Verify that a `git -C <dir>` directory resolves strictly inside `ctx.ws_root` without
/// symlinks, `~`, `$`, or `..` escape.
pub(super) fn is_safe_git_dash_c_dir(raw_dir: &str, ctx: &PathContext<'_>) -> bool {
    let trimmed = raw_dir.trim();
    if !is_valid_git_dash_c_token(trimmed) {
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

    let mut cur = PathBuf::from("/");
    for part in candidate_abs
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
    {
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

/// Validate and apply a `git -C <dir>` global flag against `git_cwd` and `ctx.ws_root` (`ADR-0021`).
pub(super) fn apply_git_dash_c_dir(
    raw_dir: &str,
    git_cwd: &mut ShellCwdState,
    ctx: &PathContext<'_>,
) -> bool {
    let trimmed = raw_dir.trim();
    if !is_valid_git_dash_c_token(trimmed) {
        return false;
    }
    let norm = trimmed.replace('\\', "/");
    let candidate = if norm.starts_with('/') {
        norm.clone()
    } else if git_cwd.cwd_tainted || git_cwd.cwd_home {
        return false;
    } else {
        git_cwd.rebase_rel(&norm).unwrap_or(norm.clone())
    };
    if !is_safe_git_dash_c_dir(&candidate, ctx) {
        return false;
    }
    git_cwd.apply_chdir_token(&norm, false, &HashMap::new(), ctx, false);
    !git_cwd.cwd_tainted && !git_cwd.cwd_home
}

/// Strict allowlist validator for branch names passed to bounded flag-free `git switch -c <branch>`
/// (`ADR-0011` §4). Rejects empty/oversized names, non-ASCII/control chars, flag-like or
/// dot-prefixed names, `..`, `//`, `@{`, `.lock` segments, and reserved Git ref names.
pub fn is_safe_git_switch_branch_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    if name.ends_with('/') || name.ends_with('.') {
        return false;
    }
    if name.contains("..") || name.contains("//") || name.contains("@{") {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "head" | "fetch_head" | "orig_head" | "merge_head" | "cherry_pick_head" | "refs" | "all"
    ) || lower.starts_with("refs/")
    {
        return false;
    }
    name.split('/').all(|seg| {
        !seg.is_empty()
            && !seg.starts_with('.')
            && !seg.ends_with('.')
            && !seg.to_ascii_lowercase().ends_with(".lock")
    })
}

/// Evaluate `git switch ...` under `ADR-0011` §4: ONLY literal `["-c", branch]`,
/// `["--create", branch]`, or `["--create=<branch>"]` with zero extra flags, zero start-point
/// operands, zero shell expansions, and a valid [`is_safe_git_switch_branch_name`] maps to
/// `GitLocalAction::Branch`.
pub(super) fn evaluate_git_switch_subcommand(
    sub_args: &[&ShellWord],
    out: &mut GitLocalEvalOutcome,
) {
    if sub_args.iter().any(|w| {
        w.had_cmd_subst
            || w.has_unquoted_glob
            || w.has_unquoted_brace
            || w.assembled.contains('$')
    }) {
        out.set_block(
            "guard.git.unsafe-flag",
            "git switch",
            "dynamic/obfuscated `git switch` operand is unconditionally blocked (ADR-0011)",
        );
        return;
    }
    let branch_opt = match sub_args {
        [flag, branch] if matches!(flag.assembled.as_str(), "-c" | "--create") => {
            Some(branch.assembled.as_str())
        }
        [single] => single.assembled.strip_prefix("--create="),
        _ => None,
    };
    let Some(branch) = branch_opt else {
        out.set_block(
            "guard.git.blocked-subcommand",
            "git switch",
            "only flag-free `git switch -c <branch>` / `git switch --create <branch>` / `git switch --create=<branch>` (without start-point or extra flags) is grantable via `GitLocalWrite` (`branch`); all other `git switch` forms are unconditionally blocked (ADR-0011)",
        );
        return;
    };
    if !is_safe_git_switch_branch_name(branch) {
        out.set_block(
            "guard.git.unsafe-flag",
            format!("git switch -c {branch}"),
            format!(
                "branch name `{branch}` rejected by strict `git switch -c` allowlist (ADR-0011)"
            ),
        );
        return;
    }
    out.push_action(GitLocalAction::Branch);
}

/// Evaluate `git branch ...` under `ADR-0021` §1.3: blocks `-d/-D/-m/-M/-c/-C/-f/-u` and handles
/// optional-value filters (`--merged`/`--contains`/`--points-at`).
pub(super) fn evaluate_git_branch_subcommand(
    sub_args: &[&ShellWord],
    git_cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
    out: &mut GitLocalEvalOutcome,
) {
    let (mut saw_dd, mut expect_val, mut expect_opt_val, mut explicit_list) =
        (false, false, false, false);
    let mut positional_count = 0usize;
    for w in sub_args {
        let tok = w.assembled.as_str();
        if expect_val {
            if is_unsafe_dynamic_git_value(w) {
                out.set_block(
                    "guard.git.unsafe-flag",
                    tok,
                    format!(
                        "unquoted dynamic git branch value `{tok}` is unconditionally blocked (ADR-0021)"
                    ),
                );
                return;
            }
            expect_val = false;
            continue;
        }
        if expect_opt_val {
            expect_opt_val = false;
            if is_dynamic_git_token(w) {
                out.set_block(
                    "guard.git.unsafe-flag",
                    tok,
                    format!(
                        "dynamic git branch token `{tok}` is unconditionally blocked (ADR-0021)"
                    ),
                );
                return;
            }
            if !tok.starts_with('-') {
                continue;
            }
        }
        if !saw_dd && tok == "--" {
            saw_dd = true;
            continue;
        }
        if !saw_dd && is_dynamic_git_token(w) {
            out.set_block(
                "guard.git.unsafe-flag",
                tok,
                format!("dynamic git branch token `{tok}` is unconditionally blocked (ADR-0021)"),
            );
            return;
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
                || matches_git_long_flag(tok, "--delete", 3)
                || matches_git_long_flag(tok, "--move", 3)
                || matches_git_long_flag(tok, "--copy", 3)
                || b"DdfMmCcu"
                    .iter()
                    .any(|&c| short_cluster_contains_before(tok, c, &[]))
            {
                out.set_block(
                    "guard.git.unsafe-flag",
                    tok,
                    format!("git branch flag `{tok}` is unconditionally blocked (ADR-0021)"),
                );
                return;
            }
            if matches!(tok, "--list" | "-l") {
                explicit_list = true;
            }
            if matches_git_long_flag(tok, "--merged", 4)
                || matches_git_long_flag(tok, "--no-merged", 6)
                || matches_git_long_flag(tok, "--contains", 4)
                || matches_git_long_flag(tok, "--no-contains", 6)
                || matches_git_long_flag(tok, "--points-at", 5)
            {
                explicit_list = true;
                if !tok.contains('=') {
                    expect_opt_val = true;
                }
            } else if matches!(tok, "--sort" | "--format") {
                expect_val = true;
            }
            continue;
        }
        positional_count += 1;
    }
    if !(positional_count == 0 || explicit_list) {
        if is_unsafe_mutating_git_cwd(git_cwd, ctx) {
            out.set_block(
                "guard.git.unsafe-cwd",
                "git branch",
                "mutating git command refused outside workspace or under tainted working directory (ADR-0021)",
            );
            return;
        }
        out.push_action(GitLocalAction::Branch);
    }
}

/// Evaluate `git stash ...` with explicit sub-action allowlist (`list|show|push|save` or bare
/// `stash` ONLY) and tracked-dirty worktree verification (`ADR-0021` §1.5).
pub(super) fn evaluate_git_stash_subcommand(
    sub_args: &[&ShellWord],
    git_cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
    out: &mut GitLocalEvalOutcome,
) {
    if let Some(first) = sub_args.first()
        && is_dynamic_git_token(first)
        && !is_quoted_inline_message_flag(first)
    {
        out.set_block(
            "guard.git.unsafe-flag",
            &first.assembled,
            format!(
                "dynamic git stash token `{}` is unconditionally blocked (ADR-0021)",
                first.assembled
            ),
        );
        return;
    }
    let (stash_sub, rest_args) = match sub_args.first() {
        Some(first) if !first.assembled.starts_with('-') => {
            (Some(first.assembled.to_ascii_lowercase()), &sub_args[1..])
        }
        _ => (None, sub_args),
    };
    let is_ro_bad = |tok: &str| {
        is_blocked_read_only_git_subflag("show", tok)
            || [
                ("--all", 3),
                ("--include-untracked", 4),
                ("--force", 3),
                ("--hard", 3),
                ("--no-verify", 4),
                ("--amend", 3),
            ]
            .into_iter()
            .any(|(f, n)| matches_git_long_flag(tok, f, n))
            || b"auf"
                .iter()
                .any(|&c| short_cluster_contains_before(tok, c, &[]))
    };
    match stash_sub.as_deref() {
        Some("list" | "show") => {
            let mut saw_dd = false;
            for w in rest_args {
                let tok = w.assembled.as_str();
                if !saw_dd && tok == "--" {
                    saw_dd = true;
                    continue;
                }
                if !saw_dd && is_dynamic_git_token(w) {
                    out.set_block(
                        "guard.git.unsafe-flag",
                        tok,
                        format!(
                            "dynamic git stash token `{tok}` is unconditionally blocked (ADR-0021)"
                        ),
                    );
                    return;
                }
                if !saw_dd && tok.starts_with('-') && is_ro_bad(tok) {
                    out.set_block(
                        "guard.git.unsafe-flag",
                        tok,
                        format!(
                            "git stash read-only flag `{tok}` is unconditionally blocked (ADR-0021)"
                        ),
                    );
                    return;
                }
            }
        }
        None | Some("push" | "save") => {
            evaluate_git_stash_push_or_save(
                stash_sub.as_deref() == Some("save"),
                rest_args,
                git_cwd,
                ctx,
                out,
            );
        }
        Some(other) => {
            let rule_id = if other == "clear" {
                "guard.git.unsafe-flag"
            } else {
                "guard.git.blocked-subcommand"
            };
            out.set_block(
                rule_id,
                format!("stash {other}"),
                format!(
                    "`git stash {other}` is unconditionally blocked (only `list|show|push|save` or bare `stash` allowed; ADR-0021)"
                ),
            );
        }
    }
}

fn evaluate_git_stash_push_or_save(
    is_save: bool,
    rest_args: &[&ShellWord],
    git_cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
    out: &mut GitLocalEvalOutcome,
) {
    if is_unsafe_mutating_git_cwd(git_cwd, ctx) {
        out.set_block(
            "guard.git.unsafe-cwd",
            "git stash",
            "mutating git command refused outside workspace or under tainted working directory (ADR-0021)",
        );
        return;
    }
    let (mut saw_dd, mut expect_msg) = (false, false);
    let (mut pre_dd_paths, mut post_dd_paths): (Vec<&ShellWord>, Vec<&ShellWord>) =
        (Vec::new(), Vec::new());
    for &w in rest_args {
        let tok = w.assembled.as_str();
        if expect_msg {
            if is_unsafe_dynamic_git_value(w) {
                out.set_block(
                    "guard.git.unsafe-flag",
                    tok,
                    format!(
                        "unquoted dynamic git stash message `{tok}` is unconditionally blocked (ADR-0021)"
                    ),
                );
                return;
            }
            expect_msg = false;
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
                format!("dynamic git stash token `{tok}` is unconditionally blocked (ADR-0021)"),
            );
            return;
        }
        if saw_dd {
            if is_git_magic_pathspec(tok) {
                out.set_block(
                    "guard.git.unsafe-flag",
                    tok,
                    format!(
                        "git stash magic pathspec `{tok}` is unconditionally blocked (ADR-0021)"
                    ),
                );
                return;
            }
            post_dd_paths.push(w);
            continue;
        }
        if tok.starts_with('-') {
            if matches_git_long_flag(tok, "--force", 3)
                || matches_git_long_flag(tok, "--hard", 3)
                || matches_git_long_flag(tok, "--no-verify", 4)
                || matches_git_long_flag(tok, "--amend", 3)
                || matches_git_long_flag(tok, "--all", 3)
                || matches_git_long_flag(tok, "--include-untracked", 4)
                || matches_git_long_flag(tok, "--patch", 3)
                || is_pathspec_from_file_flag(tok)
                || is_blocked_read_only_git_subflag("show", tok)
                || b"faup"
                    .iter()
                    .any(|&c| short_cluster_contains_before(tok, c, b"m"))
            {
                out.set_block(
                    "guard.git.unsafe-flag",
                    tok,
                    format!("git stash flag `{tok}` is unconditionally blocked (ADR-0021)"),
                );
                return;
            }
            if !is_save
                && (matches!(tok, "-m" | "--message") || short_cluster_ends_with_opt(tok, b"m"))
            {
                expect_msg = true;
            }
            continue;
        }
        if !is_save {
            if is_git_magic_pathspec(tok) {
                out.set_block(
                    "guard.git.unsafe-flag",
                    tok,
                    format!(
                        "git stash magic pathspec `{tok}` is unconditionally blocked (ADR-0021)"
                    ),
                );
                return;
            }
            pre_dd_paths.push(w);
        }
    }
    if !is_save && !post_dd_paths.is_empty() && pre_dd_paths.is_empty() {
        check_git_pathspec_operands(&post_dd_paths, git_cwd, ctx, false, true, out);
    } else {
        let combined: Vec<&ShellWord> = if is_save {
            Vec::new()
        } else {
            pre_dd_paths.into_iter().chain(post_dd_paths).collect()
        };
        check_git_pathspec_operands(&combined, git_cwd, ctx, true, true, out);
    }
    if out.blocked.is_none() {
        out.push_action(GitLocalAction::Stash);
    }
}
