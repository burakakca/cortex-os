//! Helper validators and inline-script scanner for [`super::git_local`] (`ADR-0002`, `ADR-0011`):
//! - workspace-bound `git -C <dir>` verification (`TM-15`),
//! - strict branch-name allowlist & bounded flag-free `git switch -c` evaluation (`ADR-0011 §4`, `D1=A`),
//! - inline-script (`python -c`, `node -e`, heredocs, etc.) git invocation scanner.

#![forbid(unsafe_code)]

use super::cmd_classifier::cmd_base_lower;
use super::deobfuscate::collapse_script_string_concats;
use super::git_local::{
    GitLocalEvalOutcome, is_blocked_read_only_git_subflag, is_forbidden_git_env_var,
    is_pure_read_only_git_subcmd, is_safe_git_read_only_global_flag, matches_git_long_flag,
};
use super::shell_lexer::ShellWord;
use super::shell_quotes::scan_command_subtokens;
use crate::harnesses::path_namei::{normalize_lexical_abs, resolve_kernel_abs_preserving_tail};
use crate::harnesses::path_policy::PathContext;
use cortex_core::grants::{GitLocalAction, eq_path_ci, strip_path_prefix_ci};
use std::fs;
use std::path::PathBuf;

/// Verify that a `git -C <dir>` directory resolves strictly inside `ctx.ws_root` without
/// symlinks, `~`, `$`, or `..` escape (`TM-15`).
pub(super) fn is_safe_git_dash_c_dir(raw_dir: &str, ctx: &PathContext<'_>) -> bool {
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

/// Strict allowlist validator for branch names passed to bounded flag-free `git switch -c <branch>`
/// (`ADR-0011 §4`, `D1=A`). Rejects empty/oversized names, non-ASCII/control chars, flag-like or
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

/// Evaluate `git switch ...` under `ADR-0011 §4` (`D1=A`):
/// ONLY literal `["-c", branch]`, `["--create", branch]`, or `["--create=<branch>"]` with zero
/// extra flags, zero start-point/pathspec operands, zero shell expansions, and a valid
/// [`is_safe_git_switch_branch_name`] maps to `GitLocalAction::Branch`. All other forms fail closed
/// as Tier-1 `NON_GRANTABLE_INVARIANT`.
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
            "dynamic/obfuscated `git switch` operand is unconditionally blocked (ADR-0011, TM-15)",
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
            "only flag-free `git switch -c <branch>` / `git switch --create <branch>` / `git switch --create=<branch>` (without start-point or extra flags) is grantable via `GitLocalWrite` (`branch`); all other `git switch` forms are unconditionally blocked (ADR-0011, TM-15)",
        );
        return;
    };
    if !is_safe_git_switch_branch_name(branch) {
        out.set_block(
            "guard.git.unsafe-flag",
            format!("git switch -c {branch}"),
            format!("branch name `{branch}` rejected by strict `git switch -c` allowlist (ADR-0011, TM-15)"),
        );
        return;
    }
    out.push_action(GitLocalAction::Branch);
}

pub(super) fn scan_inline_script_for_git(
    code: &str,
    ctx: &PathContext<'_>,
    out: &mut GitLocalEvalOutcome,
) {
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
                out.set_block(
                    "guard.git.unsafe-env",
                    k,
                    format!("inline script sets forbidden git env override `{k}` (TM-15)"),
                );
                return;
            }
            if is_forbidden_git_env_var(tok) {
                out.set_block(
                    "guard.git.unsafe-env",
                    tok.clone(),
                    format!("inline script references forbidden git env override `{tok}` (TM-15)"),
                );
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
                    if let Some(inline_dir) = next_tok.strip_prefix("-C")
                        && !inline_dir.is_empty()
                    {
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
                out.set_block(
                    "guard.git.inline-script",
                    "git <unsafe-global-flag>",
                    "inline script invokes git with blocked global configuration/path flags (TM-15)",
                );
                return;
            }
            if let Some(sub) = sub_opt {
                if !is_pure_read_only_git_subcmd(&sub) {
                    out.set_block(
                        "guard.git.inline-script",
                        format!("git {sub}"),
                        format!(
                            "inline script invokes non-read-only git subcommand `git {sub}` (TM-15)"
                        ),
                    );
                    return;
                }
                if let Some(&bad_flag) = sub_tail
                    .iter()
                    .find(|t| is_blocked_read_only_git_subflag(&sub, t))
                {
                    out.set_block(
                        "guard.git.inline-script",
                        format!("git {sub} {bad_flag}"),
                        format!("inline script invokes blocked git flag `{bad_flag}` (TM-15)"),
                    );
                    return;
                }
            }
        }
    }
}

/// Public crate wrapper for scanning workflow script text (`run_workflow`, `ADR-0014` §1) for
/// forbidden or non-read-only `git` invocations (`TM-15`).
pub(crate) fn scan_workflow_script_git(
    code: &str,
    ctx: &PathContext<'_>,
) -> GitLocalEvalOutcome {
    let mut out = GitLocalEvalOutcome::default();
    scan_inline_script_for_git(code, ctx, &mut out);
    out
}
