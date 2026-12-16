//! Helper validators and inline-script scanner for [`super::git_local`] (`ADR-0002`, `ADR-0011`):
//! - workspace-bound `git -C <dir>` verification (`TM-15`),
//! - strict branch-name allowlist & bounded flag-free `git switch -c` evaluation (`ADR-0011 §4`, `D1=A`),
//! - inline-script (`python -c`, `node -e`, heredocs, etc.) git invocation scanner.

#![forbid(unsafe_code)]

use super::cmd_classifier::cmd_base_lower;
use super::deobfuscate::collapse_script_string_concats;
use super::git_local::{
    GitLocalEvalOutcome, is_blocked_read_only_git_subflag, is_dynamic_git_token,
    is_forbidden_git_env_var, is_pure_read_only_git_subcmd, is_quoted_inline_message_flag,
    is_safe_git_read_only_global_flag, is_unsafe_dynamic_git_value, matches_git_long_flag,
    short_cluster_contains_before, short_cluster_ends_with_opt,
};
use super::git_local_worktree::{
    check_git_pathspec_operands, is_git_magic_pathspec, is_pathspec_from_file_flag,
    is_unsafe_mutating_git_cwd,
};
use super::shell_cwd::ShellCwdState;
use super::shell_lexer::ShellWord;
use super::shell_quotes::scan_command_subtokens;
use crate::harnesses::path_namei::{normalize_lexical_abs, resolve_kernel_abs_preserving_tail};
use crate::harnesses::path_policy::PathContext;
use cortex_core::grants::{GitLocalAction, eq_path_ci, strip_path_prefix_ci};
use std::collections::HashMap;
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

/// Validate and apply a `git -C <dir>` global flag against `git_cwd` and `ctx.ws_root` (`ADR-0021`).
pub(super) fn apply_git_dash_c_dir(
    raw_dir: &str,
    git_cwd: &mut ShellCwdState,
    ctx: &PathContext<'_>,
) -> bool {
    let trimmed = raw_dir.trim();
    if trimmed.is_empty()
        || trimmed.contains(['$', '`', '~', '\0', '\n', '\r'])
        || trimmed.split(['/', '\\']).any(|s| s == "..")
    {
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

/// Evaluate `git branch ...` under `ADR-0021` §1.3 & §1.6: blocks `-d/-D/-m/-M/-c/-C/-f/-u`
/// and fixes optional-value `expect_val` exploits (`--merged`/`--contains`/`--points-at`/`--abbrev`).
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
                out.set_block("guard.git.unsafe-flag", tok, format!("unquoted dynamic git branch value `{tok}` is unconditionally blocked (ADR-0021)"));
                return;
            }
            expect_val = false;
            continue;
        }
        if expect_opt_val {
            expect_opt_val = false;
            if is_dynamic_git_token(w) {
                out.set_block("guard.git.unsafe-flag", tok, format!("dynamic git branch token `{tok}` is unconditionally blocked (ADR-0021)"));
                return;
            }
            if !tok.starts_with('-') { continue; }
        }
        if !saw_dd && tok == "--" { saw_dd = true; continue; }
        if !saw_dd && is_dynamic_git_token(w) {
            out.set_block("guard.git.unsafe-flag", tok, format!("dynamic git branch token `{tok}` is unconditionally blocked (ADR-0021)"));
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
                out.set_block("guard.git.unsafe-flag", tok, format!("git branch flag `{tok}` is unconditionally blocked (ADR-0021, TM-15)"));
                return;
            }
        if matches!(tok, "--list" | "-l") { explicit_list = true; }
        if matches_git_long_flag(tok, "--merged", 4)
            || matches_git_long_flag(tok, "--no-merged", 6)
            || matches_git_long_flag(tok, "--contains", 4)
            || matches_git_long_flag(tok, "--no-contains", 6)
            || matches_git_long_flag(tok, "--points-at", 5)
        {
            explicit_list = true;
            if !tok.contains('=') { expect_opt_val = true; }
        } else if matches!(tok, "--sort" | "--format") { expect_val = true; }
        continue;
        }
        positional_count += 1;
    }
    if !(positional_count == 0 || explicit_list) {
        if is_unsafe_mutating_git_cwd(git_cwd, ctx) {
            out.set_block("guard.git.unsafe-cwd", "git branch", "mutating git command refused outside workspace or under tainted working directory (ADR-0021)");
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
        out.set_block("guard.git.unsafe-flag", &first.assembled, format!("dynamic git stash token `{}` is unconditionally blocked (ADR-0021)", first.assembled));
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
            || [("--all", 3), ("--include-untracked", 4), ("--force", 3), ("--hard", 3), ("--no-verify", 4), ("--amend", 3)]
                .into_iter().any(|(f, n)| matches_git_long_flag(tok, f, n))
            || b"auf".iter().any(|&c| short_cluster_contains_before(tok, c, &[]))
    };
    match stash_sub.as_deref() {
        Some("list" | "show") => {
            let mut saw_dd = false;
            for w in rest_args {
                let tok = w.assembled.as_str();
                if !saw_dd && tok == "--" { saw_dd = true; continue; }
                if !saw_dd && is_dynamic_git_token(w) {
                    out.set_block("guard.git.unsafe-flag", tok, format!("dynamic git stash token `{tok}` is unconditionally blocked (ADR-0021)"));
                    return;
                }
                if !saw_dd && tok.starts_with('-') && is_ro_bad(tok) {
                    out.set_block("guard.git.unsafe-flag", tok, format!("git stash read-only flag `{tok}` is unconditionally blocked (ADR-0021)"));
                    return;
                }
            }
        }
        None | Some("push" | "save") => {
            if is_unsafe_mutating_git_cwd(git_cwd, ctx) {
                out.set_block("guard.git.unsafe-cwd", "git stash", "mutating git command refused outside workspace or under tainted working directory (ADR-0021)");
                return;
            }
            let is_save = stash_sub.as_deref() == Some("save");
            let (mut saw_dd, mut expect_msg) = (false, false);
            let (mut pre_dd_paths, mut post_dd_paths): (Vec<&ShellWord>, Vec<&ShellWord>) = (Vec::new(), Vec::new());
            for &w in rest_args {
                let tok = w.assembled.as_str();
                if expect_msg {
                    if is_unsafe_dynamic_git_value(w) {
                        out.set_block("guard.git.unsafe-flag", tok, format!("unquoted dynamic git stash message `{tok}` is unconditionally blocked (ADR-0021)"));
                        return;
                    }
                    expect_msg = false;
                    continue;
                }
                if !saw_dd && tok == "--" { saw_dd = true; continue; }
                if !saw_dd && is_dynamic_git_token(w) && !is_quoted_inline_message_flag(w) {
                    out.set_block("guard.git.unsafe-flag", tok, format!("dynamic git stash token `{tok}` is unconditionally blocked (ADR-0021)"));
                    return;
                }
                if saw_dd {
                    if is_git_magic_pathspec(tok) {
                        out.set_block("guard.git.unsafe-flag", tok, format!("git stash magic pathspec `{tok}` is unconditionally blocked (ADR-0021)"));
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
                        || b"faup".iter().any(|&c| short_cluster_contains_before(tok, c, b"m"))
                    {
                        out.set_block("guard.git.unsafe-flag", tok, format!("git stash flag `{tok}` is unconditionally blocked (ADR-0021, TM-15)"));
                        return;
                    }
                    if !is_save && (matches!(tok, "-m" | "--message") || short_cluster_ends_with_opt(tok, b"m")) {
                        expect_msg = true;
                    }
                    continue;
                }
                if !is_save {
                    if is_git_magic_pathspec(tok) {
                        out.set_block("guard.git.unsafe-flag", tok, format!("git stash magic pathspec `{tok}` is unconditionally blocked (ADR-0021)"));
                        return;
                    }
                    pre_dd_paths.push(w);
                }
            }
            if !is_save && !post_dd_paths.is_empty() && pre_dd_paths.is_empty() {
                check_git_pathspec_operands(&post_dd_paths, git_cwd, ctx, false, true, out);
            } else {
                let combined: Vec<&ShellWord> = if is_save { Vec::new() } else { pre_dd_paths.into_iter().chain(post_dd_paths).collect() };
                check_git_pathspec_operands(&combined, git_cwd, ctx, true, true, out);
            }
            if out.blocked.is_none() { out.push_action(GitLocalAction::Stash); }
        }
        Some(other) => {
            let rule_id = if other == "clear" { "guard.git.unsafe-flag" } else { "guard.git.blocked-subcommand" };
            out.set_block(
                rule_id,
                format!("stash {other}"),
                format!("`git stash {other}` is unconditionally blocked (only `list|show|push|save` or bare `stash` allowed; ADR-0021)"),
            );
        }
    }
}

fn is_inline_forbidden_git_env_var(key: &str) -> bool {
    let trimmed = key.trim();
    let leaf = trimmed.rsplit('.').next().unwrap_or(trimmed);
    if leaf.to_ascii_uppercase().starts_with("GIT_") {
        is_forbidden_git_env_var(leaf)
    } else {
        matches!(leaf, "PAGER" | "EDITOR" | "VISUAL")
    }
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
                && is_inline_forbidden_git_env_var(k)
            {
                out.set_block(
                    "guard.git.unsafe-env",
                    k,
                    format!("inline script sets forbidden git env override `{k}` (TM-15)"),
                );
                return;
            }
            if is_inline_forbidden_git_env_var(tok) {
                out.set_block(
                    "guard.git.unsafe-env",
                    tok.clone(),
                    format!("inline script references forbidden git env override `{tok}` (TM-15)"),
                );
                return;
            }
            if !matches!(cmd_base_lower(tok).as_str(), "git" | "git.exe") {
                continue;
            }
            let mut saw_unsafe_global = false;
            let mut expect_c_dir = false;
            let mut sub_opt: Option<String> = None;
            let mut sub_tail: Vec<&str> = Vec::new();
            for (next_tok, next_is_cmd) in &subtokens[idx + 1..] {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn inline_script_scans_past_24_padded_flags_and_blocks_pager_textconv_and_env() {
        let ws = PathBuf::from("/tmp");
        let ctx = PathContext::new(&ws, None);

        // 30 padded dummy flags must NOT push `--output`, `--ext-diff`, `--textconv`, or `push` past scan!
        let pad_stat: String = std::iter::repeat_n("'--stat'", 30).collect::<Vec<_>>().join(", ");
        let pad_global: String = std::iter::repeat_n("'-P'", 30).collect::<Vec<_>>().join(", ");
        for attack in [
            format!("import subprocess; subprocess.run(['git', 'diff', {pad_stat}, '--output=/tmp/pwn'])"),
            format!("import subprocess; subprocess.run(['git', 'diff', {pad_stat}, '--ext-diff'])"),
            format!("import subprocess; subprocess.run(['git', 'diff', {pad_stat}, '--textconv'])"),
            format!("import subprocess; subprocess.run(['git', {pad_global}, 'push'])"),
            "import subprocess; subprocess.run(['git', '-p', 'status'])".to_string(),
            "import subprocess; subprocess.run(['git', '--paginate', 'log'])".to_string(),
            "import os; os.environ['GIT_PAGER'] = 'sh -c evil'".to_string(),
            "import os; os.environ['GIT_EDITOR'] = 'sh -c evil'".to_string(),
            "import os; os.environ['GIT_SEQUENCE_EDITOR'] = 'evil'".to_string(),
            "import os; os.environ['GIT_ATTR_SOURCE'] = 'evil'".to_string(),
            "import os; os.environ['GIT_DISCOVERY_ACROSS_FILESYSTEM'] = '1'".to_string(),
            "import os; os.environ['GIT_CEILING_DIRECTORIES'] = ''".to_string(),
            "import os; os.environ['PAGER'] = 'sh -c evil'".to_string(),
            "import os; os.environ['EDITOR'] = 'sh -c evil'".to_string(),
            "process.env.VISUAL = 'sh -c evil'".to_string(),
        ] {
            let out = scan_workflow_script_git(&attack, &ctx);
            assert!(out.blocked.is_some(), "inline attack MUST be blocked: {attack}");
        }

        // Benign lowercase Python kwargs / read-only git with >24 safe flags stay allowed.
        for benign in [
            "def render(editor=None, pager=False, visual=1): return (editor, pager, visual)".to_string(),
            format!("import subprocess; subprocess.run(['git', 'diff', {pad_stat}, '--text'])"),
        ] {
            let out = scan_workflow_script_git(&benign, &ctx);
            assert!(out.blocked.is_none(), "false positive on benign inline script: {benign} -> {out:?}");
        }
    }
}
