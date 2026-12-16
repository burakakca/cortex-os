//! Bounded worktree/index protection checks, Git magic pathspec rejection, and workspace `cwd`
//! confinement helpers for [`super::git_local`] (`ADR-0021`).

#![forbid(unsafe_code)]

use super::cmd_flag_rules::parse_env_chdir_arg;
use super::git_local::{GitLocalEvalOutcome, matches_git_long_flag};
use super::powershell::PwshWorkdirTracker;
use super::shell_cwd::{PendingCwdOp, ShellCwdState};
use super::shell_lexer::{ParsedShell, ShellWord};
use crate::harnesses::path_namei::{
    normalize_lexical_rel, rejects_raw_ancestor_symlinks_before_dotdot,
    resolve_kernel_abs_preserving_tail,
};
use crate::harnesses::path_policy::{PathContext, extract_ws_rel_segments_ctx};
use cortex_core::grants::{
    GrantTier, classify_raw_rel_segments_with_policy, classify_ws_rel_segments_with_policy,
    eq_path_ci, strip_path_prefix_ci,
};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const GIT_WORKTREE_CHECK_TIMEOUT: Duration = Duration::from_secs(2);
const GIT_WORKTREE_MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Return `true` iff `tok` is `--pathspec-from-file*` or `--pathspec-file-nul` (incl. abbreviations).
pub(super) fn is_pathspec_from_file_flag(tok: &str) -> bool {
    matches_git_long_flag(tok, "--pathspec-from-file", 6)
        || matches_git_long_flag(tok, "--pathspec-file-nul", 6)
}

/// Return `true` iff `tok` uses Git pathspec magic (`:/*`, `:(*`, `:!*`, `:^*`, `::*`, etc.).
pub(super) fn is_git_magic_pathspec(tok: &str) -> bool {
    tok.starts_with(":/")
        || tok.starts_with(":(")
        || tok.starts_with(":!")
        || tok.starts_with(":^")
        || tok.starts_with("::")
        || (tok.starts_with(':')
            && tok.as_bytes().get(1).is_some_and(|b| !b.is_ascii_alphanumeric()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum GitPathVerdict {
    Allowed,
    Tier2A(String),
    Blocked(String),
}

fn is_blocked_git_tier(tier: GrantTier) -> bool {
    matches!(
        tier,
        GrantTier::Tier1CortexInvariant
            | GrantTier::Tier0ManagedTemplate
            | GrantTier::Tier2SensitiveBreakGlass
    )
}

/// Classify a workspace-relative path for mutating Git staging/committing/stashing (`ADR-0021`),
/// combining lexical segment checks with POSIX `namei` symlink resolution inside `ctx.ws_root`.
pub(super) fn classify_git_ws_rel_path(rel_path: &str, ctx: &PathContext<'_>) -> GitPathVerdict {
    if ctx.managed_lock_tampered {
        return GitPathVerdict::Blocked("managed.lock.json is tampered or unreadable (fail-closed; ADR-0021)".into());
    }
    let norm_owned = rel_path.trim().replace('\\', "/");
    let clean_rel = norm_owned.trim_matches('/');
    if clean_rel.is_empty() || clean_rel == "." {
        return GitPathVerdict::Blocked("workspace root target cannot be classified as a single file".into());
    }
    let raw_tier = classify_raw_rel_segments_with_policy(clean_rel, &ctx.managed_entries, &ctx.policy);
    if is_blocked_git_tier(raw_tier) {
        return GitPathVerdict::Blocked(format!(
            "protected/secret path `{clean_rel}` cannot be staged, committed, or stashed (ADR-0021)"
        ));
    }
    let ws_canon = ctx.ws_resolved();
    let abs_cand = format!("{}/{}", ws_canon.trim_end_matches('/'), clean_rel);
    let Some(resolved) = resolve_kernel_abs_preserving_tail(&abs_cand) else {
        return GitPathVerdict::Blocked(format!(
            "path `{clean_rel}` failed canonical resolution or traverses a broken symlink (ADR-0021)"
        ));
    };
    let Some(canon_rel) = strip_path_prefix_ci(&resolved, &ws_canon) else {
        return GitPathVerdict::Blocked(format!("path `{clean_rel}` resolves outside the workspace root (ADR-0021)"));
    };
    let canon_tier = classify_raw_rel_segments_with_policy(&canon_rel, &ctx.managed_entries, &ctx.policy);
    match raw_tier.max_precedence(canon_tier) {
        t if is_blocked_git_tier(t) => GitPathVerdict::Blocked(format!(
            "path `{clean_rel}` resolves to protected/secret target `{canon_rel}` (ADR-0021)"
        )),
        GrantTier::Tier2Grantable => GitPathVerdict::Tier2A(if canon_tier == GrantTier::Tier2Grantable {
            canon_rel
        } else {
            clean_rel.to_string()
        }),
        _ => GitPathVerdict::Allowed,
    }
}

/// Resolve a Git pathspec operand against `cwd` and `ctx.ws_root`.
/// Returns `Some("")` for repo root (`.`/`./`), `Some(rel)` for in-workspace path, or `None` on escape.
pub(super) fn resolve_operand_to_ws_rel(raw: &str, cwd: &ShellCwdState, ctx: &PathContext<'_>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('~') || trimmed.contains(['\0', '\n', '\r']) {
        return None;
    }
    let norm = trimmed.replace('\\', "/");
    if norm.starts_with('/') {
        return extract_ws_rel_segments_ctx(&norm, ctx).map(|segs| segs.join("/"));
    }
    let rebased = cwd.rebase_rel(&norm).unwrap_or(norm);
    if rejects_raw_ancestor_symlinks_before_dotdot(ctx.ws_root, ctx.ws_canon_path.as_deref(), &rebased) {
        return None;
    }
    normalize_lexical_rel(&rebased).map(|segs| segs.join("/"))
}

/// Execute a read-only `git` inspection command inside `ws_root` with sanitized environment,
/// `--no-optional-locks`, `GIT_CEILING_DIRECTORIES`, `<= 2s` timeout, and `<= 2 MiB` output cap.
fn run_bounded_git_cmd(ws_root: &Path, sub_args: &[&str]) -> Result<Vec<u8>, String> {
    let ws_canon = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let mut cmd = Command::new("git");
    for (k, _) in std::env::vars_os() {
        let up = k.to_string_lossy().to_ascii_uppercase();
        if up.starts_with("GIT_") || matches!(up.as_str(), "PAGER" | "EDITOR" | "VISUAL" | "SSH_ASKPASS") {
            cmd.env_remove(&k);
        }
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_TERMINAL_PROMPT", "0");
    if let Some(parent) = ws_canon.parent() {
        cmd.env("GIT_CEILING_DIRECTORIES", parent);
    }
    cmd.args(["--no-pager", "--no-optional-locks", "-C"]).arg(&ws_canon)
        .args(["-c", "core.quotePath=false", "-c", "core.fsmonitor=false"])
        .args(sub_args)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());

    let mut child = cmd.spawn().map_err(|e| format!("failed spawning git worktree check: {e}"))?;
    let mut stdout = child.stdout.take().ok_or_else(|| "git worktree check missing stdout pipe".to_string())?;
    let overflow = Arc::new(AtomicBool::new(false));
    let overflow_bg = Arc::clone(&overflow);
    let reader = thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let (mut out, mut buf) = (Vec::new(), [0u8; 8192]);
        loop {
            let n = stdout.read(&mut buf)?;
            if n == 0 { break; }
            if out.len().saturating_add(n) > GIT_WORKTREE_MAX_OUTPUT_BYTES {
                overflow_bg.store(true, Ordering::Relaxed);
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    });

    let deadline = Instant::now() + GIT_WORKTREE_CHECK_TIMEOUT;
    let mut polls = 0u32;
    let status = loop {
        if overflow.load(Ordering::Relaxed) {
            let _ = child.kill(); let _ = child.wait();
            return Err("git worktree check output exceeded 2 MiB cap (fail-closed)".into());
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill(); let _ = child.wait();
                return Err("git worktree check timed out after 2s (fail-closed)".into());
            }
            Ok(None) => {
                thread::sleep(Duration::from_millis(if polls < 10 { 1 } else { 5 }));
                polls = polls.saturating_add(1);
            }
            Err(e) => {
                let _ = child.kill(); let _ = child.wait();
                return Err(format!("git worktree check wait failed: {e}"));
            }
        }
    };

    let bytes = reader.join()
        .map_err(|_| "git worktree check reader thread panicked (fail-closed)".to_string())?
        .map_err(|e| format!("git worktree check stdout read failed: {e}"))?;
    if overflow.load(Ordering::Relaxed) {
        return Err("git worktree check output exceeded 2 MiB cap (fail-closed)".into());
    }
    if !status.success() {
        return Err(format!("git worktree check exited with status {:?} (fail-closed)", status.code()));
    }
    Ok(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StatusEntry {
    pub(super) x: u8,
    pub(super) y: u8,
    pub(super) path: String,
    pub(super) orig_path: Option<String>,
}

/// Parse NUL-delimited `git status --porcelain=v1 -z -uall` output, capturing BOTH paths on
/// `R`/`C` rename/copy pairs and failing closed on malformed or non-UTF-8 records.
pub(super) fn parse_porcelain_v1_z(bytes: &[u8]) -> Result<Vec<StatusEntry>, String> {
    let mut entries = Vec::new();
    let mut iter = bytes.split(|&b| b == 0);
    while let Some(rec) = iter.next() {
        if rec.is_empty() { continue; }
        if rec.len() < 4 || rec[2] != b' ' {
            return Err("malformed git status --porcelain=v1 -z record (fail-closed)".into());
        }
        let (x, y) = (rec[0], rec[1]);
        let path = std::str::from_utf8(&rec[3..])
            .map_err(|_| "non-UTF-8 path in git status output (fail-closed)".to_string())?
            .to_string();
        let orig_path = if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            let orig_rec = iter.next().filter(|r| !r.is_empty())
                .ok_or_else(|| "missing orig_path for rename/copy in git status -z".to_string())?;
            Some(std::str::from_utf8(orig_rec)
                .map_err(|_| "non-UTF-8 orig_path in git status output (fail-closed)".to_string())?
                .to_string())
        } else { None };
        entries.push(StatusEntry { x, y, path, orig_path });
    }
    Ok(entries)
}

/// Parse NUL-delimited path list from `git diff --cached --no-renames --name-only -z`.
pub(super) fn parse_nul_paths(bytes: &[u8]) -> Result<Vec<String>, String> {
    bytes.split(|&b| b == 0).filter(|rec| !rec.is_empty()).map(|rec| {
        std::str::from_utf8(rec)
            .map(ToOwned::to_owned)
            .map_err(|_| "non-UTF-8 path in git diff --cached output (fail-closed)".to_string())
    }).collect()
}

fn apply_path_verdict(rel: &str, ctx: &PathContext<'_>, out: &mut GitLocalEvalOutcome) -> bool {
    match classify_git_ws_rel_path(rel, ctx) {
        GitPathVerdict::Allowed => true,
        GitPathVerdict::Tier2A(p) => { out.push_tier2a_path(p); true }
        GitPathVerdict::Blocked(reason) => { out.set_block("guard.git.protected-target", rel, reason); false }
    }
}

/// Fail-closed check of staged index entries (`git diff --cached --no-renames --name-only -z`),
/// working identically on unborn `HEAD` and populated repositories (`ADR-0021` §1.2).
pub(super) fn check_staged_index_paths(ctx: &PathContext<'_>, out: &mut GitLocalEvalOutcome) {
    let paths = match run_bounded_git_cmd(ctx.ws_root, &["diff", "--cached", "--no-renames", "--name-only", "-z"])
        .and_then(|b| parse_nul_paths(&b))
    {
        Ok(p) => p,
        Err(msg) => { out.set_block("guard.git.worktree-check-failed", "git diff --cached", msg); return; }
    };
    for p in paths {
        if !apply_path_verdict(&p, ctx, out) { return; }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum WorktreeScope<'a> {
    AllEntries,
    TrackedOnly,
    Dirs { dirs: &'a [String], tracked_only: bool },
}

fn rel_matches_dir(rel: &str, dir: &str) -> bool {
    let (r, d) = (rel.trim_matches('/'), dir.trim_matches('/'));
    d.is_empty()
        || eq_path_ci(r, d)
        || (r.len() > d.len() && r.as_bytes().get(d.len()) == Some(&b'/') && r[..d.len()].eq_ignore_ascii_case(d))
}

/// Fail-closed check of dirty/untracked working-tree files (`git status --porcelain=v1 -z -uall`).
pub(super) fn check_worktree_status_paths(
    ctx: &PathContext<'_>,
    scope: WorktreeScope<'_>,
    out: &mut GitLocalEvalOutcome,
) {
    let entries = match run_bounded_git_cmd(ctx.ws_root, &["status", "--porcelain=v1", "-z", "-uall"])
        .and_then(|b| parse_porcelain_v1_z(&b))
    {
        Ok(e) => e,
        Err(msg) => { out.set_block("guard.git.worktree-check-failed", "git status", msg); return; }
    };
    for entry in entries {
        let is_untracked = entry.x == b'?' && entry.y == b'?';
        let include = match scope {
            WorktreeScope::AllEntries => true,
            WorktreeScope::TrackedOnly => !is_untracked,
            WorktreeScope::Dirs { dirs, tracked_only } => {
                (!tracked_only || !is_untracked)
                    && dirs.iter().any(|d| {
                        rel_matches_dir(&entry.path, d)
                            || entry.orig_path.as_deref().is_some_and(|orig| rel_matches_dir(orig, d))
                    })
            }
        };
        if !include { continue; }
        if !apply_path_verdict(&entry.path, ctx, out)
            || entry.orig_path.as_deref().is_some_and(|orig| !apply_path_verdict(orig, ctx, out))
        {
            return;
        }
    }
}

/// Validate pathspec operands for `git add`, `git commit`, and `git stash push -- <pathspecs>`.
/// Keeps explicit Normal Workspace regular files O(1) in-memory while running bounded fail-closed
/// `git status --porcelain=v1 -z -uall` on wildcards, directories, globs, or repo-root operands.
pub(super) fn check_git_pathspec_operands(
    operands: &[&ShellWord],
    cwd: &ShellCwdState,
    ctx: &PathContext<'_>,
    force_full_status: bool,
    tracked_only_status: bool,
    out: &mut GitLocalEvalOutcome,
) {
    let mut needs_full_status = force_full_status;
    let mut dir_scopes: Vec<String> = Vec::new();
    let ws_canon = ctx.ws_resolved();

    for w in operands {
        let tok = w.assembled.as_str();
        if is_git_magic_pathspec(tok) {
            out.set_block("guard.git.unsafe-flag", tok, format!("git magic pathspec `{tok}` is unconditionally blocked (ADR-0021)"));
            return;
        }
        if w.had_cmd_subst
            || w.has_unquoted_glob
            || w.has_unquoted_brace
            || w.has_unquoted_dollar_or_subst
            || tok.contains(['$', '*', '?', '['])
        {
            needs_full_status = true;
            continue;
        }
        let Some(rel) = resolve_operand_to_ws_rel(tok, cwd, ctx) else {
            out.set_block(
                "guard.git.protected-target",
                tok,
                format!("git pathspec `{tok}` resolves outside workspace or traverses symlinks (ADR-0021)"),
            );
            return;
        };
        if rel.is_empty() { needs_full_status = true; continue; }
        if !apply_path_verdict(&rel, ctx, out) { return; }
        let abs_cand = format!("{}/{}", ws_canon.trim_end_matches('/'), rel);
        let resolved_dir = resolve_kernel_abs_preserving_tail(&abs_cand)
            .filter(|p| fs::metadata(p).is_ok_and(|m| m.is_dir()))
            .and_then(|p| strip_path_prefix_ci(&p, &ws_canon));
        if tok.ends_with('/') || tok.ends_with('\\') || resolved_dir.is_some() {
            let scope_dir = resolved_dir.unwrap_or(rel);
            if !dir_scopes.iter().any(|d| eq_path_ci(d, &scope_dir)) { dir_scopes.push(scope_dir); }
        }
    }

    if needs_full_status {
        let scope = if tracked_only_status { WorktreeScope::TrackedOnly } else { WorktreeScope::AllEntries };
        check_worktree_status_paths(ctx, scope, out);
    } else if !dir_scopes.is_empty() {
        check_worktree_status_paths(ctx, WorktreeScope::Dirs { dirs: &dir_scopes, tracked_only: tracked_only_status }, out);
    }
}

/// Return `true` iff `cwd` is outside `ctx.ws_root`, tainted, `$HOME`, or inside a protected
/// Tier-1 / Tier-0 / Tier-2B workspace subdirectory (mutating Git must fail closed; `ADR-0021`).
pub(super) fn is_unsafe_mutating_git_cwd(cwd: &ShellCwdState, ctx: &PathContext<'_>) -> bool {
    if cwd.cwd_tainted || cwd.cwd_home { return true; }
    if cwd.cwd_rel.is_empty() { return false; }
    let refs: Vec<&str> = cwd.cwd_rel.iter().map(String::as_str).collect();
    is_blocked_git_tier(classify_ws_rel_segments_with_policy(&refs, &ctx.policy))
}

fn parse_sudo_chdir_arg<'a>(expect_next: &mut bool, saw_dd: &mut bool, tok: &'a str) -> Option<&'a str> {
    if *expect_next { *expect_next = false; return Some(tok); }
    if *saw_dd { return None; }
    if tok == "--" { *saw_dd = true; return None; }
    if tok == "-D" || tok == "--chdir" { *expect_next = true; return None; }
    tok.strip_prefix("--chdir=").or_else(|| tok.strip_prefix("-D").filter(|s| !s.is_empty()))
}

/// Lightweight per-command working-directory tracker mirroring `protected_targets.rs` (`ADR-0021`
/// §1.6 `ShellCwdState` confinement across `cd`, `pushd`, `popd`, `env -C`, `sudo -D`, and `(...)`).
pub(super) struct GitCwdTracker {
    subshell_edges: Vec<(usize, usize)>,
    entered_subshells: Vec<bool>,
    subshell_stack: Vec<(usize, ShellCwdState)>,
    pending_cwd: PendingCwdOp,
    cmd_cwd_override: Option<ShellCwdState>,
    wrapper_expect_chdir: bool,
    wrapper_saw_dd: bool,
    pwsh_wd: PwshWorkdirTracker,
    cmd_cwds: Vec<ShellCwdState>,
}

impl GitCwdTracker {
    pub(super) fn new(parsed: &ParsedShell, max_cmd: usize, initial: &ShellCwdState) -> Self {
        let mut subshell_edges: Vec<(usize, usize)> = parsed.group_edges.iter()
            .filter(|e| e.is_subshell).map(|e| (e.start_cmd_idx, e.end_cmd_idx)).collect();
        subshell_edges.sort_by_key(|&(start, end)| (start, Reverse(end)));
        let entered_subshells = vec![false; subshell_edges.len()];
        Self {
            subshell_edges, entered_subshells, subshell_stack: Vec::new(),
            pending_cwd: PendingCwdOp::None, cmd_cwd_override: None,
            wrapper_expect_chdir: false, wrapper_saw_dd: false,
            pwsh_wd: PwshWorkdirTracker::default(),
            cmd_cwds: vec![initial.clone(); max_cmd],
        }
    }

    pub(super) fn on_cmd_transition(
        &mut self,
        next_cmd_idx: usize,
        cd_to_home: bool,
        cwd: &mut ShellCwdState,
        vars: &HashMap<String, String>,
        ctx: &PathContext<'_>,
    ) {
        self.finish(cd_to_home, cwd, vars, ctx);
        self.cmd_cwd_override = None;
        self.wrapper_expect_chdir = false;
        self.wrapper_saw_dd = false;
        self.pwsh_wd.reset();
        while self.subshell_stack.last().is_some_and(|&(end, _)| next_cmd_idx > end) {
            if let Some((_, saved)) = self.subshell_stack.pop() { *cwd = saved; }
        }
        for (i, &(start, end)) in self.subshell_edges.iter().enumerate() {
            if !self.entered_subshells[i] && next_cmd_idx >= start && next_cmd_idx <= end {
                self.entered_subshells[i] = true;
                self.subshell_stack.push((end, cwd.clone()));
            }
        }
        if let Some(slot) = self.cmd_cwds.get_mut(next_cmd_idx) { *slot = cwd.clone(); }
    }

    fn apply_wrapper_dir(&mut self, dir: &str, word: &ShellWord, cwd: &ShellCwdState, vars: &HashMap<String, String>, ctx: &PathContext<'_>) {
        let dyn_glob = word.had_cmd_subst || word.has_unquoted_glob || word.has_unquoted_brace || !word.nested_cmds.is_empty();
        let mut next_cwd = self.cmd_cwd_override.clone().unwrap_or_else(|| cwd.clone());
        next_cwd.apply_chdir_token(dir, dyn_glob, vars, ctx, false);
        if let Some(slot) = self.cmd_cwds.get_mut(word.cmd_idx) { *slot = next_cwd.clone(); }
        self.cmd_cwd_override = Some(next_cwd);
    }

    pub(super) fn consume_pending_wrapper_chdir(&mut self, word: &ShellWord, cwd: &ShellCwdState, vars: &HashMap<String, String>, ctx: &PathContext<'_>) -> bool {
        if !self.wrapper_expect_chdir { return false; }
        self.wrapper_expect_chdir = false;
        self.apply_wrapper_dir(&word.assembled, word, cwd, vars, ctx);
        true
    }

    pub(super) fn on_cmd_pos(&mut self, base: &str, cmd_idx: usize, cwd: &ShellCwdState) {
        self.wrapper_expect_chdir = false;
        self.wrapper_saw_dd = false;
        self.pwsh_wd.reset();
        self.pending_cwd.enter_cmd(base);
        if self.cmd_cwd_override.is_none() && let Some(slot) = self.cmd_cwds.get_mut(cmd_idx) {
            *slot = cwd.clone();
        }
    }

    pub(super) fn on_wrapper_arg(&mut self, active_cmd: Option<&str>, word: &ShellWord, cwd: &ShellCwdState, vars: &HashMap<String, String>, ctx: &PathContext<'_>) {
        let chdir_tok = match active_cmd {
            Some("env") => parse_env_chdir_arg(&mut self.wrapper_expect_chdir, &mut self.wrapper_saw_dd, &word.assembled),
            Some("sudo") => parse_sudo_chdir_arg(&mut self.wrapper_expect_chdir, &mut self.wrapper_saw_dd, &word.assembled),
            _ => self.pwsh_wd.feed(active_cmd, &word.assembled),
        };
        if let Some(dir) = chdir_tok {
            self.apply_wrapper_dir(dir, word, cwd, vars, ctx);
        }
    }

    pub(super) fn on_operand(&mut self, word: &ShellWord) {
        if self.pending_cwd.is_dir_nav_cmd() { self.pending_cwd.record_arg(word); }
    }

    pub(super) fn finish(&mut self, cd_to_home: bool, cwd: &mut ShellCwdState, vars: &HashMap<String, String>, ctx: &PathContext<'_>) {
        if cd_to_home && !self.pending_cwd.saw_cd_dash() { cwd.enter_home(); cwd.cwd_tainted = true; }
        self.pending_cwd.apply(cwd, vars, ctx);
    }

    pub(super) fn effective_cwd<'a>(&'a self, cwd: &'a ShellCwdState) -> &'a ShellCwdState {
        self.cmd_cwd_override.as_ref().unwrap_or(cwd)
    }

    pub(super) fn cwd_for_cmd<'a>(&'a self, cmd_idx: usize, fallback: &'a ShellCwdState) -> &'a ShellCwdState {
        self.cmd_cwds.get(cmd_idx).unwrap_or(fallback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::RepoPathPolicy;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScopedDir(PathBuf);
    impl Drop for ScopedDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fresh_dir(tag: &str) -> ScopedDir {
        let id = TEST_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-git-wt-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        ScopedDir(dir)
    }

    fn git_in(dir: &Path, args: &[&str]) {
        let mut cmd = Command::new("git");
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
                cmd.env_remove(&k);
            }
        }
        let st = cmd
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            st.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&st.stderr)
        );
    }

    fn init_repo(ws: &Path) {
        git_in(ws, &["init", "-q"]);
        git_in(ws, &["config", "user.email", "test@cortex.local"]);
        git_in(ws, &["config", "user.name", "Cortex Test"]);
    }

    #[test]
    fn porcelain_v1_z_parser_handles_renames_copies_and_malformed_fail_closed() {
        assert_eq!(parse_porcelain_v1_z(b"").unwrap(), Vec::new());
        let raw = b" M src/lib.rs\0?? notes.md\0R  safe.txt\0.env\0C  copy.yml\0.github/workflows/ci.yml\0";
        let entries = parse_porcelain_v1_z(raw).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0], StatusEntry { x: b' ', y: b'M', path: "src/lib.rs".into(), orig_path: None });
        assert_eq!(entries[1], StatusEntry { x: b'?', y: b'?', path: "notes.md".into(), orig_path: None });
        assert_eq!(entries[2], StatusEntry { x: b'R', y: b' ', path: "safe.txt".into(), orig_path: Some(".env".into()) });
        assert_eq!(entries[3], StatusEntry { x: b'C', y: b' ', path: "copy.yml".into(), orig_path: Some(".github/workflows/ci.yml".into()) });

        assert!(parse_porcelain_v1_z(b"M\0").is_err());
        assert!(parse_porcelain_v1_z(b"MMno_space\0").is_err());
        assert!(parse_porcelain_v1_z(b"R  only_new.txt\0").is_err());
        assert!(parse_porcelain_v1_z(b" M \xff\xfe\0").is_err());
        assert!(parse_porcelain_v1_z(b"R  safe.txt\0\xff\0").is_err());
        assert!(parse_nul_paths(b"a.rs\0\xff\0").is_err());
        assert_eq!(parse_nul_paths(b"src/a.rs\0src/b.rs\0").unwrap(), vec!["src/a.rs", "src/b.rs"]);
    }

    #[test]
    fn magic_pathspecs_and_pathspec_from_file_flags_detected() {
        for magic in [":/", ":/*", ":/src/lib.rs", ":(top)", ":(top).", ":(glob)*.env", ":(icase).ENV", ":(exclude)src", ":!src", ":^src", "::foo"] {
            assert!(is_git_magic_pathspec(magic), "must reject magic pathspec `{magic}`");
        }
        for normal in ["src/lib.rs", "./foo", "README.md", "C:/foo"] {
            assert!(!is_git_magic_pathspec(normal), "false positive on `{normal}`");
        }
        for flag in ["--pathspec-from-file", "--pathspec-from-file=list.txt", "--pathspec-from-file=-", "--pathspec-file-nul", "--pathsp=x"] {
            assert!(is_pathspec_from_file_flag(flag), "must reject `{flag}`");
        }
        for ok in ["--patch", "--all", "--update", "-A", "-u"] {
            assert!(!is_pathspec_from_file_flag(ok), "false positive on `{ok}`");
        }
    }

    #[test]
    fn staged_and_worktree_checks_cover_unborn_head_renames_ceiling_and_symlinks() {
        let base = fresh_dir("unborn-rename");
        let ws = base.0.join("repo");
        let home = base.0.join("home");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::create_dir_all(&home).unwrap();
        init_repo(&ws);

        // 1. Unborn HEAD (0 commits): staged normal file passes; staged .env blocks; staged Tier-2A emits path.
        fs::write(ws.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
        git_in(&ws, &["add", "src/lib.rs"]);
        let ctx = PathContext::new(&ws, Some(&home));
        let mut out = GitLocalEvalOutcome::default();
        check_staged_index_paths(&ctx, &mut out);
        assert!(out.blocked.is_none() && out.dirty_or_staged_tier2a_paths.is_empty());

        fs::write(ws.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
        git_in(&ws, &["add", ".github/workflows/ci.yml"]);
        let mut out_t2a = GitLocalEvalOutcome::default();
        check_staged_index_paths(&ctx, &mut out_t2a);
        assert!(out_t2a.blocked.is_none());
        assert_eq!(out_t2a.dirty_or_staged_tier2a_paths, vec![".github/workflows/ci.yml"]);

        fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
        git_in(&ws, &["add", ".env"]);
        let mut out_env = GitLocalEvalOutcome::default();
        check_staged_index_paths(&ctx, &mut out_env);
        assert_eq!(out_env.blocked.as_ref().map(|b| b.rule_id), Some("guard.git.protected-target"));

        // Commit initial clean baseline (including .env & workflow) to test rename laundering.
        git_in(&ws, &["commit", "-q", "-m", "init"]);

        // 2. Rename laundering: `git mv .env safe.txt` caught by BOTH staged (--no-renames) & status (R pair).
        git_in(&ws, &["mv", ".env", "safe.txt"]);
        let mut out_ren_staged = GitLocalEvalOutcome::default();
        check_staged_index_paths(&ctx, &mut out_ren_staged);
        assert_eq!(out_ren_staged.blocked.as_ref().map(|b| b.rule_id), Some("guard.git.protected-target"));

        let mut out_ren_status = GitLocalEvalOutcome::default();
        check_worktree_status_paths(&ctx, WorktreeScope::AllEntries, &mut out_ren_status);
        assert_eq!(out_ren_status.blocked.as_ref().map(|b| b.rule_id), Some("guard.git.protected-target"));
        git_in(&ws, &["mv", "safe.txt", ".env"]);

        // 3. Non-git subdir inside parent git repo: GIT_CEILING_DIRECTORIES blocks climbing out fail-closed.
        let nested_non_git = ws.join("nested_non_git");
        fs::create_dir_all(&nested_non_git).unwrap();
        let nested_ctx = PathContext::new(&nested_non_git, Some(&home));
        let mut out_ceil = GitLocalEvalOutcome::default();
        check_staged_index_paths(&nested_ctx, &mut out_ceil);
        assert_eq!(out_ceil.blocked.as_ref().map(|b| b.rule_id), Some("guard.git.worktree-check-failed"));

        // 4. Symlink escapes & internal symlinks (Unix).
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside_file = base.0.join("outside.txt");
            fs::write(&outside_file, "outside\n").unwrap();
            symlink(&outside_file, ws.join("src/esc_out.txt")).unwrap();
            symlink(ws.join(".env"), ws.join("src/esc_env.txt")).unwrap();
            symlink(ws.join(".github/workflows/ci.yml"), ws.join("src/link_ci.yml")).unwrap();
            symlink("lib.rs", ws.join("src/alias.rs")).unwrap();

            assert!(matches!(classify_git_ws_rel_path("src/esc_out.txt", &ctx), GitPathVerdict::Blocked(_)));
            assert!(matches!(classify_git_ws_rel_path("src/esc_env.txt", &ctx), GitPathVerdict::Blocked(_)));
            assert_eq!(classify_git_ws_rel_path("src/link_ci.yml", &ctx), GitPathVerdict::Tier2A(".github/workflows/ci.yml".into()));
            assert_eq!(classify_git_ws_rel_path("src/alias.rs", &ctx), GitPathVerdict::Allowed);
        }

        // 5. Custom Tier-1 / Tier-2A RepoPathPolicy and managed_lock_tampered fail-closed.
        let mut ctrls = cortex_core::policy_ratchet::PolicyControls::default();
        ctrls.protected_paths_tier1.insert("infra/prod/**".into());
        ctrls.protected_paths_tier2a.insert("deploy/**".into());
        let pol = RepoPathPolicy::from_controls(&ctrls).unwrap();
        let pol_ctx = PathContext::new_with_policy(&ws, Some(&home), pol);
        assert!(matches!(classify_git_ws_rel_path("infra/prod/main.tf", &pol_ctx), GitPathVerdict::Blocked(_)));
        assert_eq!(classify_git_ws_rel_path("deploy/app.yaml", &pol_ctx), GitPathVerdict::Tier2A("deploy/app.yaml".into()));

        let mut tampered_ctx = ctx.clone();
        tampered_ctx.managed_lock_tampered = true;
        assert!(matches!(classify_git_ws_rel_path("src/lib.rs", &tampered_ctx), GitPathVerdict::Blocked(_)));
    }
}
