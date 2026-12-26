//! Read-only local working-tree diff AST and inline-suppression linter for `cortex lint --diff`
//! (`ADR-20261226-DFBCAB`).
//!
//! Strictly local and `StatelessZeroDb`: never writes `.git` or `GIT_INDEX_FILE`, pre-filters
//! `.gitignore`-ignored, `.git`, and Tier-1B/2B secret paths before `lstat`/`open`, opens regular
//! files via `O_NOFOLLOW | O_NONBLOCK`, and never replaces tamper-locked `cortex ci-check --base`.

#![forbid(unsafe_code)]

use crate::ci_check::MAX_CI_SOURCE_BLOB_BYTES;
use crate::exit_codes::CanonicalExitCode;
use crate::harnesses::guard_core::is_suppression_exempt_non_code_path;
use cortex_core::fs_safe::verify_no_symlink_chain_full;
use cortex_core::grants::{GrantTier, OperationKind, classify_ws_rel_segments_for_op};
use cortex_core::path_policy_glob::RepoPathPolicy;
use cortex_core::suppression_scan::{
    line_has_inline_suppression_comment_for_path, text_has_inline_suppression_comment_for_path,
};
use cortex_core::{
    CompiledAstPolicyRule, load_ast_rules_from_dir_nofollow, scan_source_with_ast_rules,
};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

const EMPTY_TREE_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const MAX_GIT_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_DIFF_CANDIDATE_FILES: usize = 2048;

#[derive(Debug, Clone)]
pub(crate) struct DiffLintFinding {
    pub(crate) severity: String,
    pub(crate) code: String,
    pub(crate) file: String,
    pub(crate) line: Option<usize>,
    pub(crate) message: String,
    pub(crate) fix_hint: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct DiffLintOutcome {
    pub(crate) files_scanned: usize,
    pub(crate) rules_loaded: usize,
    pub(crate) findings: Vec<DiffLintFinding>,
}

fn run_git_readonly_bounded(ws: &Path, args: &[&str]) -> Result<(bool, Vec<u8>), String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(ws)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "core.quotePath=false"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning git {:?}: {e}", args))?;
    let mut buf = Vec::new();
    if let Some(mut stdout) = child.stdout.take() {
        stdout
            .by_ref()
            .take((MAX_GIT_OUTPUT_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed reading git stdout: {e}"))?;
    }
    if buf.len() > MAX_GIT_OUTPUT_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "git output exceeded {MAX_GIT_OUTPUT_BYTES}-byte safety cap"
        ));
    }
    let status = child
        .wait()
        .map_err(|e| format!("failed waiting on git {:?}: {e}", args))?;
    Ok((status.success(), buf))
}

fn collect_diff_candidate_paths(ws: &Path) -> Result<Vec<String>, (CanonicalExitCode, String)> {
    let usage = |m: String| (CanonicalExitCode::ShallowRepoOrUsage, m);
    let (in_wt, wt_out) = run_git_readonly_bounded(ws, &["rev-parse", "--is-inside-work-tree"])
        .map_err(usage)?;
    if !in_wt || String::from_utf8_lossy(&wt_out).trim() != "true" {
        return Err(usage("`--diff` requires a Git working tree".to_string()));
    }

    let (has_head, _) =
        run_git_readonly_bounded(ws, &["rev-parse", "--verify", "-q", "HEAD"]).map_err(usage)?;
    let diff_base = if has_head { "HEAD" } else { EMPTY_TREE_OID };

    let (diff_ok, diff_bytes) =
        run_git_readonly_bounded(ws, &["diff", diff_base, "--name-only", "-z"]).map_err(usage)?;
    if !diff_ok {
        return Err(usage(format!(
            "git diff {diff_base} --name-only -z failed in `{}`",
            ws.display()
        )));
    }
    let (ls_ok, ls_bytes) =
        run_git_readonly_bounded(ws, &["ls-files", "--others", "--exclude-standard", "-z"])
            .map_err(usage)?;
    if !ls_ok {
        return Err(usage(format!(
            "git ls-files --others --exclude-standard -z failed in `{}`",
            ws.display()
        )));
    }

    let mut set = BTreeSet::new();
    for raw_stream in [&diff_bytes, &ls_bytes] {
        for slice in raw_stream.split(|&b| b == 0) {
            if slice.is_empty() {
                continue;
            }
            let Ok(rel) = std::str::from_utf8(slice) else {
                continue;
            };
            let norm = rel.replace('\\', "/");
            if is_allowed_diff_rel_path(&norm) {
                set.insert(norm);
                if set.len() > MAX_DIFF_CANDIDATE_FILES {
                    return Err(usage(format!(
                        "cortex lint --diff candidate file count exceeded cap ({MAX_DIFF_CANDIDATE_FILES})"
                    )));
                }
            }
        }
    }
    Ok(set.into_iter().collect())
}

/// Pre-filter candidate paths strictly BEFORE `lstat`/`open`: reject traversal, `.git` internals,
/// and any Tier-1B/2B secret or homoglyph path via
/// `cortex_core::grants::tiers::classify_ws_rel_segments_for_op` so secret files are never probed
/// or opened.
pub(crate) fn is_allowed_diff_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
        return false;
    }
    let segs: Vec<&str> = rel
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() || segs.contains(&"..") {
        return false;
    }
    if segs.iter().any(|s| s.eq_ignore_ascii_case(".git")) {
        return false;
    }
    let tier = classify_ws_rel_segments_for_op(&segs, &RepoPathPolicy::empty(), OperationKind::Read);
    !matches!(
        tier,
        GrantTier::Tier1CortexInvariant | GrantTier::Tier2SensitiveBreakGlass
    )
}

fn load_workspace_diff_rules(
    ws: &Path,
) -> Result<Vec<CompiledAstPolicyRule>, (CanonicalExitCode, String)> {
    let tamper = |m: String| (CanonicalExitCode::PolicyTamperDetected, m);
    let cortex_dir = ws.join(".cortex");
    if let Ok(m) = fs::symlink_metadata(&cortex_dir)
        && m.file_type().is_symlink()
    {
        return Err(tamper(
            "POLICY_TAMPER_DETECTED: refusing symlinked `.cortex` directory".to_string(),
        ));
    }
    let rules_dir = cortex_dir.join("rules");
    match fs::symlink_metadata(&rules_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("failed inspecting `.cortex/rules`: {e}"),
            ));
        }
        Ok(m) if m.file_type().is_symlink() => {
            return Err(tamper(
                "POLICY_TAMPER_DETECTED: refusing symlinked `.cortex/rules` directory".to_string(),
            ));
        }
        Ok(m) if !m.is_dir() => {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                "`.cortex/rules` is not a directory".to_string(),
            ));
        }
        Ok(_) => {}
    }
    verify_no_symlink_chain_full(&rules_dir).map_err(tamper)?;
    load_ast_rules_from_dir_nofollow(&rules_dir).map_err(|e| {
        if e.contains("POLICY_TAMPER_DETECTED") || e.contains("symlink") {
            tamper(e)
        } else {
            (CanonicalExitCode::ShallowRepoOrUsage, e)
        }
    })
}

fn read_regular_utf8_nofollow_skip_nonregular(ws: &Path, rel: &str) -> Option<String> {
    let abs = ws.join(rel);
    // Reject any intermediate workspace symlink without erroring (never act as a symlink oracle).
    let mut cur = ws.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
    }
    let sym = fs::symlink_metadata(&abs).ok()?;
    if !sym.file_type().is_file() || sym.len() > MAX_CI_SOURCE_BLOB_BYTES as u64 {
        return None;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&abs)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_CI_SOURCE_BLOB_BYTES as u64 {
        return None;
    }
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.by_ref()
        .take((MAX_CI_SOURCE_BLOB_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_CI_SOURCE_BLOB_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn scan_inline_suppressions(ws: &Path, rel: &str, src: &str, out: &mut Vec<DiffLintFinding>) {
    if is_suppression_exempt_non_code_path(rel, ws)
        || !text_has_inline_suppression_comment_for_path(rel, src)
    {
        return;
    }
    let before = out.len();
    for (idx, line) in src.lines().enumerate() {
        if line_has_inline_suppression_comment_for_path(rel, line) {
            out.push(DiffLintFinding {
                severity: "error".to_string(),
                code: "INLINE_SUPPRESSION_FORBIDDEN".to_string(),
                file: rel.to_string(),
                line: Some(idx + 1),
                message: format!(
                    "inline suppression directive found: `{}`",
                    line.trim()
                ),
                fix_hint: Some(
                    "Remove the inline suppression directive and fix the underlying violation."
                        .to_string(),
                ),
            });
        }
    }
    if out.len() == before {
        out.push(DiffLintFinding {
            severity: "error".to_string(),
            code: "INLINE_SUPPRESSION_FORBIDDEN".to_string(),
            file: rel.to_string(),
            line: Some(1),
            message: "multiline block-comment inline suppression directive found".to_string(),
            fix_hint: Some(
                "Remove the inline suppression directive and fix the underlying violation."
                    .to_string(),
            ),
        });
    }
}

/// Run local read-only working-tree diff AST and inline-suppression lint over `ws`.
pub(crate) fn run_workspace_diff_lint(
    ws: &Path,
) -> Result<DiffLintOutcome, (CanonicalExitCode, String)> {
    let rules = load_workspace_diff_rules(ws)?;
    let candidates = collect_diff_candidate_paths(ws)?;
    let mut findings = Vec::new();
    let mut files_scanned = 0usize;

    for rel in &candidates {
        let Some(src) = read_regular_utf8_nofollow_skip_nonregular(ws, rel) else {
            continue;
        };
        files_scanned += 1;
        for v in scan_source_with_ast_rules(rel, &src, &rules) {
            let sev = match v.severity.to_ascii_lowercase().as_str() {
                "warning" | "warn" => "warning",
                "info" | "hint" | "note" => "info",
                _ => "error",
            };
            findings.push(DiffLintFinding {
                severity: sev.to_string(),
                code: v.rule_id,
                file: rel.clone(),
                line: Some(v.start_line),
                message: v.message,
                fix_hint: None,
            });
        }
        scan_inline_suppressions(ws, rel, &src, &mut findings);
    }

    Ok(DiffLintOutcome {
        files_scanned,
        rules_loaded: rules.len(),
        findings,
    })
}
