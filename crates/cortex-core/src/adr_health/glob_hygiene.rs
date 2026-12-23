//! Workspace-scoped `path_globs` hygiene checks: dead-glob detection (`ADR_DEAD_PATH_GLOBS`)
//! and bounded broad-fanout detection (`ADR_BROAD_PATH_GLOBS`) respecting `exclude_path_globs`.

#![forbid(unsafe_code)]

use super::citations::module_split_candidates;
use super::workspace_files::{
    WorkspaceContext, path_exists_under_ws_nofollow, path_is_secret_or_git,
    regular_file_exists_under_ws_nofollow,
};
use super::{
    AdrHealthFinding, AdrHealthSeverity, CODE_ADR_DEAD_PATH_GLOBS, GlobExpansion, ParsedLocalAdr,
    expand_normalized_glob, is_literal_non_wildcard_glob,
};
use crate::critic::glob_matches_path;
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

/// Non-blocking `adr health` code emitted when an ADR's `path_globs` fan out over an excessively
/// large share of tracked workspace files (after subtracting `exclude_path_globs`).
pub const CODE_ADR_BROAD_PATH_GLOBS: &str = "ADR_BROAD_PATH_GLOBS";

/// Absolute floor of matched files required before `ADR_BROAD_PATH_GLOBS` can fire (prevents
/// false positives in small repositories).
pub const MIN_BROAD_GLOB_MATCHED_FILES: usize = 25;

/// Single-glob percentage threshold (`matched > 10%` of tracked workspace files).
pub const PER_GLOB_FANOUT_PCT: usize = 10;

/// Aggregate union-of-globs percentage threshold (`matched > 20%` of tracked workspace files).
pub const UNION_GLOB_FANOUT_PCT: usize = 20;

const MAX_DEAD_GLOBS_REPORTED: usize = 10;
const MAX_BROAD_GLOBS_REPORTED: usize = 6;

/// Summary of broad `path_globs` fanout over tracked workspace files (excluding `exclude_path_globs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadGlobReport {
    pub total_tracked_files: usize,
    pub union_matched_files: usize,
    pub union_exceeds_threshold: bool,
    /// `(raw_glob, matched_file_count)` sorted deterministically by `(-matched_file_count, raw_glob)`.
    pub broad_single_globs: Vec<(String, usize)>,
}

#[inline]
fn exceeds_fanout_floor(matched: usize, total: usize, pct_threshold: usize) -> bool {
    matched >= MIN_BROAD_GLOB_MATCHED_FILES
        && (matched as u128).saturating_mul(100)
            > (total as u128).saturating_mul(pct_threshold as u128)
}

fn format_pct_one_decimal(matched: usize, total: usize) -> String {
    let denom = total.max(1) as u128;
    let tenths = (matched as u128).saturating_mul(1000) / denom;
    format!("{}.{}%", tenths / 10, tenths % 10)
}

/// Evaluate whether `path_globs` (after subtracting `exclude_path_globs`) exceed either the
/// per-glob (`>= 25` and `> 10%`) or aggregate union (`>= 25` and `> 20%`) tracked-file fanout
/// threshold. Returns `None` when `tracked_files` is empty, any non-empty `exclude_path_globs`
/// entry is unverifiable, or all globs are within bounds.
pub fn evaluate_glob_fanout(
    path_globs: &[String],
    exclude_path_globs: &[String],
    tracked_files: &[String],
) -> Option<BroadGlobReport> {
    let total = tracked_files.len();
    if path_globs.is_empty() || total < MIN_BROAD_GLOB_MATCHED_FILES {
        return None;
    }

    let mut expanded_excludes: Vec<String> = Vec::new();
    for g in exclude_path_globs {
        let trimmed = g.trim();
        if trimmed.is_empty() {
            continue;
        }
        match expand_normalized_glob(trimmed) {
            GlobExpansion::Patterns(ps) => expanded_excludes.extend(ps),
            // Fail safe: cannot prove post-exclusion fanout exceeds threshold when an exclude
            // glob cannot be verified.
            GlobExpansion::Unverifiable => return None,
        }
    }

    let eligible_files: Vec<&str> = tracked_files
        .iter()
        .map(String::as_str)
        .filter(|fp| !expanded_excludes.iter().any(|ex| glob_matches_path(ex, fp)))
        .collect();
    if eligible_files.len() < MIN_BROAD_GLOB_MATCHED_FILES {
        return None;
    }

    let mut union_hit = vec![false; eligible_files.len()];
    let mut seen_expanded: HashSet<Vec<String>> = HashSet::new();
    let mut broad_single_globs: Vec<(String, usize)> = Vec::new();

    for raw_glob in path_globs {
        let trimmed = raw_glob.trim();
        if trimmed.is_empty() {
            continue;
        }
        let GlobExpansion::Patterns(mut patterns) = expand_normalized_glob(trimmed) else {
            continue;
        };
        patterns.sort();
        patterns.dedup();
        if !seen_expanded.insert(patterns.clone()) {
            continue;
        }
        let mut glob_matched = 0usize;
        for (idx, fp) in eligible_files.iter().enumerate() {
            if patterns.iter().any(|pat| glob_matches_path(pat, fp)) {
                glob_matched += 1;
                union_hit[idx] = true;
            }
        }
        if exceeds_fanout_floor(glob_matched, total, PER_GLOB_FANOUT_PCT) {
            broad_single_globs.push((trimmed.to_string(), glob_matched));
        }
    }

    let union_matched_files = union_hit.into_iter().filter(|&b| b).count();
    let union_exceeds_threshold =
        exceeds_fanout_floor(union_matched_files, total, UNION_GLOB_FANOUT_PCT);
    if !union_exceeds_threshold && broad_single_globs.is_empty() {
        return None;
    }

    broad_single_globs.sort_by(|a, b| Reverse(a.1).cmp(&Reverse(b.1)).then_with(|| a.0.cmp(&b.0)));

    Some(BroadGlobReport {
        total_tracked_files: total,
        union_matched_files,
        union_exceeds_threshold,
        broad_single_globs,
    })
}

/// Collect dead `path_globs` for a single ADR against tracked workspace files, `O_NOFOLLOW`
/// literal disk existence, and sibling-covered polyglot module-split subsumption.
///
/// Literal non-wildcard globs verify existence directly via `O_NOFOLLOW` (detecting unstaged
/// working-tree deletions and symlink replacements even under cached tracked-file snapshots).
/// A dead literal module file glob (e.g. `foo.rs`) is exempted only when its module-directory
/// entrypoint (e.g. `foo/mod.rs`) is not excluded by `exclude_path_globs` (failing closed when
/// any exclude glob is unverifiable), is already matched by a distinct sibling glob in the same
/// ADR's `path_globs` (e.g. `foo/**`), AND exists on disk as a regular `O_NOFOLLOW` file.
pub(crate) fn find_dead_path_globs(
    path_globs: &[String],
    exclude_path_globs: &[String],
    tracked_files: &[String],
    canon_ws_root: &Path,
    expected_euid: u32,
) -> BTreeSet<String> {
    let mut expanded_excludes: Vec<String> = Vec::new();
    let mut has_unverifiable_exclude = false;
    for g in exclude_path_globs {
        let trimmed = g.trim();
        if trimmed.is_empty() {
            continue;
        }
        match expand_normalized_glob(trimmed) {
            GlobExpansion::Patterns(ps) => expanded_excludes.extend(ps),
            GlobExpansion::Unverifiable => has_unverifiable_exclude = true,
        }
    }

    let expanded_entries: Vec<Option<Vec<String>>> = path_globs
        .iter()
        .map(|raw_glob| match expand_normalized_glob(raw_glob) {
            GlobExpansion::Patterns(ps) => Some(ps),
            GlobExpansion::Unverifiable => None,
        })
        .collect();

    let mut dead: BTreeSet<String> = BTreeSet::new();
    for (idx, raw_glob) in path_globs.iter().enumerate() {
        let Some(patterns) = expanded_entries[idx].as_deref() else {
            continue;
        };
        let matches_any = patterns.iter().any(|pat| {
            if is_literal_non_wildcard_glob(pat) {
                if path_is_secret_or_git(pat) {
                    return false;
                }
                if !expanded_excludes.iter().any(|ex| glob_matches_path(ex, pat))
                    && path_exists_under_ws_nofollow(canon_ws_root, pat, expected_euid)
                {
                    return true;
                }
                if has_unverifiable_exclude {
                    return false;
                }
                return module_split_candidates(pat).iter().any(|entrypoint| {
                    !expanded_excludes
                        .iter()
                        .any(|ex| glob_matches_path(ex, entrypoint))
                        && expanded_entries
                            .iter()
                            .enumerate()
                            .filter(|(other_idx, _)| *other_idx != idx)
                            .filter_map(|(_, pats_opt)| pats_opt.as_deref())
                            .any(|other_pats| {
                                other_pats
                                    .iter()
                                    .any(|other_pat| glob_matches_path(other_pat, entrypoint))
                            })
                        && regular_file_exists_under_ws_nofollow(
                            canon_ws_root,
                            entrypoint,
                            expected_euid,
                        )
                });
            }
            tracked_files.iter().any(|fp| {
                glob_matches_path(pat, fp)
                    && !expanded_excludes.iter().any(|ex| glob_matches_path(ex, fp))
            })
        });
        if !matches_any {
            dead.insert(raw_glob.clone());
        }
    }
    dead
}

/// Inspect active sealed ADRs for `path_globs` matching zero workspace files.
pub(crate) fn check_dead_path_globs(
    adrs: &[ParsedLocalAdr],
    ws_ctx: &WorkspaceContext,
    expected_euid: u32,
    findings: &mut Vec<AdrHealthFinding>,
) {
    for adr in adrs {
        if !adr.is_active_sealed || adr.path_globs.is_empty() {
            continue;
        }
        let dead = find_dead_path_globs(
            &adr.path_globs,
            &adr.frontmatter.exclude_path_globs,
            &ws_ctx.tracked_files,
            &ws_ctx.canon_ws_root,
            expected_euid,
        );
        if !dead.is_empty() {
            let shown: Vec<String> = dead.iter().take(MAX_DEAD_GLOBS_REPORTED).cloned().collect();
            let extra = dead.len().saturating_sub(shown.len());
            let suffix = if extra > 0 {
                format!(" (+{extra} more)")
            } else {
                String::new()
            };
            findings.push(AdrHealthFinding {
                code: CODE_ADR_DEAD_PATH_GLOBS.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(adr.uid.clone()),
                related_uid: None,
                path: Some(adr.rel_path.clone()),
                message: format!(
                    "path_globs match 0 workspace files: {}{}",
                    shown.join(", "),
                    suffix
                ),
            });
        }
    }
}

/// Format a single sanitized `[Draft Audit: Scope]` blind-spot bullet when a draft ADR's
/// `path_globs` (minus `exclude_path_globs`) exceed workspace fanout thresholds.
pub(crate) fn format_draft_scope_blind_spot(
    draft_uid: &str,
    path_globs: &[String],
    exclude_path_globs: &[String],
    tracked_files: &[String],
    sanitize_glob: impl FnOnce(&str) -> String,
) -> Option<String> {
    let fanout = evaluate_glob_fanout(path_globs, exclude_path_globs, tracked_files)?;
    let total = fanout.total_tracked_files.max(1);
    Some(if let Some((raw_top, top_cnt)) = fanout.broad_single_globs.first() {
        let safe_glob = sanitize_glob(raw_top);
        let pct = format_pct_one_decimal(*top_cnt, total);
        format!(
            "[Draft Audit: Scope] `{draft_uid}` `{safe_glob}` matches {top_cnt}/{total} files ({pct}); narrow path_globs or add exclude_path_globs."
        )
    } else {
        let pct = format_pct_one_decimal(fanout.union_matched_files, total);
        format!(
            "[Draft Audit: Scope] `{draft_uid}` path_globs match {}/{total} files ({pct}); split scope or add exclude_path_globs.",
            fanout.union_matched_files
        )
    })
}

/// Inspect active sealed ADRs for broad `path_globs` fanout (`ADR_BROAD_PATH_GLOBS`).
pub(crate) fn check_broad_path_globs(
    adrs: &[ParsedLocalAdr],
    ws_ctx: &WorkspaceContext,
    findings: &mut Vec<AdrHealthFinding>,
) {
    for adr in adrs {
        if !adr.is_active_sealed || adr.path_globs.is_empty() {
            continue;
        }
        let Some(rep) = evaluate_glob_fanout(
            &adr.path_globs,
            &adr.frontmatter.exclude_path_globs,
            &ws_ctx.tracked_files,
        ) else {
            continue;
        };
        let total = rep.total_tracked_files.max(1);
        let mut parts: Vec<String> = Vec::new();
        if !rep.broad_single_globs.is_empty() {
            let shown: Vec<String> = rep
                .broad_single_globs
                .iter()
                .take(MAX_BROAD_GLOBS_REPORTED)
                .map(|(g, cnt)| format!("`{g}` ({cnt}/{total}, {})", format_pct_one_decimal(*cnt, total)))
                .collect();
            let extra = rep.broad_single_globs.len().saturating_sub(shown.len());
            let suffix = if extra > 0 {
                format!(" (+{extra} more)")
            } else {
                String::new()
            };
            parts.push(format!("broad glob(s): {}{}", shown.join(", "), suffix));
        }
        if rep.union_exceeds_threshold {
            let pct = format_pct_one_decimal(rep.union_matched_files, total);
            parts.push(format!(
                "combined path_globs match {}/{total} tracked files ({pct})",
                rep.union_matched_files
            ));
        }
        findings.push(AdrHealthFinding {
            code: CODE_ADR_BROAD_PATH_GLOBS.to_string(),
            severity: AdrHealthSeverity::Warning,
            uid: Some(adr.uid.clone()),
            related_uid: None,
            path: Some(adr.rel_path.clone()),
            message: format!(
                "{}; narrow path_globs or add exclude_path_globs to keep recall scoped",
                parts.join("; ")
            ),
        });
    }
}
