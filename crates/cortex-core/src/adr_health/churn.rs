//! Review-horizon (`ADR_REVIEW_DUE`) and single-pass bounded non-merge Git churn staleness
//! (`ADR_CHURN_STALE`) checks for active sealed ADRs.

#![forbid(unsafe_code)]

use super::workspace_files::{GitCaptureOutcome, WorkspaceContext, run_git_bounded_capture};
use super::{
    AdrHealthConfig, AdrHealthFinding, AdrHealthSeverity, CODE_ADR_CHURN_STALE,
    CODE_ADR_REVIEW_DUE, GlobExpansion, ParsedLocalAdr, expand_normalized_glob,
};
use crate::critic::glob_matches_path;
use crate::retrieval::normative_rescue::effective_review_anchor_iso;
use crate::util::{extract_iso_ymd_date, parse_canonical_utc_sort_key, parse_iso_epoch_days};
use std::collections::HashMap;
use std::time::Duration;

const DEFAULT_REVIEW_HORIZON_DAYS: i64 = 180;
const GIT_LOG_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_GIT_LOG_BYTES: usize = 16 * 1024 * 1024;
const COMMIT_MARKER: &str = "\x1eCORTEX_COMMIT:";

pub(crate) struct ChurnOutcome {
    pub(crate) git_log_truncated: bool,
    pub(crate) findings: Vec<AdrHealthFinding>,
}

fn anchor_iso_for_adr(adr: &ParsedLocalAdr) -> Option<&str> {
    adr.frontmatter
        .valid_from
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            adr.frontmatter
                .stamped_at
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

fn anchor_epoch_secs(iso: &str) -> Option<i64> {
    parse_canonical_utc_sort_key(iso)
        .map(|(secs, _)| secs)
        .or_else(|| parse_iso_epoch_days(iso).map(|d| d.saturating_mul(86_400)))
}

struct CommitFiles {
    epoch_secs: i64,
    files: Vec<String>,
}

fn parse_git_log_commits(bytes: &[u8]) -> Vec<CommitFiles> {
    let text = String::from_utf8_lossy(bytes);
    let mut commits: Vec<CommitFiles> = Vec::new();
    let mut current: Option<CommitFiles> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(ts_str) = line.strip_prefix(COMMIT_MARKER) {
            if let Some(prev) = current.take() {
                commits.push(prev);
            }
            if let Ok(epoch_secs) = ts_str.trim().parse::<i64>() {
                current = Some(CommitFiles {
                    epoch_secs,
                    files: Vec::new(),
                });
            }
        } else if let Some(ref mut cur) = current {
            let norm = line
                .replace('\\', "/")
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_string();
            if !norm.is_empty() {
                cur.files.push(norm);
            }
        }
    }
    if let Some(last) = current {
        commits.push(last);
    }
    commits
}

pub(crate) fn check_review_and_churn(
    adrs: &[ParsedLocalAdr],
    ws_ctx: &WorkspaceContext,
    last_reviewed_by_upper: &HashMap<String, String>,
    config: &AdrHealthConfig,
) -> ChurnOutcome {
    let mut findings = Vec::new();
    let Some(today_days) = parse_iso_epoch_days(&config.now_iso) else {
        return ChurnOutcome {
            git_log_truncated: false,
            findings,
        };
    };

    struct ChurnCandidate<'a> {
        adr: &'a ParsedLocalAdr,
        anchor_ymd: String,
        anchor_secs: i64,
        age_days: i64,
    }

    let mut churn_candidates: Vec<ChurnCandidate<'_>> = Vec::new();
    let mut earliest_ymd: Option<(i64, String)> = None;

    for adr in adrs {
        if !adr.is_active_sealed {
            continue;
        }
        let Some(base_anchor_iso) = anchor_iso_for_adr(adr) else {
            continue;
        };
        let lr_opt = last_reviewed_by_upper
            .get(&adr.uid.to_ascii_uppercase())
            .map(String::as_str);
        let (anchor_iso, anchored_to_review) =
            effective_review_anchor_iso(base_anchor_iso, lr_opt, Some(&config.now_iso));
        let Some(anchor_days) = parse_iso_epoch_days(anchor_iso) else {
            continue;
        };
        let age_days = today_days.saturating_sub(anchor_days);
        let horizon_opt = match adr.frontmatter.review_horizon_days {
            Some(d) if d <= 0 => None,
            Some(d) => Some(d),
            None => Some(DEFAULT_REVIEW_HORIZON_DAYS),
        };
        if let Some(horizon) = horizon_opt
            && age_days >= horizon
        {
            let ymd = extract_iso_ymd_date(anchor_iso).unwrap_or(anchor_iso);
            let anchor_label = if anchored_to_review {
                "last_reviewed_at"
            } else {
                "valid_from"
            };
            findings.push(AdrHealthFinding {
                code: CODE_ADR_REVIEW_DUE.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(adr.uid.clone()),
                related_uid: None,
                path: Some(adr.rel_path.clone()),
                message: format!(
                    "review horizon reached ({anchor_label}={ymd}, age={age_days}d >= horizon={horizon}d)"
                ),
            });
        }

        if ws_ctx.has_git
            && !adr.path_globs.is_empty()
            && age_days >= config.churn_min_age_days
            && let Some(secs) = anchor_epoch_secs(anchor_iso)
            && let Some(ymd) = extract_iso_ymd_date(anchor_iso)
        {
            if earliest_ymd
                .as_ref()
                .is_none_or(|(min_days, _)| anchor_days < *min_days)
            {
                earliest_ymd = Some((anchor_days, ymd.to_string()));
            }
            churn_candidates.push(ChurnCandidate {
                adr,
                anchor_ymd: ymd.to_string(),
                anchor_secs: secs,
                age_days,
            });
        }
    }

    let mut git_log_truncated = false;
    if !churn_candidates.is_empty()
        && config.max_git_log_commits > 0
        && let Some((_, earliest)) = earliest_ymd
    {
        let since_arg = format!("--since={earliest}T00:00:00Z");
        let max_arg = format!("--max-count={}", config.max_git_log_commits);
        let pretty_arg = "--pretty=format:%x1eCORTEX_COMMIT:%ct".to_string();
        match run_git_bounded_capture(
            &ws_ctx.canon_ws_root,
            &[
                "-c",
                "core.quotePath=false",
                "log",
                "--no-merges",
                &since_arg,
                &max_arg,
                "--name-only",
                &pretty_arg,
            ],
            GIT_LOG_TIMEOUT,
            MAX_GIT_LOG_BYTES,
        ) {
            GitCaptureOutcome::Ok(bytes) => {
                let commits = parse_git_log_commits(&bytes);
                if commits.len() >= config.max_git_log_commits {
                    git_log_truncated = true;
                }
                for cand in churn_candidates {
                    // Pre-expand include & exclude globs once per ADR before scanning commits/files.
                    let inc_pats: Vec<String> = cand
                        .adr
                        .path_globs
                        .iter()
                        .flat_map(|g| match expand_normalized_glob(g) {
                            GlobExpansion::Patterns(ps) => ps,
                            _ => Vec::new(),
                        })
                        .collect();
                    let exc_pats: Vec<String> = cand
                        .adr
                        .frontmatter
                        .exclude_path_globs
                        .iter()
                        .flat_map(|g| match expand_normalized_glob(g) {
                            GlobExpansion::Patterns(ps) => ps,
                            _ => Vec::new(),
                        })
                        .collect();
                    let count = commits
                        .iter()
                        .filter(|c| {
                            c.epoch_secs > cand.anchor_secs
                                && c.files.iter().any(|fp| {
                                    inc_pats.iter().any(|p| glob_matches_path(p, fp))
                                        && !exc_pats.iter().any(|p| glob_matches_path(p, fp))
                                })
                        })
                        .count();
                    if count >= config.churn_commit_threshold {
                        findings.push(AdrHealthFinding {
                            code: CODE_ADR_CHURN_STALE.to_string(),
                            severity: AdrHealthSeverity::Warning,
                            uid: Some(cand.adr.uid.clone()),
                            related_uid: None,
                            path: Some(cand.adr.rel_path.clone()),
                            message: format!(
                                "high scoped churn since {} ({} non-merge commits in {}d; threshold={})",
                                cand.anchor_ymd,
                                count,
                                cand.age_days,
                                config.churn_commit_threshold
                            ),
                        });
                    }
                }
            }
            GitCaptureOutcome::Truncated => {
                git_log_truncated = true;
            }
            // Unborn HEAD (exit 128), missing git, or timeout degrade cleanly with 0 churn findings.
            GitCaptureOutcome::NonZero
            | GitCaptureOutcome::Unavailable
            | GitCaptureOutcome::TimedOut => {}
        }
    }

    ChurnOutcome {
        git_log_truncated,
        findings,
    }
}
