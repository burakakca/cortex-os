//! Bounded, zero-`ssh-keygen` codebase-reality drift bridge for `cortex_steelman_challenge`
//! (`ADR-20261223-4A6AF8`).
//!
//! Enforces a single shared wall-clock deadline (`250 ms` default) across tracked-file lookup,
//! dead `path_globs`, broken normative file citations, pathspec-filtered Git churn, and fresh
//! `HEAD`-matched SCIP symbol checks scoped strictly to the top-`K` (`K <= 3`) matched active ADRs.

#![forbid(unsafe_code)]

use super::citations::{
    extract_anchored_file_citation_with_dirs, extract_decision_lines,
    for_each_inline_backtick_span, workspace_file_or_module_split_exists,
};
use super::glob_hygiene::find_dead_path_globs;
use super::scip_lookup::{
    SQL_HAS_CLOUD_VISIBLE_SCIP, SQL_HAS_LOCAL_ONLY_SCIP, ScipLookupCache, ScipMetaError,
    ScipProbeAborted, commit_shas_match, probe_drifted_display, query_scip_meta,
};
use super::scip_probes::extract_symbol_probes_from_line_with_dirs;
use super::workspace_files::{GitCaptureOutcome, path_is_secret_or_git, run_git_bounded_capture};
use super::{
    DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS, GlobExpansion,
    expand_normalized_glob,
};
use crate::bpe_budget::truncate_utf8_word_boundary_ellipsis;
use crate::critic::glob_matches_path;
use crate::db::SqlitePool;
use crate::retrieval::normative_rescue::effective_review_anchor_iso;
use crate::retrieval::normalize_retrieval_egress;
use crate::util::{extract_iso_ymd_date, parse_canonical_utc_sort_key, parse_iso_epoch_days};
use rusqlite::params;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

pub const DEFAULT_STEELMAN_DRIFT_BUDGET: Duration = Duration::from_millis(250);
pub const MAX_STEELMAN_DRIFT_ADRS: usize = 3;
pub const MAX_STEELMAN_DRIFT_BULLETS: usize = 3;
pub const MAX_STEELMAN_DRIFT_BULLET_CHARS: usize = 160;
pub const MAX_STEELMAN_CHURN_GLOBS: usize = 16;
pub const MAX_STEELMAN_SCIP_PROBES: usize = 16;

const MIN_STAGE_BUDGET: Duration = Duration::from_millis(25);
const MIN_CHURN_STAGE_BUDGET: Duration = Duration::from_millis(40);
const MAX_TRACKED_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
const MAX_CHURN_CAPTURE_BYTES: usize = 512 * 1024;
const COMMIT_MARKER: &str = "\x1eCORTEX_COMMIT:";

/// Cached workspace tracked regular-blob inventory and `HEAD` SHA for fast Steelman drift checks.
#[derive(Debug, Clone, Default)]
pub struct GitTrackedFilesSnapshot {
    pub has_git: bool,
    pub head_sha: Option<String>,
    pub tracked_files: Vec<String>,
    pub tracked_set: HashSet<String>,
    pub tracked_top_dirs: HashSet<String>,
    pub tracked_dirs: HashSet<String>,
    pub tracked_file_stems_lower: HashSet<String>,
}

impl GitTrackedFilesSnapshot {
    pub fn from_tracked_files(has_git: bool, head_sha: Option<String>, files: Vec<String>) -> Self {
        let mut tracked_set = HashSet::with_capacity(files.len());
        let mut tracked_top_dirs = HashSet::new();
        let mut tracked_dirs = HashSet::new();
        let mut tracked_file_stems_lower = HashSet::new();
        for fp in &files {
            tracked_set.insert(fp.clone());
            let mut parts = fp.split('/');
            if let Some(top) = parts.next()
                && !top.is_empty()
            {
                tracked_top_dirs.insert(top.to_string());
            }
            if let Some((parent, leaf)) = fp.rsplit_once('/') {
                let mut acc = String::new();
                for seg in parent.split('/') {
                    if !acc.is_empty() {
                        acc.push('/');
                    }
                    acc.push_str(seg);
                    tracked_dirs.insert(acc.clone());
                }
                if let Some((stem, _)) = leaf.rsplit_once('.')
                    && stem.len() >= 3
                {
                    tracked_file_stems_lower.insert(stem.to_ascii_lowercase());
                }
            }
        }
        Self {
            has_git,
            head_sha,
            tracked_files: files,
            tracked_set,
            tracked_top_dirs,
            tracked_dirs,
            tracked_file_stems_lower,
        }
    }
}

/// Collect regular tracked Git blobs (`100644`/`100755`, secret/git filtered) and `HEAD` SHA
/// strictly within `deadline` (zero `ssh-keygen`, degrading cleanly on timeout or non-Git dirs).
pub fn collect_git_tracked_files_bounded(
    canon_ws_root: &Path,
    deadline: Instant,
) -> GitTrackedFilesSnapshot {
    let rem_ls = deadline.saturating_duration_since(Instant::now());
    if rem_ls < MIN_STAGE_BUDGET {
        return GitTrackedFilesSnapshot::default();
    }
    let ls_timeout = rem_ls.min(Duration::from_millis(80));
    let GitCaptureOutcome::Ok(bytes) = run_git_bounded_capture(
        canon_ws_root,
        &["-c", "core.quotePath=false", "ls-files", "-s", "-z"],
        ls_timeout,
        MAX_TRACKED_CAPTURE_BYTES,
    ) else {
        return GitTrackedFilesSnapshot::default();
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut files: Vec<String> = Vec::new();
    for rec in bytes.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let Some(mode) = rec[..tab_pos].split(|&b| b == b' ').next() else {
            continue;
        };
        if mode != b"100644" && mode != b"100755" {
            continue;
        }
        let Ok(raw_path) = std::str::from_utf8(&rec[tab_pos + 1..]) else {
            continue;
        };
        let norm = raw_path
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        if !norm.is_empty() && !path_is_secret_or_git(&norm) && seen.insert(norm.clone()) {
            files.push(norm);
        }
    }

    let head_sha = {
        let rem_head = deadline.saturating_duration_since(Instant::now());
        if rem_head >= MIN_STAGE_BUDGET {
            match run_git_bounded_capture(
                canon_ws_root,
                &["rev-parse", "--verify", "HEAD"],
                rem_head.min(Duration::from_millis(60)),
                256,
            ) {
                GitCaptureOutcome::Ok(hb) => String::from_utf8(hb).ok().and_then(|s| {
                    let t = s.trim();
                    (t.len() >= 7 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                        .then(|| t.to_string())
                }),
                _ => None,
            }
        } else {
            None
        }
    };

    GitTrackedFilesSnapshot::from_tracked_files(true, head_sha, files)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdrDriftSummary {
    pub uid: String,
    pub dead_globs: Vec<String>,
    pub broken_citations: Vec<String>,
    pub drifted_symbols: Vec<String>,
    pub high_churn: Option<(usize, String)>,
    pub signal_tags: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SteelmanDriftReport {
    pub by_uid: HashMap<String, AdrDriftSummary>,
    pub bullets: Vec<String>,
    pub scip_timed_out: bool,
    pub scip_timeout_cause: Option<String>,
}

pub struct SteelmanDriftTarget<'a> {
    pub uid: &'a str,
    pub body: &'a str,
    pub valid_from: &'a str,
    pub last_reviewed_at: Option<&'a str>,
    pub path_globs: &'a [String],
    pub exclude_path_globs: &'a [String],
}

fn sanitize_git_pathspec(pat: &str) -> Option<String> {
    let trimmed = pat.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains(':')
        || trimmed.contains('[')
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
        || trimmed.split('/').any(|s| s == "..")
    {
        return None;
    }
    if trimmed.contains('*') || trimmed.contains('?') {
        Some(format!(":(glob){trimmed}"))
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_churn_commits(bytes: &[u8]) -> Vec<(i64, Vec<String>)> {
    let text = String::from_utf8_lossy(bytes);
    let mut commits: Vec<(i64, Vec<String>)> = Vec::new();
    let mut current: Option<(i64, Vec<String>)> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(ts) = line.strip_prefix(COMMIT_MARKER) {
            if let Some(prev) = current.take() {
                commits.push(prev);
            }
            if let Ok(secs) = ts.trim().parse::<i64>() {
                current = Some((secs, Vec::new()));
            }
        } else if let Some((_, ref mut files)) = current {
            let norm = line
                .replace('\\', "/")
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_string();
            if !norm.is_empty() {
                files.push(norm);
            }
        }
    }
    if let Some(last) = current {
        commits.push(last);
    }
    commits
}

fn anchor_secs(iso: &str) -> Option<i64> {
    parse_canonical_utc_sort_key(iso)
        .map(|(s, _)| s)
        .or_else(|| parse_iso_epoch_days(iso).map(|d| d.saturating_mul(86_400)))
}

/// Evaluate bounded codebase-reality drift for up to `MAX_STEELMAN_DRIFT_ADRS` (`3`) matched
/// active ADRs strictly within `deadline`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_steelman_drift_bounded(
    canon_ws_root: &Path,
    git_snap: &GitTrackedFilesSnapshot,
    code_pool_opt: Option<&SqlitePool>,
    namespace: &str,
    effective_egress: &str,
    now_iso: &str,
    expected_euid: u32,
    targets: &[SteelmanDriftTarget<'_>],
    deadline: Instant,
) -> SteelmanDriftReport {
    let mut report = SteelmanDriftReport::default();
    if targets.is_empty() || !git_snap.has_git {
        return report;
    }

    let capped: Vec<&SteelmanDriftTarget<'_>> =
        targets.iter().take(MAX_STEELMAN_DRIFT_ADRS).collect();
    let mut summaries: Vec<AdrDriftSummary> = capped
        .iter()
        .map(|t| AdrDriftSummary {
            uid: t.uid.to_string(),
            ..AdrDriftSummary::default()
        })
        .collect();

    // Stage A: Dead `path_globs` & broken backticked citations (< 2 ms in memory + literal stat).
    for (idx, t) in capped.iter().enumerate() {
        if Instant::now() >= deadline {
            break;
        }
        summaries[idx].dead_globs = find_dead_path_globs(
            t.path_globs,
            t.exclude_path_globs,
            &git_snap.tracked_files,
            canon_ws_root,
            expected_euid,
        )
        .into_iter()
        .collect();

        let mut broken = BTreeSet::new();
        for line in extract_decision_lines(t.body) {
            for_each_inline_backtick_span(line, |span| {
                let Some(cand) = extract_anchored_file_citation_with_dirs(
                    span,
                    &git_snap.tracked_top_dirs,
                    &git_snap.tracked_dirs,
                ) else {
                    return;
                };
                if !workspace_file_or_module_split_exists(&cand, canon_ws_root, expected_euid) {
                    broken.insert(cand);
                }
            });
        }
        summaries[idx].broken_citations = broken.into_iter().take(4).collect();
    }

    // Stage B: Bounded pathspec-filtered non-merge Git churn within shared deadline.
    let today_days = parse_iso_epoch_days(now_iso);
    if let Some(today) = today_days
        && deadline.saturating_duration_since(Instant::now()) >= MIN_CHURN_STAGE_BUDGET
    {
        type ChurnTarget = (usize, i64, String, Vec<String>, Vec<String>);
        let mut earliest: Option<(i64, String)> = None;
        let mut pathspecs: Vec<String> = Vec::new();
        let mut churn_targets: Vec<ChurnTarget> = Vec::new();

        for (idx, t) in capped.iter().enumerate() {
            if t.path_globs.is_empty() {
                continue;
            }
            let (anchor_iso, _) =
                effective_review_anchor_iso(t.valid_from, t.last_reviewed_at, Some(now_iso));
            let Some(ad) = parse_iso_epoch_days(anchor_iso) else {
                continue;
            };
            let age = today.saturating_sub(ad);
            if age < DEFAULT_CHURN_MIN_AGE_DAYS {
                continue;
            }
            let (Some(asecs), Some(aymd)) = (anchor_secs(anchor_iso), extract_iso_ymd_date(anchor_iso))
            else {
                continue;
            };
            let inc_pats: Vec<String> = t
                .path_globs
                .iter()
                .flat_map(|g| match expand_normalized_glob(g) {
                    GlobExpansion::Patterns(ps) => ps,
                    GlobExpansion::Unverifiable => Vec::new(),
                })
                .collect();
            let exc_pats: Vec<String> = t
                .exclude_path_globs
                .iter()
                .flat_map(|g| match expand_normalized_glob(g) {
                    GlobExpansion::Patterns(ps) => ps,
                    GlobExpansion::Unverifiable => Vec::new(),
                })
                .collect();
            let mut added_any = false;
            for pat in &inc_pats {
                if pathspecs.len() >= MAX_STEELMAN_CHURN_GLOBS {
                    break;
                }
                if let Some(ps) = sanitize_git_pathspec(pat) {
                    added_any = true;
                    if !pathspecs.contains(&ps) {
                        pathspecs.push(ps);
                    }
                }
            }
            if added_any {
                if earliest.as_ref().is_none_or(|(d, _)| ad < *d) {
                    earliest = Some((ad, aymd.to_string()));
                }
                churn_targets.push((idx, asecs, aymd.to_string(), inc_pats, exc_pats));
            }
        }

        if !churn_targets.is_empty()
            && !pathspecs.is_empty()
            && let Some((_, earliest_ymd)) = earliest
        {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem >= MIN_STAGE_BUDGET {
                let since_arg = format!("--since={earliest_ymd}T00:00:00Z");
                let mut args: Vec<&str> = vec![
                    "-c",
                    "core.quotePath=false",
                    "log",
                    "--no-merges",
                    &since_arg,
                    "--max-count=100",
                    "--name-only",
                    "--pretty=format:%x1eCORTEX_COMMIT:%ct",
                    "--",
                ];
                for ps in &pathspecs {
                    args.push(ps.as_str());
                }
                if let GitCaptureOutcome::Ok(bytes) = run_git_bounded_capture(
                    canon_ws_root,
                    &args,
                    rem.min(Duration::from_millis(120)),
                    MAX_CHURN_CAPTURE_BYTES,
                ) {
                    let commits = parse_churn_commits(&bytes);
                    for (idx, asecs, aymd, inc_pats, exc_pats) in churn_targets {
                        let count = commits
                            .iter()
                            .filter(|(ts, files)| {
                                *ts > asecs
                                    && files.iter().any(|fp| {
                                        inc_pats.iter().any(|p| glob_matches_path(p, fp))
                                            && !exc_pats.iter().any(|p| glob_matches_path(p, fp))
                                    })
                            })
                            .count();
                        if count >= DEFAULT_CHURN_COMMIT_THRESHOLD {
                            summaries[idx].high_churn = Some((count, aymd));
                        }
                    }
                }
            }
        }
    }

    // Stage C: Bounded `HEAD`-fresh SCIP symbol drift check reusing daemon `code_pool_opt`
    // via `acquire_timeout` and `SqliteDeadlineGuard`. Pre-extract symbol probes first so ADRs
    // with zero cited symbols never acquire SQLite or report spurious `steelman_drift_timeout`.
    if let (Some(code_pool), Some(head_sha)) = (code_pool_opt, git_snap.head_sha.as_deref()) {
        let mut adr_probes: Vec<(usize, BTreeSet<super::scip_probes::SymbolProbe>)> = Vec::new();
        for (idx, t) in capped.iter().enumerate() {
            let mut probes = BTreeSet::new();
            for line in extract_decision_lines(t.body) {
                extract_symbol_probes_from_line_with_dirs(
                    line,
                    &git_snap.tracked_top_dirs,
                    &git_snap.tracked_dirs,
                    &mut probes,
                );
                if probes.len() >= MAX_STEELMAN_SCIP_PROBES {
                    break;
                }
            }
            if !probes.is_empty() {
                adr_probes.push((idx, probes));
            }
        }
        let stage_c_rem = deadline.saturating_duration_since(Instant::now());
        if !adr_probes.is_empty() {
            let mut mark_aborted = |aborted: ScipProbeAborted| match aborted {
                ScipProbeAborted::Timeout => {
                    report.scip_timed_out = true;
                    report.scip_timeout_cause = Some("steelman_drift_timeout".to_string());
                }
                ScipProbeAborted::Busy => {
                    report.scip_timed_out = true;
                    report.scip_timeout_cause = Some("steelman_drift_busy".to_string());
                }
                ScipProbeAborted::Unreadable(_) => {}
            };
            if stage_c_rem < MIN_STAGE_BUDGET {
                mark_aborted(ScipProbeAborted::Timeout);
            } else {
                let acq_budget = stage_c_rem.min(Duration::from_millis(25));
                match code_pool.acquire_timeout(acq_budget) {
                    Ok(Some(conn)) => {
                        let _guard = crate::db::code_search_store::SqliteDeadlineGuard::install(
                            &conn,
                            Some(deadline),
                        );
                        let egress = normalize_retrieval_egress(effective_egress);
                        let meta_match = match query_scip_meta(&conn, namespace) {
                            Ok(Some((idx_sha, _))) => commit_shas_match(&idx_sha, head_sha),
                            Ok(None) => false,
                            Err(ScipMetaError::Aborted(aborted)) => {
                                mark_aborted(aborted);
                                false
                            }
                            Err(ScipMetaError::Other(_)) => false,
                        };
                        let scip_eligible = if !meta_match {
                            false
                        } else if egress == "strictly_local" {
                            true
                        } else {
                            let cloud_ok = match conn.query_row(
                                SQL_HAS_CLOUD_VISIBLE_SCIP,
                                params![namespace],
                                |r| r.get::<_, i64>(0),
                            ) {
                                Ok(v) => v != 0,
                                Err(e) => {
                                    if let Some(aborted) = ScipProbeAborted::from_rusqlite(&e) {
                                        mark_aborted(aborted);
                                    }
                                    false
                                }
                            };
                            if cloud_ok {
                                match conn.query_row(
                                    SQL_HAS_LOCAL_ONLY_SCIP,
                                    params![namespace],
                                    |r| r.get::<_, i64>(0),
                                ) {
                                    Ok(v) => v == 0,
                                    Err(e) => {
                                        if let Some(aborted) = ScipProbeAborted::from_rusqlite(&e) {
                                            mark_aborted(aborted);
                                        }
                                        false
                                    }
                                }
                            } else {
                                false
                            }
                        };

                        if scip_eligible {
                            let mut cache = ScipLookupCache::new(&conn, namespace, egress);
                            let mut total_probes = 0usize;
                            'adr_loop: for (idx, probes) in adr_probes {
                                if total_probes >= MAX_STEELMAN_SCIP_PROBES {
                                    break;
                                }
                                if Instant::now() >= deadline {
                                    mark_aborted(ScipProbeAborted::Timeout);
                                    break;
                                }
                                let mut drifted = BTreeSet::new();
                                for probe in probes {
                                    if total_probes >= MAX_STEELMAN_SCIP_PROBES {
                                        break;
                                    }
                                    if Instant::now() >= deadline {
                                        mark_aborted(ScipProbeAborted::Timeout);
                                        break 'adr_loop;
                                    }
                                    total_probes += 1;
                                    match probe_drifted_display(
                                        &mut cache,
                                        &probe,
                                        &git_snap.tracked_file_stems_lower,
                                    ) {
                                        Ok(Some(display)) => {
                                            drifted.insert(display);
                                        }
                                        Ok(None) => {}
                                        Err(aborted) => {
                                            mark_aborted(aborted);
                                            break 'adr_loop;
                                        }
                                    }
                                }
                                summaries[idx].drifted_symbols =
                                    drifted.into_iter().take(4).collect();
                            }
                        }
                    }
                    Ok(None) => mark_aborted(ScipProbeAborted::Busy),
                    Err(err)
                        if crate::db::code_search_store::is_sqlite_interrupted_or_busy(&err) =>
                    {
                        mark_aborted(ScipProbeAborted::Busy);
                    }
                    Err(_) => {}
                }
            }
        }
    }

    // Format capped `[Codebase Drift: <UID>]` bullets (`<= 3`, `<= 160` chars each).
    for mut sum in summaries {
        let mut parts: Vec<String> = Vec::new();
        if !sum.dead_globs.is_empty() {
            sum.signal_tags.push("dead path_globs".to_string());
            let sample: Vec<&str> = sum.dead_globs.iter().take(2).map(String::as_str).collect();
            parts.push(format!("dead path_globs ({})", sample.join(", ")));
        }
        if !sum.broken_citations.is_empty() {
            sum.signal_tags.push("broken file citations".to_string());
            let sample: Vec<&str> = sum
                .broken_citations
                .iter()
                .take(2)
                .map(String::as_str)
                .collect();
            parts.push(format!("broken citations ({})", sample.join(", ")));
        }
        if !sum.drifted_symbols.is_empty() {
            sum.signal_tags.push("drifted SCIP symbols".to_string());
            let sample: Vec<&str> = sum
                .drifted_symbols
                .iter()
                .take(2)
                .map(String::as_str)
                .collect();
            parts.push(format!("drifted symbols ({})", sample.join(", ")));
        }
        if let Some((cnt, ref since)) = sum.high_churn {
            sum.signal_tags.push("high scoped churn".to_string());
            parts.push(format!("{cnt} commits since {since}"));
        }
        if !parts.is_empty() {
            if report.bullets.len() < MAX_STEELMAN_DRIFT_BULLETS {
                let raw = format!("[Codebase Drift: {}] {}", sum.uid, parts.join("; "));
                report.bullets.push(truncate_utf8_word_boundary_ellipsis(
                    &raw,
                    MAX_STEELMAN_DRIFT_BULLET_CHARS,
                ));
            }
            report.by_uid.insert(sum.uid.clone(), sum);
        }
    }

    report
}
