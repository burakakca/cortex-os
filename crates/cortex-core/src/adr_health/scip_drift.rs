//! Freshness-gated (`scip_meta.commit_sha == HEAD`) SCIP symbol drift detection
//! (`ADR_DRIFTED_SYMBOLS`) using bounded 3-column B-tree seeks, deadline-guarded queries,
//! and fail-closed `local_only` isolation.

#![forbid(unsafe_code)]

use super::citations::extract_decision_lines;
pub(super) use super::scip_lookup::{ScipLookupCache, ScipProbeAborted, commit_shas_match};
#[cfg(test)]
pub(super) use super::scip_lookup::{
    SQL_FIND_SCIP_DEF_BY_LOWER_DN, SQL_FIND_SCIP_DEF_IN_FILE_BY_LOWER_DN,
    SQL_FIND_SCIP_OUTGOING_REL_BY_LOWER_DN, SQL_HAS_SCIP_OWNER_DEF,
};
use super::scip_lookup::{
    SQL_HAS_CLOUD_VISIBLE_SCIP, SQL_HAS_LOCAL_ONLY_SCIP, ScipMetaError, is_ascii_hex,
    probe_drifted_display, query_scip_meta as query_scip_meta_classified,
};
use super::scip_probes::extract_symbol_probes_from_line_with_dirs;
use super::sqlite_ro::{OpenRoBoundedOutcome, open_sqlite_readonly_wal_safe_bounded};
use super::workspace_files::{GitCaptureOutcome, OpenRoOutcome, WorkspaceContext, run_git_bounded_capture};
use super::{
    AdrHealthConfig, AdrHealthError, AdrHealthFinding, AdrHealthSeverity,
    CODE_ADR_DRIFTED_SYMBOLS, CODE_ADR_SCIP_CHECK_INCOMPLETE, ParsedLocalAdr, ScipHealthStatus,
};
use crate::db::code_search_store::SqliteDeadlineGuard;
use crate::retrieval::normalize_retrieval_egress;
use rusqlite::params;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

const GIT_HEAD_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_GIT_HEAD_BYTES: usize = 256;
const MAX_CANDIDATES_PER_ADR: usize = 32;
const MAX_TOTAL_CANDIDATES: usize = 512;
const MAX_DRIFTED_REPORTED: usize = 10;

#[cfg(debug_assertions)]
pub(crate) const DEFAULT_ADR_HEALTH_SCIP_DEADLINE: Duration = Duration::from_millis(5000);
#[cfg(not(debug_assertions))]
pub(crate) const DEFAULT_ADR_HEALTH_SCIP_DEADLINE: Duration = Duration::from_millis(2000);

pub(crate) struct ScipDriftOutcome {
    pub(crate) status: ScipHealthStatus,
    pub(crate) detail: Option<String>,
    pub(crate) findings: Vec<AdrHealthFinding>,
    pub(crate) scip_timed_out: bool,
    pub(crate) scip_timeout_cause: Option<String>,
}

impl ScipDriftOutcome {
    fn clean(
        status: ScipHealthStatus,
        detail: Option<String>,
        findings: Vec<AdrHealthFinding>,
    ) -> Self {
        Self {
            status,
            detail,
            findings,
            scip_timed_out: false,
            scip_timeout_cause: None,
        }
    }

    fn aborted(
        has_active_sealed: bool,
        aborted: ScipProbeAborted,
        mut findings: Vec<AdrHealthFinding>,
        detail: String,
    ) -> Self {
        match aborted {
            ScipProbeAborted::Unreadable(msg) => {
                return Self::clean(ScipHealthStatus::Unreadable, Some(msg), findings);
            }
            ScipProbeAborted::Timeout | ScipProbeAborted::Busy if !has_active_sealed => {
                return Self::clean(ScipHealthStatus::Unreadable, Some(detail), findings);
            }
            ScipProbeAborted::Timeout | ScipProbeAborted::Busy => {}
        }
        let cause = match aborted {
            ScipProbeAborted::Timeout => "adr_health_scip_timeout",
            ScipProbeAborted::Busy => "adr_health_scip_busy",
            ScipProbeAborted::Unreadable(_) => unreachable!(),
        };
        findings.push(AdrHealthFinding {
            code: CODE_ADR_SCIP_CHECK_INCOMPLETE.to_string(),
            severity: AdrHealthSeverity::Warning,
            uid: None,
            related_uid: None,
            path: None,
            message: format!(
                "SCIP drift verification aborted ({cause}): {detail}; re-run when cortex_code.sqlite is idle"
            ),
        });
        Self {
            status: ScipHealthStatus::Unreadable,
            detail: Some(detail),
            findings,
            scip_timed_out: true,
            scip_timeout_cause: Some(cause.to_string()),
        }
    }
}

pub(super) fn query_scip_meta(
    conn: &rusqlite::Connection,
    namespace: &str,
) -> Result<Option<(String, String)>, String> {
    query_scip_meta_classified(conn, namespace).map_err(|e| match e {
        ScipMetaError::Aborted(ScipProbeAborted::Timeout) => {
            "scip_meta query interrupted by deadline".to_string()
        }
        ScipMetaError::Aborted(ScipProbeAborted::Busy) => {
            "scip_meta query blocked by busy lock".to_string()
        }
        ScipMetaError::Aborted(ScipProbeAborted::Unreadable(msg)) | ScipMetaError::Other(msg) => {
            msg
        }
    })
}

pub(super) fn resolve_git_head_sha(ws_root: &std::path::Path) -> Option<String> {
    let GitCaptureOutcome::Ok(bytes) = run_git_bounded_capture(
        ws_root,
        &["rev-parse", "--verify", "HEAD"],
        GIT_HEAD_TIMEOUT,
        MAX_GIT_HEAD_BYTES,
    ) else {
        return None;
    };
    let s = String::from_utf8(bytes).ok()?;
    let trimmed = s.trim();
    (trimmed.len() >= 7 && is_ascii_hex(trimmed)).then(|| trimmed.to_string())
}

pub(crate) fn check_scip_symbol_drift(
    adrs: &[ParsedLocalAdr],
    ws_ctx: &WorkspaceContext,
    config: &AdrHealthConfig,
) -> Result<ScipDriftOutcome, AdrHealthError> {
    if !ws_ctx.has_git {
        return Ok(ScipDriftOutcome::clean(
            ScipHealthStatus::HeadUnavailable,
            Some("not a Git repository; SCIP freshness check skipped".to_string()),
            Vec::new(),
        ));
    }
    let Some(head_sha) = resolve_git_head_sha(&ws_ctx.canon_ws_root) else {
        return Ok(ScipDriftOutcome::clean(
            ScipHealthStatus::HeadUnavailable,
            Some("Git HEAD unavailable; SCIP freshness check skipped".to_string()),
            Vec::new(),
        ));
    };
    check_scip_symbol_drift_for_head_with_deadline(
        adrs,
        ws_ctx,
        config,
        &head_sha,
        Instant::now() + DEFAULT_ADR_HEALTH_SCIP_DEADLINE,
    )
}

#[cfg(test)]
pub(super) fn check_scip_symbol_drift_with_deadline(
    adrs: &[ParsedLocalAdr],
    ws_ctx: &WorkspaceContext,
    config: &AdrHealthConfig,
    deadline: Instant,
) -> Result<ScipDriftOutcome, AdrHealthError> {
    if !ws_ctx.has_git {
        return Ok(ScipDriftOutcome::clean(
            ScipHealthStatus::HeadUnavailable,
            Some("not a Git repository; SCIP freshness check skipped".to_string()),
            Vec::new(),
        ));
    }
    let Some(head_sha) = resolve_git_head_sha(&ws_ctx.canon_ws_root) else {
        return Ok(ScipDriftOutcome::clean(
            ScipHealthStatus::HeadUnavailable,
            Some("Git HEAD unavailable; SCIP freshness check skipped".to_string()),
            Vec::new(),
        ));
    };
    check_scip_symbol_drift_for_head_with_deadline(adrs, ws_ctx, config, &head_sha, deadline)
}

fn check_scip_symbol_drift_for_head_with_deadline(
    adrs: &[ParsedLocalAdr],
    ws_ctx: &WorkspaceContext,
    config: &AdrHealthConfig,
    head_sha: &str,
    deadline: Instant,
) -> Result<ScipDriftOutcome, AdrHealthError> {
    let Some(code_db_path) = config.code_db_path.as_deref() else {
        return Ok(ScipDriftOutcome::clean(
            ScipHealthStatus::Absent,
            None,
            Vec::new(),
        ));
    };

    let has_active_sealed =
        ws_ctx.docs_adr_present && adrs.iter().any(|adr| adr.is_active_sealed);
    let conn = match open_sqlite_readonly_wal_safe_bounded(
        code_db_path,
        config.expected_euid,
        config.allow_shm_create,
        Some(deadline),
    ) {
        OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Opened(c)) => c,
        OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Absent) => {
            return Ok(ScipDriftOutcome::clean(
                ScipHealthStatus::Absent,
                None,
                Vec::new(),
            ));
        }
        OpenRoBoundedOutcome::Outcome(OpenRoOutcome::SandboxRestricted(msg)) => {
            return Ok(ScipDriftOutcome::clean(
                ScipHealthStatus::SandboxRestricted,
                Some(msg),
                Vec::new(),
            ));
        }
        OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Unreadable(msg)) => {
            return Ok(ScipDriftOutcome::clean(
                ScipHealthStatus::Unreadable,
                Some(msg),
                Vec::new(),
            ));
        }
        OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Tamper(msg)) => {
            return Err(AdrHealthError::Tamper(msg));
        }
        OpenRoBoundedOutcome::TimedOut(msg) => {
            return Ok(ScipDriftOutcome::aborted(
                has_active_sealed,
                ScipProbeAborted::Timeout,
                Vec::new(),
                msg,
            ));
        }
        OpenRoBoundedOutcome::Busy(msg) => {
            return Ok(ScipDriftOutcome::aborted(
                has_active_sealed,
                ScipProbeAborted::Busy,
                Vec::new(),
                msg,
            ));
        }
    };

    let _deadline_guard = SqliteDeadlineGuard::install(&conn, Some(deadline));

    let Some((indexed_sha, _indexed_at)) = (match query_scip_meta_classified(&conn, &config.namespace) {
        Ok(m) => m,
        Err(ScipMetaError::Aborted(aborted)) => {
            return Ok(ScipDriftOutcome::aborted(
                has_active_sealed,
                aborted,
                Vec::new(),
                "scip_meta lookup aborted before completing".to_string(),
            ));
        }
        Err(ScipMetaError::Other(msg)) => {
            return Ok(ScipDriftOutcome::clean(
                ScipHealthStatus::Unreadable,
                Some(msg),
                Vec::new(),
            ));
        }
    }) else {
        return Ok(ScipDriftOutcome::clean(
            ScipHealthStatus::NotIndexed,
            None,
            Vec::new(),
        ));
    };

    if !commit_shas_match(&indexed_sha, head_sha) {
        let idx_short: String = indexed_sha.trim().chars().take(10).collect();
        let head_short: String = head_sha.chars().take(10).collect();
        return Ok(ScipDriftOutcome::clean(
            ScipHealthStatus::StaleSkipped,
            Some(format!(
                "scip_stale_skipped: indexed={idx_short} != HEAD={head_short}; run `cortex scip index`"
            )),
            Vec::new(),
        ));
    }

    let egress = normalize_retrieval_egress(&config.effective_egress);
    if egress != "strictly_local" {
        let has_cloud = match conn.query_row(
            SQL_HAS_CLOUD_VISIBLE_SCIP,
            params![&config.namespace],
            |r| r.get::<_, i64>(0),
        ) {
            Ok(v) => v != 0,
            Err(e) => {
                if let Some(aborted) = ScipProbeAborted::from_rusqlite(&e) {
                    return Ok(ScipDriftOutcome::aborted(
                        has_active_sealed,
                        aborted,
                        Vec::new(),
                        format!("cloud-visible SCIP probe aborted: {e}"),
                    ));
                }
                return Ok(ScipDriftOutcome::clean(
                    ScipHealthStatus::Unreadable,
                    Some(format!("failed probing cloud-visible SCIP rows: {e}")),
                    Vec::new(),
                ));
            }
        };
        if !has_cloud {
            return Ok(ScipDriftOutcome::clean(
                ScipHealthStatus::LocalOnlySkipped,
                Some(
                    "scip_local_only_skipped: 0 cloud-visible SCIP symbols under cloud_llm"
                        .to_string(),
                ),
                Vec::new(),
            ));
        }
        let has_local_only = match conn.query_row(
            SQL_HAS_LOCAL_ONLY_SCIP,
            params![&config.namespace],
            |r| r.get::<_, i64>(0),
        ) {
            Ok(v) => v != 0,
            Err(e) => {
                if let Some(aborted) = ScipProbeAborted::from_rusqlite(&e) {
                    return Ok(ScipDriftOutcome::aborted(
                        has_active_sealed,
                        aborted,
                        Vec::new(),
                        format!("local_only SCIP probe aborted: {e}"),
                    ));
                }
                return Ok(ScipDriftOutcome::clean(
                    ScipHealthStatus::Unreadable,
                    Some(format!("failed probing local_only SCIP rows: {e}")),
                    Vec::new(),
                ));
            }
        };
        if has_local_only {
            return Ok(ScipDriftOutcome::clean(
                ScipHealthStatus::PartialLocalOnlySkipped,
                Some(
                    "scip_partial_local_only_skipped: local_only SCIP symbols hidden under cloud_llm; verify under strictly_local"
                        .to_string(),
                ),
                Vec::new(),
            ));
        }
    }

    let mut cache = ScipLookupCache::new(&conn, &config.namespace, egress);
    let mut total_probes = 0usize;
    let mut probes_truncated = false;
    let mut findings = Vec::new();

    for adr in adrs {
        if !adr.is_active_sealed {
            continue;
        }
        if Instant::now() >= deadline {
            return Ok(ScipDriftOutcome::aborted(
                has_active_sealed,
                ScipProbeAborted::Timeout,
                findings,
                "SCIP symbol drift deadline exceeded".to_string(),
            ));
        }
        if total_probes >= MAX_TOTAL_CANDIDATES {
            probes_truncated = true;
            break;
        }
        let mut probes = BTreeSet::new();
        for line in extract_decision_lines(&adr.parsed_body) {
            extract_symbol_probes_from_line_with_dirs(
                line,
                &ws_ctx.tracked_top_dirs,
                &ws_ctx.tracked_dirs,
                &mut probes,
            );
            if probes.len() >= MAX_CANDIDATES_PER_ADR {
                break;
            }
        }
        let mut drifted = BTreeSet::new();
        for probe in probes.into_iter().take(MAX_CANDIDATES_PER_ADR) {
            if Instant::now() >= deadline {
                return Ok(ScipDriftOutcome::aborted(
                    has_active_sealed,
                    ScipProbeAborted::Timeout,
                    findings,
                    "SCIP symbol drift deadline exceeded mid-ADR".to_string(),
                ));
            }
            if total_probes >= MAX_TOTAL_CANDIDATES {
                probes_truncated = true;
                break;
            }
            total_probes += 1;
            match probe_drifted_display(&mut cache, &probe, &ws_ctx.tracked_file_stems_lower) {
                Ok(Some(display)) => {
                    drifted.insert(display);
                }
                Ok(None) => {}
                Err(aborted) => {
                    return Ok(ScipDriftOutcome::aborted(
                        has_active_sealed,
                        aborted,
                        findings,
                        "SCIP symbol probe interrupted or busy mid-ADR".to_string(),
                    ));
                }
            }
        }

        if !drifted.is_empty() {
            let shown: Vec<String> = drifted.iter().take(MAX_DRIFTED_REPORTED).cloned().collect();
            let extra = drifted.len().saturating_sub(shown.len());
            let suffix = if extra > 0 {
                format!(" (+{extra} more)")
            } else {
                String::new()
            };
            findings.push(AdrHealthFinding {
                code: CODE_ADR_DRIFTED_SYMBOLS.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(adr.uid.clone()),
                related_uid: None,
                path: Some(adr.rel_path.clone()),
                message: format!(
                    "cited symbol(s) missing from fresh SCIP index: {}{}",
                    shown.join(", "),
                    suffix
                ),
            });
        }
    }

    let mut detail = format!(
        "scip_fresh: commit={}",
        head_sha.chars().take(10).collect::<String>()
    );
    if probes_truncated {
        detail.push_str(&format!(
            "; symbol probe cap reached ({MAX_TOTAL_CANDIDATES})"
        ));
    }

    Ok(ScipDriftOutcome::clean(
        ScipHealthStatus::Fresh,
        Some(detail),
        findings,
    ))
}
