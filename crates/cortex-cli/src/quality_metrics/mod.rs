//! Layer 5 Opt-In Local Quality Telemetry (`$CORTEX_HOME/metrics.jsonl`) &
//! `cortex stats quality` Summarizer (`Wave 2`).
//!
//! Guarantees:
//! - Strictly local (`0` network/cloud egress), `0600` regular files, `O_NOFOLLOW`.
//! - Hard ring-buffer cap (`MAX_METRICS_FILE_BYTES = 2 MiB`) with atomic rotation to `.jsonl.prev`.
//! - Fails silent (no-op) on `EPERM` or read-only sandboxes so hooks NEVER fail due to metrics I/O.
//! - Debug builds skip the default `$HOME/.cortex` unless `CORTEX_LOCAL_METRICS=1` or an explicit
//!   non-default `CORTEX_HOME` is set (`DF-314-08`).

#![forbid(unsafe_code)]

pub mod hitl_stats;
mod summarize;
#[cfg(test)]
mod tests;

pub use hitl_stats::{UgateHitlStatsReport, query_ugate_hitl_stats_readonly};
pub use summarize::{
    RECALL_P95_ALERT_THRESHOLD_MS, ZERO_MCP_ADVISORY_MIN_RECALLS, summarize_metrics_file_nofollow,
    summarize_metrics_file_nofollow_with_options,
};

use crate::commands::common::{
    resolve_canonical_preserving_tail, resolve_cortex_home_dir, resolve_home_dir_opt,
};
use crate::harnesses::io_safe::HARNESS_O_NOFOLLOW;
use crate::ipc::current_euid;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const METRICS_JSONL_FILENAME: &str = "metrics.jsonl";
pub const MAX_METRICS_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub(crate) const MAX_READ_METRICS_LINES: usize = 50_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QualityMetricEvent {
    pub ts_unix: u64,
    /// `"pre_invocation"`, `"pre_tool_use"`, `"stop"`, `"transcript_sync_completed"`, or `"mcp_tool"`.
    pub event_kind: String,
    pub harness: String,
    pub latency_ms: f64,
    #[serde(default)]
    pub fastpath_skipped: bool,
    #[serde(default)]
    pub active_count: usize,
    #[serde(default)]
    pub revoked_count: usize,
    #[serde(default)]
    pub scip_count: usize,
    #[serde(default)]
    pub active_truncated: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub code_db_timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_db_timeout_cause: Option<String>,
    #[serde(default)]
    pub tokens_est: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_violations: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_continue: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_sync_outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_sync_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_sync_accepted: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_sha: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualityStatsReport {
    pub metrics_path: String,
    pub days: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_build_version: Option<String>,
    #[serde(default)]
    pub excluded_other_builds: usize,
    pub total_events: usize,
    pub pre_invocation_calls: usize,
    pub pre_invocation_fastpath_skips: usize,
    pub fastpath_skip_rate: f64,
    pub pre_invocation_abstentions: usize,
    #[serde(default)]
    pub pre_invocation_dedup_suppressed: usize,
    #[serde(default)]
    pub pre_invocation_ipc_errors: usize,
    /// IPC error/timeout rate over non-skipped PreInvocation calls (`Step 6`).
    #[serde(default)]
    pub pre_invocation_ipc_error_rate: f64,
    #[serde(default)]
    pub pre_invocation_code_db_timeouts: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scip_timeout_causes: BTreeMap<String, usize>,
    #[serde(default)]
    pub pre_invocation_emitted: usize,
    #[serde(default)]
    pub pre_invocation_emitted_with_active: usize,
    #[serde(default)]
    pub pre_invocation_emitted_scip_only: usize,
    #[serde(default)]
    pub pre_invocation_emitted_revoked_only: usize,
    #[serde(default)]
    pub pre_invocation_offline_fallbacks: usize,
    #[serde(default)]
    pub pre_invocation_emitted_tokens_mean: f64,
    #[serde(default)]
    pub pre_invocation_outcomes: BTreeMap<String, usize>,
    pub abstention_rate: f64,
    pub active_truncation_rate: f64,
    pub latency_ms_p50: f64,
    pub latency_ms_p95: f64,
    #[serde(default)]
    pub pre_invocation_fastpath_latency_ms_p50: f64,
    #[serde(default)]
    pub pre_invocation_fastpath_latency_ms_p95: f64,
    #[serde(default)]
    pub pre_invocation_recall_latency_ms_p50: f64,
    #[serde(default)]
    pub pre_invocation_recall_latency_ms_p95: f64,
    pub pre_tool_calls: usize,
    pub pre_tool_denials: usize,
    pub pre_tool_denial_rate: f64,
    #[serde(default)]
    pub pre_tool_latency_ms_p95: f64,
    pub top_denial_rules: BTreeMap<String, usize>,
    #[serde(default)]
    pub stop_calls: usize,
    #[serde(default)]
    pub stop_continue_calls: usize,
    #[serde(default)]
    pub stop_violation_calls: usize,
    #[serde(default)]
    pub stop_total_violations: usize,
    #[serde(default)]
    pub stop_latency_ms_p95: f64,
    #[serde(default)]
    pub stop_outcomes: BTreeMap<String, usize>,
    #[serde(default)]
    pub stop_transcript_sync_outcomes: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stop_transcript_sync_details: BTreeMap<String, usize>,
    #[serde(default)]
    pub stop_transcript_sync_accepted_total: usize,
    #[serde(default)]
    pub transcript_sync_completed_calls: usize,
    #[serde(default)]
    pub transcript_sync_completed_outcomes: BTreeMap<String, usize>,
    #[serde(default)]
    pub transcript_sync_completed_accepted_total: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ugate_hitl_stats: Option<UgateHitlStatsReport>,
    pub mcp_calls: usize,
    #[serde(default)]
    pub mcp_errors: usize,
    #[serde(default)]
    pub mcp_error_rate: f64,
    #[serde(default)]
    pub mcp_code_db_timeouts: usize,
    #[serde(default)]
    pub mcp_latency_ms_p50: f64,
    #[serde(default)]
    pub mcp_latency_ms_p95: f64,
    pub mcp_tools_breakdown: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mcp_errors_breakdown: BTreeMap<String, usize>,
    pub by_harness: BTreeMap<String, usize>,
    pub alerts: Vec<String>,
    #[serde(default)]
    pub advisories: Vec<String>,
}

/// Shared sibling path for the rotated ring-buffer file (`metrics.jsonl` -> `metrics.jsonl.prev`).
pub fn prev_metrics_path(path: &Path) -> PathBuf {
    path.with_extension("jsonl.prev")
}

/// Parse rendered `<cortex_context_...>` XML for telemetry counts and active-decision truncation.
/// Shared single source of truth across hook and MCP paths (`P0.2` / `DF-Q6`, `Step 6`: relies
/// strictly on explicit XML `truncated="true"`, never naive `.contains("...")` which false-fired
/// on literal `...` inside ADR prose such as `dir/...` or `[1.0, 0.0, ...]`).
pub fn inspect_recall_xml_metrics(xml: &str) -> (usize, usize, usize, bool, usize) {
    let active = xml.matches("<node ").count();
    let revoked = xml.matches("<decision ").count();
    let scip = xml.matches("<symbol ").count();
    let active_section = xml
        .split_once("<active_decisions>")
        .and_then(|(_, rest)| rest.split_once("</active_decisions>"))
        .map_or("", |(sec, _)| sec);
    let truncated = active > 0
        && active_section.match_indices("<node ").any(|(pos, _)| {
            active_section[pos..]
                .split_once('>')
                .is_some_and(|(open_tag, _)| open_tag.contains("truncated=\"true\""))
        });
    let tokens_est = cortex_core::estimate_bpe_tokens(xml);
    (active, revoked, scip, truncated, tokens_est)
}

pub fn record_pre_tool_metric(harness: &str, latency_ms: f64, denied_rule_id: Option<String>) {
    record_quality_metric_best_effort(QualityMetricEvent {
        ts_unix: current_unix_secs(),
        event_kind: "pre_tool_use".to_string(),
        harness: harness.to_string(),
        latency_ms,
        fastpath_skipped: false,
        active_count: 0,
        revoked_count: 0,
        scip_count: 0,
        active_truncated: false,
        code_db_timed_out: false,
        code_db_timeout_cause: None,
        tokens_est: 0,
        denied_rule_id,
        mcp_tool_name: None,
        outcome_kind: None,
        stop_violations: None,
        stop_continue: None,
        transcript_sync_outcome: None,
        transcript_sync_detail: None,
        transcript_sync_accepted: None,
        build_version: Some(crate::CORTEX_BUILD_VERSION.to_string()),
        git_sha: Some(crate::CORTEX_GIT_SHA.to_string()),
    });
}

pub fn record_pre_invocation_metric(
    harness: &str,
    latency_ms: f64,
    fastpath_skipped: bool,
    outcome_kind: &str,
    xml_opt: Option<&str>,
) {
    record_pre_invocation_metric_with_code_db_timeout(
        harness,
        latency_ms,
        fastpath_skipped,
        outcome_kind,
        xml_opt,
        false,
    );
}

pub fn record_pre_invocation_metric_with_code_db_timeout(
    harness: &str,
    latency_ms: f64,
    fastpath_skipped: bool,
    outcome_kind: &str,
    xml_opt: Option<&str>,
    code_db_timed_out: bool,
) {
    record_pre_invocation_metric_with_code_db_cause(
        harness,
        latency_ms,
        fastpath_skipped,
        outcome_kind,
        xml_opt,
        code_db_timed_out,
        None,
    );
}

pub fn record_pre_invocation_metric_with_code_db_cause(
    harness: &str,
    latency_ms: f64,
    fastpath_skipped: bool,
    outcome_kind: &str,
    xml_opt: Option<&str>,
    code_db_timed_out: bool,
    code_db_timeout_cause: Option<&str>,
) {
    let (active_count, revoked_count, scip_count, active_truncated, tokens_est) =
        xml_opt.map_or((0, 0, 0, false, 0), inspect_recall_xml_metrics);
    record_quality_metric_best_effort(QualityMetricEvent {
        ts_unix: current_unix_secs(),
        event_kind: "pre_invocation".to_string(),
        harness: harness.to_string(),
        latency_ms,
        fastpath_skipped,
        active_count,
        revoked_count,
        scip_count,
        active_truncated,
        code_db_timed_out,
        code_db_timeout_cause: code_db_timed_out
            .then_some(code_db_timeout_cause)
            .flatten()
            .map(ToOwned::to_owned),
        tokens_est,
        denied_rule_id: None,
        mcp_tool_name: None,
        outcome_kind: Some(outcome_kind.to_string()),
        stop_violations: None,
        stop_continue: None,
        transcript_sync_outcome: None,
        transcript_sync_detail: None,
        transcript_sync_accepted: None,
        build_version: Some(crate::CORTEX_BUILD_VERSION.to_string()),
        git_sha: Some(crate::CORTEX_GIT_SHA.to_string()),
    });
}

pub fn record_stop_metric(
    harness: &str,
    latency_ms: f64,
    violations: usize,
    stop_continue: bool,
    outcome_kind: &str,
    transcript_sync_outcome: Option<&str>,
    transcript_sync_accepted: Option<usize>,
) {
    record_stop_metric_with_detail(
        harness,
        latency_ms,
        violations,
        stop_continue,
        outcome_kind,
        transcript_sync_outcome,
        transcript_sync_accepted,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn record_stop_metric_with_detail(
    harness: &str,
    latency_ms: f64,
    violations: usize,
    stop_continue: bool,
    outcome_kind: &str,
    transcript_sync_outcome: Option<&str>,
    transcript_sync_accepted: Option<usize>,
    transcript_sync_detail: Option<&str>,
) {
    record_quality_metric_best_effort(QualityMetricEvent {
        ts_unix: current_unix_secs(),
        event_kind: "stop".to_string(),
        harness: harness.to_string(),
        latency_ms,
        fastpath_skipped: false,
        active_count: 0,
        revoked_count: 0,
        scip_count: 0,
        active_truncated: false,
        code_db_timed_out: false,
        code_db_timeout_cause: None,
        tokens_est: 0,
        denied_rule_id: None,
        mcp_tool_name: None,
        outcome_kind: Some(outcome_kind.to_string()),
        stop_violations: Some(violations),
        stop_continue: Some(stop_continue),
        transcript_sync_outcome: transcript_sync_outcome.map(ToOwned::to_owned),
        transcript_sync_detail: transcript_sync_detail.map(ToOwned::to_owned),
        transcript_sync_accepted,
        build_version: Some(crate::CORTEX_BUILD_VERSION.to_string()),
        git_sha: Some(crate::CORTEX_GIT_SHA.to_string()),
    });
}

/// Record completion telemetry for an asynchronous background transcript ingestion job.
pub fn record_transcript_sync_completed(
    harness: &str,
    latency_ms: f64,
    outcome: &str,
    accepted_count: usize,
) {
    record_quality_metric_best_effort(QualityMetricEvent {
        ts_unix: current_unix_secs(),
        event_kind: "transcript_sync_completed".to_string(),
        harness: harness.to_string(),
        latency_ms,
        fastpath_skipped: false,
        active_count: 0,
        revoked_count: 0,
        scip_count: 0,
        active_truncated: false,
        code_db_timed_out: false,
        code_db_timeout_cause: None,
        tokens_est: 0,
        denied_rule_id: None,
        mcp_tool_name: None,
        outcome_kind: Some(outcome.to_string()),
        stop_violations: None,
        stop_continue: None,
        transcript_sync_outcome: Some(outcome.to_string()),
        transcript_sync_detail: None,
        transcript_sync_accepted: Some(accepted_count),
        build_version: Some(crate::CORTEX_BUILD_VERSION.to_string()),
        git_sha: Some(crate::CORTEX_GIT_SHA.to_string()),
    });
}

/// Build a `QualityMetricEvent` from an MCP `tools/call` JSON-RPC reply payload.
pub(crate) fn build_mcp_tool_metric_event(
    tool_name: &str,
    reply: &serde_json::Value,
    latency_ms: f64,
) -> QualityMetricEvent {
    let (
        active_count,
        revoked_count,
        scip_count,
        active_truncated,
        tokens_est,
        code_db_timed_out,
        code_db_timeout_cause,
    ) = if tool_name == "recall_context" {
        let sc = reply.pointer("/result/structuredContent");
        let text = reply
            .pointer("/result/content/0/text")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let active = sc
            .and_then(|v| v.get("matched_nodes"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as usize;
        let revoked = sc
            .and_then(|v| v.get("revoked_count"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as usize;
        let scip = sc
            .and_then(|v| v.get("code_symbols_count"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as usize;
        let timed_out = sc
            .and_then(|v| v.get("code_db_timed_out"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let timeout_cause = timed_out
            .then(|| {
                sc.and_then(|v| v.get("code_db_timeout_cause"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            })
            .flatten();
        let (_, _, _, trunc, tokens_est) = inspect_recall_xml_metrics(text);
        (
            active,
            revoked,
            scip,
            active > 0 && trunc,
            tokens_est,
            timed_out,
            timeout_cause,
        )
    } else {
        (0, 0, 0, false, 0, false, None)
    };
    let denied_rule_id = reply
        .get("error")
        .filter(|e| !e.is_null())
        .and_then(|e| {
            e.pointer("/data/code")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| {
                    e.get("code")
                        .and_then(serde_json::Value::as_i64)
                        .map(|c| format!("jsonrpc_{c}"))
                })
                .or_else(|| Some("mcp_error".to_string()))
        })
        .or_else(|| {
            reply
                .pointer("/result/isError")
                .and_then(serde_json::Value::as_bool)
                .filter(|&is_err| is_err)
                .map(|_| "mcp_tool_is_error".to_string())
        });
    QualityMetricEvent {
        ts_unix: current_unix_secs(),
        event_kind: "mcp_tool".to_string(),
        harness: "mcp-stdio".to_string(),
        latency_ms,
        fastpath_skipped: false,
        active_count,
        revoked_count,
        scip_count,
        active_truncated,
        code_db_timed_out,
        code_db_timeout_cause,
        tokens_est,
        denied_rule_id,
        mcp_tool_name: Some(tool_name.to_string()),
        outcome_kind: None,
        stop_violations: None,
        stop_continue: None,
        transcript_sync_outcome: None,
        transcript_sync_detail: None,
        transcript_sync_accepted: None,
        build_version: Some(crate::CORTEX_BUILD_VERSION.to_string()),
        git_sha: Some(crate::CORTEX_GIT_SHA.to_string()),
    }
}

/// Best-effort local metric recorder for MCP `tools/call` dispatches (`mcp-stdio`).
pub fn record_mcp_tool_metric(tool_name: &str, reply: &serde_json::Value, latency_ms: f64) {
    record_quality_metric_best_effort(build_mcp_tool_metric_event(tool_name, reply, latency_ms));
}

pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn default_metrics_jsonl_path() -> PathBuf {
    resolve_cortex_home_dir().join(METRICS_JSONL_FILENAME)
}

fn ensure_private_parent_dir(path: &Path, euid: u32) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    match fs::symlink_metadata(parent) {
        Ok(m) if !m.file_type().is_symlink() && m.is_dir() && m.uid() == euid => Ok(()),
        Ok(_) => Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "metrics parent dir failed non-symlink/UID check",
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// RAII wrapper around an exclusively `flock`-locked metrics rotation lockfile that calls
/// `File::unlock()` (`flock(LOCK_UN)`) explicitly on drop so concurrent child spawns cannot keep
/// the advisory lock pinned on an inherited open file description.
struct MetricsRotationLock(fs::File);

impl Drop for MetricsRotationLock {
    fn drop(&mut self) {
        while matches!(
            self.0.unlock(),
            Err(err) if err.kind() == ErrorKind::Interrupted
        ) {}
    }
}

fn metrics_rotation_lock_path(path: &Path) -> PathBuf {
    path.with_extension("lock")
}

/// Serialize `metrics.jsonl` -> `metrics.jsonl.prev` rotation across concurrent hook and worker
/// writers using a bounded non-blocking OS `flock`, re-checking file size under lock and refusing
/// symlinked targets. Performs a single atomic `rename` without pre-unlinking `.prev`.
fn rotate_metrics_file_locked(path: &Path, euid: u32) -> io::Result<()> {
    let prev = prev_metrics_path(path);
    if prev == path {
        return Ok(());
    }
    let lock_path = metrics_rotation_lock_path(path);
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(HARNESS_O_NOFOLLOW)
        .open(&lock_path)?;
    let lock_meta = lock_file.metadata()?;
    if !lock_meta.file_type().is_file() || lock_meta.uid() != euid {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "metrics rotation lock failed regular/UID check",
        ));
    }

    let mut locked = false;
    for attempt in 0..4u8 {
        match lock_file.try_lock() {
            Ok(()) => {
                locked = true;
                break;
            }
            Err(fs::TryLockError::WouldBlock) => {
                if attempt < 3 {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            Err(fs::TryLockError::Error(e)) => return Err(e),
        }
    }
    if !locked {
        // Another process holds the rotation lock and is rotating now; proceed to append.
        return Ok(());
    }
    let _lock_guard = MetricsRotationLock(lock_file);

    let Ok(rechecked) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if rechecked.file_type().is_symlink()
        || !rechecked.file_type().is_file()
        || rechecked.uid() != euid
    {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "metrics.jsonl failed non-symlink/regular/UID check under rotation lock",
        ));
    }
    if rechecked.len() < MAX_METRICS_FILE_BYTES {
        return Ok(());
    }

    if let Ok(prev_meta) = fs::symlink_metadata(&prev)
        && (prev_meta.file_type().is_symlink()
            || !prev_meta.file_type().is_file()
            || prev_meta.uid() != euid)
    {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "metrics.jsonl.prev failed non-symlink/regular/UID check before rotation",
        ));
    }

    match fs::rename(path, &prev) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Append a single JSONL telemetry record to `path` (`0600`, `O_NOFOLLOW`, bounded `<= 2 MiB`).
/// Never writes through symlinks and rotates to `metrics.jsonl.prev` under an exclusive `flock`.
pub fn append_quality_metric_to_path(path: &Path, event: &QualityMetricEvent) -> io::Result<()> {
    let euid = current_euid();
    ensure_private_parent_dir(path, euid)?;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.uid() != euid {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "metrics.jsonl failed non-symlink/regular/UID check",
            ));
        }
        if meta.len() >= MAX_METRICS_FILE_BYTES {
            rotate_metrics_file_locked(path, euid)?;
        }
    }

    let mut line =
        serde_json::to_string(event).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
    line.push('\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(HARNESS_O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "metrics.jsonl post-open verification failed",
        ));
    }
    file.write_all(line.as_bytes())
}

fn opt_in_env(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"))
}

fn canonical_dir_or_lexical(path: &Path) -> PathBuf {
    fs::canonicalize(path)
        .or_else(|_| {
            resolve_canonical_preserving_tail(path)
                .ok_or_else(|| io::Error::other("unresolvable metrics path"))
        })
        .unwrap_or_else(|_| path.to_path_buf())
}

pub(crate) fn is_explicit_non_default_cortex_home_with(
    cortex_home_env: Option<&OsStr>,
    home_env: Option<&Path>,
    parent: &Path,
) -> bool {
    if cortex_home_env.is_none_or(OsStr::is_empty) {
        return false;
    }
    let Some(default_cortex_home) = home_env.map(|h| h.join(".cortex")) else {
        return true;
    };
    canonical_dir_or_lexical(parent) != canonical_dir_or_lexical(&default_cortex_home)
}

fn is_explicit_non_default_cortex_home(parent: &Path) -> bool {
    let cortex_home_env = std::env::var_os("CORTEX_HOME");
    let home_env = resolve_home_dir_opt();
    is_explicit_non_default_cortex_home_with(
        cortex_home_env.as_deref(),
        home_env.as_deref(),
        parent,
    )
}

pub(crate) fn should_record_local_metrics(
    is_debug_build: bool,
    disable_env: bool,
    local_metrics_opt_in: bool,
    explicit_non_default_home: bool,
    initialized_home: bool,
) -> bool {
    if disable_env {
        return false;
    }
    if is_debug_build && !local_metrics_opt_in && !explicit_non_default_home {
        return false;
    }
    local_metrics_opt_in || initialized_home
}

/// Best-effort local telemetry append to `$CORTEX_HOME/metrics.jsonl` (silently no-ops on sandbox
/// `EPERM`, uninitialized/empty `$CORTEX_HOME`, unit tests, `CORTEX_DISABLE_LOCAL_METRICS=1`, or
/// debug builds targeting default `$HOME/.cortex` without `CORTEX_LOCAL_METRICS=1`).
///
/// Writes only when `$CORTEX_HOME` is already initialized (`cortex.sqlite` or `metrics.jsonl` exists)
/// or when `CORTEX_LOCAL_METRICS=1` is explicitly set, guaranteeing stateless CLI subcommands create
/// strictly `0` files inside an empty `CORTEX_HOME`.
pub fn record_quality_metric_best_effort(event: QualityMetricEvent) {
    if cfg!(test) {
        return;
    }
    let disable_env = opt_in_env("CORTEX_DISABLE_LOCAL_METRICS");
    if disable_env {
        return;
    }
    let path = default_metrics_jsonl_path();
    let Some(parent) = path.parent() else {
        return;
    };
    if !parent.is_dir() {
        return;
    }
    let local_metrics_opt_in = opt_in_env("CORTEX_LOCAL_METRICS");
    let explicit_non_default = is_explicit_non_default_cortex_home(parent);
    let initialized_home = path.exists() || parent.join("cortex.sqlite").exists();
    if !should_record_local_metrics(
        cfg!(debug_assertions),
        disable_env,
        local_metrics_opt_in,
        explicit_non_default,
        initialized_home,
    ) {
        return;
    }
    let _ = append_quality_metric_to_path(&path, &event);
}

#[cfg(test)]
mod df31441_fallback_tests {
    use super::is_explicit_non_default_cortex_home_with;
    use std::ffi::OsStr;
    use std::path::Path;

    #[test]
    fn df31441_explicit_cortex_home_is_non_default_when_home_unset() {
        let custom = Path::new("/var/tmp/cortex-isolated-home");
        assert!(is_explicit_non_default_cortex_home_with(
            Some(custom.as_os_str()),
            None,
            custom,
        ));
        assert!(!is_explicit_non_default_cortex_home_with(
            None, None, custom
        ));
        assert!(!is_explicit_non_default_cortex_home_with(
            Some(OsStr::new("")),
            None,
            custom,
        ));
    }

    #[test]
    fn df314_33_inspect_recall_xml_metrics_uses_unified_core_bpe_estimator() {
        let ascii_xml = "<cortex_context_0123456789abcdef0123456789abcdef>\n\
            <active_decisions>\n  <node uid=\"ADR-1\" type=\"DECISION\">Enforce parameterized SQL.</node>\n</active_decisions>\n\
            </cortex_context_0123456789abcdef0123456789abcdef>";
        let (_, _, _, _, ascii_tokens) = super::inspect_recall_xml_metrics(ascii_xml);
        assert_eq!(ascii_tokens, cortex_core::estimate_bpe_tokens(ascii_xml));

        let turkish_xml = "<cortex_context_0123456789abcdef0123456789abcdef>\n\
            <active_decisions>\n  <node uid=\"ADR-TR\" type=\"DECISION\">Ödeme sınırlarında şifreleme doğrulaması zorunludur.</node>\n</active_decisions>\n\
            </cortex_context_0123456789abcdef0123456789abcdef>";
        let (_, _, _, _, tr_tokens) = super::inspect_recall_xml_metrics(turkish_xml);
        assert_eq!(tr_tokens, cortex_core::estimate_bpe_tokens(turkish_xml));
        assert!(
            tr_tokens > turkish_xml.len().div_ceil(4),
            "unified BPE estimator must reflect higher Turkish non-ASCII token density than naive bytes/4"
        );
    }
}
