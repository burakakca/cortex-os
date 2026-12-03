//! Layer 5 Opt-In Local Quality Telemetry (`$CORTEX_HOME/metrics.jsonl`) &
//! `cortex stats quality` Summarizer (`Wave 2`).
//!
//! Guarantees:
//! - Strictly local (`0` network/cloud egress), `0600` regular files, `O_NOFOLLOW`.
//! - Hard ring-buffer cap (`MAX_METRICS_FILE_BYTES = 2 MiB`) with atomic rotation to `.prev`.
//! - Fails silent (no-op) on `EPERM` or read-only sandboxes so hooks NEVER fail due to metrics I/O.

#![forbid(unsafe_code)]

use crate::commands::common::resolve_cortex_home_dir;
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::ipc::current_euid;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const METRICS_JSONL_FILENAME: &str = "metrics.jsonl";
pub const MAX_METRICS_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_READ_METRICS_LINES: usize = 50_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QualityMetricEvent {
    pub ts_unix: u64,
    /// `"pre_invocation"`, `"pre_tool_use"`, `"stop"`, or `"mcp_tool"`.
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
    #[serde(default)]
    pub tokens_est: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denied_rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_violations: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_continue: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualityStatsReport {
    pub metrics_path: String,
    pub days: u32,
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
    pub stop_violation_calls: usize,
    #[serde(default)]
    pub stop_total_violations: usize,
    #[serde(default)]
    pub stop_latency_ms_p95: f64,
    #[serde(default)]
    pub stop_outcomes: BTreeMap<String, usize>,
    pub mcp_calls: usize,
    #[serde(default)]
    pub mcp_errors: usize,
    #[serde(default)]
    pub mcp_error_rate: f64,
    #[serde(default)]
    pub mcp_latency_ms_p50: f64,
    #[serde(default)]
    pub mcp_latency_ms_p95: f64,
    pub mcp_tools_breakdown: BTreeMap<String, usize>,
    pub by_harness: BTreeMap<String, usize>,
    pub alerts: Vec<String>,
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
    let truncated = active > 0 && active_section.contains("truncated=\"true\"");
    let tokens_est = xml.len().div_ceil(4);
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
        tokens_est: 0,
        denied_rule_id,
        mcp_tool_name: None,
        outcome_kind: None,
        stop_violations: None,
        stop_continue: None,
    });
}

pub fn record_pre_invocation_metric(
    harness: &str,
    latency_ms: f64,
    fastpath_skipped: bool,
    outcome_kind: &str,
    xml_opt: Option<&str>,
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
        tokens_est,
        denied_rule_id: None,
        mcp_tool_name: None,
        outcome_kind: Some(outcome_kind.to_string()),
        stop_violations: None,
        stop_continue: None,
    });
}

pub fn record_stop_metric(
    harness: &str,
    latency_ms: f64,
    violations: usize,
    stop_continue: bool,
    outcome_kind: &str,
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
        tokens_est: 0,
        denied_rule_id: None,
        mcp_tool_name: None,
        outcome_kind: Some(outcome_kind.to_string()),
        stop_violations: Some(violations),
        stop_continue: Some(stop_continue),
    });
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
            DirBuilder::new().mode(0o700).recursive(true).create(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Append a single JSONL telemetry record to `path` (`0600`, `O_NOFOLLOW`, bounded `<= 2 MiB`).
/// Never writes through symlinks and rotates to `metrics.jsonl.prev` when capped.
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
            let prev = path.with_extension("jsonl.prev");
            let _ = fs::remove_file(&prev);
            let _ = fs::rename(path, &prev);
        }
    }

    let mut line = serde_json::to_string(event)
        .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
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

/// Best-effort local telemetry append to `$CORTEX_HOME/metrics.jsonl` (silently no-ops on sandbox
/// `EPERM`, uninitialized/empty `$CORTEX_HOME`, unit tests, or when `CORTEX_DISABLE_LOCAL_METRICS=1`).
///
/// Writes only when `$CORTEX_HOME` is already initialized (`cortex.sqlite` or `metrics.jsonl` exists)
/// or when `CORTEX_LOCAL_METRICS=1` is explicitly set, guaranteeing stateless CLI subcommands create
/// strictly `0` files inside an empty `CORTEX_HOME`.
pub fn record_quality_metric_best_effort(event: QualityMetricEvent) {
    if cfg!(test) {
        return;
    }
    if std::env::var("CORTEX_DISABLE_LOCAL_METRICS")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"))
    {
        return;
    }
    let path = default_metrics_jsonl_path();
    let Some(parent) = path.parent() else {
        return;
    };
    if !parent.is_dir() {
        return;
    }
    let opt_in_env = std::env::var("CORTEX_LOCAL_METRICS")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"));
    let initialized_home = path.exists() || parent.join("cortex.sqlite").exists();
    if !opt_in_env && !initialized_home {
        return;
    }
    let _ = append_quality_metric_to_path(&path, &event);
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Read and summarize local `metrics.jsonl` strictly via `O_NOFOLLOW` over the trailing `days`.
pub fn summarize_metrics_file_nofollow(
    path: &Path,
    days: u32,
    now_unix: u64,
) -> Result<QualityStatsReport, String> {
    let cutoff = now_unix.saturating_sub((days as u64).saturating_mul(86_400));
    let mut events: Vec<QualityMetricEvent> = Vec::new();

    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("cannot stat `{}`: {e}", path.display()));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink or non-regular metrics file `{}`",
                    path.display()
                ));
            }
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK)
                .open(path)
                .map_err(|e| format!("failed opening `{}`: {e}", path.display()))?;
            let reader = BufReader::new(file);
            for line in reader.lines().take(MAX_READ_METRICS_LINES).flatten() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(ev) = serde_json::from_str::<QualityMetricEvent>(trimmed)
                    && ev.ts_unix >= cutoff
                {
                    events.push(ev);
                }
            }
        }
    }

    let mut pre_inv_calls = 0usize;
    let mut pre_inv_skips = 0usize;
    let mut pre_inv_abstentions = 0usize;
    let mut pre_inv_dedup_suppressed = 0usize;
    let mut pre_inv_ipc_errors = 0usize;
    let mut pre_inv_emitted = 0usize;
    let mut pre_inv_emitted_scip_only = 0usize;
    let mut pre_inv_emitted_revoked_only = 0usize;
    let mut pre_inv_offline_fallbacks = 0usize;
    let mut pre_inv_emitted_tokens_sum = 0usize;
    let mut pre_inv_outcomes: BTreeMap<String, usize> = BTreeMap::new();
    let mut pre_inv_with_active = 0usize;
    let mut pre_inv_truncated = 0usize;
    let mut pre_inv_latencies: Vec<f64> = Vec::new();
    let mut pre_inv_fastpath_latencies: Vec<f64> = Vec::new();
    let mut pre_inv_recall_latencies: Vec<f64> = Vec::new();
    let mut pre_tool_calls = 0usize;
    let mut pre_tool_denials = 0usize;
    let mut pre_tool_latencies: Vec<f64> = Vec::new();
    let mut top_denial_rules: BTreeMap<String, usize> = BTreeMap::new();
    let mut stop_calls = 0usize;
    let mut stop_violation_calls = 0usize;
    let mut stop_total_violations = 0usize;
    let mut stop_latencies: Vec<f64> = Vec::new();
    let mut stop_outcomes: BTreeMap<String, usize> = BTreeMap::new();
    let mut mcp_calls = 0usize;
    let mut mcp_errors = 0usize;
    let mut mcp_latencies: Vec<f64> = Vec::new();
    let mut mcp_tools_breakdown: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_harness: BTreeMap<String, usize> = BTreeMap::new();

    for ev in &events {
        *by_harness.entry(ev.harness.clone()).or_insert(0) += 1;
        match ev.event_kind.as_str() {
            "pre_invocation" => {
                pre_inv_calls += 1;
                let valid_lat = ev.latency_ms.is_finite() && ev.latency_ms >= 0.0;
                if valid_lat {
                    pre_inv_latencies.push(ev.latency_ms);
                }
                let outcome = match ev.outcome_kind.as_deref() {
                    Some(k) if !k.is_empty() => k,
                    _ if ev.fastpath_skipped => "fastpath_skipped",
                    _ if ev.active_count == 0 && ev.revoked_count == 0 && ev.scip_count == 0 => {
                        "ood_abstained"
                    }
                    _ => "emitted",
                };
                *pre_inv_outcomes.entry(outcome.to_string()).or_insert(0) += 1;
                if outcome == "fastpath_skipped" {
                    pre_inv_skips += 1;
                    if valid_lat {
                        pre_inv_fastpath_latencies.push(ev.latency_ms);
                    }
                } else {
                    if valid_lat {
                        pre_inv_recall_latencies.push(ev.latency_ms);
                    }
                    match outcome {
                        "dedup_suppressed" => pre_inv_dedup_suppressed += 1,
                        "ipc_error_or_timeout" => pre_inv_ipc_errors += 1,
                        "ood_abstained" => pre_inv_abstentions += 1,
                        "offline_fallback" => pre_inv_offline_fallbacks += 1,
                        _ => {}
                    }
                    let has_payload =
                        ev.active_count > 0 || ev.revoked_count > 0 || ev.scip_count > 0;
                    // Only count `offline_fallback`/`emitted` when an actual payload was emitted
                    // (excludes empty `NoLocalSnapshot` fallback events where `tokens_est == 0`).
                    if has_payload
                        || (ev.tokens_est > 0 && matches!(outcome, "emitted" | "offline_fallback"))
                    {
                        pre_inv_emitted += 1;
                        pre_inv_emitted_tokens_sum =
                            pre_inv_emitted_tokens_sum.saturating_add(ev.tokens_est);
                        if ev.active_count > 0 {
                            pre_inv_with_active += 1;
                            if ev.active_truncated {
                                pre_inv_truncated += 1;
                            }
                        } else if ev.revoked_count > 0 && ev.scip_count == 0 {
                            pre_inv_emitted_revoked_only += 1;
                        } else if ev.scip_count > 0 && ev.revoked_count == 0 {
                            pre_inv_emitted_scip_only += 1;
                        }
                    }
                }
            }
            "pre_tool_use" => {
                pre_tool_calls += 1;
                if ev.latency_ms.is_finite() && ev.latency_ms >= 0.0 {
                    pre_tool_latencies.push(ev.latency_ms);
                }
                if let Some(ref rule) = ev.denied_rule_id {
                    pre_tool_denials += 1;
                    *top_denial_rules.entry(rule.clone()).or_insert(0) += 1;
                }
            }
            "stop" => {
                stop_calls += 1;
                if ev.latency_ms.is_finite() && ev.latency_ms >= 0.0 {
                    stop_latencies.push(ev.latency_ms);
                }
                let v = ev.stop_violations.unwrap_or(0);
                if v > 0 {
                    stop_violation_calls += 1;
                    stop_total_violations += v;
                }
                let stop_outcome = match ev.outcome_kind.as_deref() {
                    Some(k) if !k.is_empty() => k,
                    _ if v > 0 => "stop_violation",
                    _ => "stop_clean",
                };
                *stop_outcomes.entry(stop_outcome.to_string()).or_insert(0) += 1;
            }
            "mcp_tool" => {
                mcp_calls += 1;
                if ev.latency_ms.is_finite() && ev.latency_ms >= 0.0 {
                    mcp_latencies.push(ev.latency_ms);
                }
                if ev.denied_rule_id.is_some() {
                    mcp_errors += 1;
                }
                let name = ev
                    .mcp_tool_name
                    .as_deref()
                    .unwrap_or("unknown")
                    .to_string();
                *mcp_tools_breakdown.entry(name).or_insert(0) += 1;
            }
            _ => {}
        }
    }

    pre_inv_latencies.sort_by(|a, b| a.total_cmp(b));
    pre_inv_fastpath_latencies.sort_by(|a, b| a.total_cmp(b));
    pre_inv_recall_latencies.sort_by(|a, b| a.total_cmp(b));
    pre_tool_latencies.sort_by(|a, b| a.total_cmp(b));
    stop_latencies.sort_by(|a, b| a.total_cmp(b));
    mcp_latencies.sort_by(|a, b| a.total_cmp(b));

    let fastpath_skip_rate = if pre_inv_calls == 0 {
        0.0
    } else {
        (pre_inv_skips as f64) / (pre_inv_calls as f64)
    };
    let non_skipped = pre_inv_calls.saturating_sub(pre_inv_skips);
    let abstention_rate = if non_skipped == 0 {
        0.0
    } else {
        (pre_inv_abstentions as f64) / (non_skipped as f64)
    };
    let pre_invocation_ipc_error_rate = if non_skipped == 0 {
        0.0
    } else {
        (pre_inv_ipc_errors as f64) / (non_skipped as f64)
    };
    let pre_invocation_emitted_tokens_mean = if pre_inv_emitted == 0 {
        0.0
    } else {
        (pre_inv_emitted_tokens_sum as f64) / (pre_inv_emitted as f64)
    };
    let active_truncation_rate = if pre_inv_with_active == 0 {
        0.0
    } else {
        (pre_inv_truncated as f64) / (pre_inv_with_active as f64)
    };
    let pre_tool_denial_rate = if pre_tool_calls == 0 {
        0.0
    } else {
        (pre_tool_denials as f64) / (pre_tool_calls as f64)
    };
    let mcp_error_rate = if mcp_calls == 0 {
        0.0
    } else {
        (mcp_errors as f64) / (mcp_calls as f64)
    };

    let p95 = percentile_sorted(&pre_inv_latencies, 0.95);
    let fastpath_p50 = percentile_sorted(&pre_inv_fastpath_latencies, 0.50);
    let fastpath_p95 = percentile_sorted(&pre_inv_fastpath_latencies, 0.95);
    let recall_p50 = percentile_sorted(&pre_inv_recall_latencies, 0.50);
    let recall_p95 = percentile_sorted(&pre_inv_recall_latencies, 0.95);
    let pre_tool_p95 = percentile_sorted(&pre_tool_latencies, 0.95);
    let stop_p95 = percentile_sorted(&stop_latencies, 0.95);
    let mcp_p50 = percentile_sorted(&mcp_latencies, 0.50);
    let mcp_p95 = percentile_sorted(&mcp_latencies, 0.95);

    let mut alerts = Vec::new();
    if pre_inv_calls >= 10 && mcp_calls == 0 {
        alerts.push(
            "0 MCP tool calls recorded while PreInvocation hooks are active (check IDE MCP connection / `cortex bootstrap --pin-bin`)".to_string(),
        );
    }
    if non_skipped >= 5 && pre_invocation_ipc_error_rate > 0.05 {
        alerts.push(format!(
            "Elevated PreInvocation IPC error/timeout rate ({:.1}% of {} non-skipped calls): check daemon health / BUILD_HASH_MISMATCH",
            pre_invocation_ipc_error_rate * 100.0,
            non_skipped
        ));
    }
    if pre_inv_with_active >= 5 && active_truncation_rate > 0.50 {
        alerts.push(format!(
            "High ADR truncation rate ({:.1}% of active PreInvocation envelopes truncated)",
            active_truncation_rate * 100.0
        ));
    }
    if pre_tool_calls >= 10 && pre_tool_denial_rate > 0.20 {
        alerts.push(format!(
            "Elevated PreToolUse denial rate ({:.1}%): inspect top_denial_rules for false positives",
            pre_tool_denial_rate * 100.0
        ));
    }
    if non_skipped >= 5 && recall_p95 > 100.0 {
        alerts.push(format!(
            "High PreInvocation recall p95 latency ({recall_p95:.1} ms > 100 ms target)"
        ));
    }
    if stop_calls >= 5 && stop_p95 > 500.0 {
        alerts.push(format!(
            "High Stop hook p95 latency ({stop_p95:.1} ms > 500 ms target)"
        ));
    }
    if mcp_calls >= 5 && mcp_error_rate > 0.05 {
        alerts.push(format!(
            "Elevated MCP tool error rate ({:.1}% of {} calls)",
            mcp_error_rate * 100.0,
            mcp_calls
        ));
    }

    Ok(QualityStatsReport {
        metrics_path: path.display().to_string(),
        days,
        total_events: events.len(),
        pre_invocation_calls: pre_inv_calls,
        pre_invocation_fastpath_skips: pre_inv_skips,
        fastpath_skip_rate,
        pre_invocation_abstentions: pre_inv_abstentions,
        pre_invocation_dedup_suppressed: pre_inv_dedup_suppressed,
        pre_invocation_ipc_errors: pre_inv_ipc_errors,
        pre_invocation_ipc_error_rate,
        pre_invocation_emitted: pre_inv_emitted,
        pre_invocation_emitted_with_active: pre_inv_with_active,
        pre_invocation_emitted_scip_only: pre_inv_emitted_scip_only,
        pre_invocation_emitted_revoked_only: pre_inv_emitted_revoked_only,
        pre_invocation_offline_fallbacks: pre_inv_offline_fallbacks,
        pre_invocation_emitted_tokens_mean,
        pre_invocation_outcomes: pre_inv_outcomes,
        abstention_rate,
        active_truncation_rate,
        latency_ms_p50: percentile_sorted(&pre_inv_latencies, 0.50),
        latency_ms_p95: p95,
        pre_invocation_fastpath_latency_ms_p50: fastpath_p50,
        pre_invocation_fastpath_latency_ms_p95: fastpath_p95,
        pre_invocation_recall_latency_ms_p50: recall_p50,
        pre_invocation_recall_latency_ms_p95: recall_p95,
        pre_tool_calls,
        pre_tool_denials,
        pre_tool_denial_rate,
        pre_tool_latency_ms_p95: pre_tool_p95,
        top_denial_rules,
        stop_calls,
        stop_violation_calls,
        stop_total_violations,
        stop_latency_ms_p95: stop_p95,
        stop_outcomes,
        mcp_calls,
        mcp_errors,
        mcp_error_rate,
        mcp_latency_ms_p50: mcp_p50,
        mcp_latency_ms_p95: mcp_p95,
        mcp_tools_breakdown,
        by_harness,
        alerts,
    })
}

/// Best-effort local metric recorder for MCP `tools/call` dispatches (`mcp-stdio`).
pub fn record_mcp_tool_metric(tool_name: &str, reply: &serde_json::Value, latency_ms: f64) {
    let (active_count, revoked_count, scip_count, active_truncated, tokens_est) =
        if tool_name == "recall_context" {
            let sc = reply.pointer("/result/structuredContent");
            let text = reply
                .pointer("/result/content/0/text")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let active = sc.and_then(|v| v.get("matched_nodes")).and_then(serde_json::Value::as_u64).unwrap_or(0) as usize;
            let revoked = sc.and_then(|v| v.get("revoked_count")).and_then(serde_json::Value::as_u64).unwrap_or(0) as usize;
            let scip = sc.and_then(|v| v.get("code_symbols_count")).and_then(serde_json::Value::as_u64).unwrap_or(0) as usize;
            let (_, _, _, trunc, tokens_est) = inspect_recall_xml_metrics(text);
            (active, revoked, scip, active > 0 && trunc, tokens_est)
        } else {
            (0, 0, 0, false, 0)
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
    record_quality_metric_best_effort(QualityMetricEvent {
        ts_unix: current_unix_secs(),
        event_kind: "mcp_tool".to_string(),
        harness: "mcp-stdio".to_string(),
        latency_ms,
        fastpath_skipped: false,
        active_count,
        revoked_count,
        scip_count,
        active_truncated,
        tokens_est,
        denied_rule_id,
        mcp_tool_name: Some(tool_name.to_string()),
        outcome_kind: None,
        stop_violations: None,
        stop_continue: None,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wave2_local_metrics_append_summarize_alerts_and_reject_symlinks() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-qmetrics-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let metrics_path = base.join("metrics.jsonl");
        let now = current_unix_secs();

        for i in 0..10u64 {
            append_quality_metric_to_path(
                &metrics_path,
                &QualityMetricEvent {
                    ts_unix: now - i,
                    event_kind: "pre_invocation".to_string(),
                    harness: "antigravity".to_string(),
                    latency_ms: if i < 6 { 0.4 } else { 18.0 },
                    fastpath_skipped: i < 6,
                    active_count: if i >= 8 { 2 } else { 0 },
                    revoked_count: 0,
                    scip_count: if i == 9 { 3 } else { 0 },
                    active_truncated: false,
                    tokens_est: if i >= 8 { 420 } else { 0 },
                    denied_rule_id: None,
                    mcp_tool_name: None,
                    outcome_kind: None,
                    stop_violations: None,
                    stop_continue: None,
                },
            )
            .expect("append pre_inv");
        }
        append_quality_metric_to_path(
            &metrics_path,
            &QualityMetricEvent {
                ts_unix: now,
                event_kind: "pre_tool_use".to_string(),
                harness: "antigravity".to_string(),
                latency_ms: 1.2,
                fastpath_skipped: false,
                active_count: 0,
                revoked_count: 0,
                scip_count: 0,
                active_truncated: false,
                tokens_est: 0,
                denied_rule_id: Some("guard.shell.max-depth-exceeded".to_string()),
                mcp_tool_name: None,
                outcome_kind: None,
                stop_violations: None,
                stop_continue: None,
            },
        )
        .expect("append pre_tool");

        let rep = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize");
        assert_eq!(rep.total_events, 11);
        assert_eq!(rep.pre_invocation_calls, 10);
        assert_eq!(rep.pre_invocation_fastpath_skips, 6);
        assert!((rep.fastpath_skip_rate - 0.6).abs() < 1e-6);
        assert_eq!(rep.pre_invocation_abstentions, 2);
        assert_eq!(rep.pre_tool_denials, 1);
        assert_eq!(
            rep.top_denial_rules.get("guard.shell.max-depth-exceeded"),
            Some(&1)
        );
        assert!(
            rep.alerts.iter().any(|a| a.contains("0 MCP tool calls")),
            "expected 0-MCP alert when >=10 PreInvocation calls have 0 MCP calls: {:?}",
            rep.alerts
        );

        // Symlink tamper must fail closed.
        let sym = base.join("evil.jsonl");
        std::os::unix::fs::symlink(&metrics_path, &sym).expect("symlink");
        let err = summarize_metrics_file_nofollow(&sym, 7, now + 1)
            .expect_err("symlink metrics file must fail closed");
        assert!(err.contains("POLICY_TAMPER_DETECTED"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn p02_inspect_recall_xml_metrics_reads_active_decisions_and_detects_truncation() {
        let clean = "<cortex_context_0123456789abcdef0123456789abcdef>\n\
            <revoked_decisions>\n  <decision uid=\"REV-1\" title=\"Old\">Detail: truncated...</decision>\n</revoked_decisions>\n\
            <active_decisions>\n  <node uid=\"ADR-1\" type=\"DECISION\">\n[ADR-1] Title\n- Complete clause.\n  </node>\n</active_decisions>\n\
            <code_symbols>\n  <symbol file_path=\"src/a.rs\" symbol=\"s\" kind=\"Function\" display_name=\"f\">doc...</symbol>\n</code_symbols>\n\
            </cortex_context_0123456789abcdef0123456789abcdef>";
        let (active, revoked, scip, truncated, tokens) = inspect_recall_xml_metrics(clean);
        assert_eq!((active, revoked, scip), (1, 1, 1));
        assert!(!truncated, "revoked/symbol ellipsis must NOT mark active_decisions truncated");
        assert!(tokens > 0);

        let trunc_attr = clean.replace(
            "<node uid=\"ADR-1\" type=\"DECISION\">",
            "<node uid=\"ADR-1\" type=\"DECISION\" truncated=\"true\">",
        );
        assert!(inspect_recall_xml_metrics(&trunc_attr).3);

        // Step 6: Literal `...` inside ADR prose (e.g. `dir/...`, `[1.0, 0.0, ...]`) without an
        // explicit XML `truncated="true"` attribute MUST NOT falsely flag truncation!
        let literal_dots = clean.replace(
            "Complete clause.",
            "Keep dir/... and [1.0, 0.0, ...] out of scope.",
        );
        assert!(
            !inspect_recall_xml_metrics(&literal_dots).3,
            "literal `...` in ADR prose must not falsely mark active_decisions truncated"
        );
    }

    #[test]
    fn step6_telemetry_splits_fastpath_vs_recall_latency_non_skipped_ipc_rate_and_mcp_errors() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-qmetrics-s6-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let metrics_path = base.join("metrics.jsonl");
        let now = current_unix_secs();

        // 90 fast-path skips (~0.5ms) + 10 real recalls (1 IPC error = 10% of non-skipped,
        // 180ms recall p95, 5 active emitted + 2 scip_only + 1 revoked_only + 1 ood_abstained).
        for _ in 0..90 {
            append_quality_metric_to_path(
                &metrics_path,
                &QualityMetricEvent {
                    ts_unix: now,
                    event_kind: "pre_invocation".to_string(),
                    harness: "antigravity".to_string(),
                    latency_ms: 0.5,
                    fastpath_skipped: true,
                    active_count: 0,
                    revoked_count: 0,
                    scip_count: 0,
                    active_truncated: false,
                    tokens_est: 0,
                    denied_rule_id: None,
                    mcp_tool_name: None,
                    outcome_kind: Some("fastpath_skipped".to_string()),
                    stop_violations: None,
                    stop_continue: None,
                },
            )
            .unwrap();
        }
        let real_events = [
            ("emitted", 2, 0, 1, 400, 120.0),
            ("emitted", 1, 0, 0, 200, 130.0),
            ("emitted", 1, 0, 0, 300, 140.0),
            ("emitted", 1, 0, 0, 250, 150.0),
            ("offline_fallback", 1, 0, 0, 350, 160.0),
            ("emitted", 0, 0, 3, 100, 170.0),
            ("emitted", 0, 0, 2, 100, 175.0),
            ("emitted", 0, 1, 0, 150, 180.0),
            ("ood_abstained", 0, 0, 0, 0, 190.0),
            ("ipc_error_or_timeout", 0, 0, 0, 0, 210.0),
        ];
        for (outcome, active, revoked, scip, tokens, lat) in real_events {
            append_quality_metric_to_path(
                &metrics_path,
                &QualityMetricEvent {
                    ts_unix: now,
                    event_kind: "pre_invocation".to_string(),
                    harness: "antigravity".to_string(),
                    latency_ms: lat,
                    fastpath_skipped: false,
                    active_count: active,
                    revoked_count: revoked,
                    scip_count: scip,
                    active_truncated: false,
                    tokens_est: tokens,
                    denied_rule_id: None,
                    mcp_tool_name: None,
                    outcome_kind: Some(outcome.to_string()),
                    stop_violations: None,
                    stop_continue: None,
                },
            )
            .unwrap();
        }
        // 5 MCP tool calls with 1 error (20% error rate > 5%) and 5 slow Stop hooks (>500ms).
        for i in 0..5 {
            append_quality_metric_to_path(
                &metrics_path,
                &QualityMetricEvent {
                    ts_unix: now,
                    event_kind: "mcp_tool".to_string(),
                    harness: "mcp-stdio".to_string(),
                    latency_ms: 40.0 + (i as f64) * 20.0,
                    fastpath_skipped: false,
                    active_count: 0,
                    revoked_count: 0,
                    scip_count: 0,
                    active_truncated: false,
                    tokens_est: 0,
                    denied_rule_id: (i == 0).then(|| "ERR_DAEMON_OFFLINE".to_string()),
                    mcp_tool_name: Some("recall_context".to_string()),
                    outcome_kind: None,
                    stop_violations: None,
                    stop_continue: None,
                },
            )
            .unwrap();
            append_quality_metric_to_path(
                &metrics_path,
                &QualityMetricEvent {
                    ts_unix: now,
                    event_kind: "stop".to_string(),
                    harness: "antigravity".to_string(),
                    latency_ms: 620.0,
                    fastpath_skipped: false,
                    active_count: 0,
                    revoked_count: 0,
                    scip_count: 0,
                    active_truncated: false,
                    tokens_est: 0,
                    denied_rule_id: None,
                    mcp_tool_name: None,
                    outcome_kind: Some("stop_clean".to_string()),
                    stop_violations: Some(0),
                    stop_continue: Some(false),
                },
            )
            .unwrap();
        }

        // Step 6 Round-2 regression: empty `NoLocalSnapshot` `offline_fallback` (tokens=0, counts=0)
        // must increment `pre_invocation_offline_fallbacks` WITHOUT inflating `pre_invocation_emitted`
        // or diluting `pre_invocation_emitted_tokens_mean`, and `revoked+scip` (no active) must not
        // misclassify into `revoked_only` or `scip_only`.
        append_quality_metric_to_path(
            &metrics_path,
            &QualityMetricEvent {
                ts_unix: now,
                event_kind: "pre_invocation".to_string(),
                harness: "antigravity".to_string(),
                latency_ms: 4.0,
                fastpath_skipped: false,
                active_count: 0,
                revoked_count: 0,
                scip_count: 0,
                active_truncated: false,
                tokens_est: 0,
                denied_rule_id: None,
                mcp_tool_name: None,
                outcome_kind: Some("offline_fallback".to_string()),
                stop_violations: None,
                stop_continue: None,
            },
        )
        .unwrap();
        append_quality_metric_to_path(
            &metrics_path,
            &QualityMetricEvent {
                ts_unix: now,
                event_kind: "pre_invocation".to_string(),
                harness: "antigravity".to_string(),
                latency_ms: 15.0,
                fastpath_skipped: false,
                active_count: 0,
                revoked_count: 1,
                scip_count: 2,
                active_truncated: false,
                tokens_est: 150,
                denied_rule_id: None,
                mcp_tool_name: None,
                outcome_kind: Some("emitted".to_string()),
                stop_violations: None,
                stop_continue: None,
            },
        )
        .unwrap();

        let rep = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize");
        // IPC error rate MUST be 1/12 = 8.33% (non-skipped), NOT 1/102 < 1%!
        assert!((rep.pre_invocation_ipc_error_rate - (1.0 / 12.0)).abs() < 1e-6);
        assert!(
            rep.alerts.iter().any(|a| a.contains("8.3% of 12 non-skipped")),
            "8.3% non-skipped IPC error rate must alert despite fast-path skips: {:?}",
            rep.alerts
        );
        // Split latencies: fastpath ~0.5ms vs recall p95 >= 190ms!
        assert!(rep.pre_invocation_fastpath_latency_ms_p95 < 1.0);
        assert!(rep.pre_invocation_recall_latency_ms_p95 >= 190.0);
        assert!(
            rep.alerts.iter().any(|a| a.contains("PreInvocation recall p95")),
            "recall p95 > 100ms must alert: {:?}",
            rep.alerts
        );
        // Emitted breakdown & mean tokens: empty `NoLocalSnapshot` excluded; `revoked+scip` counted in emitted only.
        assert_eq!(rep.pre_invocation_emitted, 9);
        assert_eq!(rep.pre_invocation_emitted_with_active, 5);
        assert_eq!(rep.pre_invocation_emitted_scip_only, 2);
        assert_eq!(rep.pre_invocation_emitted_revoked_only, 1);
        assert_eq!(rep.pre_invocation_offline_fallbacks, 2);
        assert!((rep.pre_invocation_emitted_tokens_mean - (2000.0 / 9.0)).abs() < 1e-6);
        // MCP error & latency + Stop p95 alert + null `error` field non-error safety
        let null_err_reply = serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": null, "result": {}});
        assert!(
            null_err_reply.get("error").filter(|e| !e.is_null()).is_none(),
            "JSON-RPC explicit `error: null` must not classify as an MCP error"
        );
        assert_eq!(rep.mcp_errors, 1);
        assert!((rep.mcp_error_rate - 0.20).abs() < 1e-6);
        assert!(rep.mcp_latency_ms_p95 >= 100.0);
        assert!(rep.alerts.iter().any(|a| a.contains("MCP tool error rate")));
        assert!(rep.alerts.iter().any(|a| a.contains("Stop hook p95")));
        assert_eq!(rep.stop_outcomes.get("stop_clean"), Some(&5));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn p02_summary_distinguishes_dedup_ood_ipc_errors_and_tracks_stop_events() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-qmetrics-p02-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let metrics_path = base.join("metrics.jsonl");
        let now = current_unix_secs();

        let mk_pre = |outcome: &str, active: usize, truncated: bool| QualityMetricEvent {
            ts_unix: now,
            event_kind: "pre_invocation".to_string(),
            harness: "antigravity".to_string(),
            latency_ms: 8.5,
            fastpath_skipped: outcome == "fastpath_skipped",
            active_count: active,
            revoked_count: 0,
            scip_count: 0,
            active_truncated: truncated,
            tokens_est: if active > 0 { 300 } else { 0 },
            denied_rule_id: None,
            mcp_tool_name: None,
            outcome_kind: Some(outcome.to_string()),
            stop_violations: None,
            stop_continue: None,
        };
        for ev in [
            mk_pre("emitted", 2, false),
            mk_pre("emitted", 1, true),
            mk_pre("dedup_suppressed", 0, false),
            mk_pre("ood_abstained", 0, false),
            mk_pre("ipc_error_or_timeout", 0, false),
        ] {
            append_quality_metric_to_path(&metrics_path, &ev).unwrap();
        }
        append_quality_metric_to_path(
            &metrics_path,
            &QualityMetricEvent {
                ts_unix: now,
                event_kind: "stop".to_string(),
                harness: "antigravity".to_string(),
                latency_ms: 14.2,
                fastpath_skipped: false,
                active_count: 0,
                revoked_count: 0,
                scip_count: 0,
                active_truncated: false,
                tokens_est: 0,
                denied_rule_id: None,
                mcp_tool_name: None,
                outcome_kind: Some("stop_violation".to_string()),
                stop_violations: Some(2),
                stop_continue: Some(true),
            },
        )
        .unwrap();

        let rep = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize");
        assert_eq!(rep.pre_invocation_calls, 5);
        assert_eq!(rep.pre_invocation_abstentions, 1, "only true OOD counts as abstention");
        assert_eq!(rep.pre_invocation_dedup_suppressed, 1);
        assert_eq!(rep.pre_invocation_ipc_errors, 1);
        assert!((rep.active_truncation_rate - 0.5).abs() < 1e-6);
        assert_eq!(rep.stop_calls, 1);
        assert_eq!(rep.stop_violation_calls, 1);
        assert_eq!(rep.stop_total_violations, 2);
        assert!(
            rep.alerts.iter().any(|a| a.contains("IPC error/timeout")),
            "20% IPC error rate (>5%) must raise alert: {:?}",
            rep.alerts
        );

        let _ = fs::remove_dir_all(&base);
    }
}
