//! Local quality telemetry (`metrics.jsonl` + `metrics.jsonl.prev`) `O_NOFOLLOW` reader,
//! statistical aggregator, and calibrated alert evaluator.

#![forbid(unsafe_code)]

use super::{
    MAX_READ_METRICS_LINES, QualityMetricEvent, QualityStatsReport, hitl_stats, prev_metrics_path,
};
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Calibrated PreInvocation recall p95 latency alert threshold (`DF-314-09`).
/// Accounts for cold/idle local neural E5 CPU inference without masking real regressions.
pub const RECALL_P95_ALERT_THRESHOLD_MS: f64 = 400.0;

/// Minimum non-skipped PreInvocation recalls before emitting a non-alarmist `0 MCP tool calls`
/// advisory (`DF-317-04`). Measured on `non_skipped`, excluding fast-path continuation skips.
pub const ZERO_MCP_ADVISORY_MIN_RECALLS: usize = 20;

/// Returns `true` strictly for benign Stop transcript-sync fast-path no-op details where
/// zero utterances or prose sentences reached semantic ingestion. Operational or policy states
/// (`neural_unavailable`, `oversized_lines_skipped`, `subagent_quarantined`, `sync_deferred`,
/// `sync_ingested`) return `false` so they remain surfaced separately.
pub(crate) fn is_stop_transcript_fastpath_noop_detail(detail: &str) -> bool {
    matches!(
        detail,
        "empty_delta" | "no_user_utterances" | "non_prose_stripped" | "prefilter_dropped"
    )
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn read_metrics_file_nofollow(
    path: &Path,
    cutoff: u64,
    max_lines: usize,
    build_version_filter: Option<&str>,
    excluded_other_builds: &mut usize,
    events: &mut Vec<QualityMetricEvent>,
) -> Result<(usize, bool), String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok((0, false)),
        Err(e) => Err(format!("cannot stat `{}`: {e}", path.display())),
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
                .map_err(|e| {
                    if e.raw_os_error() == Some(libc::ELOOP) {
                        format!(
                            "POLICY_TAMPER_DETECTED: refusing symlink metrics file `{}`: {e}",
                            path.display()
                        )
                    } else {
                        format!("failed opening `{}`: {e}", path.display())
                    }
                })?;
            let opened_meta = file
                .metadata()
                .map_err(|e| format!("cannot fstat `{}`: {e}", path.display()))?;
            if !opened_meta.file_type().is_file() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing non-regular metrics file `{}`",
                    path.display()
                ));
            }
            let reader = BufReader::new(file);
            let mut lines_read = 0usize;
            let mut capped = false;
            for line_res in reader.lines() {
                let line = match line_res {
                    Ok(line) => line,
                    Err(e) if e.kind() == ErrorKind::InvalidData => {
                        if lines_read >= max_lines {
                            capped = true;
                            break;
                        }
                        lines_read += 1;
                        continue;
                    }
                    Err(e) => return Err(format!("failed reading `{}`: {e}", path.display())),
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if lines_read >= max_lines {
                    capped = true;
                    break;
                }
                lines_read += 1;
                if let Ok(ev) = serde_json::from_str::<QualityMetricEvent>(trimmed)
                    && ev.ts_unix >= cutoff
                {
                    if let Some(req_ver) = build_version_filter {
                        if ev.build_version.as_deref() == Some(req_ver) {
                            events.push(ev);
                        } else {
                            *excluded_other_builds = excluded_other_builds.saturating_add(1);
                        }
                    } else {
                        events.push(ev);
                    }
                }
            }
            Ok((lines_read, capped))
        }
    }
}

/// Read and summarize local `metrics.jsonl` (and rotated `metrics.jsonl.prev` backfill) strictly
/// via `O_NOFOLLOW` over the trailing `days`, prioritizing newest lines in `metrics.jsonl` first.
pub fn summarize_metrics_file_nofollow(
    path: &Path,
    days: u32,
    now_unix: u64,
) -> Result<QualityStatsReport, String> {
    summarize_metrics_file_nofollow_with_options(path, days, now_unix, None)
}

/// Read and summarize local `metrics.jsonl` (plus `.jsonl.prev` backfill and optional read-only
/// sibling `cortex.sqlite` U-Gate HITL aggregate counts), optionally filtering events to a single
/// `build_version`.
pub fn summarize_metrics_file_nofollow_with_options(
    path: &Path,
    days: u32,
    now_unix: u64,
    build_version_filter: Option<&str>,
) -> Result<QualityStatsReport, String> {
    summarize_metrics_file_nofollow_with_limit(
        path,
        days,
        now_unix,
        build_version_filter,
        MAX_READ_METRICS_LINES,
    )
}

#[derive(Default)]
struct QualityMetricsAccumulator {
    pre_inv_calls: usize,
    pre_inv_skips: usize,
    pre_inv_abstentions: usize,
    pre_inv_dedup_suppressed: usize,
    pre_inv_ipc_errors: usize,
    pre_inv_code_db_timeouts: usize,
    scip_timeout_causes: BTreeMap<String, usize>,
    scip_executed_calls: usize,
    scip_latencies_ms: Vec<f64>,
    scip_aug_calls: usize,
    scip_aug_timeouts: usize,
    scip_stats_incomplete_calls: usize,
    scip_path_stats_states: BTreeMap<String, usize>,
    scip_timeout_by_state: BTreeMap<String, usize>,
    pre_inv_emitted: usize,
    pre_inv_emitted_scip_only: usize,
    pre_inv_emitted_revoked_only: usize,
    pre_inv_offline_fallbacks: usize,
    pre_inv_emitted_tokens_sum: usize,
    pre_inv_outcomes: BTreeMap<String, usize>,
    pre_inv_with_active: usize,
    pre_inv_truncated: usize,
    pre_inv_latencies: Vec<f64>,
    pre_inv_fastpath_latencies: Vec<f64>,
    pre_inv_recall_latencies: Vec<f64>,
    pre_tool_calls: usize,
    pre_tool_denials: usize,
    pre_tool_latencies: Vec<f64>,
    top_denial_rules: BTreeMap<String, usize>,
    stop_calls: usize,
    stop_continue_calls: usize,
    stop_violation_calls: usize,
    stop_total_violations: usize,
    stop_latencies: Vec<f64>,
    stop_outcomes: BTreeMap<String, usize>,
    stop_transcript_sync_outcomes: BTreeMap<String, usize>,
    stop_transcript_sync_details: BTreeMap<String, usize>,
    stop_transcript_sync_fastpath_noop: usize,
    stop_transcript_sync_ingested: usize,
    stop_transcript_sync_accepted_total: usize,
    earliest_event_ts_unix: Option<u64>,
    latest_event_ts_unix: Option<u64>,
    transcript_sync_completed_calls: usize,
    transcript_sync_completed_outcomes: BTreeMap<String, usize>,
    transcript_sync_completed_accepted_total: usize,
    mcp_calls: usize,
    mcp_errors: usize,
    mcp_code_db_timeouts: usize,
    mcp_scip_degraded_breakdown: BTreeMap<String, usize>,
    mcp_latencies: Vec<f64>,
    mcp_tools_breakdown: BTreeMap<String, usize>,
    mcp_errors_breakdown: BTreeMap<String, usize>,
    by_harness: BTreeMap<String, usize>,
}

impl QualityMetricsAccumulator {
    fn record_scip_telemetry(&mut self, ev: &QualityMetricEvent) {
        let scip_executed = ev.code_db_path_stats_state.is_some()
            || ev.code_db_latency_us.is_some_and(|u| u > 0)
            || ev.code_db_timed_out;
        if scip_executed {
            self.scip_executed_calls += 1;
            if let Some(us) = ev.code_db_latency_us {
                self.scip_latencies_ms.push((us as f64) / 1000.0);
            }
            if let Some(state) = ev
                .code_db_path_stats_state
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                *self.scip_path_stats_states.entry(state.to_string()).or_insert(0) += 1;
            }
            if ev.code_db_stats_complete == Some(false) {
                self.scip_stats_incomplete_calls += 1;
            }
            if ev.code_db_timed_out {
                let bucket = ev
                    .code_db_path_stats_state
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("pre_path_stats");
                *self.scip_timeout_by_state.entry(bucket.to_string()).or_insert(0) += 1;
            }
        }
        if ev.scip_aug_us.is_some_and(|u| u > 0) || ev.scip_aug_timed_out {
            self.scip_aug_calls += 1;
            if ev.scip_aug_timed_out {
                self.scip_aug_timeouts += 1;
            }
        }
    }

    fn record_pre_invocation(&mut self, ev: &QualityMetricEvent) {
        self.pre_inv_calls += 1;
        let valid_lat = ev.latency_ms.is_finite() && ev.latency_ms >= 0.0;
        if valid_lat {
            self.pre_inv_latencies.push(ev.latency_ms);
        }
        let outcome = match ev.outcome_kind.as_deref() {
            Some(k) if !k.is_empty() => k,
            _ if ev.fastpath_skipped => "fastpath_skipped",
            _ if ev.active_count == 0 && ev.revoked_count == 0 && ev.scip_count == 0 => {
                "ood_abstained"
            }
            _ => "emitted",
        };
        *self.pre_inv_outcomes.entry(outcome.to_string()).or_insert(0) += 1;
        if outcome == "fastpath_skipped" {
            self.pre_inv_skips += 1;
            if valid_lat {
                self.pre_inv_fastpath_latencies.push(ev.latency_ms);
            }
            return;
        }
        if valid_lat {
            self.pre_inv_recall_latencies.push(ev.latency_ms);
        }
        self.record_scip_telemetry(ev);
        if ev.code_db_timed_out {
            self.pre_inv_code_db_timeouts += 1;
            if let Some(cause) = ev
                .code_db_timeout_cause
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                *self.scip_timeout_causes.entry(cause.to_string()).or_insert(0) += 1;
            }
        }
        match outcome {
            "dedup_suppressed" => self.pre_inv_dedup_suppressed += 1,
            "ipc_error_or_timeout" => self.pre_inv_ipc_errors += 1,
            "ood_abstained" => self.pre_inv_abstentions += 1,
            "offline_fallback" => self.pre_inv_offline_fallbacks += 1,
            _ => {}
        }
        let has_payload = ev.active_count > 0 || ev.revoked_count > 0 || ev.scip_count > 0;
        if has_payload || (ev.tokens_est > 0 && matches!(outcome, "emitted" | "offline_fallback")) {
            self.pre_inv_emitted += 1;
            self.pre_inv_emitted_tokens_sum =
                self.pre_inv_emitted_tokens_sum.saturating_add(ev.tokens_est);
            if ev.active_count > 0 {
                self.pre_inv_with_active += 1;
                if ev.active_truncated {
                    self.pre_inv_truncated += 1;
                }
            } else if ev.revoked_count > 0 && ev.scip_count == 0 {
                self.pre_inv_emitted_revoked_only += 1;
            } else if ev.scip_count > 0 && ev.revoked_count == 0 {
                self.pre_inv_emitted_scip_only += 1;
            }
        }
    }

    fn record_stop(&mut self, ev: &QualityMetricEvent) {
        self.stop_calls += 1;
        if ev.latency_ms.is_finite() && ev.latency_ms >= 0.0 {
            self.stop_latencies.push(ev.latency_ms);
        }
        let v = ev.stop_violations.unwrap_or(0);
        if v > 0 {
            self.stop_violation_calls += 1;
            self.stop_total_violations += v;
        }
        if ev.stop_continue == Some(true) {
            self.stop_continue_calls += 1;
        }
        let stop_outcome = match ev.outcome_kind.as_deref() {
            Some(k) if !k.is_empty() => k,
            _ if v > 0 => "stop_violation",
            _ => "stop_clean",
        };
        *self.stop_outcomes.entry(stop_outcome.to_string()).or_insert(0) += 1;
        if let Some(sync_outcome) = ev
            .transcript_sync_outcome
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            *self
                .stop_transcript_sync_outcomes
                .entry(sync_outcome.to_string())
                .or_insert(0) += 1;
        }
        if let Some(sync_detail) = ev
            .transcript_sync_detail
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            *self
                .stop_transcript_sync_details
                .entry(sync_detail.to_string())
                .or_insert(0) += 1;
            let is_synced_zero_accepted = ev.transcript_sync_outcome.as_deref() == Some("synced")
                && ev.transcript_sync_accepted.unwrap_or(0) == 0;
            if is_synced_zero_accepted && is_stop_transcript_fastpath_noop_detail(sync_detail) {
                self.stop_transcript_sync_fastpath_noop += 1;
            } else if sync_detail == "sync_ingested" {
                self.stop_transcript_sync_ingested += 1;
            }
        }
        if let Some(accepted) = ev.transcript_sync_accepted {
            self.stop_transcript_sync_accepted_total =
                self.stop_transcript_sync_accepted_total.saturating_add(accepted);
        }
    }

    fn record_mcp_tool(&mut self, ev: &QualityMetricEvent) {
        self.mcp_calls += 1;
        if ev.latency_ms.is_finite() && ev.latency_ms >= 0.0 {
            self.mcp_latencies.push(ev.latency_ms);
        }
        let name = ev.mcp_tool_name.as_deref().unwrap_or("unknown");
        if let Some(err_code) = ev
            .denied_rule_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.mcp_errors += 1;
            *self
                .mcp_errors_breakdown
                .entry(format!("{name} ({err_code})"))
                .or_insert(0) += 1;
        }
        if name == "recall_context" {
            self.record_scip_telemetry(ev);
        }
        if ev.code_db_timed_out && name == "recall_context" {
            self.mcp_code_db_timeouts += 1;
            if let Some(cause) = ev
                .code_db_timeout_cause
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                *self.scip_timeout_causes.entry(cause.to_string()).or_insert(0) += 1;
            }
        }
        if ev.scip_degraded && name != "recall_context" {
            let key = match ev
                .scip_degraded_cause
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(cause) => format!("{name} ({cause})"),
                None => name.to_string(),
            };
            *self.mcp_scip_degraded_breakdown.entry(key).or_insert(0) += 1;
        }
        *self.mcp_tools_breakdown.entry(name.to_string()).or_insert(0) += 1;
    }

    fn record_event(&mut self, ev: &QualityMetricEvent) {
        self.earliest_event_ts_unix = Some(
            self.earliest_event_ts_unix
                .map_or(ev.ts_unix, |lo| lo.min(ev.ts_unix)),
        );
        self.latest_event_ts_unix = Some(
            self.latest_event_ts_unix
                .map_or(ev.ts_unix, |hi| hi.max(ev.ts_unix)),
        );
        *self.by_harness.entry(ev.harness.clone()).or_insert(0) += 1;
        match ev.event_kind.as_str() {
            "pre_invocation" => self.record_pre_invocation(ev),
            "pre_tool_use" => {
                self.pre_tool_calls += 1;
                if ev.latency_ms.is_finite() && ev.latency_ms >= 0.0 {
                    self.pre_tool_latencies.push(ev.latency_ms);
                }
                if let Some(ref rule) = ev.denied_rule_id {
                    self.pre_tool_denials += 1;
                    *self.top_denial_rules.entry(rule.clone()).or_insert(0) += 1;
                }
            }
            "stop" => self.record_stop(ev),
            "transcript_sync_completed" => {
                self.transcript_sync_completed_calls += 1;
                if let Some(sync_outcome) = ev
                    .transcript_sync_outcome
                    .as_deref()
                    .or(ev.outcome_kind.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    *self
                        .transcript_sync_completed_outcomes
                        .entry(sync_outcome.to_string())
                        .or_insert(0) += 1;
                }
                if let Some(accepted) = ev.transcript_sync_accepted {
                    self.transcript_sync_completed_accepted_total = self
                        .transcript_sync_completed_accepted_total
                        .saturating_add(accepted);
                }
            }
            "mcp_tool" => self.record_mcp_tool(ev),
            _ => {}
        }
    }
}

pub(crate) fn summarize_metrics_file_nofollow_with_limit(
    path: &Path,
    days: u32,
    now_unix: u64,
    build_version_filter: Option<&str>,
    max_lines: usize,
) -> Result<QualityStatsReport, String> {
    let cutoff = now_unix.saturating_sub((days as u64).saturating_mul(86_400));
    let mut events: Vec<QualityMetricEvent> = Vec::new();
    let mut excluded_other_builds = 0usize;

    let (primary_lines, primary_capped) = read_metrics_file_nofollow(
        path,
        cutoff,
        max_lines,
        build_version_filter,
        &mut excluded_other_builds,
        &mut events,
    )?;
    let mut metrics_lines_capped = primary_capped;
    let prev = prev_metrics_path(path);
    if prev != path {
        let remaining = max_lines.saturating_sub(primary_lines);
        let (_, prev_capped) = read_metrics_file_nofollow(
            &prev,
            cutoff,
            remaining,
            build_version_filter,
            &mut excluded_other_builds,
            &mut events,
        )?;
        metrics_lines_capped |= prev_capped;
    }
    let ugate_hitl_stats =
        hitl_stats::query_ugate_hitl_stats_readonly_windowed(path, days, now_unix)?;

    let mut acc = QualityMetricsAccumulator::default();
    for ev in &events {
        acc.record_event(ev);
    }
    let QualityMetricsAccumulator {
        pre_inv_calls,
        pre_inv_skips,
        pre_inv_abstentions,
        pre_inv_dedup_suppressed,
        pre_inv_ipc_errors,
        pre_inv_code_db_timeouts,
        scip_timeout_causes,
        scip_executed_calls,
        mut scip_latencies_ms,
        scip_aug_calls,
        scip_aug_timeouts,
        scip_stats_incomplete_calls,
        scip_path_stats_states,
        scip_timeout_by_state,
        pre_inv_emitted,
        pre_inv_emitted_scip_only,
        pre_inv_emitted_revoked_only,
        pre_inv_offline_fallbacks,
        pre_inv_emitted_tokens_sum,
        pre_inv_outcomes,
        pre_inv_with_active,
        pre_inv_truncated,
        mut pre_inv_latencies,
        mut pre_inv_fastpath_latencies,
        mut pre_inv_recall_latencies,
        pre_tool_calls,
        pre_tool_denials,
        mut pre_tool_latencies,
        top_denial_rules,
        stop_calls,
        stop_continue_calls,
        stop_violation_calls,
        stop_total_violations,
        mut stop_latencies,
        stop_outcomes,
        stop_transcript_sync_outcomes,
        stop_transcript_sync_details,
        stop_transcript_sync_fastpath_noop,
        stop_transcript_sync_ingested,
        stop_transcript_sync_accepted_total,
        earliest_event_ts_unix,
        latest_event_ts_unix,
        transcript_sync_completed_calls,
        transcript_sync_completed_outcomes,
        transcript_sync_completed_accepted_total,
        mcp_calls,
        mcp_errors,
        mcp_code_db_timeouts,
        mcp_scip_degraded_breakdown,
        mut mcp_latencies,
        mcp_tools_breakdown,
        mcp_errors_breakdown,
        by_harness,
    } = acc;

    pre_inv_latencies.sort_by(|a, b| a.total_cmp(b));
    pre_inv_fastpath_latencies.sort_by(|a, b| a.total_cmp(b));
    pre_inv_recall_latencies.sort_by(|a, b| a.total_cmp(b));
    pre_tool_latencies.sort_by(|a, b| a.total_cmp(b));
    stop_latencies.sort_by(|a, b| a.total_cmp(b));
    mcp_latencies.sort_by(|a, b| a.total_cmp(b));
    scip_latencies_ms.sort_by(|a, b| a.total_cmp(b));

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
    let scip_p50 = percentile_sorted(&scip_latencies_ms, 0.50);
    let scip_p95 = percentile_sorted(&scip_latencies_ms, 0.95);

    let mut alerts = Vec::new();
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
    if non_skipped >= 5 && recall_p95 > RECALL_P95_ALERT_THRESHOLD_MS {
        alerts.push(format!(
            "High PreInvocation recall p95 latency ({recall_p95:.1} ms > {:.0} ms target)",
            RECALL_P95_ALERT_THRESHOLD_MS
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
    let mcp_recall_calls = mcp_tools_breakdown.get("recall_context").copied().unwrap_or(0);
    let total_recall_ops = non_skipped.saturating_add(mcp_recall_calls);
    let total_scip_timeouts = pre_inv_code_db_timeouts.saturating_add(mcp_code_db_timeouts);
    if total_scip_timeouts >= 3
        && total_recall_ops > 0
        && (total_scip_timeouts as f64) / (total_recall_ops as f64) > 0.10
    {
        alerts.push(format!(
            "Elevated SCIP code-DB timeout rate ({total_scip_timeouts}/{total_recall_ops} recall calls timed out; pre_invocation={pre_inv_code_db_timeouts}, mcp={mcp_code_db_timeouts})"
        ));
    }

    let mut advisories = Vec::new();
    if non_skipped >= ZERO_MCP_ADVISORY_MIN_RECALLS && mcp_calls == 0 {
        advisories.push(format!(
            "0 MCP tool calls recorded across {non_skipped} non-skipped PreInvocation recalls \
             (normal for routine two_way_door hook-only sessions; if MCP tools are expected, \
             check IDE MCP connection or run `cortex doctor` / `cortex init --target <harness> --pin-bin`)"
        ));
    }

    let effective_span_secs = earliest_event_ts_unix
        .zip(latest_event_ts_unix)
        .map(|(lo, hi)| hi.saturating_sub(lo));

    Ok(QualityStatsReport {
        metrics_path: path.display().to_string(),
        days,
        filter_build_version: build_version_filter.map(ToOwned::to_owned),
        excluded_other_builds,
        earliest_event_ts_unix,
        latest_event_ts_unix,
        effective_span_secs,
        metrics_lines_capped,
        total_events: events.len(),
        pre_invocation_calls: pre_inv_calls,
        pre_invocation_fastpath_skips: pre_inv_skips,
        fastpath_skip_rate,
        pre_invocation_abstentions: pre_inv_abstentions,
        pre_invocation_dedup_suppressed: pre_inv_dedup_suppressed,
        pre_invocation_ipc_errors: pre_inv_ipc_errors,
        pre_invocation_ipc_error_rate,
        pre_invocation_code_db_timeouts: pre_inv_code_db_timeouts,
        scip_timeout_causes,
        scip_executed_calls,
        scip_latency_ms_p50: scip_p50,
        scip_latency_ms_p95: scip_p95,
        scip_aug_calls,
        scip_aug_timeouts,
        scip_stats_incomplete_calls,
        scip_path_stats_states,
        scip_timeout_by_state,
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
        stop_continue_calls,
        stop_violation_calls,
        stop_total_violations,
        stop_latency_ms_p95: stop_p95,
        stop_outcomes,
        stop_transcript_sync_outcomes,
        stop_transcript_sync_details,
        stop_transcript_sync_fastpath_noop,
        stop_transcript_sync_ingested,
        stop_transcript_sync_accepted_total,
        transcript_sync_completed_calls,
        transcript_sync_completed_outcomes,
        transcript_sync_completed_accepted_total,
        ugate_hitl_stats,
        mcp_calls,
        mcp_errors,
        mcp_error_rate,
        mcp_code_db_timeouts,
        mcp_scip_degraded_breakdown,
        mcp_latency_ms_p50: mcp_p50,
        mcp_latency_ms_p95: mcp_p95,
        mcp_tools_breakdown,
        mcp_errors_breakdown,
        by_harness,
        alerts,
        advisories,
    })
}
