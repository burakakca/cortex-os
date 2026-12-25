//! Local telemetry event and aggregate report schemas (`metrics.jsonl`).

#![forbid(unsafe_code)]

use super::hitl_stats::UgateHitlStatsReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Structured per-call SCIP code-database telemetry carried from hook and MCP recall paths into
/// local `metrics.jsonl` records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeDbTelemetry {
    pub timed_out: bool,
    pub timeout_cause: Option<String>,
    pub latency_us: Option<u64>,
    pub aug_us: Option<u64>,
    pub aug_timed_out: bool,
    pub stats_complete: Option<bool>,
    pub path_stats_state: Option<String>,
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_db_latency_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scip_aug_us: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scip_aug_timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_db_stats_complete: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_db_path_stats_state: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scip_degraded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scip_degraded_cause: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_event_ts_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_event_ts_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_span_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub metrics_lines_capped: bool,
    pub total_events: usize,
    pub pre_invocation_calls: usize,
    pub pre_invocation_fastpath_skips: usize,
    pub fastpath_skip_rate: f64,
    pub pre_invocation_abstentions: usize,
    #[serde(default)]
    pub pre_invocation_dedup_suppressed: usize,
    #[serde(default)]
    pub pre_invocation_ipc_errors: usize,
    /// IPC error/timeout rate over non-skipped PreInvocation calls.
    #[serde(default)]
    pub pre_invocation_ipc_error_rate: f64,
    #[serde(default)]
    pub pre_invocation_code_db_timeouts: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scip_timeout_causes: BTreeMap<String, usize>,
    #[serde(default)]
    pub scip_executed_calls: usize,
    #[serde(default)]
    pub scip_latency_ms_p50: f64,
    #[serde(default)]
    pub scip_latency_ms_p95: f64,
    #[serde(default)]
    pub scip_aug_calls: usize,
    #[serde(default)]
    pub scip_aug_timeouts: usize,
    #[serde(default)]
    pub scip_stats_incomplete_calls: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scip_path_stats_states: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scip_timeout_by_state: BTreeMap<String, usize>,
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
    pub stop_transcript_sync_fastpath_noop: usize,
    #[serde(default)]
    pub stop_transcript_sync_ingested: usize,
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mcp_scip_degraded_breakdown: BTreeMap<String, usize>,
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
