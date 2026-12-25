//! Local telemetry builder and best-effort recorder for MCP `tools/call` dispatches.

#![forbid(unsafe_code)]

use super::{
    CodeDbTelemetry, QualityMetricEvent, current_unix_secs, inspect_recall_xml_metrics,
    record_quality_metric_best_effort,
};

/// Build a `QualityMetricEvent` from an MCP `tools/call` JSON-RPC reply payload.
pub(crate) fn build_mcp_tool_metric_event(
    tool_name: &str,
    reply: &serde_json::Value,
    latency_ms: f64,
) -> QualityMetricEvent {
    let (active_count, revoked_count, scip_count, active_truncated, tokens_est, code_db) =
        if tool_name == "recall_context" {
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
            let cache_hit = sc
                .and_then(|v| v.get("cache_hit"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let chatter_abstained = sc
                .and_then(|v| v.get("chatter_abstained"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let path_stats_state = sc
                .and_then(|v| v.get("code_db_path_stats_state"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let scip_executed = ((!cache_hit && !chatter_abstained)
                && (path_stats_state.is_some()
                    || sc
                        .and_then(|v| v.get("code_db_latency_us"))
                        .and_then(serde_json::Value::as_u64)
                        .is_some_and(|u| u > 0)))
                || timed_out;
            let latency_us = sc
                .and_then(|v| v.get("code_db_latency_us"))
                .and_then(serde_json::Value::as_u64)
                .filter(|&u| scip_executed && (u > 0 || path_stats_state.is_some()));
            let aug_timed_out = sc
                .and_then(|v| v.get("scip_aug_timed_out"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let aug_us = sc
                .and_then(|v| v.get("scip_aug_us"))
                .and_then(serde_json::Value::as_u64)
                .filter(|&u| u > 0 || aug_timed_out);
            let stats_complete = sc
                .and_then(|v| v.get("code_db_stats_complete"))
                .and_then(serde_json::Value::as_bool);
            let (_, _, _, trunc, tokens_est) = inspect_recall_xml_metrics(text);
            (
                active,
                revoked,
                scip,
                active > 0 && trunc,
                tokens_est,
                CodeDbTelemetry {
                    timed_out,
                    timeout_cause,
                    latency_us,
                    aug_us,
                    aug_timed_out,
                    stats_complete,
                    path_stats_state,
                },
            )
        } else {
            (0, 0, 0, false, 0, CodeDbTelemetry::default())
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
    let (scip_degraded, scip_degraded_cause) = if denied_rule_id.is_some() {
        (false, None)
    } else {
        match tool_name {
            "cortex_steelman_challenge" | "cortex_socratic_explain" => {
                let sc = reply.pointer("/result/structuredContent");
                let degraded = sc
                    .and_then(|v| v.get("scip_timed_out"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let cause = degraded
                    .then(|| {
                        sc.and_then(|v| v.get("scip_timeout_cause"))
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                    })
                    .flatten();
                (degraded, cause)
            }
            "cortex_adr_health" => {
                let summary = reply.pointer("/result/structuredContent/report/summary");
                let degraded = summary
                    .and_then(|v| v.get("scip_timed_out"))
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let cause = degraded
                    .then(|| {
                        summary
                            .and_then(|v| v.get("scip_timeout_cause"))
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                    })
                    .flatten();
                (degraded, cause)
            }
            _ => (false, None),
        }
    };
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
        code_db_timed_out: code_db.timed_out,
        code_db_timeout_cause: code_db.timeout_cause,
        code_db_latency_us: code_db.latency_us,
        scip_aug_us: code_db.aug_us,
        scip_aug_timed_out: code_db.aug_timed_out,
        code_db_stats_complete: code_db.stats_complete,
        code_db_path_stats_state: code_db.path_stats_state,
        scip_degraded,
        scip_degraded_cause,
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
