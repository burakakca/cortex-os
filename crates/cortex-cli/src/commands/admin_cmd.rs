//! Administrative CLI implementations for `cortex tui`, `cortex ui`, `cortex stats tokens`,
//! and `cortex gc`.

#![forbid(unsafe_code)]

use super::common::{
    compute_workspace_namespace_readonly, resolve_workspace_or_cwd, try_resolve_cortex_home_dir,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::current_euid;
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::runtime_init::build_tokio_runtime;
use crate::tui::{
    run_tui_interactive, run_tui_snapshot_for_namespace_with_grants_dir,
};
use crate::ui::{UiServerConfig, start_ui_server, validate_loopback_bind_addr};
use cortex_admin::AdminReadStore;
use std::path::PathBuf;
use std::process::ExitCode;

fn resolve_read_paths(
    workspace: Option<PathBuf>,
    db: Option<PathBuf>,
    events_db: Option<PathBuf>,
) -> Result<(PathBuf, PathBuf, Option<PathBuf>), (CanonicalExitCode, String)> {
    let ws = resolve_workspace_or_cwd(workspace)
        .map_err(|e| (CanonicalExitCode::ShallowRepoOrUsage, e))?;
    let (cortex_db, cortex_home_opt) = match db {
        Some(p) => (p, try_resolve_cortex_home_dir().ok()),
        None => {
            let ch = try_resolve_cortex_home_dir().map_err(|e| {
                (
                    CanonicalExitCode::PolicyTamperDetected,
                    format!("POLICY_TAMPER_DETECTED: {e}"),
                )
            })?;
            (ch.join("cortex.sqlite"), Some(ch))
        }
    };
    let ev_db = match events_db {
        Some(p) => Some(p),
        None => {
            let sibling_opt = cortex_db
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.join("events.sqlite"));
            match sibling_opt {
                Some(sibling) => match std::fs::symlink_metadata(&sibling) {
                    Ok(_) => Some(sibling),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        cortex_home_opt.map(|h| h.join("events.sqlite"))
                    }
                    // Preserve non-NotFound errors (ELOOP/EACCES/EPERM) for fail-closed open checks.
                    Err(_) => Some(sibling),
                },
                None => cortex_home_opt.map(|h| h.join("events.sqlite")),
            }
        }
    };
    Ok((ws, cortex_db, ev_db))
}

fn classify_admin_ro_exit(msg: &str) -> CanonicalExitCode {
    if msg.contains("POLICY_TAMPER_DETECTED") {
        CanonicalExitCode::PolicyTamperDetected
    } else if msg.contains("SANDBOX_EPERM") {
        CanonicalExitCode::SandboxUnavailable
    } else {
        CanonicalExitCode::ShallowRepoOrUsage
    }
}

pub fn run_tui_cli_impl(
    workspace: Option<PathBuf>,
    db: Option<PathBuf>,
    events_db: Option<PathBuf>,
    snapshot: bool,
    days: u32,
    emit_json: bool,
) -> ExitCode {
    if let Err(msg) = ensure_human_non_subagent_process("cortex tui") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let (ws, cortex_db, ev_db) = match resolve_read_paths(workspace, db, events_db) {
        Ok(p) => p,
        Err((code, e)) => {
            eprintln!("cortex tui error: {e}");
            return ExitCode::from(code);
        }
    };

    if snapshot || emit_json {
        let store = match AdminReadStore::open_wal_safe(
            &cortex_db,
            ev_db.as_deref(),
            Some(&ws),
            current_euid(),
            false,
        ) {
            Ok(s) => s,
            Err(e) => {
                let msg = e.to_string();
                eprintln!("cortex tui open failed: {msg}");
                return ExitCode::from(classify_admin_ro_exit(&msg));
            }
        };
        let ns = compute_workspace_namespace_readonly(&ws);
        let grants_dir = crate::tui::data::resolve_tui_grants_dir(Some(&cortex_db));
        match run_tui_snapshot_for_namespace_with_grants_dir(
            &store,
            Some(&ns),
            days,
            grants_dir.as_deref(),
            emit_json,
        ) {
            Ok(rendered) => {
                print!("{rendered}");
                if !rendered.ends_with('\n') {
                    println!();
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                let msg = e.to_string();
                eprintln!("cortex tui snapshot failed: {msg}");
                ExitCode::from(classify_admin_ro_exit(&msg))
            }
        }
    } else {
        match run_tui_interactive(&cortex_db, ev_db.as_deref(), Some(&ws), days) {
            Ok(()) => ExitCode::from(EXIT_OK),
            Err(e) => {
                let msg = e.to_string();
                eprintln!("cortex tui failed: {msg}");
                ExitCode::from(classify_admin_ro_exit(&msg))
            }
        }
    }
}

pub fn run_ui_cli_impl(
    host: String,
    port: u16,
    workspace: Option<PathBuf>,
    db: Option<PathBuf>,
    events_db: Option<PathBuf>,
    webauthn_store: Option<PathBuf>,
) -> ExitCode {
    if let Err(msg) = ensure_human_non_subagent_process("cortex ui") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if let Err(msg) = validate_loopback_bind_addr(&host, port) {
        eprintln!("cortex ui security error: {msg}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let (ws, cortex_db, ev_db) = match resolve_read_paths(workspace, db, events_db) {
        Ok(p) => p,
        Err((code, e)) => {
            eprintln!("cortex ui error: {e}");
            return ExitCode::from(code);
        }
    };

    // Fail-closed zero-sidecar DB/symlink/tamper preflight before binding TCP.
    if let Err(e) =
        AdminReadStore::open_wal_safe(&cortex_db, ev_db.as_deref(), Some(&ws), current_euid(), false)
    {
        let msg = e.to_string();
        eprintln!("cortex ui error: {msg}");
        return ExitCode::from(classify_admin_ro_exit(&msg));
    }

    let webauthn_path = webauthn_store.or_else(|| {
        cortex_db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("webauthn_creds.json"))
            .or_else(|| {
                try_resolve_cortex_home_dir()
                    .ok()
                    .map(|h| h.join("webauthn_creds.json"))
            })
    });

    let rt = match build_tokio_runtime(2) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cortex ui tokio runtime failed: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let cfg = UiServerConfig {
        host,
        port,
        cortex_db_path: cortex_db,
        events_db_path: ev_db,
        workspace_root: ws,
        webauthn_store_path: webauthn_path,
        authorized_namespace: None,
        local_endpoint_verified: false,
    };

    let res = rt.block_on(async move {
        let handle = start_ui_server(cfg, None).await?;
        let _ = tokio::signal::ctrl_c().await;
        handle.signal_shutdown();
        handle.wait().await;
        Ok::<(), String>(())
    });

    match res {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(e) => {
            eprintln!("cortex ui server failed: {e}");
            ExitCode::from(CanonicalExitCode::SandboxUnavailable)
        }
    }
}

pub fn run_stats_tokens_cli_impl(
    workspace: Option<PathBuf>,
    db: Option<PathBuf>,
    events_db: Option<PathBuf>,
    days: u32,
    emit_json: bool,
) -> ExitCode {
    if let Err(msg) = ensure_human_non_subagent_process("cortex stats tokens") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let (ws, cortex_db, ev_db) = match resolve_read_paths(workspace, db, events_db) {
        Ok(p) => p,
        Err((code, e)) => {
            eprintln!("cortex stats tokens error: {e}");
            return ExitCode::from(code);
        }
    };

    let store = match AdminReadStore::open_wal_safe(
        &cortex_db,
        ev_db.as_deref(),
        Some(&ws),
        current_euid(),
        false,
    ) {
        Ok(s) => s,
        Err(e) => {
            let msg = e.to_string();
            eprintln!("cortex stats tokens open failed: {msg}");
            return ExitCode::from(classify_admin_ro_exit(&msg));
        }
    };

    let ns = compute_workspace_namespace_readonly(&ws);
    let report = match store.finops_report_for_namespace(Some(&ns), days) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cortex stats tokens query failed: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    if emit_json {
        match crate::fmt::format_json_stdout(&report) {
            Ok(j) => println!("{j}"),
            Err(e) => {
                eprintln!("cortex stats tokens JSON encode failed: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    } else {
        let st = &report.token_stats;
        println!(
            "CORTEX-OS FinOps Token Report ({} days):\n  \
             Invocations:        {}\n  \
             Estimated tokens:   {}\n  \
             Saved (dedup):      {}\n  \
             Budget utilization: {:.1}%\n  \
             Est. USD saved:     ${:.4} (@$3/1M)\n  \
             Truncated calls:    {}\n  \
             Governance denials: {}",
            st.days,
            st.total_invocations,
            st.total_estimated_tokens,
            st.total_saved_tokens_dedup,
            report.budget_utilization_pct,
            report.estimated_usd_saved_at_3_per_m,
            st.truncated_invocations,
            st.governance_denials,
        );
        for s in &report.top_surfaces {
            println!(
                "  surface={:<24} calls={:<6} est_tok={:<8} saved_dedup={:<8} trunc={}",
                s.surface,
                s.invocations,
                s.estimated_tokens,
                s.saved_tokens_dedup,
                s.truncated_count
            );
        }
    }
    ExitCode::from(EXIT_OK)
}

fn format_duration_compact(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_340 {
        format!("{:.1}h", (secs as f64) / 3600.0)
    } else {
        format!("{:.1}d", (secs as f64) / 86_400.0)
    }
}

fn append_scip_and_stop_telemetry(
    out: &mut String,
    report: &crate::quality_metrics::QualityStatsReport,
) {
    use std::fmt::Write as _;

    if report.scip_executed_calls > 0 || report.scip_aug_calls > 0 {
        let mut details = Vec::new();
        if !report.scip_path_stats_states.is_empty() {
            let states: Vec<String> = report
                .scip_path_stats_states
                .iter()
                .map(|(k, c)| format!("{k}={c}"))
                .collect();
            details.push(format!("states: {}", states.join(", ")));
        }
        if report.scip_stats_incomplete_calls > 0 {
            details.push(format!("incomplete_stats={}", report.scip_stats_incomplete_calls));
        }
        if report.scip_aug_calls > 0 {
            details.push(format!("aug={} ({} timed out)", report.scip_aug_calls, report.scip_aug_timeouts));
        }
        let detail_suffix = if details.is_empty() {
            String::new()
        } else {
            format!(" [{}]", details.join("; "))
        };
        let _ = writeln!(
            out,
            "  SCIP code-DB:       {} calls (p50={:.2}ms p95={:.2}ms){}",
            report.scip_executed_calls, report.scip_latency_ms_p50, report.scip_latency_ms_p95, detail_suffix,
        );
    }
    let total_scip_timeouts = report
        .pre_invocation_code_db_timeouts
        .saturating_add(report.mcp_code_db_timeouts);
    if total_scip_timeouts > 0 {
        let causes_suffix = if report.scip_timeout_causes.is_empty() {
            String::new()
        } else {
            let parts: Vec<String> = report.scip_timeout_causes.iter().map(|(k, c)| format!("{k}={c}")).collect();
            format!(" [causes: {}]", parts.join(", "))
        };
        let by_state_suffix = if report.scip_timeout_by_state.is_empty() {
            String::new()
        } else {
            let parts: Vec<String> = report.scip_timeout_by_state.iter().map(|(k, c)| format!("{k}={c}")).collect();
            format!(" [by_state: {}]", parts.join(", "))
        };
        let _ = writeln!(
            out,
            "  SCIP DB timeouts:   {} total (pre_invocation={}, mcp={}){}{}",
            total_scip_timeouts, report.pre_invocation_code_db_timeouts, report.mcp_code_db_timeouts, causes_suffix, by_state_suffix,
        );
    }
    if !report.stop_outcomes.is_empty() {
        let stop_summary: Vec<String> = report.stop_outcomes.iter().map(|(k, c)| format!("{k}={c}")).collect();
        let _ = writeln!(out, "  Stop outcomes:      {}", stop_summary.join(", "));
    }
    if !report.stop_transcript_sync_outcomes.is_empty()
        || !report.stop_transcript_sync_details.is_empty()
        || report.stop_transcript_sync_accepted_total > 0
    {
        let sync_summary: Vec<String> = report
            .stop_transcript_sync_outcomes
            .iter()
            .map(|(k, c)| format!("{k}={c}"))
            .collect();
        let detail_suffix = if report.stop_transcript_sync_details.is_empty() {
            String::new()
        } else {
            let mut noop_parts: Vec<String> = Vec::new();
            let mut noop_total = 0usize;
            let mut other_parts: Vec<String> = Vec::new();
            for (k, c) in &report.stop_transcript_sync_details {
                if crate::quality_metrics::is_stop_transcript_fastpath_noop_detail(k) {
                    noop_total = noop_total.saturating_add(*c);
                    noop_parts.push(format!("{k}={c}"));
                } else {
                    other_parts.push(format!("{k}={c}"));
                }
            }
            let mut sections: Vec<String> = Vec::new();
            if !noop_parts.is_empty() {
                sections.push(format!("fastpath_noop={} ({})", noop_total, noop_parts.join(", ")));
            }
            if !other_parts.is_empty() {
                sections.push(format!("detail: {}", other_parts.join(", ")));
            }
            format!(" [{}]", sections.join("; "))
        };
        let _ = writeln!(
            out,
            "  Stop transcript:    {} (accepted={}){}",
            if sync_summary.is_empty() { "none".to_string() } else { sync_summary.join(", ") },
            report.stop_transcript_sync_accepted_total,
            detail_suffix,
        );
    }
}

fn format_stats_quality_report(report: &crate::quality_metrics::QualityStatsReport) -> String {
    use std::fmt::Write as _;

    let non_skipped = report
        .pre_invocation_calls
        .saturating_sub(report.pre_invocation_fastpath_skips);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "CORTEX-OS Local Quality Telemetry ({} days, {}):\n  \
         Total events:       {}\n  \
         PreInvocation:      {} calls ({:.1}% fast-path skip, {} real: {} emitted [active={}, scip_only={}, revoked_only={}, offline={}, mean_tok={:.0}], {:.1}% abstain, {} dedup, {} ipc-err [{:.1}%], {:.1}% active truncated)\n  \
         PreInvocation lat:  overall p50={:.2}ms p95={:.2}ms | fastpath p50={:.2}ms p95={:.2}ms | recall p50={:.2}ms p95={:.2}ms\n  \
         PreToolUse:         {} calls ({} denials, {:.1}% denial rate, p95={:.2}ms)\n  \
         Stop hooks:         {} calls ({} continue, {} with violations, {} total violations, p95={:.2}ms)\n  \
         MCP tool calls:     {} calls ({} errors [{:.1}%], p50={:.2}ms p95={:.2}ms)",
        report.days,
        report.metrics_path,
        report.total_events,
        report.pre_invocation_calls,
        report.fastpath_skip_rate * 100.0,
        non_skipped,
        report.pre_invocation_emitted,
        report.pre_invocation_emitted_with_active,
        report.pre_invocation_emitted_scip_only,
        report.pre_invocation_emitted_revoked_only,
        report.pre_invocation_offline_fallbacks,
        report.pre_invocation_emitted_tokens_mean,
        report.abstention_rate * 100.0,
        report.pre_invocation_dedup_suppressed,
        report.pre_invocation_ipc_errors,
        report.pre_invocation_ipc_error_rate * 100.0,
        report.active_truncation_rate * 100.0,
        report.latency_ms_p50,
        report.latency_ms_p95,
        report.pre_invocation_fastpath_latency_ms_p50,
        report.pre_invocation_fastpath_latency_ms_p95,
        report.pre_invocation_recall_latency_ms_p50,
        report.pre_invocation_recall_latency_ms_p95,
        report.pre_tool_calls,
        report.pre_tool_denials,
        report.pre_tool_denial_rate * 100.0,
        report.pre_tool_latency_ms_p95,
        report.stop_calls,
        report.stop_continue_calls,
        report.stop_violation_calls,
        report.stop_total_violations,
        report.stop_latency_ms_p95,
        report.mcp_calls,
        report.mcp_errors,
        report.mcp_error_rate * 100.0,
        report.mcp_latency_ms_p50,
        report.mcp_latency_ms_p95,
    );
    if let Some(ver) = report.filter_build_version.as_deref() {
        let _ = writeln!(
            out,
            "  Build filter:       {ver} (excluded_other_builds={})",
            report.excluded_other_builds
        );
    }
    if report.total_events > 0
        && let Some(span_secs) = report.effective_span_secs
    {
        let capped_suffix = if report.metrics_lines_capped {
            " [capped]"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  Observed span:      {} ({} events; window={}d){capped_suffix}",
            format_duration_compact(span_secs),
            report.total_events,
            report.days,
        );
    } else if report.metrics_lines_capped {
        let _ = writeln!(
            out,
            "  Observed span:      n/a (0 events; window={}d) [capped]",
            report.days,
        );
    }
    let mut small_cohorts: Vec<String> = Vec::new();
    if (1..20).contains(&non_skipped) {
        small_cohorts.push(format!("recall n={non_skipped}"));
    }
    if (1..20).contains(&report.pre_tool_calls) {
        small_cohorts.push(format!("pre_tool n={}", report.pre_tool_calls));
    }
    if (1..20).contains(&report.stop_calls) {
        small_cohorts.push(format!("stop n={}", report.stop_calls));
    }
    if (1..20).contains(&report.mcp_calls) {
        small_cohorts.push(format!("mcp n={}", report.mcp_calls));
    }
    if (1..20).contains(&report.scip_executed_calls) {
        small_cohorts.push(format!("scip n={}", report.scip_executed_calls));
    }
    if !small_cohorts.is_empty() {
        let _ = writeln!(
            out,
            "  Sample note:        small sample ({}; p95 unstable, p95==max for n<=11)",
            small_cohorts.join(", ")
        );
    }
    append_scip_and_stop_telemetry(&mut out, report);
    if report.transcript_sync_completed_calls > 0 {
        let completed_summary: Vec<String> = report
            .transcript_sync_completed_outcomes
            .iter()
            .map(|(k, c)| format!("{k}={c}"))
            .collect();
        let _ = writeln!(
            out,
            "  Async transcript:   {} completed ({}, accepted={})",
            report.transcript_sync_completed_calls,
            if completed_summary.is_empty() {
                "none".to_string()
            } else {
                completed_summary.join(", ")
            },
            report.transcript_sync_completed_accepted_total,
        );
    }
    if let Some(hitl) = report.ugate_hitl_stats.as_ref() {
        let ratio_str = hitl.rejected_ratio.map_or_else(
            || "n/a".to_string(),
            |r| format!("{:.1}%", r * 100.0),
        );
        let _ = writeln!(
            out,
            "  U-Gate conflicts:   pending={}, approved={}, rejected={}, expired={} (resolved={}, rejected_ratio={}, ws_above_10pct_fp={}/{}) [lifetime DB]",
            hitl.pending,
            hitl.approved,
            hitl.rejected,
            hitl.expired,
            hitl.resolved_total,
            ratio_str,
            hitl.workspaces_above_10pct_fp,
            hitl.workspaces_with_resolved,
        );
        if let Some(win) = hitl.windowed.as_ref() {
            let win_ratio_str = win.rejected_ratio.map_or_else(
                || "n/a".to_string(),
                |r| format!("{:.1}%", r * 100.0),
            );
            let scope_note = if report.filter_build_version.is_some() {
                format!("created in last {}d; all builds", win.days)
            } else {
                format!("created in last {}d", win.days)
            };
            let triage_suffix =
                if win.resolved_in_window_approved > 0 || win.resolved_in_window_rejected > 0 {
                    format!(
                        "; resolved_in_window=+{}/-{}",
                        win.resolved_in_window_approved, win.resolved_in_window_rejected
                    )
                } else {
                    String::new()
                };
            let label = format!("U-Gate ({}d):", win.days);
            let _ = writeln!(
                out,
                "  {label:<19} pending={}, approved={}, rejected={}, expired={} (resolved={}, rejected_ratio={}, ws_above_10pct_fp={}/{}) [{scope_note}{triage_suffix}]",
                win.pending,
                win.approved,
                win.rejected,
                win.expired,
                win.resolved_total,
                win_ratio_str,
                win.workspaces_above_10pct_fp,
                win.workspaces_with_resolved,
            );
        }
    }
    if !report.by_harness.is_empty() {
        let summary: Vec<String> = report
            .by_harness
            .iter()
            .map(|(h, c)| format!("{h}={c}"))
            .collect();
        let _ = writeln!(out, "  By harness:         {}", summary.join(", "));
    }
    if !report.top_denial_rules.is_empty() {
        let _ = writeln!(out, "  Top denial rules:");
        for (rule, count) in &report.top_denial_rules {
            let _ = writeln!(out, "    - {rule}: {count}");
        }
    }
    if !report.mcp_tools_breakdown.is_empty() {
        let _ = writeln!(out, "  MCP tool breakdown:");
        for (tool, count) in &report.mcp_tools_breakdown {
            let _ = writeln!(out, "    - {tool}: {count}");
        }
    }
    if !report.mcp_errors_breakdown.is_empty() {
        let _ = writeln!(out, "  MCP tool errors:");
        for (err_key, count) in &report.mcp_errors_breakdown {
            let _ = writeln!(out, "    - {err_key}: {count}");
        }
    }
    if !report.mcp_scip_degraded_breakdown.is_empty() {
        let _ = writeln!(out, "  MCP SCIP degraded:");
        for (deg_key, count) in &report.mcp_scip_degraded_breakdown {
            let _ = writeln!(out, "    - {deg_key}: {count}");
        }
    }
    for alert in &report.alerts {
        let _ = writeln!(out, "  ALERT: {alert}");
    }
    for advisory in &report.advisories {
        let _ = writeln!(out, "  ADVISORY: {advisory}");
    }
    out
}

pub fn run_stats_quality_cli_impl(
    days: u32,
    metrics_file: Option<PathBuf>,
    since_current_build: bool,
    emit_json: bool,
) -> ExitCode {
    let path = metrics_file.unwrap_or_else(crate::quality_metrics::default_metrics_jsonl_path);
    let now = crate::quality_metrics::current_unix_secs();
    let build_filter = since_current_build.then_some(crate::CORTEX_BUILD_VERSION);
    let report = match crate::quality_metrics::summarize_metrics_file_nofollow_with_options(
        &path,
        days,
        now,
        build_filter,
    ) {
        Ok(r) => r,
        Err(e) => {
            if e.contains("POLICY_TAMPER_DETECTED") {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            eprintln!("cortex stats quality error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    if emit_json {
        match crate::fmt::format_json_stdout(&report) {
            Ok(j) => println!("{j}"),
            Err(e) => {
                eprintln!("cortex stats quality JSON encode failed: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    } else {
        print!("{}", format_stats_quality_report(&report));
    }
    ExitCode::from(EXIT_OK)
}

pub fn run_gc_cli_impl(
    db: Option<PathBuf>,
    events_db: Option<PathBuf>,
    retention_days: u32,
    emit_json: bool,
) -> ExitCode {
    let cortex_home = super::common::resolve_cortex_home_dir();
    let cortex_db = db.unwrap_or_else(|| cortex_home.join("cortex.sqlite"));
    let ev_db = events_db.or_else(|| {
        let sibling = cortex_db
            .parent()
            .map(|p| p.join("events.sqlite"))
            .filter(|p| p.exists());
        sibling.or_else(|| {
            let home_ev = cortex_home.join("events.sqlite");
            if home_ev.exists() {
                Some(home_ev)
            } else {
                None
            }
        })
    });

    match cortex_core::db::maintenance::run_cortex_gc(&cortex_db, ev_db.as_deref(), retention_days)
    {
        Ok(report) => {
            if emit_json {
                match crate::fmt::format_json_stdout(&report) {
                    Ok(j) => println!("{j}"),
                    Err(e) => {
                        eprintln!("cortex gc JSON encode failed: {e}");
                        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                    }
                }
            } else {
                println!(
                    "cortex gc complete (retention_days={}, events_pruned={}, shadow_pruned={}, events_wal_checkpointed={}, events_vacuumed={}, cortex_fts_optimized={}, cortex_wal_checkpointed={}, cortex_vacuumed={})",
                    report.retention_days,
                    report.events_pruned,
                    report.shadow_pruned,
                    report.events_wal_checkpointed,
                    report.events_vacuumed,
                    report.cortex_fts_optimized,
                    report.cortex_wal_checkpointed,
                    report.cortex_vacuumed,
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex gc failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quality_metrics::{
        QualityMetricEvent, append_quality_metric_to_path, current_unix_secs,
        summarize_metrics_file_nofollow,
    };
    use std::fs;

    #[test]
    fn stats_quality_formatter_displays_stop_continue_and_transcript_sync_summary() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-admin-qfmt-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let path = base.join("metrics.jsonl");
        let now = current_unix_secs();

        append_quality_metric_to_path(
            &path,
            &QualityMetricEvent {
                ts_unix: now,
                event_kind: "stop".to_string(),
                harness: "antigravity".to_string(),
                latency_ms: 22.0,
                fastpath_skipped: false,
                active_count: 0,
                revoked_count: 0,
                scip_count: 0,
                active_truncated: false,
                code_db_timed_out: false,
                code_db_timeout_cause: None,
                code_db_latency_us: None,
                scip_aug_us: None,
                scip_aug_timed_out: false,
                code_db_stats_complete: None,
                code_db_path_stats_state: None,
                scip_degraded: false,
                scip_degraded_cause: None,
                tokens_est: 0,
                denied_rule_id: None,
                mcp_tool_name: None,
                outcome_kind: Some("stop_violation".to_string()),
                stop_violations: Some(1),
                stop_continue: Some(true),
                transcript_sync_outcome: Some("synced".to_string()),
                transcript_sync_detail: None,
                transcript_sync_accepted: Some(4),
                build_version: None,
                git_sha: None,
            },
        )
        .unwrap();

        let report = summarize_metrics_file_nofollow(&path, 7, now + 1).expect("summarize");
        let rendered = format_stats_quality_report(&report);
        assert!(
            rendered.contains("Stop hooks:         1 calls (1 continue, 1 with violations"),
            "missing stop_continue count in output:\n{rendered}"
        );
        assert!(
            rendered.contains("Stop transcript:    synced=1 (accepted=4)"),
            "missing stop transcript sync summary in output:\n{rendered}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df317_04_stats_quality_formatter_renders_advisory_vs_alert_and_clean_empty_output() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-admin-df31704-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let metrics_path = base.join("metrics.jsonl");
        let now = current_unix_secs();

        let make_pre_invocation = |outcome_kind: &str, active_count: usize| QualityMetricEvent {
            ts_unix: now,
            event_kind: "pre_invocation".to_string(),
            harness: "antigravity".to_string(),
            latency_ms: 18.0,
            fastpath_skipped: false,
            active_count,
            revoked_count: 0,
            scip_count: 0,
            active_truncated: false,
            code_db_timed_out: false,
            code_db_timeout_cause: None,
            code_db_latency_us: None,
            scip_aug_us: None,
            scip_aug_timed_out: false,
            code_db_stats_complete: None,
            code_db_path_stats_state: None,
            scip_degraded: false,
            scip_degraded_cause: None,
            tokens_est: if active_count > 0 { 220 } else { 0 },
            denied_rule_id: None,
            mcp_tool_name: None,
            outcome_kind: Some(outcome_kind.to_string()),
            stop_violations: None,
            stop_continue: None,
            transcript_sync_outcome: None,
            transcript_sync_detail: None,
            transcript_sync_accepted: None,
            build_version: None,
            git_sha: None,
        };

        // 1. Clean session below advisory threshold: neither `ALERT:` nor `ADVISORY:` rendered.
        for _ in 0..5 {
            append_quality_metric_to_path(&metrics_path, &make_pre_invocation("emitted", 1))
                .expect("append clean recall");
        }
        let clean_report =
            summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize clean");
        assert!(clean_report.alerts.is_empty());
        assert!(clean_report.advisories.is_empty());
        let clean_rendered = format_stats_quality_report(&clean_report);
        assert!(
            !clean_rendered.contains("  ALERT: ") && !clean_rendered.contains("  ADVISORY: "),
            "clean report must render neither ALERT nor ADVISORY:\n{clean_rendered}"
        );

        // 2. Reach threshold (20 non-skipped recalls, 0 MCP): renders `ADVISORY:` only.
        for _ in 5..crate::quality_metrics::ZERO_MCP_ADVISORY_MIN_RECALLS {
            append_quality_metric_to_path(&metrics_path, &make_pre_invocation("emitted", 1))
                .expect("append threshold recall");
        }
        let advisory_report =
            summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize advisory");
        assert!(advisory_report.alerts.is_empty());
        assert_eq!(advisory_report.advisories.len(), 1);
        let advisory_rendered = format_stats_quality_report(&advisory_report);
        assert!(
            !advisory_rendered.contains("  ALERT: "),
            "0-MCP advisory must not render as ALERT:\n{advisory_rendered}"
        );
        assert!(
            advisory_rendered.contains(
                "  ADVISORY: 0 MCP tool calls recorded across 20 non-skipped PreInvocation recalls"
            ),
            "missing ADVISORY line in formatted report:\n{advisory_rendered}"
        );

        // 3. Real IPC error + 0 MCP: renders both `ALERT:` and `ADVISORY:` with `ALERT:` first.
        for _ in 0..2 {
            append_quality_metric_to_path(
                &metrics_path,
                &make_pre_invocation("ipc_error_or_timeout", 0),
            )
            .expect("append ipc error");
        }
        let combined_report =
            summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize combined");
        let combined_rendered = format_stats_quality_report(&combined_report);
        let alert_pos = combined_rendered
            .find("  ALERT: Elevated PreInvocation IPC error/timeout rate")
            .expect("expected ALERT line for IPC error");
        let advisory_pos = combined_rendered
            .find(
                "  ADVISORY: 0 MCP tool calls recorded across 22 non-skipped PreInvocation recalls",
            )
            .expect("expected ADVISORY line for 0 MCP calls");
        assert!(
            alert_pos < advisory_pos,
            "ALERT lines must render before ADVISORY lines:\n{combined_rendered}"
        );
        assert!(
            !combined_rendered.contains("SCIP DB timeouts:"),
            "zero SCIP timeouts must not render timeout line:\n{combined_rendered}"
        );

        let mut scip_to_ev = make_pre_invocation("emitted", 1);
        scip_to_ev.code_db_timed_out = true;
        append_quality_metric_to_path(&metrics_path, &scip_to_ev).expect("append scip timeout");
        let scip_report =
            summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize scip");
        let scip_rendered = format_stats_quality_report(&scip_report);
        assert!(
            scip_rendered.contains("SCIP DB timeouts:   1 total (pre_invocation=1, mcp=0)"),
            "expected SCIP timeout summary line:\n{scip_rendered}"
        );

        let mut mcp_err_ev = make_pre_invocation("emitted", 0);
        mcp_err_ev.event_kind = "mcp_tool".to_string();
        mcp_err_ev.harness = "mcp-stdio".to_string();
        mcp_err_ev.mcp_tool_name = Some("recall_context".to_string());
        mcp_err_ev.denied_rule_id = Some("RECALL_BACKEND_ERROR".to_string());
        append_quality_metric_to_path(&metrics_path, &mcp_err_ev).expect("append mcp err");
        let mcp_report =
            summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize mcp");
        let mcp_rendered = format_stats_quality_report(&mcp_report);
        assert!(
            mcp_rendered.contains("  MCP tool errors:\n    - recall_context (RECALL_BACKEND_ERROR): 1"),
            "expected MCP tool errors breakdown:\n{mcp_rendered}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stats_quality_formatter_displays_observed_span_sample_note_stop_noops_and_windowed_hitl() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-admin-span-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let path = base.join("metrics.jsonl");
        let db = base.join("cortex.sqlite");
        let now = cortex_core::util::parse_iso8601_unix_secs_and_nanos("2026-12-25T12:00:00Z")
            .map(|(s, _)| s as u64)
            .expect("now");

        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE pending_hitl_mutations (
                mutation_id TEXT PRIMARY KEY,
                target_namespace TEXT NOT NULL,
                target_uid TEXT NOT NULL,
                target_rev_seq INTEGER NOT NULL,
                requested_action TEXT NOT NULL,
                status TEXT NOT NULL,
                actor TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                resolved_at TEXT
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO pending_hitl_mutations
             (mutation_id, target_namespace, target_uid, target_rev_seq, requested_action, status, actor, reason, created_at, resolved_at)
             VALUES
             ('m-old', 'ws-a', 'U-1', 1, 'PROMOTE_TEACH_RULE', 'REJECTED', 'ugate_v2_escalate_conflict', 'x', '2026-12-01T00:00:00Z', '2026-12-24T00:00:00Z'),
             ('m-new', 'ws-a', 'U-2', 1, 'PROMOTE_TEACH_RULE', 'APPROVED', 'ugate_v2_escalate_conflict', 'y', '2026-12-24T00:00:00Z', '2026-12-24T01:00:00Z')",
            [],
        )
        .unwrap();
        drop(conn);

        for (ts, detail, acc) in [
            (now - 7200, "no_user_utterances", 0usize),
            (now - 3600, "prefilter_dropped", 0usize),
            (now - 1800, "sync_ingested", 2usize),
            (now, "sync_deferred", 0usize),
        ] {
            append_quality_metric_to_path(
                &path,
                &QualityMetricEvent {
                    ts_unix: ts,
                    event_kind: "stop".to_string(),
                    harness: "antigravity".to_string(),
                    latency_ms: 20.0,
                    fastpath_skipped: false,
                    active_count: 0,
                    revoked_count: 0,
                    scip_count: 0,
                    active_truncated: false,
                    code_db_timed_out: false,
                    code_db_timeout_cause: None,
                    code_db_latency_us: None,
                    scip_aug_us: None,
                    scip_aug_timed_out: false,
                    code_db_stats_complete: None,
                    code_db_path_stats_state: None,
                    scip_degraded: false,
                    scip_degraded_cause: None,
                    tokens_est: 0,
                    denied_rule_id: None,
                    mcp_tool_name: None,
                    outcome_kind: Some("stop_clean".to_string()),
                    stop_violations: Some(0),
                    stop_continue: Some(false),
                    transcript_sync_outcome: Some("synced".to_string()),
                    transcript_sync_detail: Some(detail.to_string()),
                    transcript_sync_accepted: Some(acc),
                    build_version: Some("3.22.0+test".to_string()),
                    git_sha: None,
                },
            )
            .unwrap();
        }

        let report = crate::quality_metrics::summarize_metrics_file_nofollow_with_options(
            &path,
            7,
            now + 1,
            Some("3.22.0+test"),
        )
        .expect("summarize");
        let rendered = format_stats_quality_report(&report);
        assert!(
            rendered.contains("Observed span:      2.0h (4 events; window=7d)"),
            "missing observed span:\n{rendered}"
        );
        assert!(
            rendered.contains("Sample note:        small sample (stop n=4;"),
            "missing small-sample note:\n{rendered}"
        );
        assert!(
            rendered.contains("[fastpath_noop=2 (no_user_utterances=1, prefilter_dropped=1); detail: sync_deferred=1, sync_ingested=1]"),
            "noop and non-noop stop sync details must stay cleanly separated:\n{rendered}"
        );
        assert!(
            rendered.contains("[lifetime DB]"),
            "missing lifetime DB label:\n{rendered}"
        );
        assert!(
            rendered.contains("U-Gate (7d):        pending=0, approved=1, rejected=0, expired=0 (resolved=1, rejected_ratio=0.0%, ws_above_10pct_fp=0/1) [created in last 7d; all builds; resolved_in_window=+1/-1]"),
            "missing windowed U-Gate summary:\n{rendered}"
        );

        // Zero-event capped report still surfaces `[capped]` in text output, and N-1 JSON
        // reports with `stop_transcript_sync_fastpath_noop = 0` still render consistent counts.
        let mut zero_capped = report.clone();
        zero_capped.total_events = 0;
        zero_capped.effective_span_secs = None;
        zero_capped.metrics_lines_capped = true;
        zero_capped.stop_transcript_sync_fastpath_noop = 0;
        let zero_rendered = format_stats_quality_report(&zero_capped);
        assert!(
            zero_rendered.contains("Observed span:      n/a (0 events; window=7d) [capped]"),
            "zero-event capped report must still surface [capped]:\n{zero_rendered}"
        );
        assert!(
            zero_rendered.contains("fastpath_noop=2 (no_user_utterances=1, prefilter_dropped=1)"),
            "formatter must sum noop parts directly for N-1 report compatibility:\n{zero_rendered}"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
