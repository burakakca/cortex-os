//! Unit tests for Layer 5 local quality telemetry (`DF-314-08`, `DF-314-09`, `DF-314-27`,
//! `DF-314-32`, `DF-314-43`, `DF-317-04`).

#![forbid(unsafe_code)]

use super::*;
use std::ffi::OsStr;
use std::io::Write as _;

fn sample_event(now: u64, event_kind: &str, harness: &str, latency_ms: f64) -> QualityMetricEvent {
    QualityMetricEvent {
        ts_unix: now,
        event_kind: event_kind.to_string(),
        harness: harness.to_string(),
        latency_ms,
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
        outcome_kind: None,
        stop_violations: None,
        stop_continue: None,
        transcript_sync_outcome: None,
        transcript_sync_detail: None,
        transcript_sync_accepted: None,
        build_version: None,
        git_sha: None,
    }
}

#[test]
fn wave2_local_metrics_append_summarize_alerts_and_reject_symlinks() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let metrics_path = base.join("metrics.jsonl");
    let now = current_unix_secs();

    for i in 0..10u64 {
        let mut ev = sample_event(
            now - i,
            "pre_invocation",
            "antigravity",
            if i < 6 { 0.4 } else { 18.0 },
        );
        ev.fastpath_skipped = i < 6;
        ev.active_count = if i >= 8 { 2 } else { 0 };
        ev.scip_count = if i == 9 { 3 } else { 0 };
        ev.tokens_est = if i >= 8 { 420 } else { 0 };
        append_quality_metric_to_path(&metrics_path, &ev).expect("append pre_inv");
    }
    let mut pt = sample_event(now, "pre_tool_use", "antigravity", 1.2);
    pt.denied_rule_id = Some("guard.shell.max-depth-exceeded".to_string());
    append_quality_metric_to_path(&metrics_path, &pt).expect("append pre_tool");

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
        !rep.alerts.iter().any(|alert| alert.contains("0 MCP")),
        "0-MCP must not fire as an ALERT in routine sessions: {:?}",
        rep.alerts
    );
    assert!(
        !rep.advisories
            .iter()
            .any(|advisory| advisory.contains("0 MCP")),
        "4 non-skipped calls (< {}) must not emit 0-MCP advisory: {:?}",
        ZERO_MCP_ADVISORY_MIN_RECALLS,
        rep.advisories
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
        <code_symbols>\n  <symbol symbol=\"s\">\n[Function] f (src/a.rs)\ndoc...\n  </symbol>\n\n</code_symbols>\n\
        </cortex_context_0123456789abcdef0123456789abcdef>";
    let (active, revoked, scip, truncated, tokens) = inspect_recall_xml_metrics(clean);
    assert_eq!((active, revoked, scip), (1, 1, 1));
    assert!(
        !truncated,
        "revoked/symbol ellipsis must NOT mark active_decisions truncated"
    );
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

    // Literal `truncated="true"` inside an untruncated `<node>` text body (preserved verbatim by
    // XML 1.0 §2.4 3-entity text escaping) must not falsely trigger active truncation telemetry.
    let literal_trunc_attr_in_prose = clean.replace(
        "Complete clause.",
        "Rely strictly on XML truncated=\"true\" attributes rather than ellipses.",
    );
    assert!(
        !inspect_recall_xml_metrics(&literal_trunc_attr_in_prose).3,
        "literal truncated=\"true\" inside <node> prose must not falsely mark active_decisions truncated"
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
    // 420ms recall p95 > 400ms threshold, 5 active emitted + 2 scip_only + 1 revoked_only + 1 ood_abstained).
    for _ in 0..90 {
        let mut ev = sample_event(now, "pre_invocation", "antigravity", 0.5);
        ev.fastpath_skipped = true;
        ev.outcome_kind = Some("fastpath_skipped".to_string());
        append_quality_metric_to_path(&metrics_path, &ev).unwrap();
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
        ("ood_abstained", 0, 0, 0, 0, 420.0),
        ("ipc_error_or_timeout", 0, 0, 0, 0, 450.0),
    ];
    for (outcome, active, revoked, scip, tokens, lat) in real_events {
        let mut ev = sample_event(now, "pre_invocation", "antigravity", lat);
        ev.active_count = active;
        ev.revoked_count = revoked;
        ev.scip_count = scip;
        ev.tokens_est = tokens;
        ev.outcome_kind = Some(outcome.to_string());
        append_quality_metric_to_path(&metrics_path, &ev).unwrap();
    }
    // 5 MCP tool calls with 1 error (20% error rate > 5%) and 5 slow Stop hooks (>500ms).
    for i in 0..5 {
        let mut mcp = sample_event(now, "mcp_tool", "mcp-stdio", 40.0 + (i as f64) * 20.0);
        mcp.denied_rule_id = (i == 0).then(|| "ERR_DAEMON_OFFLINE".to_string());
        mcp.mcp_tool_name = Some("recall_context".to_string());
        append_quality_metric_to_path(&metrics_path, &mcp).unwrap();

        let mut st = sample_event(now, "stop", "antigravity", 620.0);
        st.outcome_kind = Some("stop_clean".to_string());
        st.stop_violations = Some(0);
        st.stop_continue = Some(false);
        append_quality_metric_to_path(&metrics_path, &st).unwrap();
    }

    // Step 6 Round-2 regression: empty `NoLocalSnapshot` `offline_fallback` (tokens=0, counts=0)
    // must increment `pre_invocation_offline_fallbacks` WITHOUT inflating `pre_invocation_emitted`
    // or diluting `pre_invocation_emitted_tokens_mean`, and `revoked+scip` (no active) must not
    // misclassify into `revoked_only` or `scip_only`.
    let mut empty_fb = sample_event(now, "pre_invocation", "antigravity", 4.0);
    empty_fb.outcome_kind = Some("offline_fallback".to_string());
    append_quality_metric_to_path(&metrics_path, &empty_fb).unwrap();

    let mut rev_scip = sample_event(now, "pre_invocation", "antigravity", 15.0);
    rev_scip.revoked_count = 1;
    rev_scip.scip_count = 2;
    rev_scip.tokens_est = 150;
    rev_scip.outcome_kind = Some("emitted".to_string());
    append_quality_metric_to_path(&metrics_path, &rev_scip).unwrap();

    let rep = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize");
    // IPC error rate MUST be 1/12 = 8.33% (non-skipped), NOT 1/102 < 1%!
    assert!((rep.pre_invocation_ipc_error_rate - (1.0 / 12.0)).abs() < 1e-6);
    assert!(
        rep.alerts
            .iter()
            .any(|a| a.contains("8.3% of 12 non-skipped")),
        "8.3% non-skipped IPC error rate must alert despite fast-path skips: {:?}",
        rep.alerts
    );
    // Split latencies: fastpath ~0.5ms vs recall p95 >= 420ms (> 400ms calibrated threshold)!
    assert!(rep.pre_invocation_fastpath_latency_ms_p95 < 1.0);
    assert!(rep.pre_invocation_recall_latency_ms_p95 >= 420.0);
    assert!(
        rep.alerts
            .iter()
            .any(|a| a.contains("PreInvocation recall p95") && a.contains("400 ms target")),
        "recall p95 > 400ms must alert with 400 ms target: {:?}",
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
    let null_err_reply =
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "error": null, "result": {}});
    assert!(
        null_err_reply
            .get("error")
            .filter(|e| !e.is_null())
            .is_none(),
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

    let mk_pre = |outcome: &str, active: usize, truncated: bool| {
        let mut ev = sample_event(now, "pre_invocation", "antigravity", 8.5);
        ev.fastpath_skipped = outcome == "fastpath_skipped";
        ev.active_count = active;
        ev.active_truncated = truncated;
        ev.tokens_est = if active > 0 { 300 } else { 0 };
        ev.outcome_kind = Some(outcome.to_string());
        ev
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
    let mut stop_ev = sample_event(now, "stop", "antigravity", 14.2);
    stop_ev.outcome_kind = Some("stop_violation".to_string());
    stop_ev.stop_violations = Some(2);
    stop_ev.stop_continue = Some(true);
    append_quality_metric_to_path(&metrics_path, &stop_ev).unwrap();

    let rep = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize");
    assert_eq!(rep.pre_invocation_calls, 5);
    assert_eq!(
        rep.pre_invocation_abstentions, 1,
        "only true OOD counts as abstention"
    );
    assert_eq!(rep.pre_invocation_dedup_suppressed, 1);
    assert_eq!(rep.pre_invocation_ipc_errors, 1);
    assert!((rep.active_truncation_rate - 0.5).abs() < 1e-6);
    assert_eq!(rep.stop_calls, 1);
    assert_eq!(rep.stop_continue_calls, 1);
    assert_eq!(rep.stop_violation_calls, 1);
    assert_eq!(rep.stop_total_violations, 2);
    assert!(
        rep.alerts.iter().any(|a| a.contains("IPC error/timeout")),
        "20% IPC error rate (>5%) must raise alert: {:?}",
        rep.alerts
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn df314_09_recall_p95_alert_threshold_400ms_control_and_trigger() {
    assert!((RECALL_P95_ALERT_THRESHOLD_MS - 400.0).abs() < 1e-9);
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-df09-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let control_path = base.join("control.jsonl");
    let trigger_path = base.join("trigger.jsonl");
    let now = current_unix_secs();

    // Control: 6 recalls at 250ms must NOT fire recall_p95 alert under 400ms threshold.
    for _ in 0..6 {
        let mut ev = sample_event(now, "pre_invocation", "antigravity", 250.0);
        ev.active_count = 1;
        ev.tokens_est = 200;
        ev.outcome_kind = Some("emitted".to_string());
        append_quality_metric_to_path(&control_path, &ev).unwrap();
    }
    let ctrl_rep =
        summarize_metrics_file_nofollow(&control_path, 7, now + 1).expect("summarize ctrl");
    assert!((ctrl_rep.pre_invocation_recall_latency_ms_p95 - 250.0).abs() < 1e-6);
    assert!(
        !ctrl_rep
            .alerts
            .iter()
            .any(|a| a.contains("PreInvocation recall p95")),
        "250ms recall p95 must NOT trigger 400ms alert: {:?}",
        ctrl_rep.alerts
    );

    // Trigger: 6 recalls at 420ms MUST fire recall_p95 alert (> 400ms target).
    for _ in 0..6 {
        let mut ev = sample_event(now, "pre_invocation", "antigravity", 420.0);
        ev.active_count = 1;
        ev.tokens_est = 200;
        ev.outcome_kind = Some("emitted".to_string());
        append_quality_metric_to_path(&trigger_path, &ev).unwrap();
    }
    let trig_rep =
        summarize_metrics_file_nofollow(&trigger_path, 7, now + 1).expect("summarize trig");
    assert!((trig_rep.pre_invocation_recall_latency_ms_p95 - 420.0).abs() < 1e-6);
    assert!(
        trig_rep
            .alerts
            .iter()
            .any(|a| a.contains("PreInvocation recall p95") && a.contains("400 ms target")),
        "420ms recall p95 must trigger 400ms alert: {:?}",
        trig_rep.alerts
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn df314_08_debug_build_default_cortex_home_guard_and_canonicalization() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-df08-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let fake_home = base.join("home");
    let default_ch = fake_home.join(".cortex");
    let isolated_ch = base.join("isolated-ch");
    let sym_to_default = base.join("sym-ch");
    fs::create_dir_all(&default_ch).unwrap();
    fs::create_dir_all(&isolated_ch).unwrap();
    std::os::unix::fs::symlink(&default_ch, &sym_to_default).unwrap();

    // Unset or empty CORTEX_HOME is NEVER explicit non-default.
    assert!(!is_explicit_non_default_cortex_home_with(
        None,
        Some(&fake_home),
        &default_ch
    ));
    assert!(!is_explicit_non_default_cortex_home_with(
        Some(OsStr::new("")),
        Some(&fake_home),
        &default_ch
    ));
    // Explicit CORTEX_HOME=$HOME/.cortex (or symlink/dot-alias resolving to it) is STILL default!
    assert!(!is_explicit_non_default_cortex_home_with(
        Some(default_ch.as_os_str()),
        Some(&fake_home),
        &default_ch
    ));
    let dot_alias = default_ch.join(".");
    assert!(!is_explicit_non_default_cortex_home_with(
        Some(dot_alias.as_os_str()),
        Some(&fake_home),
        &dot_alias
    ));
    assert!(!is_explicit_non_default_cortex_home_with(
        Some(sym_to_default.as_os_str()),
        Some(&fake_home),
        &sym_to_default
    ));
    // Explicit isolated CORTEX_HOME=<tmp> IS non-default.
    assert!(is_explicit_non_default_cortex_home_with(
        Some(isolated_ch.as_os_str()),
        Some(&fake_home),
        &isolated_ch
    ));

    // Decision matrix:
    // Debug build, default home, no opt-in -> SKIP even if initialized.
    assert!(!should_record_local_metrics(
        true, false, false, false, true
    ));
    // Debug build, default home, explicit CORTEX_LOCAL_METRICS=1 -> ALLOW.
    assert!(should_record_local_metrics(true, false, true, false, false));
    // Debug build, isolated non-default CORTEX_HOME, initialized -> ALLOW.
    assert!(should_record_local_metrics(true, false, false, true, true));
    // Debug build, isolated non-default CORTEX_HOME, uninitialized, no opt-in -> SKIP (0 files created).
    assert!(!should_record_local_metrics(
        true, false, false, true, false
    ));
    // CORTEX_DISABLE_LOCAL_METRICS=1 always wins over opt-in and non-default home.
    assert!(!should_record_local_metrics(false, true, true, true, true));
    assert!(!should_record_local_metrics(true, true, true, true, true));
    // Release build, default home, initialized -> ALLOW.
    assert!(should_record_local_metrics(
        false, false, false, false, true
    ));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn df314_32_prev_metrics_combined_aggregation_freshness_budget_and_symlink_rejection() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-df32-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let metrics_path = base.join("metrics.jsonl");
    let prev_path = prev_metrics_path(&metrics_path);
    assert_eq!(prev_path, base.join("metrics.jsonl.prev"));
    let now = current_unix_secs();

    // 1. Combined aggregation across `.jsonl.prev` (older) + `.jsonl` (newer).
    let mut prev_ev = sample_event(now - 60, "pre_tool_use", "claude", 2.0);
    prev_ev.denied_rule_id = Some("guard.prev.rule".to_string());
    append_quality_metric_to_path(&prev_path, &prev_ev).unwrap();

    let mut cur_ev = sample_event(now - 10, "pre_tool_use", "antigravity", 3.0);
    cur_ev.denied_rule_id = Some("guard.cur.rule".to_string());
    append_quality_metric_to_path(&metrics_path, &cur_ev).unwrap();

    let combined = summarize_metrics_file_nofollow(&metrics_path, 7, now).expect("combined");
    assert_eq!(combined.total_events, 2);
    assert_eq!(combined.pre_tool_denials, 2);
    assert_eq!(combined.top_denial_rules.get("guard.prev.rule"), Some(&1));
    assert_eq!(combined.top_denial_rules.get("guard.cur.rule"), Some(&1));
    assert_eq!(combined.by_harness.get("claude"), Some(&1));
    assert_eq!(combined.by_harness.get("antigravity"), Some(&1));

    // 2. 50,000-line freshness priority: 50,000 stale lines in `.jsonl.prev` must NOT starve
    //    5 fresh lines in `.jsonl`!
    let fresh_path = base.join("fresh.jsonl");
    let fresh_prev = prev_metrics_path(&fresh_path);
    let prev_line = format!(
        "{}\n",
        serde_json::to_string(&sample_event(
            now - 120,
            "pre_tool_use",
            "prev-harness",
            1.0
        ))
        .unwrap()
    );
    {
        let mut f = fs::File::create(&fresh_prev).unwrap();
        let mut buf = String::with_capacity(prev_line.len() * 1000);
        for _ in 0..1000 {
            buf.push_str(&prev_line);
        }
        for _ in 0..50 {
            f.write_all(buf.as_bytes()).unwrap();
        }
    }
    for _ in 0..5 {
        let mut fresh_ev = sample_event(now - 5, "pre_tool_use", "fresh-harness", 1.5);
        fresh_ev.denied_rule_id = Some("guard.fresh.only".to_string());
        append_quality_metric_to_path(&fresh_path, &fresh_ev).unwrap();
    }
    let prio = summarize_metrics_file_nofollow(&fresh_path, 7, now).expect("freshness budget");
    assert_eq!(prio.total_events, MAX_READ_METRICS_LINES);
    assert_eq!(
        prio.by_harness.get("fresh-harness"),
        Some(&5),
        "all 5 fresh lines in metrics.jsonl must be preserved ahead of 50,000 lines in .jsonl.prev"
    );
    assert_eq!(
        prio.by_harness.get("prev-harness"),
        Some(&(MAX_READ_METRICS_LINES - 5))
    );
    assert_eq!(prio.top_denial_rules.get("guard.fresh.only"), Some(&5));

    // 3. Symlink on `.jsonl.prev` MUST fail closed with POLICY_TAMPER_DETECTED!
    let sym_base = base.join("sym_prev_test");
    fs::create_dir_all(&sym_base).unwrap();
    let real_cur = sym_base.join("metrics.jsonl");
    append_quality_metric_to_path(&real_cur, &cur_ev).unwrap();
    let target = sym_base.join("outside.txt");
    fs::write(&target, "{}\n").unwrap();
    std::os::unix::fs::symlink(&target, prev_metrics_path(&real_cur)).unwrap();
    let err = summarize_metrics_file_nofollow(&real_cur, 7, now)
        .expect_err("symlinked .jsonl.prev must fail closed");
    assert!(
        err.contains("POLICY_TAMPER_DETECTED"),
        "expected POLICY_TAMPER_DETECTED on symlinked .jsonl.prev, got: {err}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn df314_27_and_43_stop_continue_transcript_sync_outcomes_and_legacy_compat() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-df43-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let metrics_path = base.join("metrics.jsonl");
    let now = current_unix_secs();

    // Legacy metrics.jsonl record lacking outcome_kind, stop_continue, and transcript_sync_* fields.
    let legacy_line = format!(
        "{{\"ts_unix\":{now},\"event_kind\":\"stop\",\"harness\":\"antigravity\",\"latency_ms\":12.5,\"stop_violations\":0}}\n"
    );
    fs::write(&metrics_path, legacy_line).unwrap();

    // Append all 7 transcript sync outcomes plus stop_continue=true/false records.
    let cases = [
        ("synced", Some(3usize), true, 1usize, "stop_violation"),
        ("synced", Some(2usize), false, 0usize, "stop_clean"),
        ("skipped_stop_active", None, false, 0usize, "stop_clean"),
        (
            "skipped_missing_workspace",
            None,
            false,
            0usize,
            "stop_clean",
        ),
        ("skipped_missing_path", None, true, 1usize, "stop_violation"),
        (
            "skipped_unverified_session",
            None,
            false,
            0usize,
            "stop_clean",
        ),
        (
            "skipped_daemon_offline",
            None,
            true,
            2usize,
            "stop_violation",
        ),
        ("error_or_timeout", None, false, 0usize, "stop_clean"),
    ];
    for (sync_out, accepted, cont, viols, kind) in cases {
        let mut ev = sample_event(now, "stop", "antigravity", 15.0);
        ev.outcome_kind = Some(kind.to_string());
        ev.stop_violations = Some(viols);
        ev.stop_continue = Some(cont);
        ev.transcript_sync_outcome = Some(sync_out.to_string());
        ev.transcript_sync_accepted = accepted;
        append_quality_metric_to_path(&metrics_path, &ev).unwrap();
    }

    let rep = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize");
    assert_eq!(rep.stop_calls, 9);
    assert_eq!(rep.stop_continue_calls, 3);
    assert_eq!(rep.stop_violation_calls, 3);
    assert_eq!(rep.stop_total_violations, 4);
    assert_eq!(rep.stop_transcript_sync_accepted_total, 5);
    assert_eq!(rep.stop_transcript_sync_outcomes.get("synced"), Some(&2));
    assert_eq!(
        rep.stop_transcript_sync_outcomes.get("skipped_stop_active"),
        Some(&1)
    );
    assert_eq!(
        rep.stop_transcript_sync_outcomes
            .get("skipped_missing_workspace"),
        Some(&1)
    );
    assert_eq!(
        rep.stop_transcript_sync_outcomes
            .get("skipped_missing_path"),
        Some(&1)
    );
    assert_eq!(
        rep.stop_transcript_sync_outcomes
            .get("skipped_unverified_session"),
        Some(&1)
    );
    assert_eq!(
        rep.stop_transcript_sync_outcomes
            .get("skipped_daemon_offline"),
        Some(&1)
    );
    assert_eq!(
        rep.stop_transcript_sync_outcomes.get("error_or_timeout"),
        Some(&1)
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn df317_04_zero_mcp_thresholded_advisory_and_legacy_json_compat() {
    assert_eq!(ZERO_MCP_ADVISORY_MIN_RECALLS, 20);

    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-df31704-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let session_path = base.join("session.jsonl");
    let error_path = base.join("errors.jsonl");
    let now = current_unix_secs();

    // 1. `< 20` non-skipped clean `two_way_door` session (even with 25 fast-path skips pushing
    //    total `pre_invocation_calls` to 44): 0 alerts and 0 advisories.
    for skip_idx in 0..25u64 {
        let mut skip_event = sample_event(now - skip_idx, "pre_invocation", "antigravity", 0.4);
        skip_event.fastpath_skipped = true;
        skip_event.outcome_kind = Some("fastpath_skipped".to_string());
        append_quality_metric_to_path(&session_path, &skip_event).expect("append fastpath skip");
    }
    for recall_idx in 0..(ZERO_MCP_ADVISORY_MIN_RECALLS - 1) {
        let mut recall_event = sample_event(
            now - (recall_idx as u64),
            "pre_invocation",
            "antigravity",
            24.0,
        );
        recall_event.active_count = 1;
        recall_event.tokens_est = 260;
        recall_event.outcome_kind = Some("emitted".to_string());
        append_quality_metric_to_path(&session_path, &recall_event).expect("append clean recall");
    }

    let below_threshold =
        summarize_metrics_file_nofollow(&session_path, 7, now + 1).expect("summarize below");
    assert_eq!(below_threshold.pre_invocation_calls, 44);
    assert_eq!(below_threshold.pre_invocation_fastpath_skips, 25);
    assert!(
        below_threshold.alerts.is_empty(),
        "clean <20 non-skipped session must have 0 alerts: {:?}",
        below_threshold.alerts
    );
    assert!(
        below_threshold.advisories.is_empty(),
        "clean <20 non-skipped session must have 0 advisories: {:?}",
        below_threshold.advisories
    );

    // 2. `>= 20` non-skipped with `0` MCP: 0 alerts, 1 non-alarmist advisory mentioning
    //    `non-skipped` and `two_way_door`.
    let mut twentieth_recall = sample_event(now, "pre_invocation", "antigravity", 26.0);
    twentieth_recall.active_count = 1;
    twentieth_recall.tokens_est = 280;
    twentieth_recall.outcome_kind = Some("emitted".to_string());
    append_quality_metric_to_path(&session_path, &twentieth_recall).expect("append 20th recall");

    let at_threshold =
        summarize_metrics_file_nofollow(&session_path, 7, now + 1).expect("summarize threshold");
    assert!(
        at_threshold.alerts.is_empty(),
        "0 MCP calls at >=20 non-skipped must NOT fire alerts: {:?}",
        at_threshold.alerts
    );
    assert_eq!(at_threshold.advisories.len(), 1);
    let advisory_text = &at_threshold.advisories[0];
    assert!(
        advisory_text.contains("20 non-skipped")
            && advisory_text.contains("two_way_door")
            && advisory_text.contains("cortex doctor"),
        "unexpected advisory message: {advisory_text}"
    );

    // 3. `>= 20` non-skipped with `>= 1` MCP call: 0 alerts and 0 advisories.
    let mut mcp_call = sample_event(now, "mcp_tool", "mcp-stdio", 35.0);
    mcp_call.mcp_tool_name = Some("recall_context".to_string());
    append_quality_metric_to_path(&session_path, &mcp_call).expect("append mcp call");

    let with_mcp =
        summarize_metrics_file_nofollow(&session_path, 7, now + 1).expect("summarize with mcp");
    assert_eq!(with_mcp.mcp_calls, 1);
    assert!(with_mcp.alerts.is_empty());
    assert!(
        with_mcp.advisories.is_empty(),
        "recording >=1 MCP call must clear 0-MCP advisory: {:?}",
        with_mcp.advisories
    );

    // 4. Real IPC and MCP failures MUST still fire in `alerts` (not downgraded to `advisories`).
    for recall_idx in 0..18u64 {
        let mut ok_recall = sample_event(now - recall_idx, "pre_invocation", "antigravity", 20.0);
        ok_recall.active_count = 1;
        ok_recall.tokens_est = 200;
        ok_recall.outcome_kind = Some("emitted".to_string());
        append_quality_metric_to_path(&error_path, &ok_recall).expect("append ok recall");
    }
    for err_idx in 0..2u64 {
        let mut ipc_err = sample_event(now - err_idx, "pre_invocation", "antigravity", 25.0);
        ipc_err.outcome_kind = Some("ipc_error_or_timeout".to_string());
        append_quality_metric_to_path(&error_path, &ipc_err).expect("append ipc err");
    }
    let ipc_err_report =
        summarize_metrics_file_nofollow(&error_path, 7, now + 1).expect("summarize ipc err");
    assert!(
        ipc_err_report
            .alerts
            .iter()
            .any(|alert| alert.contains("Elevated PreInvocation IPC error/timeout rate")),
        "real IPC error must still fire in alerts: {:?}",
        ipc_err_report.alerts
    );
    assert!(
        !ipc_err_report
            .alerts
            .iter()
            .any(|alert| alert.contains("0 MCP")),
        "0-MCP must remain out of alerts even when other alerts fire: {:?}",
        ipc_err_report.alerts
    );
    assert_eq!(ipc_err_report.advisories.len(), 1);

    for mcp_idx in 0..5u64 {
        let mut mcp_event = sample_event(now - mcp_idx, "mcp_tool", "mcp-stdio", 30.0);
        mcp_event.mcp_tool_name = Some("recall_context".to_string());
        if mcp_idx == 0 {
            mcp_event.denied_rule_id = Some("ERR_DAEMON_OFFLINE".to_string());
        }
        append_quality_metric_to_path(&error_path, &mcp_event).expect("append mcp event");
    }
    let mcp_err_report =
        summarize_metrics_file_nofollow(&error_path, 7, now + 1).expect("summarize mcp err");
    assert!(
        mcp_err_report
            .alerts
            .iter()
            .any(|alert| alert.contains("Elevated MCP tool error rate")),
        "real MCP error rate must still fire in alerts: {:?}",
        mcp_err_report.alerts
    );
    assert!(mcp_err_report.advisories.is_empty());

    // 5. JSON schema compatibility: new `--json` always emits `"advisories": [...]`, and legacy
    //    JSON lacking `"advisories"` deserializes cleanly to `advisories: []`.
    let serialized_empty = serde_json::to_value(&with_mcp).expect("serialize empty advisories");
    assert_eq!(
        serialized_empty.get("advisories"),
        Some(&serde_json::json!([])),
        "new JSON output must always include `advisories` array"
    );
    let mut legacy_json = serde_json::to_value(&at_threshold).expect("serialize threshold report");
    assert!(
        legacy_json
            .as_object_mut()
            .expect("report object")
            .remove("advisories")
            .is_some(),
        "serialized report must include `advisories`"
    );
    let legacy_raw = serde_json::to_string(&legacy_json).expect("encode legacy json");
    let decoded_legacy: QualityStatsReport =
        serde_json::from_str(&legacy_raw).expect("deserialize legacy QualityStatsReport");
    assert!(
        decoded_legacy.advisories.is_empty(),
        "legacy JSON without `advisories` must default to empty vec"
    );
    assert_eq!(
        decoded_legacy.pre_invocation_calls,
        at_threshold.pre_invocation_calls
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn build_version_filter_async_transcript_completed_and_locked_rotation_guards() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-c2-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let metrics_path = base.join("metrics.jsonl");
    let now = current_unix_secs();

    // 1. Mix current build, prior build, and legacy unversioned records.
    let mut cur_stop = sample_event(now - 2, "stop", "antigravity", 12.0);
    cur_stop.build_version = Some(crate::CORTEX_BUILD_VERSION.to_string());
    cur_stop.git_sha = Some(crate::CORTEX_GIT_SHA.to_string());
    cur_stop.outcome_kind = Some("stop_clean".to_string());
    cur_stop.transcript_sync_outcome = Some("queued".to_string());
    append_quality_metric_to_path(&metrics_path, &cur_stop).unwrap();

    let mut cur_done = sample_event(now - 1, "transcript_sync_completed", "antigravity", 45.0);
    cur_done.build_version = Some(crate::CORTEX_BUILD_VERSION.to_string());
    cur_done.git_sha = Some(crate::CORTEX_GIT_SHA.to_string());
    cur_done.outcome_kind = Some("synced".to_string());
    cur_done.transcript_sync_outcome = Some("synced".to_string());
    cur_done.transcript_sync_accepted = Some(3);
    append_quality_metric_to_path(&metrics_path, &cur_done).unwrap();

    let mut old_stop = sample_event(now - 3, "stop", "antigravity", 900.0);
    old_stop.build_version = Some("3.4.0+oldbuild".to_string());
    old_stop.outcome_kind = Some("stop_clean".to_string());
    append_quality_metric_to_path(&metrics_path, &old_stop).unwrap();

    let legacy_unversioned = sample_event(now - 4, "pre_tool_use", "claude", 2.0);
    append_quality_metric_to_path(&metrics_path, &legacy_unversioned).unwrap();

    let unfiltered = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).unwrap();
    assert_eq!(unfiltered.total_events, 4);
    assert_eq!(unfiltered.excluded_other_builds, 0);
    assert_eq!(unfiltered.filter_build_version, None);
    assert_eq!(unfiltered.transcript_sync_completed_calls, 1);
    assert_eq!(unfiltered.transcript_sync_completed_accepted_total, 3);
    assert_eq!(
        unfiltered.transcript_sync_completed_outcomes.get("synced"),
        Some(&1)
    );

    let filtered = summarize_metrics_file_nofollow_with_options(
        &metrics_path,
        7,
        now + 1,
        Some(crate::CORTEX_BUILD_VERSION),
    )
    .unwrap();
    assert_eq!(
        filtered.filter_build_version.as_deref(),
        Some(crate::CORTEX_BUILD_VERSION)
    );
    assert_eq!(filtered.total_events, 2);
    assert_eq!(filtered.excluded_other_builds, 2);
    assert_eq!(filtered.stop_calls, 1);
    assert!(filtered.stop_latency_ms_p95 < 20.0);
    assert_eq!(filtered.transcript_sync_completed_calls, 1);
    assert_eq!(filtered.transcript_sync_completed_accepted_total, 3);

    // 2. Locked rotation at >= MAX_METRICS_FILE_BYTES rotates atomically and rejects symlinked `.prev`.
    let rot_dir = base.join("rot");
    fs::create_dir_all(&rot_dir).unwrap();
    let rot_path = rot_dir.join("metrics.jsonl");
    let big = vec![b' '; MAX_METRICS_FILE_BYTES as usize];
    fs::write(&rot_path, &big).unwrap();
    append_quality_metric_to_path(&rot_path, &cur_stop).expect("locked rotation succeeds");
    assert!(prev_metrics_path(&rot_path).is_file());
    assert!(fs::metadata(&rot_path).unwrap().len() < 4096);

    // Symlinked `.prev` must refuse rotation with PermissionDenied.
    let sym_dir = base.join("rot-sym");
    fs::create_dir_all(&sym_dir).unwrap();
    let sym_metrics = sym_dir.join("metrics.jsonl");
    fs::write(&sym_metrics, &big).unwrap();
    let outside = sym_dir.join("outside.jsonl");
    fs::write(&outside, b"").unwrap();
    std::os::unix::fs::symlink(&outside, prev_metrics_path(&sym_metrics)).unwrap();
    let rot_err = append_quality_metric_to_path(&sym_metrics, &cur_stop)
        .expect_err("rotation must refuse symlinked .prev");
    assert_eq!(rot_err.kind(), std::io::ErrorKind::PermissionDenied);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn quality_metrics_tracks_and_alerts_on_elevated_code_db_timeouts() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-scip-to-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let metrics_path = base.join("metrics.jsonl");
    let now = current_unix_secs();

    for i in 0..3u64 {
        let mut pre = sample_event(now - i, "pre_invocation", "antigravity", 65.0);
        pre.outcome_kind = Some("emitted".to_string());
        pre.active_count = 1;
        pre.tokens_est = 250;
        pre.code_db_timed_out = i < 2;
        append_quality_metric_to_path(&metrics_path, &pre).unwrap();
    }
    for i in 0..2u64 {
        let mut mcp = sample_event(now - 10 - i, "mcp_tool", "mcp-stdio", 55.0);
        mcp.mcp_tool_name = Some("recall_context".to_string());
        mcp.active_count = 1;
        mcp.code_db_timed_out = i == 0;
        append_quality_metric_to_path(&metrics_path, &mcp).unwrap();
    }

    let report = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize");
    assert_eq!(report.pre_invocation_code_db_timeouts, 2);
    assert_eq!(report.mcp_code_db_timeouts, 1);
    assert!(
        report
            .alerts
            .iter()
            .any(|a| a.contains("Elevated SCIP code-DB timeout rate (3/5")),
        "expected SCIP timeout alert, got {:?}",
        report.alerts
    );

    // Boundary checks: <3 timeouts must not alert, exact 10.0% (3/30) must not alert,
    // fastpath_skipped and non-recall_context MCP events must not inflate the recall timeout count,
    // and code_db_timed_out=false must be omitted from JSONL for compact N-1 storage.
    let raw_default = serde_json::to_string(&sample_event(now, "pre_invocation", "antigravity", 1.0))
        .expect("serialize default event");
    assert!(
        !raw_default.contains("code_db_timed_out"),
        "false code_db_timed_out must be omitted from JSONL: {raw_default}"
    );
    let parsed_legacy: QualityMetricEvent = serde_json::from_str(&raw_default).expect("legacy parse");
    assert!(!parsed_legacy.code_db_timed_out);

    let boundary_path = base.join("boundary.jsonl");
    for i in 0..30u64 {
        let mut pre = sample_event(now - i, "pre_invocation", "antigravity", 20.0);
        pre.outcome_kind = Some("emitted".to_string());
        pre.code_db_timed_out = i < 3; // exact 3/30 = 10.0%
        append_quality_metric_to_path(&boundary_path, &pre).unwrap();
    }
    let mut skipped_to = sample_event(now - 50, "pre_invocation", "antigravity", 0.2);
    skipped_to.fastpath_skipped = true;
    skipped_to.outcome_kind = Some("fastpath_skipped".to_string());
    skipped_to.code_db_timed_out = true;
    append_quality_metric_to_path(&boundary_path, &skipped_to).unwrap();

    let mut other_mcp = sample_event(now - 51, "mcp_tool", "mcp-stdio", 15.0);
    other_mcp.mcp_tool_name = Some("cortex_socratic_explain".to_string());
    other_mcp.code_db_timed_out = true;
    append_quality_metric_to_path(&boundary_path, &other_mcp).unwrap();

    let b_report = summarize_metrics_file_nofollow(&boundary_path, 7, now + 1).expect("boundary");
    assert_eq!(b_report.pre_invocation_code_db_timeouts, 3);
    assert_eq!(b_report.mcp_code_db_timeouts, 0);
    assert!(
        !b_report
            .alerts
            .iter()
            .any(|a| a.contains("Elevated SCIP code-DB timeout rate")),
        "exact 10.0% (3/30) and excluded fastpath/non-recall events must not alert: {:?}",
        b_report.alerts
    );

    // Direct JSON-RPC parsing check for `build_mcp_tool_metric_event` (`code_db_timed_out`
    // present true, absent N-1 reply, and non-recall_context tools).
    let mcp_timeout_reply = serde_json::json!({
        "result": {
            "content": [{"type": "text", "text": "<cortex_context></cortex_context>"}],
            "structuredContent": {
                "matched_nodes": 1,
                "revoked_count": 0,
                "code_symbols_count": 0,
                "code_db_timed_out": true
            }
        }
    });
    let ev_to = build_mcp_tool_metric_event("recall_context", &mcp_timeout_reply, 45.0);
    assert!(ev_to.code_db_timed_out);
    assert_eq!(ev_to.active_count, 1);

    let mcp_legacy_reply = serde_json::json!({
        "result": {
            "content": [{"type": "text", "text": ""}],
            "structuredContent": {
                "matched_nodes": 2,
                "revoked_count": 0,
                "code_symbols_count": 3
            }
        }
    });
    let ev_legacy = build_mcp_tool_metric_event("recall_context", &mcp_legacy_reply, 12.0);
    assert!(!ev_legacy.code_db_timed_out);
    assert_eq!(ev_legacy.scip_count, 3);

    let ev_other = build_mcp_tool_metric_event("cortex_socratic_explain", &mcp_timeout_reply, 8.0);
    assert!(!ev_other.code_db_timed_out);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn metrics_rotation_lock_drop_releases_flock_while_duplicated_fd_remains_open() {
    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let root = TempDirGuard(std::env::temp_dir().join(format!(
        "cx-qmetrics-flock-{}-{}",
        std::process::id(),
        &nonce[..8]
    )));
    let _ = fs::remove_dir_all(&root.0);
    fs::create_dir_all(&root.0).expect("create temp dir");
    let lock_path = root.0.join("metrics.lock");

    let f1 = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .expect("open lock 1");
    f1.try_lock().expect("acquire initial flock");
    let guard1 = MetricsRotationLock(f1);
    let dup_fd = guard1.0.try_clone().expect("clone lock fd");

    // While guard1 is held, an independent open must see WouldBlock.
    let probe = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open probe");
    assert!(matches!(probe.try_lock(), Err(fs::TryLockError::WouldBlock)));

    // Dropping guard1 must release the flock via LOCK_UN even while dup_fd remains open.
    drop(guard1);
    probe
        .try_lock()
        .expect("dropping MetricsRotationLock must release flock despite open dup fd");
    let guard2 = MetricsRotationLock(probe);

    // Closing the old duplicated FD must not release guard2's flock.
    drop(dup_fd);
    let probe2 = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open probe 2");
    assert!(matches!(
        probe2.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    drop(guard2);
    probe2
        .try_lock()
        .expect("dropping guard2 must release flock");
    let _ = probe2.unlock();
}

#[test]
fn stop_transcript_sync_details_aggregate_and_omit_when_absent() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-sync-detail-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let metrics_path = base.join("metrics.jsonl");
    let now = current_unix_secs();

    let mut ev_no_utt = sample_event(now - 3, "stop", "antigravity", 12.0);
    ev_no_utt.outcome_kind = Some("stop_clean".to_string());
    ev_no_utt.transcript_sync_outcome = Some("synced".to_string());
    ev_no_utt.transcript_sync_detail = Some("no_user_utterances".to_string());
    ev_no_utt.transcript_sync_accepted = Some(0);

    let mut ev_prefilter = sample_event(now - 2, "stop", "antigravity", 14.0);
    ev_prefilter.outcome_kind = Some("stop_clean".to_string());
    ev_prefilter.transcript_sync_outcome = Some("synced".to_string());
    ev_prefilter.transcript_sync_detail = Some("prefilter_dropped".to_string());
    ev_prefilter.transcript_sync_accepted = Some(0);

    let mut ev_legacy = sample_event(now - 1, "stop", "antigravity", 11.0);
    ev_legacy.outcome_kind = Some("stop_clean".to_string());
    ev_legacy.transcript_sync_outcome = Some("synced".to_string());
    ev_legacy.transcript_sync_accepted = Some(1);
    let raw_legacy = serde_json::to_string(&ev_legacy).expect("serialize legacy stop");
    assert!(
        !raw_legacy.contains("transcript_sync_detail"),
        "None transcript_sync_detail must be omitted for compact JSONL: {raw_legacy}"
    );

    for ev in [&ev_no_utt, &ev_no_utt, &ev_prefilter, &ev_legacy] {
        append_quality_metric_to_path(&metrics_path, ev).expect("append stop");
    }
    let rep = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize");
    assert_eq!(rep.stop_transcript_sync_outcomes.get("synced"), Some(&4));
    assert_eq!(rep.stop_transcript_sync_accepted_total, 1);
    assert_eq!(
        rep.stop_transcript_sync_details.get("no_user_utterances"),
        Some(&2)
    );
    assert_eq!(
        rep.stop_transcript_sync_details.get("prefilter_dropped"),
        Some(&1)
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn mcp_errors_breakdown_groups_by_tool_and_static_error_code() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-mcp-err-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let metrics_path = base.join("metrics.jsonl");
    let now = current_unix_secs();

    let mut e1 = sample_event(now - 3, "mcp_tool", "mcp-stdio", 42.0);
    e1.mcp_tool_name = Some("recall_context".to_string());
    e1.denied_rule_id = Some("RECALL_BACKEND_ERROR".to_string());

    let mut e2 = sample_event(now - 2, "mcp_tool", "mcp-stdio", 2100.0);
    e2.mcp_tool_name = Some("cortex_steelman_challenge".to_string());
    e2.denied_rule_id = Some("BUILD_HASH_MISMATCH".to_string());

    let mut ok = sample_event(now - 1, "mcp_tool", "mcp-stdio", 88.0);
    ok.mcp_tool_name = Some("recall_context".to_string());

    for ev in [&e1, &e1, &e2, &ok] {
        append_quality_metric_to_path(&metrics_path, ev).expect("append mcp");
    }
    let rep = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize");
    assert_eq!(rep.mcp_calls, 4);
    assert_eq!(rep.mcp_errors, 3);
    assert_eq!(
        rep.mcp_errors_breakdown
            .get("recall_context (RECALL_BACKEND_ERROR)"),
        Some(&2)
    );
    assert_eq!(
        rep.mcp_errors_breakdown
            .get("cortex_steelman_challenge (BUILD_HASH_MISMATCH)"),
        Some(&1)
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn scip_timeout_causes_aggregate_across_pre_invocation_and_mcp_and_omit_when_absent() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-scip-cause-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let metrics_path = base.join("metrics.jsonl");
    let now = current_unix_secs();

    let mut pre = sample_event(now - 3, "pre_invocation", "antigravity", 120.0);
    pre.outcome_kind = Some("emitted".to_string());
    pre.active_count = 1;
    pre.code_db_timed_out = true;
    pre.code_db_timeout_cause = Some("post_embed_busy".to_string());

    let mcp_reply = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{ "type": "text", "text": "<cortex_context_aa/>" }],
            "structuredContent": {
                "matched_nodes": 1,
                "revoked_count": 0,
                "code_symbols_count": 0,
                "code_db_timed_out": true,
                "code_db_timeout_cause": "acquire_busy"
            },
            "isError": false
        }
    });
    let mcp_ev = build_mcp_tool_metric_event("recall_context", &mcp_reply, 60.0);
    assert_eq!(mcp_ev.code_db_timeout_cause.as_deref(), Some("acquire_busy"));

    let clean = sample_event(now - 1, "pre_invocation", "antigravity", 90.0);
    let raw_clean = serde_json::to_string(&clean).expect("serialize clean");
    assert!(
        !raw_clean.contains("code_db_timeout_cause"),
        "None code_db_timeout_cause must be omitted: {raw_clean}"
    );

    for ev in [&pre, &mcp_ev, &clean] {
        append_quality_metric_to_path(&metrics_path, ev).expect("append");
    }
    let rep = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize");
    assert_eq!(rep.pre_invocation_code_db_timeouts, 1);
    assert_eq!(rep.mcp_code_db_timeouts, 1);
    assert_eq!(rep.scip_timeout_causes.get("post_embed_busy"), Some(&1));
    assert_eq!(rep.scip_timeout_causes.get("acquire_busy"), Some(&1));
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn scip_telemetry_roundtrip_excludes_cache_hits_and_buckets_timeout_states() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-scip-lat-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let metrics_path = base.join("metrics.jsonl");
    let now = current_unix_secs();

    // 1. Legacy JSONL line lacking new additive SCIP fields must deserialize cleanly.
    fs::create_dir_all(&base).unwrap();
    let legacy_line = serde_json::json!({
        "ts_unix": now - 10,
        "event_kind": "pre_invocation",
        "harness": "antigravity",
        "latency_ms": 15.0,
        "fastpath_skipped": false,
        "active_count": 1,
        "revoked_count": 0,
        "scip_count": 1,
        "active_truncated": false,
        "tokens_est": 200,
        "outcome_kind": "emitted"
    });
    fs::write(&metrics_path, format!("{legacy_line}\n")).expect("write legacy");

    // 2. Cache hit (0 us, no path_stats_state, not timed out) & fastpath skip must NOT dilute SCIP latency.
    let mut cache_hit = sample_event(now - 9, "pre_invocation", "antigravity", 2.0);
    cache_hit.outcome_kind = Some("emitted".to_string());
    cache_hit.active_count = 1;
    cache_hit.code_db_latency_us = Some(0);

    let mut skipped = sample_event(now - 8, "pre_invocation", "antigravity", 0.2);
    skipped.fastpath_skipped = true;
    skipped.outcome_kind = Some("fastpath_skipped".to_string());

    // 3. Executed warm SCIP recall (4ms).
    let mut warm_ok = sample_event(now - 7, "pre_invocation", "antigravity", 80.0);
    warm_ok.outcome_kind = Some("emitted".to_string());
    warm_ok.scip_count = 2;
    warm_ok.code_db_latency_us = Some(4_000);
    warm_ok.code_db_stats_complete = Some(true);
    warm_ok.code_db_path_stats_state = Some("warm_ready".to_string());

    // 4. Cold path-stats timeout (41ms, cold_timeout, incomplete stats).
    let mut cold_to = sample_event(now - 6, "pre_invocation", "antigravity", 140.0);
    cold_to.outcome_kind = Some("emitted".to_string());
    cold_to.active_count = 1;
    cold_to.code_db_timed_out = true;
    cold_to.code_db_timeout_cause = Some("post_embed_timeout".to_string());
    cold_to.code_db_latency_us = Some(41_000);
    cold_to.code_db_stats_complete = Some(false);
    cold_to.code_db_path_stats_state = Some("cold_timeout".to_string());

    // 5. Pre-path-stats timeout (25ms, no path_stats_state -> "pre_path_stats", aug timed out).
    let mut pre_state_to = sample_event(now - 5, "pre_invocation", "antigravity", 110.0);
    pre_state_to.outcome_kind = Some("emitted".to_string());
    pre_state_to.active_count = 1;
    pre_state_to.code_db_timed_out = true;
    pre_state_to.code_db_timeout_cause = Some("acquire_busy".to_string());
    pre_state_to.code_db_latency_us = Some(25_000);
    pre_state_to.scip_aug_us = Some(10_000);
    pre_state_to.scip_aug_timed_out = true;

    // 6. MCP recall_context carrying new structuredContent fields (8ms total, 2ms aug, warm_ready).
    let mcp_reply = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "result": {
            "content": [{ "type": "text", "text": "<cortex_context_bb/>" }],
            "structuredContent": {
                "matched_nodes": 1,
                "revoked_count": 0,
                "code_symbols_count": 3,
                "code_db_latency_us": 8000,
                "code_db_timed_out": false,
                "scip_aug_us": 2000,
                "scip_aug_timed_out": false,
                "code_db_stats_complete": true,
                "code_db_path_stats_state": "warm_ready"
            },
            "isError": false
        }
    });
    let mcp_ev = build_mcp_tool_metric_event("recall_context", &mcp_reply, 55.0);
    assert_eq!(mcp_ev.code_db_latency_us, Some(8_000));
    assert_eq!(mcp_ev.scip_aug_us, Some(2_000));
    assert!(!mcp_ev.scip_aug_timed_out);
    assert_eq!(mcp_ev.code_db_stats_complete, Some(true));
    assert_eq!(mcp_ev.code_db_path_stats_state.as_deref(), Some("warm_ready"));

    for ev in [
        &cache_hit,
        &skipped,
        &warm_ok,
        &cold_to,
        &pre_state_to,
        &mcp_ev,
    ] {
        append_quality_metric_to_path(&metrics_path, ev).expect("append event");
    }

    let rep = summarize_metrics_file_nofollow(&metrics_path, 7, now + 1).expect("summarize");
    assert_eq!(
        rep.scip_executed_calls, 4,
        "legacy, cache_hit (0us), and fastpath_skipped must be excluded from scip_executed_calls"
    );
    // Latencies sorted: [4.0, 8.0, 25.0, 41.0] -> p50 idx round(3*0.5)=2 -> 25.0, p95 idx round(3*0.95)=3 -> 41.0.
    assert!(
        rep.scip_latency_ms_p50 >= 8.0 && rep.scip_latency_ms_p95 >= 40.0,
        "SCIP percentiles must not be diluted by 0ms cache hits: p50={} p95={}",
        rep.scip_latency_ms_p50,
        rep.scip_latency_ms_p95
    );
    assert_eq!(rep.scip_aug_calls, 2);
    assert_eq!(rep.scip_aug_timeouts, 1);
    assert_eq!(rep.scip_stats_incomplete_calls, 1);
    assert_eq!(rep.scip_path_stats_states.get("warm_ready"), Some(&2));
    assert_eq!(rep.scip_path_stats_states.get("cold_timeout"), Some(&1));
    assert_eq!(rep.scip_timeout_by_state.get("cold_timeout"), Some(&1));
    assert_eq!(rep.scip_timeout_by_state.get("pre_path_stats"), Some(&1));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn observed_span_exact_line_cap_and_stop_noop_classification_are_accurate() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-span-cap-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let metrics_path = base.join("metrics.jsonl");
    let prev_path = prev_metrics_path(&metrics_path);
    let now = current_unix_secs();

    // Write exactly 4 stop events spanning 3600s: 2 noop details, 1 sync_ingested, 1 sync_deferred.
    let details = [
        ("no_user_utterances", 0usize, now - 3600),
        ("prefilter_dropped", 0usize, now - 2400),
        ("sync_ingested", 3usize, now - 1200),
        ("sync_deferred", 0usize, now),
    ];
    for (detail, accepted, ts) in details {
        let mut ev = sample_event(ts, "stop", "antigravity", 18.0);
        ev.outcome_kind = Some("stop_clean".to_string());
        ev.transcript_sync_outcome = Some("synced".to_string());
        ev.transcript_sync_detail = Some(detail.to_string());
        ev.transcript_sync_accepted = Some(accepted);
        append_quality_metric_to_path(&metrics_path, &ev).expect("append stop");
    }

    // Exact N == max_lines with no .prev -> NOT capped.
    let exact = super::summarize::summarize_metrics_file_nofollow_with_limit(
        &metrics_path,
        7,
        now + 1,
        None,
        4,
    )
    .expect("exact summarize");
    assert!(!exact.metrics_lines_capped, "N lines == cap with no .prev must not flag capped");
    assert_eq!(exact.earliest_event_ts_unix, Some(now - 3600));
    assert_eq!(exact.latest_event_ts_unix, Some(now));
    assert_eq!(exact.effective_span_secs, Some(3600));
    assert_eq!(exact.stop_transcript_sync_fastpath_noop, 2);
    assert_eq!(exact.stop_transcript_sync_ingested, 1);

    // N > max_lines -> capped == true and strictly max_lines parsed.
    let over = super::summarize::summarize_metrics_file_nofollow_with_limit(
        &metrics_path,
        7,
        now + 1,
        None,
        3,
    )
    .expect("over summarize");
    assert!(over.metrics_lines_capped, "N > cap must flag capped");
    assert_eq!(over.total_events, 3);

    // Exact N == max_lines in primary + non-empty .prev -> capped == true (unread .prev data).
    let prev_ev = sample_event(now - 4000, "pre_tool_use", "antigravity", 1.0);
    append_quality_metric_to_path(&prev_path, &prev_ev).expect("append prev");
    let prev_capped = super::summarize::summarize_metrics_file_nofollow_with_limit(
        &metrics_path,
        7,
        now + 1,
        None,
        4,
    )
    .expect("prev capped summarize");
    assert!(
        prev_capped.metrics_lines_capped,
        "non-empty .prev with 0 remaining lines must flag capped"
    );

    // Increasing limit to 5 reads .prev without flagging capped.
    let prev_fit = super::summarize::summarize_metrics_file_nofollow_with_limit(
        &metrics_path,
        7,
        now + 1,
        None,
        5,
    )
    .expect("prev fit summarize");
    assert!(!prev_fit.metrics_lines_capped);
    assert_eq!(prev_fit.total_events, 5);

    // Trailing blank lines must NOT false-positive capped, while invalid UTF-8 followed by more
    // valid lines MUST NOT silently drop events or clear `metrics_lines_capped`.
    let utf8_path = base.join("utf8.jsonl");
    let mut raw = Vec::new();
    raw.extend_from_slice(b"\xff\xfeinvalid-utf8\n");
    for i in 0..4u64 {
        let mut ev = sample_event(now - i, "stop", "antigravity", 12.0);
        ev.outcome_kind = Some("stop_clean".to_string());
        ev.transcript_sync_outcome = Some("synced".to_string());
        ev.transcript_sync_detail = Some(if i == 0 {
            "neural_unavailable".to_string()
        } else {
            "empty_delta".to_string()
        });
        ev.transcript_sync_accepted = Some(0);
        raw.extend_from_slice(serde_json::to_string(&ev).unwrap().as_bytes());
        raw.push(b'\n');
    }
    raw.extend_from_slice(b"\n   \n");
    fs::write(&utf8_path, &raw).expect("write utf8 fixture");

    let utf8_capped = super::summarize::summarize_metrics_file_nofollow_with_limit(
        &utf8_path,
        7,
        now + 1,
        None,
        4,
    )
    .expect("utf8 capped");
    assert!(
        utf8_capped.metrics_lines_capped,
        "1 invalid UTF-8 line + 4 valid lines must flag capped at limit 4"
    );
    assert_eq!(utf8_capped.total_events, 3);
    assert_eq!(
        utf8_capped.stop_transcript_sync_fastpath_noop, 2,
        "neural_unavailable must NOT be counted as benign fastpath_noop"
    );

    let utf8_fit = super::summarize::summarize_metrics_file_nofollow_with_limit(
        &utf8_path,
        7,
        now + 1,
        None,
        5,
    )
    .expect("utf8 fit");
    assert!(
        !utf8_fit.metrics_lines_capped,
        "trailing blank lines after 5 non-empty lines must NOT trigger false capped"
    );
    assert_eq!(utf8_fit.total_events, 4);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn mcp_scip_degraded_telemetry_tracks_non_recall_tools_without_distorting_recall_timeout_alert() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-qmetrics-mcp-deg-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let metrics_path = base.join("metrics.jsonl");
    let now = current_unix_secs();

    let steelman_reply = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{ "type": "text", "text": "{}" }],
            "structuredContent": {
                "scip_timed_out": true,
                "scip_timeout_cause": "steelman_drift_busy"
            },
            "isError": false
        }
    });
    let socratic_reply = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "result": {
            "content": [{ "type": "text", "text": "{}" }],
            "structuredContent": {
                "scip_timed_out": true,
                "scip_timeout_cause": "socratic_acquire_busy"
            },
            "isError": false
        }
    });
    let adr_health_reply = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "result": {
            "content": [{ "type": "text", "text": "{}" }],
            "structuredContent": {
                "report": {
                    "ok": false,
                    "summary": {
                        "scip_timed_out": true,
                        "scip_timeout_cause": "adr_health_scip_timeout"
                    }
                }
            },
            "isError": false
        }
    });
    let clean_recall_reply = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 4,
        "result": {
            "content": [{ "type": "text", "text": "<cortex_context_aa/>" }],
            "structuredContent": {
                "matched_nodes": 1,
                "revoked_count": 0,
                "code_symbols_count": 1,
                "code_db_latency_us": 3000,
                "code_db_timed_out": false,
                "code_db_path_stats_state": "warm_ready"
            },
            "isError": false
        }
    });

    let ev_steel = build_mcp_tool_metric_event("cortex_steelman_challenge", &steelman_reply, 120.0);
    let ev_soc = build_mcp_tool_metric_event("cortex_socratic_explain", &socratic_reply, 80.0);
    let ev_ah = build_mcp_tool_metric_event("cortex_adr_health", &adr_health_reply, 400.0);
    let ev_clean = build_mcp_tool_metric_event("recall_context", &clean_recall_reply, 50.0);

    assert!(!ev_steel.code_db_timed_out && ev_steel.scip_degraded);
    assert!(!ev_soc.code_db_timed_out && ev_soc.scip_degraded);
    assert!(!ev_ah.code_db_timed_out && ev_ah.scip_degraded);
    assert!(!ev_clean.scip_degraded);
    let raw_clean = serde_json::to_string(&ev_clean).expect("serialize clean");
    assert!(
        !raw_clean.contains("scip_degraded"),
        "false scip_degraded must be omitted from JSONL: {raw_clean}"
    );

    for ev in [&ev_steel, &ev_soc, &ev_ah, &ev_clean, &ev_clean, &ev_clean] {
        append_quality_metric_to_path(&metrics_path, ev).expect("append mcp");
    }

    let rep = summarize_metrics_file_nofollow(&metrics_path, 7, now + 10).expect("summarize");
    assert_eq!(
        rep.mcp_code_db_timeouts, 0,
        "non-recall SCIP degradation must never distort recall_context timeout counts"
    );
    assert!(
        rep.alerts
            .iter()
            .all(|a| !a.contains("Elevated SCIP code-DB timeout rate")),
        "non-recall SCIP degradation must never fire recall timeout alert: {:?}",
        rep.alerts
    );
    assert_eq!(
        rep.mcp_scip_degraded_breakdown
            .get("cortex_steelman_challenge (steelman_drift_busy)"),
        Some(&1)
    );
    assert_eq!(
        rep.mcp_scip_degraded_breakdown
            .get("cortex_socratic_explain (socratic_acquire_busy)"),
        Some(&1)
    );
    assert_eq!(
        rep.mcp_scip_degraded_breakdown
            .get("cortex_adr_health (adr_health_scip_timeout)"),
        Some(&1)
    );

    // An isError: true MCP reply must record denied_rule_id without double-counting scip_degraded.
    let err_reply = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 5,
        "result": {
            "content": [{ "type": "text", "text": "error" }],
            "structuredContent": {
                "scip_timed_out": true,
                "scip_timeout_cause": "steelman_drift_timeout"
            },
            "isError": true
        }
    });
    let ev_err = build_mcp_tool_metric_event("cortex_steelman_challenge", &err_reply, 12.0);
    assert_eq!(ev_err.denied_rule_id.as_deref(), Some("mcp_tool_is_error"));
    assert!(
        !ev_err.scip_degraded,
        "errored MCP tool calls must not also count as scip_degraded"
    );
    assert!(ev_err.scip_degraded_cause.is_none());

    let _ = fs::remove_dir_all(&base);
}
