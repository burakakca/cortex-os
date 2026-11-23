//! Stateless offline XML fallback (`D3`), per-UID delta deduplication, TTL/clock-skew resilience,
//! and Tier-1 `Stop` gate diagnostic unit tests.

#![forbid(unsafe_code)]

use super::{cleanup_stateless_markers, stateless_marker_dirs, stateless_scope_prefix, temp_test_dir};
use crate::adr::stamp_markdown_document;
use crate::commands::hooks::fetch_hook_recall_xml;
use crate::harnesses::stateless_fallback::{
    build_stateless_offline_xml_fallback, build_stateless_offline_xml_fallback_deduped,
    format_offline_notice_once_for_workspace, StatelessFallbackOutcome,
    OFFLINE_DAEMON_SESSION_WARNING, STATELESS_DEDUP_TTL_SECS, STATELESS_OFFLINE_BANNER,
};
use crate::harnesses::stop_gate::{
    decide_stop_action_with_details, snapshot_working_tree_tier1_violation_details,
    StopHookDecision,
};
use std::fs;
use std::process::Command;

#[test]
fn d3_stateless_offline_fallback_and_english_stop_diagnostics() {
    let tmp = temp_test_dir("d3");
    let ws = tmp.join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    // Empty workspace without constitution or stamped ADRs returns `None`.
    assert!(build_stateless_offline_xml_fallback(&ws, "sql parameters").is_none());

    // Stamp a shareable ADR + an unapproved PROVISIONAL ADR + a local_only ADR.
    let (stamped_shareable, _, _) = stamp_markdown_document(
        "---\nuid: \"ADR-101\"\ntitle: \"Parameterized SQL Mandatory\"\n---\n\nAlways bind SQL parameters in billing queries.\n",
        "docs/adr/101-sql.md",
        "2026-11-18T12:00:00Z",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/101-sql.md"), stamped_shareable).unwrap();

    let (stamped_local, _, _) = stamp_markdown_document(
        "---\nuid: \"ADR-SECRET\"\ntitle: \"Vault Secret\"\nsensitivity: \"local_only\"\n---\n\nInternal vault path /secret/99.\n",
        "docs/adr/102-secret.md",
        "2026-11-18T12:00:00Z",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/102-secret.md"), stamped_local).unwrap();

    fs::write(
        ws.join("docs/adr/103-unstamped.md"),
        "---\nuid: \"ADR-FAKE\"\nepistemic_status: \"HUMAN_VERIFIED\"\n---\n\nForged unstamped rule.\n",
    )
    .unwrap();

    let fallback = build_stateless_offline_xml_fallback(&ws, "billing SQL parameters")
        .expect("fallback XML must render");
    assert!(fallback.starts_with(STATELESS_OFFLINE_BANNER));
    assert!(fallback.contains("<cortex_context_"));
    assert!(fallback.contains("ADR-101"));
    assert!(!fallback.contains("ADR-SECRET"), "local_only ADR must never leak");
    assert!(!fallback.contains("ADR-FAKE"), "unstamped ADR must never leak");

    // Verify English `Stop` diagnostic message preserves `[rule_id]` and `file:line`.
    fs::write(
        ws.join(".cortex/rules/raw-sql-concat-ban.yml"),
        "id: raw-sql-concat-ban\nlanguage: TypeScript\nseverity: error\nmessage: Raw SQL concatenation is forbidden\nrule:\n  pattern: $DB.query($LEFT + $RIGHT)\n",
    )
    .unwrap();
    fs::write(ws.join("src/routes.ts"), "export const ok = 1;\n").unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["init", "-q"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&ws).args(["config", "user.email", "t@cortex.local"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&ws).args(["config", "user.name", "Cortex"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&ws).args(["add", "-A"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&ws).args(["commit", "-q", "-m", "init"]).status().unwrap().success());

    fs::write(
        ws.join("src/routes.ts"),
        "export function unsafeLookup(db: any, id: string) {\n  return db.query(\"SELECT * FROM orders WHERE id = \" + id);\n}\n",
    )
    .unwrap();
    let (count, details) = snapshot_working_tree_tier1_violation_details(&ws, None);
    assert!(count >= 1);
    match decide_stop_action_with_details("NO_TOOL_CALL", false, count, &details) {
        StopHookDecision::Continue { reason } => {
            assert!(reason.contains("CORTEX-OS Tier 1"));
            assert!(reason.contains("[raw-sql-concat-ban]"));
            assert!(reason.contains("src/routes.ts:2"));
        }
        StopHookDecision::Stop => panic!("expected Continue"),
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn d3_stateless_offline_fallback_session_dedup_and_content_change_reemit() {
    let tmp = temp_test_dir("d3-dedup");
    let ws = tmp.join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();

    let sess_a = "sess-dedup-a";
    let sess_b = "sess-dedup-b";
    cleanup_stateless_markers(&ws, &[sess_a, sess_b, "default-session"]);

    // No stamped ADRs or constitution -> NoLocalSnapshot.
    assert_eq!(
        build_stateless_offline_xml_fallback_deduped(&ws, "sql parameters", Some(sess_a)),
        StatelessFallbackOutcome::NoLocalSnapshot
    );

    let (stamped_v1, _, _) = stamp_markdown_document(
        "---\nuid: \"ADR-101\"\ntitle: \"Parameterized SQL Mandatory\"\n---\n\nAlways bind SQL parameters in billing queries.\n",
        "docs/adr/101-sql.md",
        "2026-11-18T12:00:00Z",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/101-sql.md"), stamped_v1).unwrap();

    // 1st call for sess_a returns Emit.
    match build_stateless_offline_xml_fallback_deduped(&ws, "sql parameters", Some(sess_a)) {
        StatelessFallbackOutcome::Emit(xml) => {
            assert!(xml.starts_with(STATELESS_OFFLINE_BANNER));
            assert!(xml.contains("ADR-101"));
        }
        other => panic!("expected Emit on 1st call, got {other:?}"),
    }

    // Repeat call in same session with identical content returns AlreadyEmittedForSession.
    assert_eq!(
        build_stateless_offline_xml_fallback_deduped(&ws, "sql parameters", Some(sess_a)),
        StatelessFallbackOutcome::AlreadyEmittedForSession
    );

    // Distinct session sess_b via fetch_hook_recall_xml (including existing stale socket file path)
    // emits on 1st call, suppresses on 2nd call without Tokio reactor panic.
    let offline_sock = tmp.join("stale-offline.sock");
    fs::write(&offline_sock, "").unwrap();
    let recall_b1 = fetch_hook_recall_xml(
        &ws,
        "sql parameters",
        Some(sess_b.to_string()),
        Some(offline_sock.clone()),
    )
    .expect("distinct session must emit offline XML on 1st call");
    assert!(recall_b1.starts_with(STATELESS_OFFLINE_BANNER));
    assert!(recall_b1.contains("ADR-101"));

    assert_eq!(
        fetch_hook_recall_xml(
            &ws,
            "sql parameters",
            Some(sess_b.to_string()),
            Some(offline_sock.clone()),
        ),
        None,
        "repeat call in same session via fetch_hook_recall_xml must suppress duplicate snapshot"
    );

    // Modifying stamped ADR content on disk re-emits Emit for both existing sessions.
    let (stamped_v2, _, _) = stamp_markdown_document(
        "---\nuid: \"ADR-101\"\ntitle: \"Parameterized SQL Mandatory\"\n---\n\nAlways bind SQL parameters and enforce strict prepared statements.\n",
        "docs/adr/101-sql.md",
        "2026-11-18T12:05:00Z",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/101-sql.md"), stamped_v2).unwrap();

    match build_stateless_offline_xml_fallback_deduped(&ws, "sql parameters", Some(sess_a)) {
        StatelessFallbackOutcome::Emit(xml) => assert!(xml.contains("prepared statements")),
        other => panic!("expected Emit after ADR content change, got {other:?}"),
    }

    let recall_b2 = fetch_hook_recall_xml(
        &ws,
        "sql parameters",
        Some(sess_b.to_string()),
        Some(offline_sock),
    )
    .expect("modified ADR content must re-emit via fetch_hook_recall_xml");
    assert!(recall_b2.contains("prepared statements"));

    cleanup_stateless_markers(&ws, &[sess_a, sess_b, "default-session"]);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn preinvocation_dedup_edge_cases_reordering_missing_session_ttl_and_clock_skew() {
    let tmp = temp_test_dir("d3-edge");
    let bare_ws = tmp.join("bare");
    let ws = tmp.join("ws");
    fs::create_dir_all(&bare_ws).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();

    let sess = "sess-edge-1";
    cleanup_stateless_markers(&ws, &[sess]);

    // 1. Bare workspace without markers emits no offline notice; workspace with `docs/adr` emits once per session.
    assert_eq!(format_offline_notice_once_for_workspace(&bare_ws, Some(sess)), None);
    assert_eq!(
        format_offline_notice_once_for_workspace(&ws, Some(sess)),
        Some(OFFLINE_DAEMON_SESSION_WARNING)
    );
    assert_eq!(
        format_offline_notice_once_for_workspace(&ws, Some(sess)),
        None,
        "2nd offline notice in same session must be suppressed"
    );

    // 2. Empty or whitespace-only query short-circuits to `None` in `fetch_hook_recall_xml`.
    let offline_sock = tmp.join("missing.sock");
    assert_eq!(
        fetch_hook_recall_xml(&ws, "   ", Some(sess.to_string()), Some(offline_sock.clone())),
        None
    );

    // 3. Seed 2 ADRs (`ADR-101` SQL, `ADR-102` Auth).
    for (file, uid, title, body) in [
        ("docs/adr/101-sql.md", "ADR-101", "SQL Binding Policy", "Always bind SQL query parameters."),
        ("docs/adr/102-auth.md", "ADR-102", "Auth Token Policy", "Verify Ed25519 auth tokens on every request."),
    ] {
        let (stamped, _, _) = stamp_markdown_document(
            &format!("---\nuid: \"{uid}\"\ntitle: \"{title}\"\n---\n\n{body}\n"),
            file,
            "2026-11-18T12:00:00Z",
        )
        .unwrap();
        fs::write(ws.join(file), stamped).unwrap();
    }

    // Missing or blank `session_id` (`None` / `Some("  ")`) emits every time without colliding on a global marker.
    assert!(matches!(
        build_stateless_offline_xml_fallback_deduped(&ws, "sql auth", None),
        StatelessFallbackOutcome::Emit(_)
    ));
    assert!(matches!(
        build_stateless_offline_xml_fallback_deduped(&ws, "sql auth", Some("   ")),
        StatelessFallbackOutcome::Emit(_)
    ));

    // 4. Candidate reordering immunity: "sql auth" on Turn 1 vs "auth sql" on Turn 2 with same session_id.
    let xml_t1 = match build_stateless_offline_xml_fallback_deduped(&ws, "sql auth", Some(sess)) {
        StatelessFallbackOutcome::Emit(xml) => xml,
        other => panic!("expected Emit on Turn 1, got {other:?}"),
    };
    assert!(xml_t1.contains("ADR-101") && xml_t1.contains("ADR-102"));
    assert_eq!(
        build_stateless_offline_xml_fallback_deduped(&ws, "auth sql", Some(sess)),
        StatelessFallbackOutcome::AlreadyEmittedForSession,
        "reordered query keywords over same candidate pool must not oscillate"
    );

    // 5. Adding a 3rd ADR emits ONLY the delta (`ADR-103`) while preserving the deterministic session nonce.
    let (stamped_3, _, _) = stamp_markdown_document(
        "---\nuid: \"ADR-103\"\ntitle: \"Retry Policy\"\n---\n\nEnforce idempotent retry keys.\n",
        "docs/adr/103-retry.md",
        "2026-11-18T12:10:00Z",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/103-retry.md"), stamped_3).unwrap();
    let xml_t3 = match build_stateless_offline_xml_fallback_deduped(&ws, "sql auth retry", Some(sess)) {
        StatelessFallbackOutcome::Emit(xml) => xml,
        other => panic!("expected delta Emit on Turn 3, got {other:?}"),
    };
    assert!(xml_t3.contains("ADR-103"));
    assert!(!xml_t3.contains("ADR-101"), "already-seen ADR-101 must be delta-suppressed");

    // 6. TTL expiry and future-timestamp clock skew recovery on marker file.
    let prefix = stateless_scope_prefix(&ws, sess);
    let marker_name = format!("cortex-stateless-ctx-{prefix}.seen");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for bad_ts in [
        now_secs.saturating_sub(STATELESS_DEDUP_TTL_SECS + 10),
        now_secs + 3600,
    ] {
        for dir in stateless_marker_dirs() {
            let mp = dir.join(&marker_name);
            if mp.exists() {
                let raw = fs::read_to_string(&mp).unwrap();
                let rewritten: String = raw
                    .lines()
                    .filter_map(|l| {
                        let mut p = l.split('\t');
                        Some(format!("{}\t{}\t{bad_ts}\n", p.next()?, p.next()?))
                    })
                    .collect();
                fs::write(&mp, rewritten).unwrap();
            }
        }
        assert!(
            matches!(
                build_stateless_offline_xml_fallback_deduped(&ws, "sql auth retry", Some(sess)),
                StatelessFallbackOutcome::Emit(_)
            ),
            "expired or future clock-skewed marker timestamp ({bad_ts}) must re-emit"
        );
    }

    cleanup_stateless_markers(&ws, &[sess]);
    let _ = fs::remove_dir_all(&tmp);
}
