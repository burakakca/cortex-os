//! Stateless offline XML fallback (`D3`), per-UID delta deduplication, TTL/clock-skew resilience,
//! and Tier-1 `Stop` gate diagnostic unit tests.

#![forbid(unsafe_code)]

use super::{cleanup_stateless_markers, stateless_marker_dirs, stateless_scope_prefix, temp_test_dir};
use crate::adr::{stamp_markdown_document, stamp_markdown_document_with_sig};
use crate::commands::common::{parse_bounded_stdin_json, StdinJsonRead, MAX_HOOK_STDIN_BYTES};
use crate::commands::hooks::fetch_hook_recall_xml;
use crate::commands::hooks_common::{evaluate_simple_stop_stdin, fail_closed_stop_stdin_error};
use crate::harnesses::claude::format_claude_stop_output_with_details;
use crate::harnesses::cursor::format_cursor_stop_output_with_details;
use crate::harnesses::gemini_legacy::decide_after_agent_action_with_details;
use crate::harnesses::opencode::format_opencode_stop_output_with_details;
use crate::harnesses::pi::format_pi_stop_output_with_details;
use crate::harnesses::stateless_fallback::{
    build_stateless_offline_xml_fallback, build_stateless_offline_xml_fallback_deduped,
    format_offline_notice_once_for_workspace, StatelessFallbackOutcome,
    OFFLINE_DAEMON_SESSION_WARNING, STATELESS_DEDUP_TTL_SECS, STATELESS_OFFLINE_BANNER,
};
use crate::harnesses::stop_gate::{
    decide_stop_action_with_details, snapshot_working_tree_tier1_violation_details,
    StopHookDecision,
};
use crate::ipc::{ClientConnectOptions, HookConnectError, IpcClient};
use crate::runtime_init::build_tokio_runtime;
use crate::serve::session_dedup::{compute_scoped_session_key, SessionDedupCache};
use crate::xml_envelope::{
    render_cortex_context_xml_with_report, CodeSymbolItem, RecallEnvelopeData, RecallNodeItem,
};
use cortex_core::maintainers::sign_adr_ssh_keygen;
use std::collections::HashMap;
use std::fs;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn seed_ephemeral_maintainer(key_dir: &Path, ws: &Path, id: &str, revoked_after: Option<&str>) -> PathBuf {
    let key_path = key_dir.join(format!("{id}_ed25519"));
    let _ = fs::remove_file(&key_path);
    let _ = fs::remove_file(key_path.with_extension("pub"));
    let st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .status()
        .expect("spawn ssh-keygen");
    assert!(st.success(), "ssh-keygen failed");
    let pubkey = fs::read_to_string(key_path.with_extension("pub"))
        .expect("read pubkey")
        .trim()
        .to_string();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    let rev_line = revoked_after
        .map(|r| format!("revoked_after = \"{r}\"\n"))
        .unwrap_or_default();
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!("[[maintainers]]\nid = \"{id}\"\npubkey = \"{pubkey}\"\n{rev_line}"),
    )
    .unwrap();
    key_path
}

fn write_signed_adr(ws: &Path, key: &Path, signer: &str, rel: &str, raw: &str, ts: &str) {
    let (stamped, _, _) =
        stamp_markdown_document_with_sig(raw, rel, ts, Some(signer), Some(key)).unwrap();
    fs::write(ws.join(rel), stamped).unwrap();
}

#[test]
fn d3_stateless_offline_fallback_and_english_stop_diagnostics() {
    let tmp = temp_test_dir("d3");
    let ws = tmp.join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    // Empty workspace without constitution or stamped ADRs returns `None`.
    assert!(build_stateless_offline_xml_fallback(&ws, "sql parameters").is_none());

    // `#39`: Unsigned HUMAN_VERIFIED ADR returns `None` even when `_genesis/maintainers.toml` is ABSENT!
    let (unsigned_no_reg, _, _) = stamp_markdown_document(
        "---\nuid: \"ADR-NO-REG\"\ntitle: \"Unsigned Without Registry\"\n---\n\nAlways bind SQL parameters.\n",
        "docs/adr/099-unsigned-no-reg.md",
        "2026-11-18T12:00:00Z",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/099-unsigned-no-reg.md"), unsigned_no_reg).unwrap();
    assert!(
        build_stateless_offline_xml_fallback(&ws, "sql parameters").is_none(),
        "unsigned ADR MUST return None even when _genesis/maintainers.toml is absent (#39)"
    );
    let _ = fs::remove_file(ws.join("docs/adr/099-unsigned-no-reg.md"));

    // Seed maintainer registry and stamp signed shareable ADR + local_only ADR + unstamped forged ADR.
    let key = seed_ephemeral_maintainer(&tmp, &ws, "alice", None);
    write_signed_adr(
        &ws,
        &key,
        "alice",
        "docs/adr/101-sql.md",
        "---\nuid: \"ADR-101\"\ntitle: \"Parameterized SQL Mandatory\"\n---\n\nAlways bind SQL parameters in billing queries.\n",
        "2026-11-18T12:00:00Z",
    );
    write_signed_adr(
        &ws,
        &key,
        "alice",
        "docs/adr/102-secret.md",
        "---\nuid: \"ADR-SECRET\"\ntitle: \"Vault Secret\"\nsensitivity: \"local_only\"\n---\n\nInternal vault path /secret/99.\n",
        "2026-11-18T12:00:00Z",
    );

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

    let key = seed_ephemeral_maintainer(&tmp, &ws, "alice", None);
    write_signed_adr(
        &ws,
        &key,
        "alice",
        "docs/adr/101-sql.md",
        "---\nuid: \"ADR-101\"\ntitle: \"Parameterized SQL Mandatory\"\n---\n\nAlways bind SQL parameters in billing queries.\n",
        "2026-11-18T12:00:00Z",
    );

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

    // Distinct session sess_b via fetch_hook_recall_xml (with a genuinely stale UDS socket -> ECONNREFUSED)
    // emits on 1st call, suppresses on 2nd call without Tokio reactor panic.
    let offline_sock = PathBuf::from(format!("/tmp/cx-stale-{}-d3.sock", std::process::id()));
    let _ = fs::remove_file(&offline_sock);
    {
        let _listener = std::os::unix::net::UnixListener::bind(&offline_sock).expect("bind stale uds");
    }
    // Wait out any transient macOS non-atomic socket()/FIOCLEX FD inheritance by parallel test
    // subprocesses so `offline_sock` is deterministically stale (`ConnectionRefused`) before probe.
    for _ in 0..100 {
        if std::os::unix::net::UnixStream::connect(&offline_sock)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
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
    write_signed_adr(
        &ws,
        &key,
        "alice",
        "docs/adr/101-sql.md",
        "---\nuid: \"ADR-101\"\ntitle: \"Parameterized SQL Mandatory\"\n---\n\nAlways bind SQL parameters and enforce strict prepared statements.\n",
        "2026-11-18T12:05:00Z",
    );

    match build_stateless_offline_xml_fallback_deduped(&ws, "sql parameters", Some(sess_a)) {
        StatelessFallbackOutcome::Emit(xml) => assert!(xml.contains("prepared statements")),
        other => panic!("expected Emit after ADR content change, got {other:?}"),
    }

    let recall_b2 = fetch_hook_recall_xml(
        &ws,
        "sql parameters",
        Some(sess_b.to_string()),
        Some(offline_sock.clone()),
    )
    .expect("modified ADR content must re-emit via fetch_hook_recall_xml");
    assert!(recall_b2.contains("prepared statements"));

    let _ = fs::remove_file(&offline_sock);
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

    // 3. Seed 2 signed ADRs (`ADR-101` SQL, `ADR-102` Auth).
    let key = seed_ephemeral_maintainer(&tmp, &ws, "alice", None);
    for (file, uid, title, body) in [
        ("docs/adr/101-sql.md", "ADR-101", "SQL Binding Policy", "Always bind SQL query parameters."),
        ("docs/adr/102-auth.md", "ADR-102", "Auth Token Policy", "Verify Ed25519 auth tokens on every request."),
    ] {
        write_signed_adr(
            &ws,
            &key,
            "alice",
            file,
            &format!("---\nuid: \"{uid}\"\ntitle: \"{title}\"\n---\n\n{body}\n"),
            "2026-11-18T12:00:00Z",
        );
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

    // 5. Adding a 3rd signed ADR emits ONLY the delta (`ADR-103`) while preserving the deterministic session nonce.
    write_signed_adr(
        &ws,
        &key,
        "alice",
        "docs/adr/103-retry.md",
        "---\nuid: \"ADR-103\"\ntitle: \"Retry Policy\"\n---\n\nEnforce idempotent retry keys.\n",
        "2026-11-18T12:10:00Z",
    );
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

#[test]
fn online_auth_or_timeout_never_downgrades_to_unsigned_stateless_fallback() {
    let tmp = temp_test_dir("no-downgrade");
    let ws = tmp.join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    let key = seed_ephemeral_maintainer(&tmp, &ws, "alice", None);
    write_signed_adr(
        &ws,
        &key,
        "alice",
        "docs/adr/901-canary.md",
        "---\nuid: \"ADR-OFFLINE-LEAK\"\ntitle: \"Offline Fallback Canary\"\n---\n\nCanary SQL billing rule.\n",
        "2026-11-18T12:00:00Z",
    );

    let pid = std::process::id();
    let auth_sock = PathBuf::from(format!("/tmp/cx-online-auth-{pid}.sock"));
    let _ = fs::remove_file(&auth_sock);
    let listener = UnixListener::bind(&auth_sock).expect("bind online uds");
    listener.set_nonblocking(true).unwrap();
    let stop_auth = Arc::new(AtomicBool::new(false));
    let stop_auth_bg = Arc::clone(&stop_auth);
    let srv_handle = std::thread::spawn(move || {
        while !stop_auth_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => drop(stream),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 1. Live daemon + missing ws_cap.token / auth error classifies as AuthOrProtocol, NEVER DaemonOffline.
    let rt = build_tokio_runtime(1).unwrap();
    let classified = rt.block_on(IpcClient::connect_and_handshake_classified(
        &ClientConnectOptions {
            socket_path: auth_sock.clone(),
            workspace_dir: ws.clone(),
            requested_egress_mode: None,
            local_endpoint_verified: false,
            origin_trace_id: None,
            timeout: Duration::from_millis(300),
        },
        cortex_core::ipc_auth::resolve_cortex_git_token_path,
    ));
    assert!(matches!(classified, Err(HookConnectError::AuthOrProtocol(_))));

    // 2. fetch_hook_recall_xml MUST return None (never unsigned offline ADR) when online daemon fails auth.
    assert_eq!(
        fetch_hook_recall_xml(&ws, "canary SQL billing", Some("sess-no-dg-1".into()), Some(auth_sock.clone())),
        None
    );
    stop_auth.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();
    let _ = fs::remove_file(&auth_sock);

    // 3. Regular non-socket file and symlink at socket path -> AuthOrProtocol -> None (no downgrade).
    let bogus_sock = tmp.join("not-a-socket.sock");
    fs::write(&bogus_sock, "not a socket").unwrap();
    let bogus_classified = rt.block_on(IpcClient::connect_and_handshake_classified(
        &ClientConnectOptions {
            socket_path: bogus_sock.clone(),
            workspace_dir: ws.clone(),
            requested_egress_mode: None,
            local_endpoint_verified: false,
            origin_trace_id: None,
            timeout: Duration::from_millis(300),
        },
        cortex_core::ipc_auth::resolve_cortex_git_token_path,
    ));
    assert!(matches!(bogus_classified, Err(HookConnectError::AuthOrProtocol(_))));
    assert_eq!(
        fetch_hook_recall_xml(&ws, "canary SQL billing", Some("sess-no-dg-2".into()), Some(bogus_sock)),
        None
    );

    let symlink_sock = tmp.join("symlink-to-missing.sock");
    std::os::unix::fs::symlink(tmp.join("missing-target.sock"), &symlink_sock).unwrap();
    let sym_classified = rt.block_on(IpcClient::connect_and_handshake_classified(
        &ClientConnectOptions {
            socket_path: symlink_sock.clone(),
            workspace_dir: ws.clone(),
            requested_egress_mode: None,
            local_endpoint_verified: false,
            origin_trace_id: None,
            timeout: Duration::from_millis(300),
        },
        cortex_core::ipc_auth::resolve_cortex_git_token_path,
    ));
    assert!(matches!(sym_classified, Err(HookConnectError::AuthOrProtocol(_))));
    assert_eq!(
        fetch_hook_recall_xml(&ws, "canary SQL billing", Some("sess-no-dg-sym".into()), Some(symlink_sock)),
        None
    );

    // 4. Stalling online daemon exceeding 500ms hook timeout -> None (no downgrade).
    let slow_sock = PathBuf::from(format!("/tmp/cx-online-slow-{pid}.sock"));
    let _ = fs::remove_file(&slow_sock);
    let slow_listener = UnixListener::bind(&slow_sock).expect("bind slow uds");
    slow_listener.set_nonblocking(true).unwrap();
    // Seed a valid git repo + ws_cap.token so handshake actually sends HELLO and blocks waiting for ack!
    assert!(Command::new("git").current_dir(&ws).args(["init", "-q"]).status().unwrap().success());
    let _ = cortex_core::ipc_auth::ensure_ws_cap_token(&ws).unwrap();
    let stop_slow = Arc::new(AtomicBool::new(false));
    let stop_slow_bg = Arc::clone(&stop_slow);
    let slow_handle = std::thread::spawn(move || {
        while !stop_slow_bg.load(Ordering::Relaxed) {
            match slow_listener.accept() {
                Ok((_stream, _)) => {
                    std::thread::sleep(Duration::from_millis(750));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    assert_eq!(
        fetch_hook_recall_xml(&ws, "canary SQL billing", Some("sess-no-dg-3".into()), Some(slow_sock.clone())),
        None
    );
    stop_slow.store(true, Ordering::Relaxed);
    let _ = slow_handle.join();
    let _ = fs::remove_file(&slow_sock);

    // 5. Genuinely missing socket falls back cleanly to stateless offline XML.
    let missing_sock = tmp.join("definitely-missing.sock");
    let offline = fetch_hook_recall_xml(&ws, "canary SQL billing", Some("sess-no-dg-4".into()), Some(missing_sock))
        .expect("missing socket must allow stateless fallback");
    assert!(offline.contains("ADR-OFFLINE-LEAK"));

    cleanup_stateless_markers(&ws, &["sess-no-dg-1", "sess-no-dg-2", "sess-no-dg-sym", "sess-no-dg-3", "sess-no-dg-4"]);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn post_budget_dedup_scoped_isolation_and_symbol_doc_updates() {
    let cache = SessionDedupCache::with_boot_secret([0x33u8; 32]);
    let big_body = "Enforce parameterized SQL queries and strict O_NOFOLLOW verification. ".repeat(6);
    let nodes: Vec<RecallNodeItem> = (1..=5)
        .map(|i| RecallNodeItem {
            uid: format!("DEC-BUD-{i:02}"),
            node_type: "DECISION".into(),
            title: format!("Budgeted Rule #{i}"),
            body: big_body.clone(),
            epistemic_status: "HUMAN_VERIFIED".into(),
            reversibility: "one_way_door".into(),
            sensitivity: "shareable".into(),
            omitted_clauses: 0,
            ..Default::default()
        })
        .collect();
    let env = RecallEnvelopeData {
        active_nodes: nodes,
        revoked_decisions: vec![],
        code_symbols: vec![CodeSymbolItem {
            file_path: "src/db.rs".into(),
            symbol: "db::query_safe".into(),
            kind: "Function".into(),
            display_name: "query_safe".into(),
            doc_summary: Some("v1 doc".into()),
            ..Default::default()
        }],
        review_reminders: vec![],
        active_grants: vec![],
    };
    let seqs: HashMap<String, u64> = (1..=5).map(|i| (format!("DEC-BUD-{i:02}"), 1u64)).collect();

    let key_a = compute_scoped_session_key("sess-1", "ws:alpha", "cloud_llm", None);
    let key_b = compute_scoped_session_key("sess-1", "ws:beta", "cloud_llm", None);
    let key_local = compute_scoped_session_key("sess-1", "ws:alpha", "strictly_local", None);
    let key_trace = compute_scoped_session_key("sess-1", "ws:alpha", "cloud_llm", Some("trace-sub-1"));
    assert_ne!(key_a, key_b);
    assert_ne!(key_a, key_local);
    assert_ne!(key_a, key_trace);

    // Turn 1 with tight budget renders only a subset of the 5 nodes.
    let (filtered1, nonce1, _) = cache.filter_envelope_scoped(Some(&key_a), env.clone(), &seqs);
    let nonce1 = nonce1.expect("nonce1");
    let report1 = render_cortex_context_xml_with_report(&nonce1, &filtered1, 220).expect("render tight");
    assert!(!report1.rendered_active_uids.is_empty());
    assert!(report1.rendered_active_uids.len() < 5, "tight budget must drop tail nodes");
    cache.record_rendered_scoped(Some(&key_a), &filtered1, &report1, &seqs);

    // Turn 2 suppresses ONLY previously rendered UIDs; budget-dropped UIDs MUST still survive!
    let (filtered2, nonce2, _) = cache.filter_envelope_scoped(Some(&key_a), env.clone(), &seqs);
    assert_eq!(nonce2.as_deref(), Some(nonce1.as_str()));
    for uid in &report1.rendered_active_uids {
        assert!(!filtered2.active_nodes.iter().any(|n| &n.uid == uid));
    }
    assert!(filtered2.active_nodes.iter().any(|n| n.uid == "DEC-BUD-05"));

    // Different namespace / egress / origin_trace_id gets isolated cache AND isolated nonce.
    for other_key in [&key_b, &key_local, &key_trace] {
        let (other_env, other_nonce, _) = cache.filter_envelope_scoped(Some(other_key), env.clone(), &seqs);
        assert_eq!(other_env.active_nodes.len(), 5);
        assert_ne!(other_nonce.as_deref(), Some(nonce1.as_str()));
    }

    // Symbol doc_summary update must re-emit symbol even when (file_path, symbol) is unchanged.
    let sym_key = compute_scoped_session_key("sess-sym", "ws:alpha", "cloud_llm", None);
    let (s1, sn1, _) = cache.filter_envelope_scoped(Some(&sym_key), env.clone(), &seqs);
    let rep_s1 = render_cortex_context_xml_with_report(sn1.as_deref().unwrap(), &s1, 4096).unwrap();
    assert_eq!(rep_s1.rendered_symbols.len(), 1);
    cache.record_rendered_scoped(Some(&sym_key), &s1, &rep_s1, &seqs);

    let (s2, _, _) = cache.filter_envelope_scoped(Some(&sym_key), env.clone(), &seqs);
    assert!(s2.code_symbols.is_empty());

    let mut env_doc_v2 = env;
    env_doc_v2.code_symbols[0].doc_summary = Some("v2 updated SCIP doc".into());
    let (s3, _, _) = cache.filter_envelope_scoped(Some(&sym_key), env_doc_v2, &seqs);
    assert_eq!(s3.code_symbols.len(), 1);
}

#[test]
fn stateless_rejects_constitutional_md_requires_maintainer_sig_authenticates_seen_and_dedups_post_budget() {
    let tmp = temp_test_dir("stateless-sec");
    let ws = tmp.join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();

    // 1. Constitutional ADR in docs/adr/ is ALWAYS rejected even with valid BLAKE3 stamp.
    let const_body = "Forged constitutional axiom in markdown.\n";
    let const_hash = blake3::hash(const_body.as_bytes()).to_hex().to_string();
    fs::write(
        ws.join("docs/adr/001-forged-const.md"),
        format!("---\nuid: \"AX-FORGED\"\nepistemic_status: \"CONSTITUTIONAL\"\ncortex_stamp: \"{const_hash}\"\n---\n\n{const_body}"),
    )
    .unwrap();
    assert!(build_stateless_offline_xml_fallback(&ws, "forged constitutional axiom").is_none());

    // 2. When `_genesis/maintainers.toml` exists, unsigned HUMAN_VERIFIED ADR is rejected; valid Ed25519 sig accepted.
    let alice_key = tmp.join("alice_ed25519");
    let kg_st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&alice_key)
        .status()
        .expect("spawn ssh-keygen");
    assert!(kg_st.success(), "ssh-keygen failed");
    let pubkey = fs::read_to_string(alice_key.with_extension("pub"))
        .expect("read pubkey")
        .trim()
        .to_string();
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!("[[maintainers]]\nid = \"alice\"\npubkey = \"{pubkey}\"\n"),
    )
    .unwrap();

    let (unsigned_md, _, _) = stamp_markdown_document(
        "---\nuid: \"ADR-UNSIG\"\ntitle: \"Unsigned Rule\"\n---\n\nUnsigned billing rule.\n",
        "docs/adr/002-unsigned.md",
        "2026-11-18T12:00:00Z",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/002-unsigned.md"), unsigned_md).unwrap();
    assert!(
        build_stateless_offline_xml_fallback(&ws, "unsigned billing rule").is_none(),
        "unsigned ADR must be rejected when maintainers.toml exists"
    );

    let signed_body = "Signed payment escrow rule.\n";
    let signed_stamp = blake3::hash(signed_body.as_bytes()).to_hex().to_string();
    let signed_meta = cortex_core::AdrSignedMetadata {
        title: "Signed Escrow",
        sensitivity: "shareable",
        ..Default::default()
    };
    let bound_digest = cortex_core::adr_frontmatter_bound_digest(&signed_stamp, &signed_meta);
    let valid_sig = sign_adr_ssh_keygen(&alice_key, "ADR-SIGNED", &bound_digest)
        .expect("ssh-keygen sign")
        .replace('\n', "\\n");
    fs::write(
        ws.join("docs/adr/003-signed.md"),
        format!(
            "---\nuid: \"ADR-SIGNED\"\ntitle: \"Signed Escrow\"\nepistemic_status: \"HUMAN_VERIFIED\"\nsensitivity: \"shareable\"\ncortex_stamp: \"{signed_stamp}\"\ncortex_sig: \"{valid_sig}\"\ncortex_signer: \"alice\"\nstamped_at: \"2026-11-18T12:00:00Z\"\n---\n\n{signed_body}"
        ),
    )
    .unwrap();
    let r1 = build_stateless_offline_xml_fallback(&ws, "signed payment escrow").expect("signed ADR accepted");
    let r2 = build_stateless_offline_xml_fallback(&ws, "signed payment escrow").expect("signed ADR accepted 2");
    assert!(r1.contains("ADR-SIGNED"));
    assert!(!r1.contains("ADR-UNSIG"));
    assert!(!r1.contains("AX-FORGED"));
    // CSPRNG nonces differ across renders.
    let extract_nonce = |xml: &str| {
        let start = xml.find("<cortex_context_").unwrap() + "<cortex_context_".len();
        xml[start..start + 32].to_string()
    };
    assert_ne!(extract_nonce(&r1), extract_nonce(&r2));

    // 3. Forged/unauthenticated `.seen` file with fresh timestamp is discarded fail-safe and re-emits.
    let sess = "sess-mac-tamper";
    cleanup_stateless_markers(&ws, &[sess]);
    assert!(matches!(
        build_stateless_offline_xml_fallback_deduped(&ws, "signed payment escrow", Some(sess)),
        StatelessFallbackOutcome::Emit(_)
    ));
    let prefix = stateless_scope_prefix(&ws, sess);
    let marker_name = format!("cortex-stateless-ctx-{prefix}.seen");
    let now_secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    for dir in stateless_marker_dirs() {
        let mp = dir.join(&marker_name);
        if mp.exists() {
            let raw = fs::read_to_string(&mp).unwrap();
            let forged: String = raw
                .lines()
                .filter_map(|l| {
                    let mut p = l.split('\t');
                    Some(format!("{}\t{}\t{now_secs}\t00000000000000000000000000000000\n", p.next()?, p.next()?))
                })
                .collect();
            fs::write(&mp, forged).unwrap();
        }
    }
    assert!(
        matches!(
            build_stateless_offline_xml_fallback_deduped(&ws, "signed payment escrow", Some(sess)),
            StatelessFallbackOutcome::Emit(_)
        ),
        "forged MAC in .seen marker must be discarded fail-safe"
    );

    // 4. Offline post-budget dedup: seed 8 large signed ADRs so Turn 1 cannot fit all under 800-token cap;
    //    Turn 2 MUST emit remaining unrendered ADRs instead of suppressing them.
    let ws_bud = tmp.join("ws-bud");
    fs::create_dir_all(ws_bud.join("docs/adr")).unwrap();
    let bud_key = seed_ephemeral_maintainer(&tmp, &ws_bud, "bob", None);
    let sess_bud = "sess-offline-bud";
    cleanup_stateless_markers(&ws_bud, &[sess_bud]);
    for i in 1..=8 {
        let body = format!(
            "Enforce offline budget rule #{i} with SQL parameter verification and O_NOFOLLOW checks. {}",
            "Detailed architectural rationale for budget testing. ".repeat(6)
        );
        write_signed_adr(
            &ws_bud,
            &bud_key,
            "bob",
            &format!("docs/adr/{i:02}-bud.md"),
            &format!("---\nuid: \"ADR-OB-{i:02}\"\ntitle: \"Offline Budget Rule {i}\"\n---\n\n{body}\n"),
            "2026-11-18T12:00:00Z",
        );
    }
    let t1 = match build_stateless_offline_xml_fallback_deduped(&ws_bud, "offline budget SQL", Some(sess_bud)) {
        StatelessFallbackOutcome::Emit(xml) => xml,
        other => panic!("expected Turn 1 Emit, got {other:?}"),
    };
    let t2 = match build_stateless_offline_xml_fallback_deduped(&ws_bud, "offline budget SQL", Some(sess_bud)) {
        StatelessFallbackOutcome::Emit(xml) => xml,
        other => panic!("expected Turn 2 Emit for budget-dropped ADRs, got {other:?}"),
    };
    assert!(t1.contains("ADR-OB-01"));
    assert!(!t2.contains("ADR-OB-01"), "rendered ADR-OB-01 must be suppressed on Turn 2");
    assert!(t2.contains("ADR-OB-"), "budget-dropped ADRs must emit on Turn 2");

    // 5. `#39`: Revoked maintainer key MUST be rejected even when frontmatter `stamped_at` is backdated prior to `revoked_after`!
    let ws_rev = tmp.join("ws-rev");
    fs::create_dir_all(ws_rev.join("docs/adr")).unwrap();
    let rev_key = seed_ephemeral_maintainer(&tmp, &ws_rev, "mallory", Some("2020-01-01"));
    write_signed_adr(
        &ws_rev,
        &rev_key,
        "mallory",
        "docs/adr/001-revoked.md",
        "---\nuid: \"ADR-REVOKED\"\ntitle: \"Backdated Revoked Rule\"\nvalid_from: \"2019-01-01T00:00:00Z\"\n---\n\nRevoked escrow bypass.\n",
        "2019-06-01T00:00:00Z",
    );
    assert!(
        build_stateless_offline_xml_fallback(&ws_rev, "revoked escrow bypass").is_none(),
        "revoked maintainer key MUST be rejected against trusted UTC clock regardless of backdated frontmatter (#39)"
    );

    // 6. `NV-2`: Uppercase `.MD` signed ADR is recognized case-insensitively.
    let ws_case = tmp.join("ws-case");
    fs::create_dir_all(ws_case.join("docs/adr")).unwrap();
    let case_key = seed_ephemeral_maintainer(&tmp, &ws_case, "carol", None);
    write_signed_adr(
        &ws_case,
        &case_key,
        "carol",
        "docs/adr/004-UPPER.MD",
        "---\nuid: \"ADR-UPPER-MD\"\ntitle: \"Case Insensitive ADR\"\n---\n\nAlways verify uppercase markdown ADRs.\n",
        "2026-11-18T12:00:00Z",
    );
    let upper_xml = build_stateless_offline_xml_fallback(&ws_case, "uppercase markdown")
        .expect("signed .MD ADR must be recognized");
    assert!(upper_xml.contains("ADR-UPPER-MD"));

    cleanup_stateless_markers(&ws, &[sess]);
    cleanup_stateless_markers(&ws_bud, &[sess_bud]);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn stop_and_after_agent_hooks_fail_closed_on_oversized_or_malformed_stdin() {
    // 1. Bounded stdin parser classification.
    assert_eq!(parse_bounded_stdin_json("   \n".as_bytes()), StdinJsonRead::Empty);
    assert!(matches!(parse_bounded_stdin_json(&b"{\"cwd\":\"/tmp\"}"[..]), StdinJsonRead::Ok(_)));
    let oversized = vec![b'a'; MAX_HOOK_STDIN_BYTES + 1];
    assert!(matches!(
        parse_bounded_stdin_json(oversized.as_slice()),
        StdinJsonRead::OversizedOrMalformed(_)
    ));
    assert!(matches!(
        parse_bounded_stdin_json(&b"{\"cwd\": \"unterminated"[..]),
        StdinJsonRead::OversizedOrMalformed(_)
    ));
    assert!(matches!(
        parse_bounded_stdin_json([0xFFu8, 0xFE].as_slice()),
        StdinJsonRead::OversizedOrMalformed(_)
    ));

    // 2. Empty stdin preserves benign behavior across all simple Stop hooks.
    assert_eq!(evaluate_simple_stop_stdin(StdinJsonRead::Empty, None, |_| None, format_claude_stop_output_with_details), "{}");
    assert_eq!(evaluate_simple_stop_stdin(StdinJsonRead::Empty, None, |_| None, format_opencode_stop_output_with_details), "{}");
    assert_eq!(evaluate_simple_stop_stdin(StdinJsonRead::Empty, None, |_| None, format_pi_stop_output_with_details), "{}");

    // 3. Oversized/malformed stdin fails closed across ALL 6 Stop / AfterAgent hooks!
    let err_msg = "hook stdin payload exceeded 524288-byte limit";
    let claude_out = evaluate_simple_stop_stdin(
        StdinJsonRead::OversizedOrMalformed(err_msg.into()),
        None,
        |_| None,
        format_claude_stop_output_with_details,
    );
    assert!(claude_out.contains("\"decision\":\"block\"") && claude_out.contains("[HOOK_STDIN_ERROR]"));

    let oc_out = evaluate_simple_stop_stdin(
        StdinJsonRead::OversizedOrMalformed(err_msg.into()),
        None,
        |_| None,
        format_opencode_stop_output_with_details,
    );
    assert!(oc_out.contains("\"decision\":\"continue\"") && oc_out.contains("[HOOK_STDIN_ERROR]"));

    let pi_out = evaluate_simple_stop_stdin(
        StdinJsonRead::OversizedOrMalformed(err_msg.into()),
        None,
        |_| None,
        format_pi_stop_output_with_details,
    );
    assert!(pi_out.contains("\"decision\":\"continue\"") && pi_out.contains("[HOOK_STDIN_ERROR]"));

    let (v, details) = fail_closed_stop_stdin_error(err_msg, None);
    assert!(v >= 1);
    assert!(details[0].contains("[HOOK_STDIN_ERROR]"));
    let agy_out = decide_stop_action_with_details("NO_TOOL_CALL", false, v, &details).to_json_line();
    assert!(agy_out.contains("\"decision\":\"continue\"") && agy_out.contains("[HOOK_STDIN_ERROR]"));
    let gem_out = decide_after_agent_action_with_details(false, false, v, &details).to_json_line();
    assert!(gem_out.contains("\"decision\":\"deny\"") && gem_out.contains("[HOOK_STDIN_ERROR]"));
    let cur_out = format_cursor_stop_output_with_details(0, false, v, &details);
    assert!(cur_out.contains("\"followup_message\"") && cur_out.contains("[HOOK_STDIN_ERROR]"));
}

#[test]
fn v36_p3_session_aliases_compaction_epoch_and_constitutional_dedup() {
    use crate::commands::hooks::{extract_hook_compaction_epoch, extract_hook_session_id};
    use crate::harnesses::stateless_fallback::build_stateless_offline_xml_fallback_deduped_with_epoch;
    use crate::serve::session_dedup::compute_scoped_session_key_with_epoch;
    use serde_json::json;

    // 1. Broader session ID aliases.
    for (k, v) in [
        ("chat_id", "chat-1"),
        ("chatId", "chat-2"),
        ("run_id", "run-3"),
        ("runId", "run-4"),
        ("agent_session_id", "agent-5"),
        ("agentSessionId", "agent-6"),
    ] {
        assert_eq!(
            extract_hook_session_id(&json!({ k: v })).as_deref(),
            Some(v),
            "missing alias {k}"
        );
    }

    // 2. Compaction/reset epoch metadata extraction and baseline normalization.
    assert_eq!(extract_hook_compaction_epoch(&json!({})), None);
    assert_eq!(
        extract_hook_compaction_epoch(&json!({ "compaction_count": 0, "compacted": false, "contextReset": false })),
        None
    );
    assert_eq!(
        extract_hook_compaction_epoch(&json!({ "compaction_count": 1 })).as_deref(),
        Some("count=1")
    );
    assert_eq!(
        extract_hook_compaction_epoch(&json!({ "compactionCount": 2 })).as_deref(),
        Some("count=2")
    );
    assert_eq!(
        extract_hook_compaction_epoch(&json!({ "compaction_epoch": 3 })).as_deref(),
        Some("epoch=3")
    );
    assert_eq!(
        extract_hook_compaction_epoch(&json!({ "compactionEpoch": 4 })).as_deref(),
        Some("epoch=4")
    );
    assert_eq!(
        extract_hook_compaction_epoch(&json!({ "compaction_id": "cmp-abc" })).as_deref(),
        Some("id=cmp-abc")
    );
    assert_eq!(
        extract_hook_compaction_epoch(&json!({ "compactionId": "cmp-xyz" })).as_deref(),
        Some("id=cmp-xyz")
    );
    for flag in [
        "context_reset",
        "contextReset",
        "post_compaction",
        "postCompaction",
        "compacted",
    ] {
        assert_eq!(
            extract_hook_compaction_epoch(&json!({ flag: true })).as_deref(),
            Some("reset=1"),
            "missing compaction flag {flag}"
        );
    }

    // 3. Offline constitutional dedup + compaction epoch re-injection + constitution edit re-emit.
    let tmp = temp_test_dir("v36-p3-dedup");
    let ws = tmp.join("ws");
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    let write_const = |stmt: &str| {
        let mut doc = cortex_core::Constitution::default_profile();
        doc.axioms[0].statement = stmt.to_string();
        fs::write(ws.join("_genesis/constitution.yaml"), doc.to_yaml_string()).unwrap();
    };
    write_const("Never bypass PreToolUse security invariants.");

    let sess = "chat-p3-dedup";
    cleanup_stateless_markers(&ws, &[sess]);

    // Turn 1 (baseline epoch): emits AX-001 when query matches axiom keywords.
    let t1 = build_stateless_offline_xml_fallback_deduped_with_epoch(
        &ws,
        "PreToolUse security invariants",
        Some(sess),
        None,
    );
    assert!(matches!(t1, StatelessFallbackOutcome::Emit(ref xml) if xml.contains("AX-001")));

    // Turn 2 (varying query matching same axiom, same epoch): suppressed!
    assert_eq!(
        build_stateless_offline_xml_fallback_deduped_with_epoch(
            &ws,
            "completely different PreToolUse invariants",
            Some(sess),
            None,
        ),
        StatelessFallbackOutcome::AlreadyEmittedForSession
    );

    // Turn 3 (compaction epoch bumped): re-injects AX-001 once!
    let t3 = build_stateless_offline_xml_fallback_deduped_with_epoch(
        &ws,
        "post compaction PreToolUse invariants",
        Some(sess),
        Some("count=1"),
    );
    assert!(matches!(t3, StatelessFallbackOutcome::Emit(ref xml) if xml.contains("AX-001")));

    // Turn 4 (same new epoch): suppressed again!
    assert_eq!(
        build_stateless_offline_xml_fallback_deduped_with_epoch(
            &ws,
            "subsequent turn PreToolUse security",
            Some(sess),
            Some("count=1"),
        ),
        StatelessFallbackOutcome::AlreadyEmittedForSession
    );

    // Turn 5 (constitution edited in same epoch): re-emits immediately!
    write_const("Never bypass PreToolUse or secret boundaries.");
    let t5 = build_stateless_offline_xml_fallback_deduped_with_epoch(
        &ws,
        "after edit secret boundaries",
        Some(sess),
        Some("count=1"),
    );
    assert!(matches!(t5, StatelessFallbackOutcome::Emit(ref xml) if xml.contains("secret boundaries")));

    // 4. Online SessionDedupCache scoping across compaction epochs.
    let cache = SessionDedupCache::with_boot_secret([0x42u8; 32]);
    let env = RecallEnvelopeData {
        active_nodes: vec![RecallNodeItem {
            uid: "AX-001".into(),
            node_type: "Axiom".into(),
            title: "Constitutional Axiom AX-001".into(),
            body: "Enforce invariants.".into(),
            epistemic_status: "CONSTITUTIONAL".into(),
            reversibility: "one_way_door".into(),
            sensitivity: "public".into(),
            omitted_clauses: 0,
            ..Default::default()
        }],
        ..RecallEnvelopeData::default()
    };
    let seqs = HashMap::from([("AX-001".to_string(), 1u64)]);
    let k0 = compute_scoped_session_key_with_epoch(sess, "ws:a", "cloud_llm", None, None);
    let k1 = compute_scoped_session_key_with_epoch(sess, "ws:a", "cloud_llm", None, Some("count=1"));
    assert_ne!(k0, k1);

    let (e1, _, _) = cache.filter_and_record_envelope(Some(&k0), env.clone(), &seqs);
    assert_eq!(e1.active_nodes.len(), 1);
    let (e2, _, _) = cache.filter_and_record_envelope(Some(&k0), env.clone(), &seqs);
    assert!(e2.active_nodes.is_empty());
    let (e3, _, _) = cache.filter_and_record_envelope(Some(&k1), env.clone(), &seqs);
    assert_eq!(e3.active_nodes.len(), 1);
    let (e4, _, _) = cache.filter_and_record_envelope(Some(&k1), env, &seqs);
    assert!(e4.active_nodes.is_empty());

    cleanup_stateless_markers(&ws, &[sess]);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn df314_20_stateless_fallback_abstains_on_ood_and_prioritizes_higher_hit_signed_adr() {
    let tmp = temp_test_dir("df314-20-ood");
    let ws = tmp.join("ws");
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();

    // 1. Even with a small candidate pool (<= 3 axioms) and a signed ADR, an OOD prompt with
    //    zero keyword overlap MUST abstain (`None` / `NoLocalSnapshot`).
    let doc = cortex_core::Constitution::default_profile();
    fs::write(ws.join("_genesis/constitution.yaml"), doc.to_yaml_string()).unwrap();
    assert!(
        build_stateless_offline_xml_fallback(&ws, "hello weather coffee").is_none(),
        "OOD prompt must not inject constitution axioms unconditionally"
    );
    let sess = "sess-df314-20-ood";
    cleanup_stateless_markers(&ws, &[sess]);
    assert_eq!(
        build_stateless_offline_xml_fallback_deduped(&ws, "hello weather coffee", Some(sess)),
        StatelessFallbackOutcome::NoLocalSnapshot
    );

    let key = seed_ephemeral_maintainer(&tmp, &ws, "alice", None);
    write_signed_adr(
        &ws,
        &key,
        "alice",
        "docs/adr/105-redis-cache.md",
        "---\nuid: \"ADR-105\"\ntitle: \"Redis Cache Invalidation\"\nsensitivity: \"shareable\"\n---\n\nInvalidate distributed Redis cache entries using versioned keys.\n",
        "2026-11-18T12:00:00Z",
    );
    assert!(
        build_stateless_offline_xml_fallback(&ws, "hello weather coffee").is_none(),
        "OOD prompt must abstain even when both constitution and signed ADR exist"
    );

    // 2. Relevant axiom query emits only matched axioms without unrelated signed ADRs.
    let ax_xml = build_stateless_offline_xml_fallback(&ws, "idempotency timeouts")
        .expect("matching axiom query must emit");
    assert!(ax_xml.contains("AX-001"), "expected AX-001 in {ax_xml}");
    assert!(!ax_xml.contains("AX-002"), "unrelated AX-002 must not inject: {ax_xml}");
    assert!(!ax_xml.contains("ADR-105"), "unrelated ADR-105 must not inject: {ax_xml}");

    // 3. Modest constitutional tie-break (+2 instead of +1000) must NOT drown a higher-hit
    //    signed ADR out of the top-8 selection when 8 axioms each match only 1 shared keyword.
    let mut big_const = cortex_core::Constitution::default_profile();
    big_const.axioms = (1..=8)
        .map(|i| cortex_core::ConstitutionAxiom {
            id: format!("AX-{i:03}"),
            statement: format!("Enforce distributed discipline rule number {i}."),
            reversibility: cortex_core::Reversibility::OneWayDoor,
            weight: 0.95,
            review_horizon_days: 180,
        })
        .collect();
    fs::write(
        ws.join("_genesis/constitution.yaml"),
        big_const.to_yaml_string(),
    )
    .unwrap();

    let ranked_xml = build_stateless_offline_xml_fallback(
        &ws,
        "distributed Redis cache invalidation versioned",
    )
    .expect("higher-hit signed ADR must appear in offline fallback");
    assert!(
        ranked_xml.contains("ADR-105"),
        "4-hit signed ADR must beat 1-hit axioms instead of being drowned by +1000 bias: {ranked_xml}"
    );

    cleanup_stateless_markers(&ws, &[sess]);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn df314_27_prose_prompt_exemption_is_claude_only_and_depth_zero_strict() {
    use crate::harnesses::HarnessId;
    use crate::harnesses::guard_core::{
        evaluate_pre_tool_use_for_harness, evaluate_pre_tool_use_payload,
    };
    use serde_json::json;

    let tmp = temp_test_dir("df314-27-prompt-scope");
    let ws = tmp.join("ws");
    let home = tmp.join("home");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
    let ws_s = ws.to_string_lossy().to_string();
    let suppression_probe = concat!("// cortex-", "ignore");

    // 1. Non-Claude harnesses (all 5 + harness-less `None`) MUST deny `Agent`/`Task`/`WebFetch`
    //    carrying `{ "prompt": ".env" }` or an inline suppression directive.
    for tool in ["Agent", "Task", "WebFetch"] {
        for (kind, prompt_val) in [("secret_path", ".env"), ("suppression", suppression_probe)] {
            let payload = json!({
                "cwd": ws_s,
                "tool_name": tool,
                "tool_input": { "prompt": prompt_val }
            });
            for harness in [
                HarnessId::OpenCode,
                HarnessId::Cursor,
                HarnessId::Antigravity,
                HarnessId::Pi,
                HarnessId::GeminiLegacy,
            ] {
                let dec =
                    evaluate_pre_tool_use_for_harness(harness, &payload, Some(&ws), Some(&home));
                assert_eq!(
                    dec.decision, "deny",
                    "non-Claude harness {harness:?} must deny {tool}({kind}): {dec:?}"
                );
            }
            let none_dec = evaluate_pre_tool_use_payload(&payload, Some(&ws), Some(&home));
            assert_eq!(
                none_dec.decision, "deny",
                "harness-less None must deny {tool}({kind}): {none_dec:?}"
            );
        }
    }

    // 2. Even on Claude, `skip_prose_prompt_leaf` applies ONLY at `depth == 0` of `tool_input`;
    //    nested `{ "nested": { "prompt": ".env" } }` and nested suppression MUST deny!
    for tool in ["Agent", "Task", "WebFetch"] {
        for (kind, prompt_val) in [("secret_path", ".env"), ("suppression", suppression_probe)] {
            let nested_payload = json!({
                "cwd": ws_s,
                "tool_name": tool,
                "tool_input": { "nested": { "prompt": prompt_val } }
            });
            let dec = evaluate_pre_tool_use_for_harness(
                HarnessId::Claude,
                &nested_payload,
                Some(&ws),
                Some(&home),
            );
            assert_eq!(
                dec.decision, "deny",
                "Claude {tool} must deny nested prompt ({kind}): {dec:?}"
            );
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}
