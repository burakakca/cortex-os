//! Integration tests for P1 Admin, TUI, Hardened Loopback Web UI + WebAuthn,
//! UDS `admin_*` / `promote_*` (including subagent rejection), `stats tokens`, and `gc`.

#![forbid(unsafe_code)]

use cortex_admin::AdminReadStore;
use cortex_cli::commands::admin_cmd::{
    run_gc_cli_impl, run_stats_tokens_cli_impl, run_tui_cli_impl,
};
use cortex_cli::ipc::peer_process::{verify_privileged_human_peer, PeerCredentials};
use cortex_cli::ipc::current_euid;
use cortex_cli::runtime_init::build_tokio_runtime;
use cortex_cli::serve::rpc_admin::{
    handle_admin_events, handle_admin_nodes, handle_admin_overview, handle_admin_pending_hitl,
    handle_admin_rules, handle_admin_token_stats, handle_promote_challenge,
    handle_promote_commit, AdminEventsRequest, AdminNodesRequest, AdminTokenStatsRequest,
    PromoteChallengeRequest, PromoteChallengeStore, PromoteCommitRequest,
};
use cortex_cli::serve::{AuthenticatedSession, CortexCoreBackend, DaemonConfig, DaemonState};
use cortex_cli::tui::run_tui_snapshot;
use cortex_cli::tui::views::TuiSnapshotPayload;
use cortex_cli::ui::{
    base64url_encode, save_webauthn_credentials_0600_nofollow, sign_test_webauthn_assertion,
    start_ui_server, validate_loopback_bind_addr, verify_webauthn_assertion,
    TEST_WEBAUTHN_PUBKEY_PREFIX, UiServerConfig, WEBAUTHN_FLAG_UP, WEBAUTHN_FLAG_UV,
    WebAuthnAssertionPayload, WebAuthnCredentialRecord,
};
use cortex_core::{
    sha256_bytes, CortexEngine, EpistemicStatus, EventsStore, GovernanceEventRecord,
    HumanDecideRequest, NodeType, Reversibility, Sensitivity, TeachRuleRequest,
    TokenUsageEventRecord,
};
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cx_p1_admin_{label}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn setup_workspace_and_engine(root: &std::path::Path) -> (PathBuf, PathBuf, Arc<CortexEngine>) {
    let ws = root.join("repo");
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::write(
        ws.join(".cortex/rules/no_eval.yml"),
        "id: no-eval\nlanguage: TypeScript\nseverity: error\nmessage: Avoid eval()\nrule:\n  pattern: eval($X)\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/001-arch.md"),
        "---\nuid: ADR-001\ntitle: Core Architecture\n---\nBody\n",
    )
    .unwrap();

    let cortex_db = root.join("cortex.sqlite");
    let code_db = root.join("cortex_code.sqlite");
    let engine = Arc::new(
        CortexEngine::open(&cortex_db, Some(&code_db), None, None, 2).expect("open CortexEngine"),
    );

    engine
        .human_decide(&HumanDecideRequest {
            uid_opt: Some("ADR-001"),
            node_type: NodeType::Decision,
            title: "Use WAL SQLite",
            body: "All reads use bounded WAL connections.",
            reversibility: Reversibility::OneWayDoor,
            sensitivity: Some(Sensitivity::Shareable),
            namespace: "proj:test",
            now_iso: "2026-11-19T10:00:00Z",
            review_horizon_days: 180,
        })
        .expect("human_decide");

    (ws, cortex_db, engine)
}

async fn send_raw_http(addr: std::net::SocketAddr, raw: &[u8]) -> (u16, String, String) {
    let raw_owned = raw.to_vec();
    let resp = tokio::task::spawn_blocking(move || {
        let mut stream = std::net::TcpStream::connect(addr).expect("connect ui tcp");
        stream.write_all(&raw_owned).expect("write raw http");
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).expect("read http resp");
        buf
    })
    .await
    .expect("join blocking http client");
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

#[test]
fn admin_read_store_enforces_query_only_and_missing_events_db() {
    let root = make_temp_dir("ro");
    let (ws, cortex_db, engine) = setup_workspace_and_engine(&root);
    engine
        .teach_rule(&TeachRuleRequest {
            uid_opt: Some("RULE-PROV-1"),
            title: "Require strict timeouts",
            body: "Every external client call must specify an explicit timeout.",
            reversibility: Reversibility::TwoWayDoor,
            namespace: "proj:test",
            actor: "human",
            origin_trace_id: None,
            now_iso: "2026-11-19T10:05:00Z",
        })
        .expect("teach_rule");

    let missing_events = root.join("events.sqlite");
    let store = AdminReadStore::open(&cortex_db, Some(&missing_events), Some(&ws))
        .expect("open AdminReadStore");
    assert!(!missing_events.exists(), "must never create missing events.sqlite");

    let err = store
        .cortex_conn()
        .execute("DELETE FROM cortex_meta WHERE id = 1", [])
        .expect_err("query_only = ON must reject SQL writes");
    assert!(err.to_string().to_lowercase().contains("read"));

    let ov = store.overview().expect("overview");
    assert_eq!(ov.active_nodes, 1);
    assert_eq!(ov.provisional_nodes, 1);
    assert_eq!(ov.pending_hitl_count, 1);
    assert_eq!(ov.rules_count, 1);
    assert_eq!(ov.adr_count, 1);

    let hitl = store.list_pending_hitl(50).expect("hitl");
    assert_eq!(hitl.len(), 1);
    assert_eq!(hitl[0].target_uid, "RULE-PROV-1");

    let rules = store.list_rules().expect("rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, "no-eval");

    let finops = store.finops_report(30).expect("finops");
    assert_eq!(finops.token_stats.total_invocations, 0);
    assert_eq!(finops.estimated_usd_saved_at_3_per_m, 0.0);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn uds_admin_handlers_and_promote_enforce_human_peer_challenge_and_quorum() {
    let root = make_temp_dir("rpc");
    let (ws, _cortex_db, engine) = setup_workspace_and_engine(&root);

    // Configure 2-of-N quorum for one_way_door in _genesis/maintainers.toml using ephemeral Ed25519 keys.
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    let gen_pub = |name: &str| {
        let kp = root.join(name);
        let st = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .expect("spawn ssh-keygen");
        assert!(st.success(), "ssh-keygen failed");
        fs::read_to_string(kp.with_extension("pub")).expect("read pub").trim().to_string()
    };
    let pub_alice = gen_pub("alice_ed25519");
    let pub_bob = gen_pub("bob_ed25519");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "quorum_two_way_door = 1\nquorum_one_way_door = 2\n\n\
             [[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"arch\"\n\
             pubkey = \"{pub_alice}\"\n\n\
             [[maintainers]]\nid = \"bob\"\nname = \"Bob\"\nrole = \"sec\"\n\
             pubkey = \"{pub_bob}\"\n"
        ),
    )
    .unwrap();

    let taught = engine
        .teach_rule(&TeachRuleRequest {
            uid_opt: Some("RULE-QUORUM-1"),
            title: "Isolate tenant keys",
            body: "All tenant cache keys must include workspace prefix.",
            reversibility: Reversibility::OneWayDoor,
            namespace: "proj:test",
            actor: "human",
            origin_trace_id: None,
            now_iso: "2026-11-19T10:05:00Z",
        })
        .expect("teach_rule");

    let daemon_state = DaemonState::with_cortex_engine(DaemonConfig::default(), Arc::clone(&engine));
    let self_pid = Some(std::process::id());
    let human_session = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: "proj:test".to_string(),
        effective_egress_mode: "strictly_local",
        origin_trace_id: None,
        peer_pid: self_pid,
    };
    let subagent_session = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: "proj:test".to_string(),
        effective_egress_mode: "cloud_llm",
        origin_trace_id: Some("trace-subagent-99".to_string()),
        peer_pid: self_pid,
    };

    assert_eq!(handle_admin_overview(&daemon_state, &human_session).unwrap().pending_hitl_count, 1);
    assert_eq!(handle_admin_pending_hitl(&daemon_state, &human_session, 10).unwrap().len(), 1);
    assert_eq!(
        handle_admin_nodes(&daemon_state, &human_session, &AdminNodesRequest::default())
            .unwrap()
            .len(),
        2
    );
    assert_eq!(handle_admin_rules(&daemon_state, &human_session).unwrap().len(), 1);
    assert!(handle_admin_events(&daemon_state, &human_session, &AdminEventsRequest::default()).is_ok());
    assert!(
        handle_admin_token_stats(&daemon_state, &human_session, &AdminTokenStatsRequest::default())
            .is_ok()
    );

    // Reject subagent on read-only admin_* RPCs (`PERMISSION_DENIED`)
    let (admin_sub_code, _) = handle_admin_overview(&daemon_state, &subagent_session)
        .expect_err("subagent admin_overview must fail");
    assert_eq!(admin_sub_code, "PERMISSION_DENIED");
    let (admin_nodes_sub_code, _) =
        handle_admin_nodes(&daemon_state, &subagent_session, &AdminNodesRequest::default())
            .expect_err("subagent admin_nodes must fail");
    assert_eq!(admin_nodes_sub_code, "PERMISSION_DENIED");

    // Reject PID 0
    assert!(
        verify_privileged_human_peer(
            &PeerCredentials { uid: current_euid(), pid: Some(0) },
            None
        )
        .is_err()
    );

    // Reject subagent on challenge & commit
    let challenges = PromoteChallengeStore::new();
    let (sub_code, sub_msg) = handle_promote_challenge(
        &daemon_state,
        &subagent_session,
        self_pid,
        &challenges,
        &PromoteChallengeRequest {
            mutation_id: taught.mutation_id.clone(),
        },
    )
    .expect_err("subagent challenge must fail");
    assert_eq!(sub_code, "PERMISSION_DENIED");
    assert!(sub_msg.contains("SelfCorroborationForbidden"));

    // Issue challenge directly via store to observe TTY PIN for deterministic test
    let ch1 = challenges
        .issue(&taught.mutation_id, &taught.node.uid, taught.node.rev_seq, self_pid)
        .expect("issue ch1");
    // Wrong PID binding fails and consumes challenge
    assert!(
        handle_promote_commit(
            &daemon_state,
            &human_session,
            Some(std::process::id() + 99999),
            &challenges,
            None,
            &[],
            &PromoteCommitRequest {
                mutation_id: taught.mutation_id.clone(),
                challenge_hex: ch1.challenge_hex.clone(),
                reviewer_id: "alice".to_string(),
                auth_kind: "tty_pin".to_string(),
                proof_payload: ch1.tty_pin.clone(),
                target_sensitivity: Some("shareable".to_string()),
                note: None,
            },
        )
        .is_err()
    );

    // 1st valid approval -> quorum_pending (1/2)
    let ch2 = challenges
        .issue(&taught.mutation_id, &taught.node.uid, taught.node.rev_seq, self_pid)
        .expect("issue ch2");
    let r1 = handle_promote_commit(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        None,
        &[],
        &PromoteCommitRequest {
            mutation_id: taught.mutation_id.clone(),
            challenge_hex: ch2.challenge_hex.clone(),
            reviewer_id: "alice".to_string(),
            auth_kind: "tty_pin".to_string(),
            proof_payload: ch2.tty_pin.clone(),
            target_sensitivity: Some("shareable".to_string()),
            note: None,
        },
    )
    .expect("1st quorum approval");
    assert_eq!(r1.status, "quorum_pending");
    assert_eq!(r1.approvals_count, 1);
    assert_eq!(r1.required_quorum, 2);

    // Single-use challenge replay fails
    assert!(
        handle_promote_commit(
            &daemon_state,
            &human_session,
            self_pid,
            &challenges,
            None,
            &[],
            &PromoteCommitRequest {
                mutation_id: taught.mutation_id.clone(),
                challenge_hex: ch2.challenge_hex,
                reviewer_id: "bob".to_string(),
                auth_kind: "tty_pin".to_string(),
                proof_payload: ch2.tty_pin,
                target_sensitivity: Some("shareable".to_string()),
                note: None,
            },
        )
        .is_err()
    );

    // Duplicate reviewer ("alice") rejected
    let ch3 = challenges
        .issue(&taught.mutation_id, &taught.node.uid, taught.node.rev_seq, self_pid)
        .expect("issue ch3");
    let (dup_code, _) = handle_promote_commit(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        None,
        &[],
        &PromoteCommitRequest {
            mutation_id: taught.mutation_id.clone(),
            challenge_hex: ch3.challenge_hex,
            reviewer_id: "alice".to_string(),
            auth_kind: "tty_pin".to_string(),
            proof_payload: ch3.tty_pin,
            target_sensitivity: Some("shareable".to_string()),
            note: None,
        },
    )
    .expect_err("duplicate reviewer rejected");
    assert_eq!(dup_code, "DUPLICATE_REVIEWER");

    // 2nd distinct reviewer ("bob") applies promotion (2/2)
    let ch4 = challenges
        .issue(&taught.mutation_id, &taught.node.uid, taught.node.rev_seq, self_pid)
        .expect("issue ch4");
    let r2 = handle_promote_commit(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        None,
        &[],
        &PromoteCommitRequest {
            mutation_id: taught.mutation_id,
            challenge_hex: ch4.challenge_hex,
            reviewer_id: "bob".to_string(),
            auth_kind: "tty_pin".to_string(),
            proof_payload: ch4.tty_pin,
            target_sensitivity: Some("shareable".to_string()),
            note: Some("quorum met".to_string()),
        },
    )
    .expect("2nd quorum approval applies");
    assert_eq!(r2.status, "applied");
    assert_eq!(r2.approvals_count, 2);
    assert_eq!(r2.epistemic_status, EpistemicStatus::HumanVerified.as_str());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn tui_snapshot_json_and_ascii_are_ansi_free() {
    let root = make_temp_dir("tui");
    let (ws, cortex_db, _engine) = setup_workspace_and_engine(&root);
    let store = AdminReadStore::open(&cortex_db, None, Some(&ws)).expect("open store");

    let ascii = run_tui_snapshot(&store, 30, false).expect("ascii snapshot");
    assert!(!ascii.contains('\x1b'), "snapshot ASCII must be ANSI-free");
    assert!(ascii.contains("[1] Overview"));
    assert!(ascii.contains("[2] HITL Queue"));
    assert!(ascii.contains("[3] Rules & ADRs"));
    assert!(ascii.contains("[4] Violations & FinOps"));

    let json_txt = run_tui_snapshot(&store, 30, true).expect("json snapshot");
    let parsed: TuiSnapshotPayload = serde_json::from_str(&json_txt).expect("valid snapshot json");
    assert_eq!(parsed.overview.active_nodes, 1);
    assert_eq!(parsed.rules.len(), 1);

    let exit = run_tui_cli_impl(Some(ws), Some(cortex_db), None, true, 30, true);
    assert_eq!(exit, std::process::ExitCode::from(0));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ui_http_security_guards_and_webauthn_uv_assertion() {
    assert!(validate_loopback_bind_addr("0.0.0.0", 8080).is_err());
    assert!(validate_loopback_bind_addr("192.168.1.10", 8080).is_err());
    assert!(validate_loopback_bind_addr("example.com", 8080).is_err());
    assert!(validate_loopback_bind_addr("127.0.0.1", 0).is_ok());

    let root = make_temp_dir("ui");
    let (ws, cortex_db, engine) = setup_workspace_and_engine(&root);
    let taught = engine
        .teach_rule(&TeachRuleRequest {
            uid_opt: Some("RULE-WA-1"),
            title: "WebAuthn Verified Rule",
            body: "Verify UV flag on hardware assertion.",
            reversibility: Reversibility::TwoWayDoor,
            namespace: "proj:test",
            actor: "human",
            origin_trace_id: None,
            now_iso: "2026-11-19T10:10:00Z",
        })
        .expect("teach_rule");

    let key_hex = "abababababababababababababababababababababababababababababababab";
    let cred_store_path = root.join("webauthn_creds.json");
    let cred_rec = WebAuthnCredentialRecord {
        credential_id_b64u: "cred-test-1".to_string(),
        rp_id: "localhost".to_string(),
        label: "Test YubiKey".to_string(),
        public_key: format!("{TEST_WEBAUTHN_PUBKEY_PREFIX}{key_hex}"),
        sign_count: 10,
        created_at: "2026-11-19T10:00:00Z".to_string(),
    };
    save_webauthn_credentials_0600_nofollow(&cred_store_path, &[cred_rec.clone()])
        .expect("save webauthn creds");

    let rt = build_tokio_runtime(2).expect("tokio rt");
    let backend = Arc::new(CortexCoreBackend::new(Arc::clone(&engine)));

    rt.block_on(async {
        let handle = start_ui_server(
            UiServerConfig {
                host: "127.0.0.1".to_string(),
                port: 0,
                cortex_db_path: cortex_db.clone(),
                events_db_path: None,
                workspace_root: ws.clone(),
                webauthn_store_path: Some(cred_store_path.clone()),
            },
            Some(backend),
        )
        .await
        .expect("start ui server");

        let addr = handle.bound_addr;
        let port = addr.port();
        let csrf = handle.csrf_token.clone();

        // 1. DNS rebinding Host rejection
        let (st_host, _, _) = send_raw_http(
            addr,
            b"GET / HTTP/1.1\r\nHost: evil.attacker.example:8080\r\n\r\n",
        )
        .await;
        assert_eq!(st_host, 403);

        // 2. Security headers & zero CSRF leak in HTML/JS
        let req_root = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (st_ok, head_ok, body_ok) = send_raw_http(addr, req_root.as_bytes()).await;
        assert_eq!(st_ok, 200);
        assert!(head_ok.contains("X-Frame-Options: DENY"));
        assert!(head_ok.contains("X-Content-Type-Options: nosniff"));
        assert!(head_ok.contains("Content-Security-Policy: default-src 'self'"));
        assert!(!body_ok.contains(&csrf), "CSRF token must never appear in HTML");

        // 3. POST without Origin or bad CSRF -> 403
        let post_no_origin = format!(
            "POST /api/hitl/challenge HTTP/1.1\r\nHost: localhost:{port}\r\nX-Cortex-CSRF: {csrf}\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert_eq!(send_raw_http(addr, post_no_origin.as_bytes()).await.0, 403);

        let post_bad_csrf = format!(
            "POST /api/hitl/challenge HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nX-Cortex-CSRF: wrong\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert_eq!(send_raw_http(addr, post_bad_csrf.as_bytes()).await.0, 403);

        // 4. Oversized > 64 KiB request -> 413
        let oversized = format!(
            "POST /api/hitl/challenge HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nX-Cortex-CSRF: {csrf}\r\nContent-Length: 70000\r\n\r\n"
        );
        assert_eq!(send_raw_http(addr, oversized.as_bytes()).await.0, 413);

        // 5. POST /api/hitl/challenge succeeds and NEVER returns tty_pin
        let ch_body = serde_json::json!({ "mutation_id": taught.mutation_id }).to_string();
        let ch_req = format!(
            "POST /api/hitl/challenge HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nX-Cortex-CSRF: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ch_body}",
            ch_body.len()
        );
        let (st_ch, _, body_ch) = send_raw_http(addr, ch_req.as_bytes()).await;
        assert_eq!(st_ch, 200);
        assert!(!body_ch.contains("tty_pin\""), "HTTP JSON must never leak tty_pin");
        let ch_val: serde_json::Value = serde_json::from_str(&body_ch).unwrap();
        let challenge_hex = ch_val["challenge_hex"].as_str().unwrap().to_string();

        // 6. WebAuthn UV=0 must be rejected directly by verifier
        let origin_str = format!("http://localhost:{port}");
        let cd_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": base64url_encode(challenge_hex.as_bytes()),
            "origin": origin_str,
        })
        .to_string();
        let mut auth_no_uv = Vec::with_capacity(37);
        auth_no_uv.extend_from_slice(&sha256_bytes(b"localhost"));
        auth_no_uv.push(WEBAUTHN_FLAG_UP); // UV missing!
        auth_no_uv.extend_from_slice(&11u32.to_be_bytes());
        let sig_no_uv = sign_test_webauthn_assertion(key_hex, &auth_no_uv, cd_json.as_bytes()).unwrap();
        let mut cred_copy = cred_rec.clone();
        let uv_err = verify_webauthn_assertion(
            &WebAuthnAssertionPayload {
                credential_id: "cred-test-1".to_string(),
                client_data_json: base64url_encode(cd_json.as_bytes()),
                authenticator_data: base64url_encode(&auth_no_uv),
                signature: sig_no_uv,
            },
            &mut cred_copy,
            &challenge_hex,
            "localhost",
            &[origin_str.as_str()],
        )
        .expect_err("UV=0 must fail");
        assert!(uv_err.contains("UV"));

        // 7. Valid WebAuthn UP|UV assertion succeeds via POST /api/hitl/promote
        let mut auth_uv = Vec::with_capacity(37);
        auth_uv.extend_from_slice(&sha256_bytes(b"localhost"));
        auth_uv.push(WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV);
        auth_uv.extend_from_slice(&11u32.to_be_bytes());
        let sig_uv = sign_test_webauthn_assertion(key_hex, &auth_uv, cd_json.as_bytes()).unwrap();
        let assertion = WebAuthnAssertionPayload {
            credential_id: "cred-test-1".to_string(),
            client_data_json: base64url_encode(cd_json.as_bytes()),
            authenticator_data: base64url_encode(&auth_uv),
            signature: sig_uv,
        };
        let promote_body = serde_json::json!({
            "mutation_id": taught.mutation_id,
            "challenge_hex": challenge_hex,
            "reviewer_id": "human-webauthn",
            "auth_kind": "webauthn",
            "proof_payload": serde_json::to_string(&assertion).unwrap(),
            "target_sensitivity": "shareable",
        })
        .to_string();
        let promote_req = format!(
            "POST /api/hitl/promote HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nX-Cortex-CSRF: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{promote_body}",
            promote_body.len()
        );
        let (st_pr, _, body_pr) = send_raw_http(addr, promote_req.as_bytes()).await;
        assert_eq!(st_pr, 200, "promote failed: {body_pr}");
        let pr_val: serde_json::Value = serde_json::from_str(&body_pr).unwrap();
        assert_eq!(pr_val["status"], "applied");
        assert_eq!(pr_val["epistemic_status"], "HUMAN_VERIFIED");

        handle.signal_shutdown();
        handle.wait().await;
    });

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn stats_tokens_and_gc_cli_impl_work() {
    let root = make_temp_dir("gc");
    let (ws, cortex_db, _engine) = setup_workspace_and_engine(&root);
    let events_db = root.join("events.sqlite");

    {
        let ev = EventsStore::open(&events_db).expect("open events.sqlite");
        ev.record_token_usage_event(&TokenUsageEventRecord {
            event_id: "TOK-1".to_string(),
            namespace: "proj:test".to_string(),
            session_id: "s1".to_string(),
            surface: "recall_context".to_string(),
            estimated_tokens: 1500,
            saved_tokens_dedup: 1000,
            budget_tokens: 2048,
            truncated: false,
            created_at: "2099-01-01T00:00:00Z".to_string(),
        })
        .unwrap();
        ev.record_governance_event(&GovernanceEventRecord {
            event_id: "GOV-OLD-1".to_string(),
            namespace: "proj:test".to_string(),
            harness: "claude".to_string(),
            event_kind: "pre_tool_use".to_string(),
            decision: "deny".to_string(),
            exit_code: 78,
            rule_or_uid: Some("no-eval".to_string()),
            detail_json: "{}".to_string(),
            created_at: "2020-01-01T00:00:00Z".to_string(),
        })
        .unwrap();
    }

    assert_eq!(
        run_stats_tokens_cli_impl(Some(ws), Some(cortex_db.clone()), Some(events_db.clone()), 30, true),
        std::process::ExitCode::from(0)
    );
    assert_eq!(
        run_gc_cli_impl(Some(cortex_db), Some(events_db.clone()), 90, true),
        std::process::ExitCode::from(0)
    );

    let ev_after = EventsStore::open(&events_db).unwrap();
    assert_eq!(ev_after.query_token_stats(30).unwrap().governance_denials, 0);

    let _ = fs::remove_dir_all(&root);
}
