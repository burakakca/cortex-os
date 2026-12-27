//! Integration tests for P1 Admin, TUI (`#48`), Hardened Loopback Web UI + ECDSA P-256 WebAuthn
//! (`#6`, `#8`, `#9`, `#10`), UDS `admin_*` / `promote_*` (`#14`, `#15`), `stats tokens`, and `gc`.

#![forbid(unsafe_code)]

use cortex_admin::AdminReadStore;
use cortex_cli::commands::admin_cmd::{
    run_gc_cli_impl, run_stats_tokens_cli_impl, run_tui_cli_impl,
};
use cortex_cli::ipc::current_euid;
use cortex_cli::ipc::peer_process::{verify_privileged_human_peer, PeerCredentials};
use cortex_cli::runtime_init::build_tokio_runtime;
use cortex_cli::serve::rpc_admin::{
    handle_admin_events, handle_admin_nodes, handle_admin_overview, handle_admin_pending_hitl,
    handle_admin_rules, handle_admin_token_stats, handle_promote_challenge, handle_promote_commit,
    AdminEventsRequest, AdminNodesRequest, AdminTokenStatsRequest, ChallengeCallerBinding,
    PromoteChallengeRequest, PromoteChallengeStore, PromoteCommitRequest,
};
use cortex_cli::serve::{AuthenticatedSession, CortexCoreBackend, DaemonConfig, DaemonState};
use cortex_cli::tui::run_tui_snapshot;
use cortex_cli::tui::views::{render_interactive_frame, TuiAppState, TuiSnapshotPayload, TuiTab};
use cortex_cli::ui::{
    base64url_encode, format_ui_origin, save_webauthn_credentials_0600_nofollow, start_ui_server,
    validate_loopback_bind_addr, verify_webauthn_assertion, UiServerConfig, WEBAUTHN_FLAG_UP,
    WEBAUTHN_FLAG_UV, WebAuthnAssertionPayload, WebAuthnCredentialRecord,
};
use cortex_core::db::request_hitl_mutation;
use cortex_core::{
    sha256_bytes, CortexEngine, EpistemicStatus, EventsStore, GovernanceEventRecord, HitlAction,
    HumanDecideRequest, NewNode, NodeType, Reversibility, Sensitivity, StageStatus,
    TeachRuleRequest, TokenUsageEventRecord,
};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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

fn generate_ephemeral_p256_keypair(root: &Path, name: &str) -> (PathBuf, String) {
    let priv_path = root.join(format!("{name}_priv.pem"));
    let pub_path = root.join(format!("{name}_pub.pem"));
    let st1 = Command::new("openssl")
        .args(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out"])
        .arg(&priv_path)
        .status()
        .expect("spawn openssl ecparam");
    assert!(st1.success(), "openssl ecparam failed");
    let st2 = Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&priv_path)
        .args(["-pubout", "-out"])
        .arg(&pub_path)
        .status()
        .expect("spawn openssl pkey -pubout");
    assert!(st2.success(), "openssl pkey -pubout failed");
    let pub_pem = fs::read_to_string(&pub_path).expect("read pub pem");
    (priv_path, pub_pem)
}

#[allow(clippy::too_many_arguments)]
fn sign_p256_webauthn_assertion(
    priv_pem_path: &Path,
    credential_id: &str,
    challenge_hex: &str,
    rp_id: &str,
    origin: &str,
    flags: u8,
    sign_count: u32,
    cross_origin: Option<bool>,
) -> WebAuthnAssertionPayload {
    let mut cd_map = serde_json::Map::new();
    cd_map.insert("type".into(), serde_json::json!("webauthn.get"));
    cd_map.insert(
        "challenge".into(),
        serde_json::json!(base64url_encode(challenge_hex.as_bytes())),
    );
    cd_map.insert("origin".into(), serde_json::json!(origin));
    if let Some(co) = cross_origin {
        cd_map.insert("crossOrigin".into(), serde_json::json!(co));
    }
    let cd_json = serde_json::Value::Object(cd_map).to_string();

    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&sha256_bytes(rp_id.as_bytes()));
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let cd_hash = sha256_bytes(cd_json.as_bytes());
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&cd_hash);

    let mut child = Command::new("openssl")
        .args(["dgst", "-sha256", "-sign"])
        .arg(priv_pem_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl dgst -sign");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&signed)
        .expect("write signed bytes");
    let out = child.wait_with_output().expect("wait openssl sign");
    assert!(
        out.status.success(),
        "openssl sign failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    WebAuthnAssertionPayload {
        credential_id: credential_id.to_string(),
        client_data_json: base64url_encode(cd_json.as_bytes()),
        authenticator_data: base64url_encode(&auth_data),
        signature: base64url_encode(&out.stdout),
    }
}

fn setup_workspace_and_engine(root: &Path) -> (PathBuf, PathBuf, Arc<CortexEngine>) {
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
        .human_decide_attested(
            &HumanDecideRequest {
                uid_opt: Some("ADR-001"),
                node_type: NodeType::Decision,
                title: "Use WAL SQLite",
                body: "All reads use bounded WAL connections.",
                reversibility: Reversibility::OneWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                namespace: "proj:test",
                now_iso: "2026-11-19T10:00:00Z",
                review_horizon_days: 180,
            },
            &cortex_core::ApprovalAttestation::TestSynthetic {
                reviewer_id: "cli-p1-test".to_string(),
            },
        )
        .expect("human_decide_attested");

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

    let ov = store.overview_for_namespace(Some("proj:test")).expect("overview");
    assert_eq!(ov.active_nodes, 1);
    assert_eq!(ov.provisional_nodes, 1);
    assert_eq!(ov.pending_hitl_count, 1);
    assert_eq!(ov.rules_count, 1);
    assert_eq!(ov.adr_count, 1);

    let hitl = store.list_pending_hitl_for_namespace(Some("proj:test"), 50).expect("hitl");
    assert_eq!(hitl.len(), 1);
    assert_eq!(hitl[0].target_uid, "RULE-PROV-1");
    assert!(store.list_pending_hitl_for_namespace(Some("proj:foreign"), 50).unwrap().is_empty());

    let rules = store.list_rules().expect("rules");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, "no-eval");

    let finops = store.finops_report_for_namespace(Some("proj:test"), 30).expect("finops");
    assert_eq!(finops.token_stats.total_invocations, 0);
    assert_eq!(finops.estimated_usd_saved_at_3_per_m, 0.0);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn uds_admin_handlers_and_promote_enforce_bola_quorum_webauthn_identity_and_fail_closed() {
    let root = make_temp_dir("rpc");
    let (ws, _cortex_db, engine) = setup_workspace_and_engine(&root);

    // Configure 2-of-N quorum for one_way_door in _genesis/maintainers.toml using ephemeral Ed25519 keys.
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    let gen_ssh_pub = |name: &str| {
        let kp = root.join(name);
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .expect("spawn ssh-keygen");
        assert!(st.success(), "ssh-keygen failed");
        fs::read_to_string(kp.with_extension("pub")).expect("read pub").trim().to_string()
    };
    let pub_alice_ssh = gen_ssh_pub("alice_ed25519");
    let pub_bob_ssh = gen_ssh_pub("bob_ed25519");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "quorum_two_way_door = 1\nquorum_one_way_door = 2\n\n\
             [[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"arch\"\n\
             pubkey = \"{pub_alice_ssh}\"\n\n\
             [[maintainers]]\nid = \"bob\"\nname = \"Bob\"\nrole = \"sec\"\n\
             pubkey = \"{pub_bob_ssh}\"\n"
        ),
    )
    .unwrap();

    // Generate TWO distinct real ephemeral ECDSA P-256 WebAuthn keys bound to alice & bob.
    let (alice_priv, alice_pub) = generate_ephemeral_p256_keypair(&root, "alice_wa");
    let (bob_priv, bob_pub) = generate_ephemeral_p256_keypair(&root, "bob_wa");
    let wa_store_path = root.join("webauthn_creds.json");
    save_webauthn_credentials_0600_nofollow(
        &wa_store_path,
        &[
            WebAuthnCredentialRecord {
                credential_id_b64u: "cred-alice".into(),
                maintainer_id: "alice".into(),
                rp_id: "localhost".into(),
                label: "Alice Key".into(),
                public_key: alice_pub,
                sign_count: 10,
                created_at: "2026-11-19T10:00:00Z".into(),
            },
            WebAuthnCredentialRecord {
                credential_id_b64u: "cred-bob".into(),
                maintainer_id: "bob".into(),
                rp_id: "localhost".into(),
                label: "Bob Key".into(),
                public_key: bob_pub,
                sign_count: 20,
                created_at: "2026-11-19T10:00:00Z".into(),
            },
        ],
    )
    .expect("save webauthn creds");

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

    // Seed a foreign-namespace pending mutation to verify `#14` BOLA rejection!
    let foreign_taught = engine
        .teach_rule(&TeachRuleRequest {
            uid_opt: Some("RULE-FOREIGN-BOLA"),
            title: "Foreign tenant rule",
            body: "Must never be visible or promotable from proj:test.",
            reversibility: Reversibility::OneWayDoor,
            namespace: "ws:foreign_tenant_ns",
            actor: "human",
            origin_trace_id: None,
            now_iso: "2026-11-19T10:06:00Z",
        })
        .expect("foreign teach_rule");

    // Seed a payloadless MODIFY_CONSTITUTIONAL mutation to verify `#10` rejection!
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        request_hitl_mutation(
            &conn,
            "MUT-CONST-PAYLOADLESS",
            "ADR-001",
            1,
            HitlAction::ModifyConstitutional,
            "human",
            "payloadless modify attempt",
            "2026-11-19T10:07:00Z",
        )
        .unwrap();
    }

    let daemon_state = DaemonState::with_cortex_engine(DaemonConfig::default(), Arc::clone(&engine));
    let self_pid = Some(std::process::id());
    let human_session = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: "proj:test".to_string(),
        effective_egress_mode: "strictly_local",
        origin_trace_id: None,
        peer_pid: self_pid,
        peer_privilege_verified: true,
        peer_tier: cortex_cli::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
    };
    let subagent_session = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: "proj:test".to_string(),
        effective_egress_mode: "cloud_llm",
        origin_trace_id: Some("trace-subagent-99".to_string()),
        peer_pid: self_pid,
        peer_privilege_verified: false,
        peer_tier: cortex_cli::ipc::peer_process::PeerAncestryTier::QuarantinedSubagent {
            trace_id: "trace-subagent-99".to_string(),
        },
    };
    let unverified_session = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: "proj:test".to_string(),
        effective_egress_mode: "cloud_llm",
        origin_trace_id: None,
        peer_pid: self_pid,
        peer_privilege_verified: false,
        peer_tier: cortex_cli::ipc::peer_process::PeerAncestryTier::Unverified {
            reason: "unverified_test".to_string(),
        },
    };
    let clean_orphan_session = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: "proj:test".to_string(),
        effective_egress_mode: "cloud_llm",
        origin_trace_id: None,
        peer_pid: self_pid,
        peer_privilege_verified: false,
        peer_tier: cortex_cli::ipc::peer_process::PeerAncestryTier::CleanEnvOrphan {
            root_candidate: cortex_sys::proc::ProcInfo {
                pid: 1660,
                ppid: 1,
                pgid: 1660,
                sid: 1660,
                uid: cortex_sys::uid::current_euid(),
                exe_path: Some("/Users/alice/.local/bin/agy".to_string()),
                comm: Some("agy".to_string()),
                has_controlling_tty: false,
                start_time_token: Some(123_456),
            },
        },
    };

    // `#14`: Admin overview & pending HITL see ONLY `proj:test` (1 rule + 1 const = 2 pending, NOT foreign!).
    let pending_list = handle_admin_pending_hitl(&daemon_state, &human_session, 10).unwrap();
    assert!(!pending_list.iter().any(|i| i.target_uid == "RULE-FOREIGN-BOLA"));
    assert_eq!(handle_admin_overview(&daemon_state, &human_session).unwrap().active_nodes, 1);
    assert_eq!(handle_admin_nodes(&daemon_state, &human_session, &AdminNodesRequest::default()).unwrap().len(), 2);
    assert_eq!(handle_admin_rules(&daemon_state, &human_session).unwrap().len(), 1);
    assert!(handle_admin_events(&daemon_state, &human_session, &AdminEventsRequest::default()).is_ok());
    assert!(handle_admin_token_stats(&daemon_state, &human_session, &AdminTokenStatsRequest::default()).is_ok());

    // `#15` & `ADR-20261222-29EB87`: Reject subagent, unverified, AND CleanEnvOrphan sessions on Tier-A admin_* RPCs.
    assert_eq!(handle_admin_overview(&daemon_state, &subagent_session).unwrap_err().0, "PERMISSION_DENIED");
    assert_eq!(handle_admin_nodes(&daemon_state, &subagent_session, &AdminNodesRequest::default()).unwrap_err().0, "PERMISSION_DENIED");
    assert_eq!(handle_admin_overview(&daemon_state, &unverified_session).unwrap_err().0, "PERMISSION_DENIED");
    assert_eq!(handle_admin_overview(&daemon_state, &clean_orphan_session).unwrap_err().0, "PERMISSION_DENIED");
    assert_eq!(handle_admin_nodes(&daemon_state, &clean_orphan_session, &AdminNodesRequest::default()).unwrap_err().0, "PERMISSION_DENIED");

    assert!(verify_privileged_human_peer(&PeerCredentials { uid: current_euid(), pid: Some(0) }, None).is_err());

    let challenges = PromoteChallengeStore::new();
    let origins = ["http://localhost:8080"];

    // `#14`: Foreign-namespace PromoteChallenge MUST fail with NAMESPACE_BOLA_DENIED
    let (bola_code, _) = handle_promote_challenge(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        &PromoteChallengeRequest {
            mutation_id: foreign_taught.mutation_id.clone(),
            action_kind: None,
            target_sensitivity: None,
        },
    )
    .expect_err("cross-namespace challenge must fail");
    assert_eq!(bola_code, "NAMESPACE_BOLA_DENIED");

    // `#10`: Payloadless MODIFY_CONSTITUTIONAL MUST fail with INVALID_HITL_ACTION
    let (mc_code, _) = handle_promote_challenge(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        &PromoteChallengeRequest {
            mutation_id: "MUT-CONST-PAYLOADLESS".into(),
            action_kind: None,
            target_sensitivity: None,
        },
    )
    .expect_err("payloadless MODIFY_CONSTITUTIONAL must fail");
    assert_eq!(mc_code, "INVALID_HITL_ACTION");

    // Reject subagent and CleanEnvOrphan on Tier-A promote challenge
    let (sub_code, sub_msg) = handle_promote_challenge(
        &daemon_state,
        &subagent_session,
        self_pid,
        &challenges,
        &PromoteChallengeRequest {
            mutation_id: taught.mutation_id.clone(),
            action_kind: None,
            target_sensitivity: None,
        },
    )
    .expect_err("subagent challenge must fail");
    assert_eq!(sub_code, "PERMISSION_DENIED");
    assert!(sub_msg.contains("SelfCorroborationForbidden"));

    let (orphan_ch_code, _) = handle_promote_challenge(
        &daemon_state,
        &clean_orphan_session,
        self_pid,
        &challenges,
        &PromoteChallengeRequest {
            mutation_id: taught.mutation_id.clone(),
            action_kind: None,
            target_sensitivity: None,
        },
    )
    .expect_err("CleanEnvOrphan challenge must fail");
    assert_eq!(orphan_ch_code, "PERMISSION_DENIED");

    let issue_local_ch = |include_pin: bool| {
        challenges
            .issue_bound(
                &taught.mutation_id,
                &taught.node.uid,
                taught.node.rev_seq,
                "PROMOTE_TEACH_RULE",
                Sensitivity::LocalOnly,
                "proj:test",
                ChallengeCallerBinding::UdsPeer(std::process::id()),
                include_pin,
            )
            .expect("issue bound challenge")
    };

    // Reject CleanEnvOrphan on Tier-A promote commit before any challenge/auth handling.
    let ch_orphan_commit = issue_local_ch(true);
    let (orphan_commit_code, _) = handle_promote_commit(
        &daemon_state,
        &clean_orphan_session,
        self_pid,
        &challenges,
        Some(&wa_store_path),
        &origins,
        &PromoteCommitRequest {
            mutation_id: taught.mutation_id.clone(),
            challenge_hex: ch_orphan_commit.challenge_hex,
            reviewer_id: "alice".into(),
            auth_kind: "tty_pin".into(),
            proof_payload: ch_orphan_commit.tty_pin.unwrap(),
            target_sensitivity: None,
            note: None,
        },
    )
    .expect_err("CleanEnvOrphan commit must fail");
    assert_eq!(orphan_commit_code, "PERMISSION_DENIED");

    // `#10`: tty_pin with unregistered reviewer -> UNAUTHORIZED_REVIEWER; with active maintainer on quorum=2 -> CRYPTO_AUTH_REQUIRED
    let ch_tty1 = issue_local_ch(true);
    let (unreg_code, _) = handle_promote_commit(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        Some(&wa_store_path),
        &origins,
        &PromoteCommitRequest {
            mutation_id: taught.mutation_id.clone(),
            challenge_hex: ch_tty1.challenge_hex,
            reviewer_id: "unregistered-attacker".into(),
            auth_kind: "tty_pin".into(),
            proof_payload: ch_tty1.tty_pin.unwrap(),
            target_sensitivity: None,
            note: None,
        },
    )
    .expect_err("unregistered reviewer must fail");
    assert_eq!(unreg_code, "UNAUTHORIZED_REVIEWER");

    let ch_tty2 = issue_local_ch(true);
    let (crypto_code, _) = handle_promote_commit(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        Some(&wa_store_path),
        &origins,
        &PromoteCommitRequest {
            mutation_id: taught.mutation_id.clone(),
            challenge_hex: ch_tty2.challenge_hex,
            reviewer_id: "alice".into(),
            auth_kind: "tty_pin".into(),
            proof_payload: ch_tty2.tty_pin.unwrap(),
            target_sensitivity: None,
            note: None,
        },
    )
    .expect_err("tty_pin cannot satisfy M>1 quorum");
    assert_eq!(crypto_code, "CRYPTO_AUTH_REQUIRED");

    // `#10`: Target sensitivity widening mismatch vs bound challenge -> CHALLENGE_INVALID
    let ch_sens = issue_local_ch(false);
    let a_sens = sign_p256_webauthn_assertion(
        &alice_priv, "cred-alice", &ch_sens.challenge_hex, "localhost", origins[0],
        WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV, 11, None,
    );
    let (sens_code, _) = handle_promote_commit(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        Some(&wa_store_path),
        &origins,
        &PromoteCommitRequest {
            mutation_id: taught.mutation_id.clone(),
            challenge_hex: ch_sens.challenge_hex,
            reviewer_id: "alice".into(),
            auth_kind: "webauthn".into(),
            proof_payload: serde_json::to_string(&a_sens).unwrap(),
            target_sensitivity: Some("shareable".into()),
            note: None,
        },
    )
    .expect_err("widening target_sensitivity vs challenge must fail");
    assert_eq!(sens_code, "CHALLENGE_INVALID");

    // `#10`: Single WebAuthn credential (alice) spoofing reviewer_id="bob" -> REVIEWER_MISMATCH
    let ch_spoof = issue_local_ch(false);
    let a_spoof = sign_p256_webauthn_assertion(
        &alice_priv, "cred-alice", &ch_spoof.challenge_hex, "localhost", origins[0],
        WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV, 11, None,
    );
    let (mis_code, _) = handle_promote_commit(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        Some(&wa_store_path),
        &origins,
        &PromoteCommitRequest {
            mutation_id: taught.mutation_id.clone(),
            challenge_hex: ch_spoof.challenge_hex,
            reviewer_id: "bob".into(),
            auth_kind: "webauthn".into(),
            proof_payload: serde_json::to_string(&a_spoof).unwrap(),
            target_sensitivity: None,
            note: None,
        },
    )
    .expect_err("spoofed reviewer_id must fail");
    assert_eq!(mis_code, "REVIEWER_MISMATCH");

    // 1st genuine WebAuthn P-256 approval (alice) -> quorum_pending (1/2)
    let ch_a = issue_local_ch(false);
    let a_ok = sign_p256_webauthn_assertion(
        &alice_priv, "cred-alice", &ch_a.challenge_hex, "localhost", origins[0],
        WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV, 12, None,
    );
    let r1 = handle_promote_commit(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        Some(&wa_store_path),
        &origins,
        &PromoteCommitRequest {
            mutation_id: taught.mutation_id.clone(),
            challenge_hex: ch_a.challenge_hex.clone(),
            reviewer_id: "alice".into(),
            auth_kind: "webauthn".into(),
            proof_payload: serde_json::to_string(&a_ok).unwrap(),
            target_sensitivity: None,
            note: None,
        },
    )
    .expect("1st real WebAuthn approval");
    assert_eq!(r1.status, "quorum_pending");
    assert_eq!((r1.approvals_count, r1.required_quorum), (1, 2));

    // Duplicate alice WebAuthn approval -> DUPLICATE_REVIEWER
    let ch_a2 = issue_local_ch(false);
    let a_dup = sign_p256_webauthn_assertion(
        &alice_priv, "cred-alice", &ch_a2.challenge_hex, "localhost", origins[0],
        WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV, 13, None,
    );
    let (dup_code, _) = handle_promote_commit(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        Some(&wa_store_path),
        &origins,
        &PromoteCommitRequest {
            mutation_id: taught.mutation_id.clone(),
            challenge_hex: ch_a2.challenge_hex,
            reviewer_id: "alice".into(),
            auth_kind: "webauthn".into(),
            proof_payload: serde_json::to_string(&a_dup).unwrap(),
            target_sensitivity: None,
            note: None,
        },
    )
    .expect_err("duplicate alice rejected");
    assert_eq!(dup_code, "DUPLICATE_REVIEWER");

    // 2nd distinct genuine WebAuthn P-256 approval (bob) -> applied (2/2), default sensitivity = local_only!
    let ch_b = issue_local_ch(false);
    let b_ok = sign_p256_webauthn_assertion(
        &bob_priv, "cred-bob", &ch_b.challenge_hex, "localhost", origins[0],
        WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV, 21, None,
    );
    let r2 = handle_promote_commit(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        Some(&wa_store_path),
        &origins,
        &PromoteCommitRequest {
            mutation_id: taught.mutation_id.clone(),
            challenge_hex: ch_b.challenge_hex,
            reviewer_id: "bob".into(),
            auth_kind: "webauthn".into(),
            proof_payload: serde_json::to_string(&b_ok).unwrap(),
            target_sensitivity: None,
            note: Some("quorum met".into()),
        },
    )
    .expect("2nd distinct WebAuthn approval applies");
    assert_eq!(r2.status, "applied");
    assert_eq!(r2.approvals_count, 2);
    assert_eq!(r2.epistemic_status, EpistemicStatus::HumanVerified.as_str());
    assert_eq!(r2.sensitivity, Sensitivity::LocalOnly.as_str());

    // `#10`: Corrupted `_genesis/maintainers.toml` MUST fail closed with MAINTAINERS_TAMPERED!
    let taught2 = engine
        .teach_rule(&TeachRuleRequest {
            uid_opt: Some("RULE-TAMPER-TEST"),
            title: "Tamper fail closed",
            body: "Must never fall back to quorum 1.",
            reversibility: Reversibility::OneWayDoor,
            namespace: "proj:test",
            actor: "human",
            origin_trace_id: None,
            now_iso: "2026-11-19T10:09:00Z",
        })
        .unwrap();
    fs::write(ws.join("_genesis/maintainers.toml"), "[[broken_toml_syntax").unwrap();
    let (tamper_code, _) = handle_promote_challenge(
        &daemon_state,
        &human_session,
        self_pid,
        &challenges,
        &PromoteChallengeRequest {
            mutation_id: taught2.mutation_id,
            action_kind: None,
            target_sensitivity: None,
        },
    )
    .expect_err("corrupted maintainers.toml must fail closed");
    assert_eq!(tamper_code, "MAINTAINERS_TAMPERED");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn tui_snapshot_and_interactive_frames_strip_ansi_escapes_and_bidi_controls() {
    let root = make_temp_dir("tui");
    let (ws, cortex_db, engine) = setup_workspace_and_engine(&root);

    // Poison SQLite HITL reason and `.cortex/rules/` with CSI, OSC, APC, and Bidi RLO (`#48`).
    fs::write(
        ws.join(".cortex/rules/ansi_poison.yml"),
        "id: ansi-poison\nlanguage: TypeScript\nseverity: error\nmessage: \"Rule \\u001b[32mSPOOFED_RULE\\u001b[0m \\u001b_apc\\u001b\\\\\"\nrule:\n  pattern: eval($X)\n",
    )
    .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        request_hitl_mutation(
            &conn,
            "MUT-ANSI-48",
            "ADR-001",
            1,
            HitlAction::Deprecate,
            "evil\x1b[31mactor\x1b[0m",
            "Verify \x1b[31mSPOOFED_HITL_ANSI\x1b[0m \x1b]0;evil-osc\x07 \u{202E}RLO",
            "2026-11-19T10:15:00Z",
        )
        .unwrap();
    }

    let store = AdminReadStore::open(&cortex_db, None, Some(&ws)).expect("open store");
    let ascii = run_tui_snapshot(&store, 30, false).expect("ascii snapshot");
    assert!(!ascii.as_bytes().contains(&0x1b), "snapshot ASCII MUST contain 0 ESC bytes: {ascii:?}");
    assert!(!ascii.as_bytes().contains(&0x07), "snapshot ASCII MUST contain 0 BEL bytes: {ascii:?}");
    assert!(!ascii.contains('\u{202E}'), "snapshot ASCII must neutralize Bidi RLO");
    // HITL Queue uses lossless terminal review escaping so attackers cannot hide text inside OSC/CSI payloads.
    assert!(
        ascii.contains("<U+001B>]0;evil-osc<U+0007>"),
        "snapshot ASCII HITL queue must render OSC controls visibly without raw ESC/BEL: {ascii:?}"
    );
    assert!(
        ascii.contains("<U+202E>RLO"),
        "snapshot ASCII HITL queue must reveal Bidi RLO visibly: {ascii:?}"
    );
    // Rules & ADRs tab still strips APC/CSI escape payloads via `sanitize_terminal_text`.
    assert!(!ascii.contains("apc"), "snapshot ASCII Rules tab must strip APC payload");
    assert!(ascii.contains("[1] Overview"));
    assert!(ascii.contains("[2] HITL Queue"));
    assert!(ascii.contains("[3] Rules & ADRs"));
    assert!(ascii.contains("[4] Violations & FinOps"));

    let json_txt = run_tui_snapshot(&store, 30, true).expect("json snapshot");
    let parsed: TuiSnapshotPayload = serde_json::from_str(&json_txt).expect("valid snapshot json");
    assert_eq!(parsed.overview.active_nodes, 1);

    let frame_hitl = render_interactive_frame(
        &TuiAppState {
            active_tab: TuiTab::HitlQueue,
            selected_hitl_idx: 0,
            status_banner: "ok \x1b[31mspoof\x1b[0m".into(),
            payload: parsed.clone(),
        },
        100,
        30,
    );
    assert!(!frame_hitl.contains("\x1b[31m"), "interactive frame must neutralize injected CSI");
    assert!(!frame_hitl.contains("\x1b]0;evil-osc"), "interactive frame must neutralize injected OSC");
    assert!(!frame_hitl.as_bytes().contains(&0x07), "interactive frame must contain 0 BEL bytes");
    assert!(
        frame_hitl.contains("<U+001B>]0;evil-osc<U+0007>"),
        "interactive HITL frame must render OSC controls visibly as <U+XXXX>: {frame_hitl:?}"
    );
    assert!(!frame_hitl.contains('\u{202E}'), "interactive frame must neutralize Bidi RLO");
    assert!(
        frame_hitl.contains("<U+202E>RLO"),
        "interactive HITL frame must reveal Bidi RLO visibly: {frame_hitl:?}"
    );

    let frame_rules = render_interactive_frame(
        &TuiAppState {
            active_tab: TuiTab::RulesAdrs,
            selected_hitl_idx: 0,
            status_banner: String::new(),
            payload: parsed,
        },
        100,
        30,
    );
    assert!(!frame_rules.contains("\x1b[32m"), "interactive rules frame must strip injected CSI");
    assert!(!frame_rules.contains("apc"), "interactive rules frame must strip injected APC");

    let exit = run_tui_cli_impl(
        Some(ws),
        Some(cortex_db),
        Some(root.join("events.sqlite")),
        true,
        30,
        true,
    );
    assert_eq!(exit, std::process::ExitCode::from(0));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ui_http_security_guards_auth_scoping_redaction_and_real_p256_webauthn() {
    assert!(validate_loopback_bind_addr("0.0.0.0", 8080).is_err());
    assert!(validate_loopback_bind_addr("192.168.1.10", 8080).is_err());
    assert!(validate_loopback_bind_addr("example.com", 8080).is_err());
    assert!(validate_loopback_bind_addr("127.0.0.2", 8080).is_err());
    assert!(validate_loopback_bind_addr("127.0.0.1", 0).is_ok());
    let v6_addr = validate_loopback_bind_addr("::1", 7733).expect("ipv6 loopback");
    assert_eq!(format_ui_origin(v6_addr), "http://[::1]:7733");

    let root = make_temp_dir("ui");
    let (ws, cortex_db, engine) = setup_workspace_and_engine(&root);

    // `#8`: `cortex ui` MUST immediately reject non-empty `CORTEX_ORIGIN_TRACE_ID` with EXIT 78!
    let ui_sub_out = Command::new(env!("CARGO_BIN_EXE_cortex"))
        .args([
            "ui",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--workspace",
            ws.to_str().unwrap(),
            "--db",
            cortex_db.to_str().unwrap(),
        ])
        .env("CORTEX_ORIGIN_TRACE_ID", "subagent-trace-8")
        .output()
        .expect("spawn cortex ui with origin trace");
    assert_eq!(ui_sub_out.status.code(), Some(78));
    assert!(String::from_utf8_lossy(&ui_sub_out.stderr).contains("SelfCorroborationForbidden"));

    let test_att = cortex_core::ApprovalAttestation::TestSynthetic {
        reviewer_id: "cli-p1-test".to_string(),
    };
    // Seed same-namespace `local_only` node AND foreign-namespace `local_only` node (`#9`).
    engine
        .insert_node_attested(
            &NewNode {
                uid: "LOCAL-SAME-NS".into(),
                namespace: "proj:test".into(),
                node_type: NodeType::Decision,
                title: "Same NS Local Secret".into(),
                body: "SECRET_SAME_NS_LOCAL_BODY_99".into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-11-19T10:02:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-19T10:02:00Z".into(),
            },
            &test_att,
        )
        .unwrap();
    engine
        .insert_node_attested(
            &NewNode {
                uid: "LOCAL-FOREIGN-NS".into(),
                namespace: "proj:other-secret".into(),
                node_type: NodeType::Decision,
                title: "Foreign NS Secret".into(),
                body: "SECRET_FOREIGN_NS_BODY_99".into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-11-19T10:03:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-19T10:03:00Z".into(),
            },
            &test_att,
        )
        .unwrap();

    let taught = engine
        .teach_rule(&TeachRuleRequest {
            uid_opt: Some("RULE-WA-1"),
            title: "WebAuthn Verified Rule",
            body: "Verify UV flag on real P-256 hardware assertion.",
            reversibility: Reversibility::TwoWayDoor,
            namespace: "proj:test",
            actor: "human",
            origin_trace_id: None,
            now_iso: "2026-11-19T10:10:00Z",
        })
        .expect("teach_rule");

    let (priv_pem, pub_pem) = generate_ephemeral_p256_keypair(&root, "ui_p256");
    let cred_store_path = root.join("webauthn_creds.json");
    let cred_rec = WebAuthnCredentialRecord {
        credential_id_b64u: "cred-p256-1".to_string(),
        maintainer_id: "alice".to_string(),
        rp_id: "localhost".to_string(),
        label: "Real P-256 Key".to_string(),
        public_key: pub_pem,
        sign_count: 10,
        created_at: "2026-11-19T10:00:00Z".to_string(),
    };
    save_webauthn_credentials_0600_nofollow(&cred_store_path, std::slice::from_ref(&cred_rec))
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
                authorized_namespace: Some("proj:test".to_string()),
                local_endpoint_verified: false,
            },
            Some(backend),
        )
        .await
        .expect("start ui server");

        let addr = handle.bound_addr;
        let port = addr.port();
        let csrf = handle.csrf_token.clone();
        let boot_nonce = handle.bootstrap_nonce.clone();
        assert_ne!(csrf, boot_nonce);

        // 1. DNS rebinding Host rejection & duplicate header 400
        assert_eq!(send_raw_http(addr, b"GET / HTTP/1.1\r\nHost: evil.example:8080\r\n\r\n").await.0, 403);
        let dup_hdr = format!("GET /api/nodes HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        assert_eq!(send_raw_http(addr, dup_hdr.as_bytes()).await.0, 400);

        // 2. Security headers (incl. COOP), GET Sec-Fetch-Site isolation, zero CSRF/nonce leak, and zero Web Storage in /app.js
        let req_root = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (st_ok, head_ok, body_ok) = send_raw_http(addr, req_root.as_bytes()).await;
        assert_eq!(st_ok, 200);
        assert!(head_ok.contains("X-Frame-Options: DENY"));
        assert!(head_ok.contains("X-Content-Type-Options: nosniff"));
        assert!(head_ok.contains("Cross-Origin-Resource-Policy: same-origin"));
        assert!(head_ok.contains("Cross-Origin-Opener-Policy: same-origin"));
        assert!(head_ok.contains("Referrer-Policy: no-referrer"));
        assert!(head_ok.contains("Content-Security-Policy: default-src 'self'"));
        assert!(!head_ok.contains("Access-Control-Allow-"));
        assert!(!body_ok.contains(&csrf), "CSRF token must never appear in HTML");
        assert!(!body_ok.contains(&boot_nonce), "bootstrap nonce must never appear in HTML");

        let cross_site_root = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: cross-site\r\n\r\n");
        assert_eq!(send_raw_http(addr, cross_site_root.as_bytes()).await.0, 403);
        let none_js = format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: none\r\n\r\n");
        assert_eq!(send_raw_http(addr, none_js.as_bytes()).await.0, 403);

        let req_js = format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\n\r\n");
        let (st_js, _, body_js) = send_raw_http(addr, req_js.as_bytes()).await;
        assert_eq!(st_js, 200);
        assert!(!body_js.contains("sessionStorage"), "APP_JS must never store CSRF in sessionStorage");
        assert!(!body_js.contains("localStorage"), "APP_JS must never store CSRF in localStorage");
        assert!(!body_js.contains("window.prompt"), "APP_JS must not use window.prompt");
        assert!(!body_js.contains(&csrf));
        assert!(!body_js.contains(&boot_nonce));

        // 2b. Single-use POST /api/auth/bootstrap contract (`ADR-20261226-64B33E`):
        //     non-POST / query-string / pre-store guards fail closed WITHOUT burning valid nonce.
        let opt_boot = format!("OPTIONS /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (st_opt, head_opt, _) = send_raw_http(addr, opt_boot.as_bytes()).await;
        assert_eq!(st_opt, 401);
        assert!(!head_opt.contains("Access-Control-Allow-"));

        let get_boot_noauth = format!("GET /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        assert_eq!(send_raw_http(addr, get_boot_noauth.as_bytes()).await.0, 401);
        let get_boot_bad = format!("GET /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: wrong\r\n\r\n");
        assert_eq!(send_raw_http(addr, get_boot_bad.as_bytes()).await.0, 403);
        let get_boot_auth = format!("GET /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: {csrf}\r\n\r\n");
        assert_eq!(send_raw_http(addr, get_boot_auth.as_bytes()).await.0, 405);

        let boot_body = serde_json::json!({ "nonce": boot_nonce }).to_string();
        let query_boot = format!(
            "POST /api/auth/bootstrap?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{boot_body}",
            boot_body.len()
        );
        assert_eq!(send_raw_http(addr, query_boot.as_bytes()).await.0, 401);

        let cross_alias = format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://localhost:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{boot_body}",
            boot_body.len()
        );
        assert_eq!(send_raw_http(addr, cross_alias.as_bytes()).await.0, 403);

        let bad_ct = format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{boot_body}",
            boot_body.len()
        );
        assert_eq!(send_raw_http(addr, bad_ct.as_bytes()).await.0, 415);

        let upper_body = serde_json::json!({ "nonce": boot_nonce.to_ascii_uppercase() }).to_string();
        let upper_req = format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{upper_body}",
            upper_body.len()
        );
        assert_eq!(send_raw_http(addr, upper_req.as_bytes()).await.0, 400);

        // Valid single-use exchange succeeds once and immediately burns the nonce!
        let valid_boot = format!(
            "POST /api/auth/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{boot_body}",
            boot_body.len()
        );
        let (st_boot, head_boot, resp_boot) = send_raw_http(addr, valid_boot.as_bytes()).await;
        assert_eq!(st_boot, 200, "valid bootstrap failed: {resp_boot}");
        assert!(head_boot.contains("Cache-Control: no-store"));
        let boot_val: serde_json::Value = serde_json::from_str(&resp_boot).unwrap();
        assert_eq!(boot_val["csrf_token"], csrf);

        // Immediate replay fails closed with 403 BOOTSTRAP_NONCE_INVALID.
        let (st_replay, _, resp_replay) = send_raw_http(addr, valid_boot.as_bytes()).await;
        assert_eq!(st_replay, 403);
        assert!(resp_replay.contains("BOOTSTRAP_NONCE_INVALID"));

        // 3. Unauthenticated GET /api/* MUST return 401/403!
        for route in [
            "/api/nodes",
            "/api/overview",
            "/api/hitl",
            "/api/events",
            "/api/audit",
            "/api/grants",
            "/api/shadow",
            "/api/adr-health",
            "/api/policy",
            "/api/webauthn/credentials",
        ] {
            let req = format!("GET {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
            let (st, _, _) = send_raw_http(addr, req.as_bytes()).await;
            assert_eq!(st, 401, "unauthenticated GET {route} must return 401");

            let bad_req = format!("GET {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: wrong\r\n\r\n");
            assert_eq!(send_raw_http(addr, bad_req.as_bytes()).await.0, 403);
        }

        // 3b. Verify new authenticated tabs enforce H12 redaction & omit secrets/PEM keys.
        let wa_creds_req = format!(
            "GET /api/webauthn/credentials HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: {csrf}\r\n\r\n"
        );
        let (st_wa, _, body_wa) = send_raw_http(addr, wa_creds_req.as_bytes()).await;
        assert_eq!(st_wa, 200, "webauthn creds failed: {body_wa}");
        assert!(body_wa.contains("cred-p256-1"));
        assert!(!body_wa.contains("BEGIN PUBLIC KEY"), "PEM pubkey must not leak");
        assert!(!body_wa.contains("sign_count"), "sign_count must not leak");

        let policy_req = format!(
            "GET /api/policy HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: {csrf}\r\n\r\n"
        );
        let (st_pol, _, body_pol) = send_raw_http(addr, policy_req.as_bytes()).await;
        assert_eq!(st_pol, 200, "policy route failed: {body_pol}");
        assert!(body_pol.contains("\"local_endpoint_verified\":false"));

        let adr_health_req = format!(
            "GET /api/adr-health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: {csrf}\r\n\r\n"
        );
        let (st_ah, _, body_ah) = send_raw_http(addr, adr_health_req.as_bytes()).await;
        assert_eq!(st_ah, 200, "adr-health route failed: {body_ah}");
        assert!(body_ah.contains("\"summary\""));

        let shadow_req = format!(
            "GET /api/shadow HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: {csrf}\r\n\r\n"
        );
        let (st_sh, _, body_sh) = send_raw_http(addr, shadow_req.as_bytes()).await;
        assert_eq!(st_sh, 200, "shadow route failed: {body_sh}");
        assert!(body_sh.contains("\"redacted\":true"));

        // 4. `#9`: Authenticated GET /api/nodes scopes to proj:test AND redacts local_only bodies!
        let auth_nodes_req = format!(
            "GET /api/nodes HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: {csrf}\r\n\r\n"
        );
        let (st_nodes, _, body_nodes) = send_raw_http(addr, auth_nodes_req.as_bytes()).await;
        assert_eq!(st_nodes, 200);
        assert!(!body_nodes.contains("LOCAL-FOREIGN-NS"), "foreign namespace must not leak");
        assert!(!body_nodes.contains("SECRET_FOREIGN_NS_BODY_99"));
        assert!(!body_nodes.contains("SECRET_SAME_NS_LOCAL_BODY_99"), "local_only body must be redacted");
        assert!(body_nodes.contains("[REDACTED: local_only]"));

        // 5. POST without Origin / bad CSRF -> 403; oversized -> 413
        let post_no_origin = format!(
            "POST /api/hitl/challenge HTTP/1.1\r\nHost: localhost:{port}\r\nX-Cortex-CSRF: {csrf}\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert_eq!(send_raw_http(addr, post_no_origin.as_bytes()).await.0, 403);
        let post_bad_csrf = format!(
            "POST /api/hitl/challenge HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nX-Cortex-CSRF: wrong\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        assert_eq!(send_raw_http(addr, post_bad_csrf.as_bytes()).await.0, 403);
        let oversized = format!(
            "POST /api/hitl/challenge HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nX-Cortex-CSRF: {csrf}\r\nContent-Length: 70000\r\n\r\n"
        );
        assert_eq!(send_raw_http(addr, oversized.as_bytes()).await.0, 413);

        // 6. POST /api/hitl/challenge succeeds and NEVER returns tty_pin
        let ch_body = serde_json::json!({
            "mutation_id": taught.mutation_id,
            "target_sensitivity": "shareable"
        })
        .to_string();
        let ch_req = format!(
            "POST /api/hitl/challenge HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nX-Cortex-CSRF: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ch_body}",
            ch_body.len()
        );
        let (st_ch, _, body_ch) = send_raw_http(addr, ch_req.as_bytes()).await;
        assert_eq!(st_ch, 200);
        assert!(!body_ch.contains("tty_pin\""), "HTTP JSON must never leak tty_pin");
        let ch_val: serde_json::Value = serde_json::from_str(&body_ch).unwrap();
        let challenge_hex = ch_val["challenge_hex"].as_str().unwrap().to_string();

        // 7. Real P-256 assertion with UV=0 or crossOrigin=true MUST be rejected (`#6`)
        let origin_str = format!("http://localhost:{port}");
        let no_uv = sign_p256_webauthn_assertion(
            &priv_pem, "cred-p256-1", &challenge_hex, "localhost", &origin_str, WEBAUTHN_FLAG_UP, 11, None,
        );
        let mut cred_copy = cred_rec.clone();
        assert!(verify_webauthn_assertion(&no_uv, &mut cred_copy, &challenge_hex, "localhost", &[origin_str.as_str()]).unwrap_err().contains("UV"));

        let cross_orig = sign_p256_webauthn_assertion(
            &priv_pem, "cred-p256-1", &challenge_hex, "localhost", &origin_str, WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV, 11, Some(true),
        );
        assert!(verify_webauthn_assertion(&cross_orig, &mut cred_copy, &challenge_hex, "localhost", &[origin_str.as_str()]).unwrap_err().contains("crossOrigin"));

        // 8. Valid real ECDSA P-256 UP|UV assertion succeeds via POST /api/hitl/promote!
        let valid_assertion = sign_p256_webauthn_assertion(
            &priv_pem, "cred-p256-1", &challenge_hex, "localhost", &origin_str, WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV, 11, Some(false),
        );
        let promote_body = serde_json::json!({
            "mutation_id": taught.mutation_id,
            "challenge_hex": challenge_hex,
            "reviewer_id": "alice",
            "auth_kind": "webauthn",
            "proof_payload": serde_json::to_string(&valid_assertion).unwrap(),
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

#[test]
fn uds_overview_matches_scoped_rules_inventory_parity() {
    let root = make_temp_dir("uds_overview_rules_parity");
    let (ws, _cortex_db, engine) = setup_workspace_and_engine(&root);
    let _events = EventsStore::open(&root.join("events.sqlite")).expect("open temp events.sqlite");

    // Seed mixed-visibility rules alongside `no_eval.yml` (which omits metadata and defaults local_only).
    fs::write(
        ws.join(".cortex/rules/shareable_verified.yml"),
        "id: SHAREABLE-VERIFIED\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nmessage: shareable verified\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/local_verified.yml"),
        "id: LOCAL-VERIFIED\nsensitivity: local_only\nepistemic_status: HUMAN_VERIFIED\nmessage: local only\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/shareable_provisional.yml"),
        "id: SHAREABLE-PROVISIONAL\nsensitivity: shareable\nepistemic_status: PROVISIONAL\nmessage: provisional\n",
    )
    .unwrap();

    // Daemon UDS `handle_admin_overview` matches `handle_admin_rules` for both egress modes.
    let daemon_state = DaemonState::with_cortex_engine(DaemonConfig::default(), Arc::clone(&engine));
    let self_pid = Some(std::process::id());
    let cloud_session = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: "proj:test".to_string(),
        effective_egress_mode: "cloud_llm",
        origin_trace_id: None,
        peer_pid: self_pid,
        peer_privilege_verified: true,
        peer_tier: cortex_cli::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
    };
    let local_session = AuthenticatedSession {
        canonical_workspace_root: ws.clone(),
        bound_namespace: "proj:test".to_string(),
        effective_egress_mode: "strictly_local",
        origin_trace_id: None,
        peer_pid: self_pid,
        peer_privilege_verified: true,
        peer_tier: cortex_cli::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
    };

    let uds_cloud_rules = handle_admin_rules(&daemon_state, &cloud_session).expect("uds cloud rules");
    let uds_cloud_ov =
        handle_admin_overview(&daemon_state, &cloud_session).expect("uds cloud overview");
    assert_eq!(uds_cloud_rules.len(), 1);
    assert_eq!(uds_cloud_rules[0].id, "SHAREABLE-VERIFIED");
    assert_eq!(uds_cloud_ov.rules_count, uds_cloud_rules.len());

    let uds_local_rules = handle_admin_rules(&daemon_state, &local_session).expect("uds local rules");
    let uds_local_ov =
        handle_admin_overview(&daemon_state, &local_session).expect("uds local overview");
    assert_eq!(uds_local_rules.len(), 4);
    assert_eq!(uds_local_ov.rules_count, uds_local_rules.len());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn http_overview_matches_scoped_rules_inventory_parity() {
    use cortex_admin::{AdminOverviewSnapshot, AdminRuleItem};
    use std::os::unix::fs::symlink;

    let root = make_temp_dir("http_overview_rules_parity");
    let (ws, cortex_db, engine) = setup_workspace_and_engine(&root);

    // Seed mixed-visibility rules alongside `no_eval.yml` (which omits metadata and defaults local_only).
    fs::write(
        ws.join(".cortex/rules/shareable_verified.yml"),
        "id: SHAREABLE-VERIFIED\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nmessage: shareable verified\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/local_verified.yml"),
        "id: LOCAL-VERIFIED\nsensitivity: local_only\nepistemic_status: HUMAN_VERIFIED\nmessage: local only\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/shareable_provisional.yml"),
        "id: SHAREABLE-PROVISIONAL\nsensitivity: shareable\nepistemic_status: PROVISIONAL\nmessage: provisional\n",
    )
    .unwrap();

    // HTTP `GET /api/overview` matches `GET /api/rules` for both `local_endpoint_verified` modes.
    let rt = build_tokio_runtime(2).expect("tokio rt");
    let backend = Arc::new(CortexCoreBackend::new(Arc::clone(&engine)));

    rt.block_on(async {
        for (local_verified, expected_count) in [(false, 1usize), (true, 4usize)] {
            let handle = start_ui_server(
                UiServerConfig {
                    host: "127.0.0.1".to_string(),
                    port: 0,
                    cortex_db_path: cortex_db.clone(),
                    events_db_path: None,
                    workspace_root: ws.clone(),
                    webauthn_store_path: None,
                    authorized_namespace: Some("proj:test".to_string()),
                    local_endpoint_verified: local_verified,
                },
                Some(Arc::clone(&backend)),
            )
            .await
            .expect("start ui server");

            let addr = handle.bound_addr;
            let port = addr.port();
            let csrf = handle.csrf_token.clone();

            let ov_req = format!(
                "GET /api/overview HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: {csrf}\r\n\r\n"
            );
            let (st_ov, _, body_ov) = send_raw_http(addr, ov_req.as_bytes()).await;
            assert_eq!(st_ov, 200, "GET /api/overview failed: {body_ov}");
            let ov: AdminOverviewSnapshot =
                serde_json::from_str(&body_ov).expect("parse overview json");

            let rules_req = format!(
                "GET /api/rules HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: {csrf}\r\n\r\n"
            );
            let (st_r, _, body_r) = send_raw_http(addr, rules_req.as_bytes()).await;
            assert_eq!(st_r, 200, "GET /api/rules failed: {body_r}");
            let rules: Vec<AdminRuleItem> =
                serde_json::from_str(&body_r).expect("parse rules json");

            assert_eq!(rules.len(), expected_count);
            assert_eq!(ov.rules_count, rules.len());
            if !local_verified {
                assert_eq!(rules[0].id, "SHAREABLE-VERIFIED");
            }

            handle.signal_shutdown();
            handle.wait().await;
        }

        // 3. Symlinked `.cortex/rules` fails closed with HTTP 403 POLICY_TAMPER_DETECTED on `/api/overview`.
        let ws_sym = root.join("repo_sym");
        fs::create_dir_all(ws_sym.join(".cortex")).unwrap();
        let outside = root.join("outside_rules");
        fs::create_dir_all(&outside).unwrap();
        fs::write(
            outside.join("evil.yml"),
            "id: EVIL\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\nmessage: evil\n",
        )
        .unwrap();
        symlink(&outside, ws_sym.join(".cortex/rules")).unwrap();

        let handle_sym = start_ui_server(
            UiServerConfig {
                host: "127.0.0.1".to_string(),
                port: 0,
                cortex_db_path: cortex_db.clone(),
                events_db_path: None,
                workspace_root: ws_sym,
                webauthn_store_path: None,
                authorized_namespace: Some("proj:test".to_string()),
                local_endpoint_verified: false,
            },
            Some(Arc::clone(&backend)),
        )
        .await
        .expect("start tamper ui server");

        let addr = handle_sym.bound_addr;
        let port = addr.port();
        let csrf = handle_sym.csrf_token.clone();
        let ov_req = format!(
            "GET /api/overview HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: {csrf}\r\n\r\n"
        );
        let (st_tamper, _, body_tamper) = send_raw_http(addr, ov_req.as_bytes()).await;
        assert_eq!(st_tamper, 403, "tampered /api/overview must return 403: {body_tamper}");
        assert!(body_tamper.contains("POLICY_TAMPER_DETECTED"), "{body_tamper}");

        handle_sym.signal_shutdown();
        handle_sym.wait().await;
    });

    let _ = fs::remove_dir_all(&root);
}

fn solo_stamp_test_adr(uid: &str, title: &str, sensitivity: &str, body: &str) -> String {
    let trimmed = body.trim_start_matches(['\r', '\n']);
    let stamp = blake3::hash(trimmed.as_bytes()).to_hex().to_string();
    let draft = format!(
        "---\nuid: {uid}\ntitle: \"{title}\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: {sensitivity}\nvalid_from: 2026-12-27\nreview_horizon_days: 180\nstamped_blake3: {stamp}\n---\n\n{trimmed}"
    );
    let parsed = cortex_core::parse_markdown_adr(&draft).expect("parse draft");
    let bound = cortex_core::adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp);
    format!(
        "---\nuid: {uid}\ntitle: \"{title}\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: {sensitivity}\nvalid_from: 2026-12-27\nreview_horizon_days: 180\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\n---\n\n{trimmed}"
    )
}

#[test]
fn admin_rules_and_adr_health_backend_expose_enforces_and_h12_scoped_badges() {
    use cortex_core::adr_health::{
        AdrHealthConfig, DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS,
        DEFAULT_MAX_GIT_LOG_COMMITS, evaluate_adr_health,
    };

    let root = make_temp_dir("admin_enforces_badges_ro");
    let (ws, cortex_db, _engine) = setup_workspace_and_engine(&root);

    let shareable_md = solo_stamp_test_adr(
        "ADR-001",
        "Use WAL SQLite",
        "shareable",
        "# ADR-001: Use WAL SQLite\n\n## Context\nWAL mode.\n\n## Decision\nAlways use WAL mode.\n",
    );
    fs::write(ws.join("docs/adr/001-arch.md"), shareable_md).unwrap();

    let local_md = solo_stamp_test_adr(
        "ADR-002",
        "Internal Secret Flow",
        "local_only",
        "# ADR-002: Internal Secret Flow\n\n## Context\nInternal.\n\n## Decision\nKeep local.\n",
    );
    fs::write(ws.join("docs/adr/002-local.md"), local_md).unwrap();

    fs::write(
        ws.join(".cortex/rules/enforced_wal.yml"),
        "id: ENFORCE-WAL\nlanguage: Rust\nseverity: error\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\nenforces:\n  - ADR-001\n  - ADR-002\nmessage: Enforce WAL SQLite\nrule:\n  pattern: bad_wal()\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/advisory_wal.yml"),
        "id: ADVISORY-WAL\nlanguage: Rust\nseverity: warning\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\nenforces:\n  - ADR-001\nmessage: Advisory WAL check\nrule:\n  pattern: warn_wal()\n",
    )
    .unwrap();

    let store = AdminReadStore::open(&cortex_db, None, Some(&ws)).expect("open AdminReadStore");
    let cloud_rules = store.list_rules_scoped(false).expect("list scoped rules");
    assert_eq!(cloud_rules.len(), 2);
    let enforce_rule = cloud_rules
        .iter()
        .find(|r| r.id == "ENFORCE-WAL")
        .expect("ENFORCE-WAL visible");
    assert_eq!(
        enforce_rule.enforces,
        vec!["ADR-001".to_string(), "ADR-002".to_string()]
    );

    let cloud_report = evaluate_adr_health(&AdrHealthConfig {
        workspace: ws.clone(),
        namespace: "proj:test".to_string(),
        db_path: Some(cortex_db.clone()),
        code_db_path: None,
        cortex_home: None,
        effective_egress: "cloud_llm".to_string(),
        now_iso: "2026-12-27T12:00:00Z".to_string(),
        expected_euid: current_euid(),
        strict: false,
        allow_shm_create: false,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    })
    .expect("evaluate cloud_llm adr health");
    assert_eq!(cloud_report.summary.error_count, 0, "{cloud_report:?}");
    assert_eq!(
        cloud_report.summary.local_only_skipped_adrs, 1,
        "{cloud_report:?}"
    );
    assert_eq!(
        cloud_report.summary.enforced_in_ci_adrs, 1,
        "{cloud_report:?}"
    );
    assert_eq!(cloud_report.enforcement_badges.len(), 1, "{cloud_report:?}");
    assert_eq!(cloud_report.enforcement_badges[0].uid, "ADR-001");
    assert_eq!(
        cloud_report.enforcement_badges[0].badge,
        "Enforced in CI"
    );
    assert_eq!(cloud_report.enforcement_badges[0].status, "enforced_in_ci");
    assert_eq!(
        cloud_report.enforcement_badges[0].enforcing_rules,
        vec!["ENFORCE-WAL".to_string()]
    );
    assert_eq!(
        cloud_report.enforcement_badges[0].advisory_rules,
        vec!["ADVISORY-WAL".to_string()]
    );

    // Companion strictly_local check proves ADR-002 is validly sealed and gets its badge locally,
    // confirming cloud_llm suppression above is strictly due to H12 isolation.
    let local_report = evaluate_adr_health(&AdrHealthConfig {
        workspace: ws.clone(),
        namespace: "proj:test".to_string(),
        db_path: Some(cortex_db.clone()),
        code_db_path: None,
        cortex_home: None,
        effective_egress: "strictly_local".to_string(),
        now_iso: "2026-12-27T12:00:00Z".to_string(),
        expected_euid: current_euid(),
        strict: false,
        allow_shm_create: false,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    })
    .expect("evaluate strictly_local adr health");
    assert_eq!(local_report.summary.error_count, 0, "{local_report:?}");
    assert_eq!(
        local_report.summary.local_only_skipped_adrs, 0,
        "{local_report:?}"
    );
    assert_eq!(
        local_report.summary.enforced_in_ci_adrs, 2,
        "{local_report:?}"
    );
    assert!(
        local_report
            .enforcement_badges
            .iter()
            .any(|b| b.uid == "ADR-002" && b.badge == "Enforced in CI"),
        "{local_report:?}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn http_ui_exposes_enforces_and_h12_scoped_adr_enforcement_badges() {
    use cortex_admin::AdminRuleItem;
    use cortex_core::adr_health::AdrHealthReport;

    let root = make_temp_dir("http_ui_enforces_badges");
    let (ws, cortex_db, engine) = setup_workspace_and_engine(&root);

    // Seed a shareable sealed ADR and a local_only sealed ADR plus a verified enforcing rule.
    let shareable_md = solo_stamp_test_adr(
        "ADR-001",
        "Use WAL SQLite",
        "shareable",
        "# ADR-001: Use WAL SQLite\n\n## Context\nWAL mode.\n\n## Decision\nAlways use WAL mode.\n",
    );
    fs::write(ws.join("docs/adr/001-arch.md"), shareable_md).unwrap();

    let local_md = solo_stamp_test_adr(
        "ADR-002",
        "Internal Secret Flow",
        "local_only",
        "# ADR-002: Internal Secret Flow\n\n## Context\nInternal.\n\n## Decision\nKeep local.\n",
    );
    fs::write(ws.join("docs/adr/002-local.md"), local_md).unwrap();

    fs::write(
        ws.join(".cortex/rules/enforced_wal.yml"),
        "id: ENFORCE-WAL\nlanguage: Rust\nseverity: error\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\nenforces:\n  - ADR-001\n  - ADR-002\nmessage: Enforce WAL SQLite\nrule:\n  pattern: bad_wal()\n",
    )
    .unwrap();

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
                webauthn_store_path: None,
                authorized_namespace: Some("proj:test".to_string()),
                local_endpoint_verified: false,
            },
            Some(Arc::clone(&backend)),
        )
        .await
        .expect("start ui server");

        let addr = handle.bound_addr;
        let port = addr.port();
        let csrf = handle.csrf_token.clone();

        // /app.js serves DOM-safe enforcement rendering with zero innerHTML.
        let js_req = format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (st_js, _, body_js) = send_raw_http(addr, js_req.as_bytes()).await;
        assert_eq!(st_js, 200);
        assert!(body_js.contains("renderEnforcesCell"));
        assert!(body_js.contains("Enforcement Badges"));
        assert!(!body_js.contains("innerHTML"));

        // /api/rules surfaces `enforces` on visible verified rules while hiding local_only/omitted ones.
        let rules_req = format!(
            "GET /api/rules HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: {csrf}\r\n\r\n"
        );
        let (st_r, _, body_r) = send_raw_http(addr, rules_req.as_bytes()).await;
        assert_eq!(st_r, 200, "GET /api/rules failed: {body_r}");
        let rules: Vec<AdminRuleItem> = serde_json::from_str(&body_r).expect("parse rules");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "ENFORCE-WAL");
        assert_eq!(rules[0].enforces, vec!["ADR-001".to_string(), "ADR-002".to_string()]);

        // /api/adr-health returns enforcement badge for shareable ADR-001 and suppresses local_only ADR-002.
        let ah_req = format!(
            "GET /api/adr-health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Cortex-CSRF: {csrf}\r\n\r\n"
        );
        let (st_ah, _, body_ah) = send_raw_http(addr, ah_req.as_bytes()).await;
        assert_eq!(st_ah, 200, "GET /api/adr-health failed: {body_ah}");
        let rep: AdrHealthReport = serde_json::from_str(&body_ah).expect("parse adr health");
        assert_eq!(rep.summary.error_count, 0, "{rep:?}");
        assert_eq!(rep.summary.local_only_skipped_adrs, 1, "{rep:?}");
        assert_eq!(rep.summary.enforced_in_ci_adrs, 1, "{rep:?}");
        assert_eq!(rep.enforcement_badges.len(), 1, "{rep:?}");
        assert_eq!(rep.enforcement_badges[0].uid, "ADR-001");
        assert_eq!(rep.enforcement_badges[0].badge, "Enforced in CI");
        assert_eq!(rep.enforcement_badges[0].status, "enforced_in_ci");
        assert_eq!(
            rep.enforcement_badges[0].enforcing_rules,
            vec!["ENFORCE-WAL".to_string()]
        );

        handle.signal_shutdown();
        handle.wait().await;
    });

    let _ = fs::remove_dir_all(&root);
}
