//! Phase P2 Integration Tests: Self-Hosted Cortex Relay, Authenticated E2EE Envelope,
//! DEK Crypto-Shredding, Signed Logical Event Sync, Quorum Quarantine, and Split-Brain Conflicts.

#![forbid(unsafe_code)]

use cortex_cli::commands::relay_cmd::{
    load_project_token_file_0600_nofollow, parse_project_token_specs, parse_project_tokens_env,
    resolve_relay_serve_tokens, run_sync_pull_cli_impl, run_sync_push_cli_impl,
    run_sync_shred_cli_impl,
};
use cortex_cli::relay::{
    RELAY_CLEARTEXT_FORBIDDEN, RelayClient, RelayServerConfig, ShredNoticeRequest,
    start_relay_server, validate_relay_bind_addr,
};
use cortex_cli::runtime_init::build_tokio_runtime;
use cortex_core::db::nodes::{get_node_by_uid, list_pending_hitl_mutations};
use cortex_core::maintainers::MaintainersRegistry;
use cortex_core::relay_sync::{
    DEK_SHREDDED_ERR, E2EE_MAC_MISMATCH_ERR, LOCAL_ONLY_EGRESS_FORBIDDEN, LocalDekKeyring,
    RelayApplyOutcome, RelayEventKind, RelayEventPayload, apply_relay_event_to_engine,
    build_redacted_tombstone_event, decrypt_payload_with_dek, decrypt_payload_with_keyring,
    encrypt_payload_with_dek, export_shareable_event_from_node, sign_relay_event_ssh_keygen,
};
use cortex_core::retrieval::RecallRequest;
use cortex_core::schema::{
    EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity, StageStatus,
};
use cortex_core::CortexEngine;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cortex_p2_relay_{prefix}_{}_{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gen_ephemeral_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
    let priv_path = dir.join(name);
    let st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&priv_path)
        .status()
        .expect("spawn ssh-keygen");
    assert!(st.success(), "ssh-keygen failed");
    let pub_key = fs::read_to_string(priv_path.with_extension("pub"))
        .expect("read .pub")
        .trim()
        .to_string();
    (priv_path, pub_key)
}

fn sample_maintainers(key_dir: &Path) -> (MaintainersRegistry, PathBuf, PathBuf, PathBuf) {
    let (k_alice, p_alice) = gen_ephemeral_ed25519(key_dir, "alice_ed25519");
    let (k_bob, p_bob) = gen_ephemeral_ed25519(key_dir, "bob_ed25519");
    let (k_carol, p_carol) = gen_ephemeral_ed25519(key_dir, "carol_ed25519");
    let toml = format!(
        "[[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"lead\"\npubkey = \"{p_alice}\"\n\n\
         [[maintainers]]\nid = \"bob\"\nname = \"Bob\"\nrole = \"staff\"\npubkey = \"{p_bob}\"\n\n\
         [[maintainers]]\nid = \"carol\"\nname = \"Carol\"\nrole = \"former\"\npubkey = \"{p_carol}\"\nrevoked_after = \"2026-01-01\"\n",
    );
    let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse maintainers");
    (reg, k_alice, k_bob, k_carol)
}

fn sample_new_node(uid: &str, ns: &str, sensitivity: Sensitivity, body: &str) -> NewNode {
    NewNode {
        uid: uid.to_string(),
        namespace: ns.to_string(),
        node_type: NodeType::Decision,
        title: format!("Decision {uid}"),
        body: body.to_string(),
        reversibility: Reversibility::OneWayDoor,
        epistemic_status: EpistemicStatus::HumanVerified,
        stage_status: StageStatus::Active,
        sensitivity: Some(sensitivity),
        model_id: None,
        valid_from: "2026-11-18T10:00:00Z".to_string(),
        origin_trace_id: None,
        review_horizon_days: Some(180),
        created_at: "2026-11-18T10:00:00Z".to_string(),
    }
}

#[test]
fn e2ee_envelope_encrypt_decrypt_tamper_and_dek_shredding() {
    let tmp = TempDirGuard::new("e2ee");
    let keyring_path = tmp.0.join("dek_keyring.json");

    let mut keyring = LocalDekKeyring::new();
    let dek = keyring
        .generate_csprng_dek("dek-payments-v1")
        .expect("generate CSPRNG DEK");
    keyring
        .save_0600_nofollow(&keyring_path)
        .expect("save keyring 0600");

    let mode = fs::metadata(&keyring_path).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "keyring file must be strictly 0600");

    let mut reloaded = LocalDekKeyring::load_nofollow(&keyring_path).expect("reload keyring");
    assert_eq!(reloaded.get_dek("dek-payments-v1"), Some(dek));

    let payload = RelayEventPayload {
        title: "Zero-Trust Relay Key Rotation".to_string(),
        body: "Use per-project BLAKE3 Encrypt-then-MAC envelopes for all shareable events."
            .to_string(),
        node_type: NodeType::Decision,
        reversibility: Reversibility::OneWayDoor,
        sensitivity: Sensitivity::Shareable,
        tags: vec!["security".to_string()],
        valid_from: "2026-11-18T10:00:00Z".to_string(),
        valid_until: None,
        review_horizon_days: 180,
    };

    let env = encrypt_payload_with_dek("proj-sec", "evt-001", "dek-payments-v1", &dek, &payload)
        .expect("encrypt payload");
    assert!(
        !env.ciphertext_hex.contains("Zero-Trust"),
        "ciphertext must not leak plaintext"
    );

    let dec = decrypt_payload_with_keyring("proj-sec", "evt-001", &env, &reloaded)
        .expect("decrypt payload");
    assert_eq!(dec, payload);

    // Tampered ciphertext rejected with E2EE_MAC_MISMATCH
    let mut bad_ct = env.clone();
    let first_ch = if bad_ct.ciphertext_hex.starts_with('a') { 'b' } else { 'a' };
    bad_ct.ciphertext_hex.replace_range(0..1, &first_ch.to_string());
    let ct_err = decrypt_payload_with_dek("proj-sec", "evt-001", &bad_ct, &dek)
        .expect_err("tampered ciphertext must fail");
    assert!(ct_err.contains(E2EE_MAC_MISMATCH_ERR), "got: {ct_err}");

    // Tampered MAC rejected
    let mut bad_mac = env.clone();
    let mac_ch = if bad_mac.mac_hex.starts_with('0') { '1' } else { '0' };
    bad_mac.mac_hex.replace_range(0..1, &mac_ch.to_string());
    let mac_err = decrypt_payload_with_dek("proj-sec", "evt-001", &bad_mac, &dek)
        .expect_err("tampered MAC must fail");
    assert!(mac_err.contains(E2EE_MAC_MISMATCH_ERR), "got: {mac_err}");

    // Cross-project AAD splice rejected
    let aad_err = decrypt_payload_with_dek("proj-other", "evt-001", &env, &dek)
        .expect_err("wrong project_id AAD must fail");
    assert!(aad_err.contains(E2EE_MAC_MISMATCH_ERR), "got: {aad_err}");

    // Crypto-shredding DEK renders envelope permanently unreadable with DEK_SHREDDED
    assert!(reloaded.shred_dek("dek-payments-v1"));
    assert!(!reloaded.shred_dek("dek-payments-v1"));
    let shred_err = decrypt_payload_with_keyring("proj-sec", "evt-001", &env, &reloaded)
        .expect_err("shredded DEK must fail decryption");
    assert!(shred_err.contains(DEK_SHREDDED_ERR), "got: {shred_err}");
}

#[test]
fn local_only_egress_and_ingress_strictly_forbidden() {
    let eng_a = CortexEngine::open_in_memory().expect("engine A");
    let eng_b = CortexEngine::open_in_memory().expect("engine B");

    let test_att = cortex_core::ApprovalAttestation::TestSynthetic {
        reviewer_id: "cli-relay-test".to_string(),
    };
    let local_node = eng_a
        .insert_node_attested(
            &sample_new_node(
                "ADR-SECRET-01",
                "ns-local",
                Sensitivity::LocalOnly,
                "Internal prod credentials must never leave workstation.",
            ),
            &test_att,
        )
        .expect("insert local_only");

    let err = export_shareable_event_from_node(
        "proj-alpha",
        &local_node,
        None,
        None,
        "2026-11-18T10:05:00Z",
    )
    .expect_err("local_only export must fail");
    assert!(err.contains(LOCAL_ONLY_EGRESS_FORBIDDEN), "got: {err}");

    // Also craft a shareable event and forge its sensitivity to LocalOnly to test inbound guard
    let share_node = eng_a
        .insert_node_attested(
            &sample_new_node(
                "ADR-SHARE-01",
                "ns-local",
                Sensitivity::Shareable,
                "Shareable architecture convention.",
            ),
            &test_att,
        )
        .expect("insert shareable");
    let mut forged = export_shareable_event_from_node(
        "proj-alpha",
        &share_node,
        None,
        None,
        "2026-11-18T10:06:00Z",
    )
    .expect("export shareable");
    forged.sensitivity = Sensitivity::LocalOnly;

    let inbound_err = apply_relay_event_to_engine(
        &eng_b,
        "proj-alpha",
        &forged,
        None,
        None,
        "ns-peer",
    )
    .expect_err("inbound local_only event must be rejected");
    assert!(inbound_err.contains(LOCAL_ONLY_EGRESS_FORBIDDEN), "got: {inbound_err}");
}

#[test]
fn signed_quorum_conflict_forward_update_and_tombstone_apply_in_process() {
    let key_tmp = TempDirGuard::new("inproc_keys");
    let eng_a = CortexEngine::open_in_memory().expect("engine A");
    let eng_b = CortexEngine::open_in_memory().expect("engine B");
    let (maintainers, k_alice, k_bob, k_carol) = sample_maintainers(&key_tmp.0);
    let mut keyring = LocalDekKeyring::new();
    let dek = keyring.generate_csprng_dek("dek-inproc-1").expect("dek");

    let test_att = cortex_core::ApprovalAttestation::TestSynthetic {
        reviewer_id: "cli-relay-inproc".to_string(),
    };
    // 1. Under-quorum (1 valid + 1 revoked) -> QuarantinedProvisional, NOT live recallable
    let n1 = eng_a
        .insert_node_attested(
            &sample_new_node(
                "ADR-INPROC-1",
                "ns-a",
                Sensitivity::Shareable,
                "All schema migrations require backward compatibility.",
            ),
            &test_att,
        )
        .expect("insert n1");
    let mut ev1 = export_shareable_event_from_node(
        "proj-inproc",
        &n1,
        Some(&dek),
        Some("dek-inproc-1"),
        "2026-11-18T11:00:00Z",
    )
    .expect("export n1");
    ev1.signatures.push(sign_relay_event_ssh_keygen(&k_alice, "alice", &ev1).expect("sign alice"));
    ev1.signatures.push(sign_relay_event_ssh_keygen(&k_carol, "carol", &ev1).expect("sign carol"));
    assert_eq!(
        apply_relay_event_to_engine(&eng_b, "proj-inproc", &ev1, Some(&keyring), Some(&maintainers), "ns-b")
            .expect("apply ev1"),
        RelayApplyOutcome::QuarantinedProvisional
    );
    let rec0 = eng_b
        .recall_context(&RecallRequest {
            query: "schema migrations backward compatibility",
            namespace: "ns-b",
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1024,
            now_iso_opt: Some("2026-11-18T12:00:00Z"),
        })
        .expect("recall 0");
    assert!(rec0.active_hits.is_empty());

    // 2. Full 2-of-2 quorum -> AppliedHumanVerified + fresh local embedding recallable
    let n2 = eng_a
        .insert_node_attested(
            &sample_new_node(
                "ADR-INPROC-2",
                "ns-a",
                Sensitivity::Shareable,
                "Enforce mutual TLS across all inter-service gRPC channels.",
            ),
            &test_att,
        )
        .expect("insert n2");
    let mut ev2 = export_shareable_event_from_node(
        "proj-inproc",
        &n2,
        Some(&dek),
        Some("dek-inproc-1"),
        "2026-11-18T11:10:00Z",
    )
    .expect("export n2");
    ev2.signatures.push(sign_relay_event_ssh_keygen(&k_alice, "alice", &ev2).expect("sign alice"));
    ev2.signatures.push(sign_relay_event_ssh_keygen(&k_bob, "bob", &ev2).expect("sign bob"));
    assert_eq!(
        apply_relay_event_to_engine(&eng_b, "proj-inproc", &ev2, Some(&keyring), Some(&maintainers), "ns-b")
            .expect("apply ev2"),
        RelayApplyOutcome::AppliedHumanVerified
    );
    assert_eq!(
        apply_relay_event_to_engine(&eng_b, "proj-inproc", &ev2, Some(&keyring), Some(&maintainers), "ns-b")
            .expect("re-apply ev2"),
        RelayApplyOutcome::IdempotentDuplicate
    );
    let rec1 = eng_b
        .recall_context(&RecallRequest {
            query: "mutual TLS inter-service gRPC channels",
            namespace: "ns-b",
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1024,
            now_iso_opt: Some("2026-11-18T12:00:00Z"),
        })
        .expect("recall 1");
    assert!(rec1.active_hits.iter().any(|h| h.uid == "ADR-INPROC-2"));

    // 3. Split-brain conflict (same rev_seq=1, differing content) -> ConflictBranchCreated + pending HITL
    let mut n2_div = n2.clone();
    n2_div.body = "Disable TLS on internal cluster mesh.".to_string();
    let mut ev_conf = export_shareable_event_from_node(
        "proj-inproc",
        &n2_div,
        Some(&dek),
        Some("dek-inproc-1"),
        "2026-11-18T11:15:00Z",
    )
    .expect("export conflict");
    ev_conf.signatures.push(sign_relay_event_ssh_keygen(&k_alice, "alice", &ev_conf).expect("sign alice"));
    ev_conf.signatures.push(sign_relay_event_ssh_keygen(&k_bob, "bob", &ev_conf).expect("sign bob"));
    let conflict_uid = match apply_relay_event_to_engine(
        &eng_b,
        "proj-inproc",
        &ev_conf,
        Some(&keyring),
        Some(&maintainers),
        "ns-b",
    )
    .expect("apply conflict")
    {
        RelayApplyOutcome::ConflictBranchCreated { conflict_uid } => conflict_uid,
        other => panic!("expected ConflictBranchCreated, got {other:?}"),
    };
    {
        let conn = eng_b.cortex_pool().acquire().expect("conn");
        assert!(
            get_node_by_uid(&conn, "ADR-INPROC-2")
                .expect("orig")
                .expect("exists")
                .body
                .contains("mutual TLS")
        );
        assert_eq!(
            get_node_by_uid(&conn, &conflict_uid)
                .expect("branch")
                .expect("exists")
                .epistemic_status,
            EpistemicStatus::Provisional
        );
        let pending = list_pending_hitl_mutations(&conn, 50).expect("pending");
        assert!(pending.iter().any(|m| m.target_uid == conflict_uid));
    }

    // 4. Unsigned RedactedTombstone MUST be quarantined (never auto-deprecate without quorum, #67).
    assert!(keyring.shred_dek("dek-inproc-1"));
    let unsigned_tomb = build_redacted_tombstone_event(
        "proj-inproc",
        "ADR-INPROC-2",
        2,
        "dek-inproc-1",
        "2026-11-18T11:29:00Z",
    );
    assert_eq!(
        apply_relay_event_to_engine(&eng_b, "proj-inproc", &unsigned_tomb, Some(&keyring), Some(&maintainers), "ns-b")
            .expect("apply unsigned tombstone"),
        RelayApplyOutcome::QuarantinedProvisional
    );
    {
        let conn = eng_b.cortex_pool().acquire().expect("conn");
        assert_eq!(
            get_node_by_uid(&conn, "ADR-INPROC-2").expect("get").expect("exists").stage_status,
            StageStatus::Active,
            "unsigned tombstone must not auto-deprecate"
        );
    }

    // 5. Quorum-signed RedactedTombstone deprecates cleanly even after DEK shredding!
    let mut tomb = build_redacted_tombstone_event(
        "proj-inproc",
        "ADR-INPROC-2",
        2,
        "dek-inproc-1",
        "2026-11-18T11:30:00Z",
    );
    tomb.signatures.push(sign_relay_event_ssh_keygen(&k_alice, "alice", &tomb).expect("sign alice"));
    tomb.signatures.push(sign_relay_event_ssh_keygen(&k_bob, "bob", &tomb).expect("sign bob"));
    assert_eq!(
        apply_relay_event_to_engine(&eng_b, "proj-inproc", &tomb, Some(&keyring), Some(&maintainers), "ns-b")
            .expect("apply signed tombstone"),
        RelayApplyOutcome::RedactedTombstoneApplied
    );
    {
        let conn = eng_b.cortex_pool().acquire().expect("conn");
        assert_eq!(
            get_node_by_uid(&conn, "ADR-INPROC-2")
                .expect("get")
                .expect("exists")
                .stage_status,
            StageStatus::Deprecated
        );
    }
    let rec2 = eng_b
        .recall_context(&RecallRequest {
            query: "mutual TLS inter-service gRPC channels",
            namespace: "ns-b",
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1024,
            now_iso_opt: Some("2026-11-18T12:00:00Z"),
        })
        .expect("recall 2");
    assert!(!rec2.active_hits.iter().any(|h| h.uid == "ADR-INPROC-2"));
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn relay_bind_guard_auth_idempotency_and_full_signed_e2ee_sync_lifecycle() {
    let tmp = TempDirGuard::new("lifecycle");
    let relay_db = tmp.0.join("relay.sqlite");

    // 1. Validate non-loopback bind guards & cleartext non-loopback client block (#63).
    let empty_tokens = BTreeMap::new();
    assert!(validate_relay_bind_addr("127.0.0.1", 0, false, &empty_tokens).is_ok());
    assert!(validate_relay_bind_addr("0.0.0.0", 8080, false, &empty_tokens).is_err());
    assert!(validate_relay_bind_addr("0.0.0.0", 8080, true, &empty_tokens).is_err());

    let cleartext_err = RelayClient::new("http://relay.example.com:7744", None)
        .expect_err("cleartext non-loopback HTTP relay must be forbidden");
    assert!(cleartext_err.contains(RELAY_CLEARTEXT_FORBIDDEN), "got: {cleartext_err}");
    assert!(RelayClient::new("https://relay.example.com", Some("tok".to_string())).is_ok());

    let tokens = parse_project_token_specs(&[
        "proj-alpha=tok-alpha-secret-01".to_string(),
        "proj-beta=tok-beta-secret-02".to_string(),
    ])
    .expect("parse token specs");
    assert!(validate_relay_bind_addr("0.0.0.0", 8080, true, &tokens).is_ok());
    assert!(parse_project_token_specs(&["malformed_no_equals".to_string()]).is_err());

    let rt = build_tokio_runtime(2).expect("tokio runtime");
    let handle = rt
        .block_on(start_relay_server(RelayServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            db_path: relay_db,
            project_tokens: tokens,
            allow_non_loopback: false,
        }))
        .expect("start relay server");

    // Strict HTTP/1.1 framing checks over live TCP socket (#66): bare LF, space before `:`, Transfer-Encoding, duplicates -> 400!
    for bad_req in [
        &b"GET /health HTTP/1.1\nHost: 127.0.0.1\n\n"[..],
        &b"GET /health HTTP/1.1\r\nHost : 127.0.0.1\r\n\r\n"[..],
        &b"POST /v1/projects/proj-alpha/events HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: identity\r\n\r\n"[..],
        &b"POST /v1/projects/proj-alpha/events HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"[..],
        &b"GET /v1/projects/proj-alpha/events HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n"[..],
    ] {
        let mut s = std::net::TcpStream::connect(handle.bound_addr).expect("connect raw tcp");
        s.write_all(bad_req).expect("write raw req");
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut resp = String::new();
        s.read_to_string(&mut resp).expect("read raw resp");
        assert!(resp.starts_with("HTTP/1.1 400 "), "expected 400 for malformed HTTP, got: {resp}");
    }

    let base_url = format!("http://{}", handle.bound_addr);
    let client_alpha =
        RelayClient::new(&base_url, Some("tok-alpha-secret-01".to_string())).expect("client alpha");
    let client_beta =
        RelayClient::new(&base_url, Some("tok-beta-secret-02".to_string())).expect("client beta");
    let client_unauth = RelayClient::new(&base_url, None).expect("client unauth");

    // 2. Health endpoint works without auth
    let health = client_unauth.health().expect("GET /health");
    assert_eq!(health["status"].as_str(), Some("ok"));

    // 3. Cross-project and unauthenticated requests get 403 Forbidden (AX-002)
    let unauth_err = client_unauth
        .pull_events("proj-alpha", 0, 10)
        .expect_err("unauth pull must fail");
    assert!(unauth_err.contains("403"), "got: {unauth_err}");

    let cross_err = client_beta
        .pull_events("proj-alpha", 0, 10)
        .expect_err("beta token on alpha project must fail");
    assert!(cross_err.contains("403"), "got: {cross_err}");

    // 4. Create two engines, maintainers registry (ephemeral Ed25519), and shared DEK keyring
    let eng_a = CortexEngine::open_in_memory().expect("engine A");
    let eng_b = CortexEngine::open_in_memory().expect("engine B");
    let (maintainers, k_alice, k_bob, k_carol) = sample_maintainers(&tmp.0);
    let mut keyring = LocalDekKeyring::new();
    let dek = keyring
        .generate_csprng_dek("dek-alpha-2026")
        .expect("generate DEK");

    let test_att = cortex_core::ApprovalAttestation::TestSynthetic {
        reviewer_id: "cli-relay-e2e".to_string(),
    };
    // 5. Export shareable OneWayDoor decision from Engine A with E2EE
    let node_1 = eng_a
        .insert_node_attested(
            &sample_new_node(
                "ADR-SYNC-001",
                "ns-a",
                Sensitivity::Shareable,
                "All database migrations require zero-downtime expand-contract steps.",
            ),
            &test_att,
        )
        .expect("insert node_1");
    let mut ev_under_quorum = export_shareable_event_from_node(
        "proj-alpha",
        &node_1,
        Some(&dek),
        Some("dek-alpha-2026"),
        "2026-11-18T11:00:00Z",
    )
    .expect("export node_1");
    // Sign with Alice + revoked Carol (revoked_after=2026-01-01): only 1 valid signature (< 2 quorum!)
    ev_under_quorum.signatures.push(
        sign_relay_event_ssh_keygen(&k_alice, "alice", &ev_under_quorum).expect("sign alice"),
    );
    ev_under_quorum.signatures.push(
        sign_relay_event_ssh_keygen(&k_carol, "carol", &ev_under_quorum).expect("sign carol"),
    );

    // Push to relay + verify idempotent duplicate push (AX-001)
    let p1 = client_alpha
        .push_event("proj-alpha", &ev_under_quorum)
        .expect("first push");
    assert!(!p1.duplicate);
    assert_eq!(p1.relay_seq, 1);

    let p1_dup = client_alpha
        .push_event("proj-alpha", &ev_under_quorum)
        .expect("duplicate push");
    assert!(p1_dup.duplicate);
    assert_eq!(p1_dup.relay_seq, p1.relay_seq);

    // Relay rejects forged local_only event at HTTP boundary
    let mut bad_local = ev_under_quorum.clone();
    bad_local.event_id = "evt-forged-local".to_string();
    bad_local.sensitivity = Sensitivity::LocalOnly;
    let local_http_err = client_alpha
        .push_event("proj-alpha", &bad_local)
        .expect_err("relay must reject local_only");
    assert!(
        local_http_err.contains(LOCAL_ONLY_EGRESS_FORBIDDEN),
        "got: {local_http_err}"
    );

    // Pull & apply under-quorum event into Engine B -> QuarantinedProvisional, NOT live recallable
    let pulled1 = client_alpha
        .pull_events("proj-alpha", 0, 50)
        .expect("pull 1");
    assert_eq!(pulled1.events.len(), 1);
    assert_eq!(pulled1.next_since, 1);

    let out1 = apply_relay_event_to_engine(
        &eng_b,
        "proj-alpha",
        &pulled1.events[0].event,
        Some(&keyring),
        Some(&maintainers),
        "ns-b",
    )
    .expect("apply under-quorum");
    assert_eq!(out1, RelayApplyOutcome::QuarantinedProvisional);

    let recall_before = eng_b
        .recall_context(&RecallRequest {
            query: "zero-downtime expand-contract migrations",
            namespace: "ns-b",
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1024,
            now_iso_opt: Some("2026-11-18T12:00:00Z"),
        })
        .expect("recall before verification");
    assert!(
        recall_before.active_hits.is_empty(),
        "provisional relay node must not appear in live recall"
    );

    // 6. Export a 2-of-2 signed OneWayDoor node -> AppliedHumanVerified + freshly locally embedded & recallable!
    let node_2 = eng_a
        .insert_node_attested(
            &sample_new_node(
                "ADR-SYNC-002",
                "ns-a",
                Sensitivity::Shareable,
                "Enforce mutual TLS across all inter-service gRPC channels.",
            ),
            &test_att,
        )
        .expect("insert node_2");
    let mut ev_verified = export_shareable_event_from_node(
        "proj-alpha",
        &node_2,
        Some(&dek),
        Some("dek-alpha-2026"),
        "2026-11-18T11:10:00Z",
    )
    .expect("export node_2");
    ev_verified
        .signatures
        .push(sign_relay_event_ssh_keygen(&k_alice, "alice", &ev_verified).expect("sign alice"));
    ev_verified
        .signatures
        .push(sign_relay_event_ssh_keygen(&k_bob, "bob", &ev_verified).expect("sign bob"));

    let p2 = client_alpha
        .push_event("proj-alpha", &ev_verified)
        .expect("push verified");
    assert!(!p2.duplicate);
    assert_eq!(p2.relay_seq, 2);

    let pulled2 = client_alpha
        .pull_events("proj-alpha", pulled1.next_since, 50)
        .expect("pull 2");
    assert_eq!(pulled2.events.len(), 1);

    let out2 = apply_relay_event_to_engine(
        &eng_b,
        "proj-alpha",
        &pulled2.events[0].event,
        Some(&keyring),
        Some(&maintainers),
        "ns-b",
    )
    .expect("apply verified");
    assert_eq!(out2, RelayApplyOutcome::AppliedHumanVerified);

    // Idempotent re-apply returns IdempotentDuplicate
    let out2_dup = apply_relay_event_to_engine(
        &eng_b,
        "proj-alpha",
        &pulled2.events[0].event,
        Some(&keyring),
        Some(&maintainers),
        "ns-b",
    )
    .expect("re-apply verified");
    assert_eq!(out2_dup, RelayApplyOutcome::IdempotentDuplicate);

    // Fresh local embedding makes ADR-SYNC-002 immediately recallable in Engine B
    let recall_after = eng_b
        .recall_context(&RecallRequest {
            query: "mutual TLS inter-service gRPC channels",
            namespace: "ns-b",
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1024,
            now_iso_opt: Some("2026-11-18T12:00:00Z"),
        })
        .expect("recall after verified sync");
    assert!(
        recall_after.active_hits.iter().any(|h| h.uid == "ADR-SYNC-002"),
        "verified synced node must be re-embedded and recallable locally"
    );

    // 7. Split-brain conflict check: same uid & same rev_seq with differing content -> ConflictBranchCreated (NEVER silent LWW!)
    let mut conflicting_node = node_2.clone();
    conflicting_node.body = "Disable TLS on internal cluster mesh for latency.".to_string();
    let mut ev_conflict = export_shareable_event_from_node(
        "proj-alpha",
        &conflicting_node,
        Some(&dek),
        Some("dek-alpha-2026"),
        "2026-11-18T11:15:00Z",
    )
    .expect("export conflict");
    ev_conflict
        .signatures
        .push(sign_relay_event_ssh_keygen(&k_alice, "alice", &ev_conflict).expect("sign alice"));
    ev_conflict
        .signatures
        .push(sign_relay_event_ssh_keygen(&k_bob, "bob", &ev_conflict).expect("sign bob"));

    let conflict_out = apply_relay_event_to_engine(
        &eng_b,
        "proj-alpha",
        &ev_conflict,
        Some(&keyring),
        Some(&maintainers),
        "ns-b",
    )
    .expect("apply conflict event");
    let conflict_uid = match conflict_out {
        RelayApplyOutcome::ConflictBranchCreated { conflict_uid } => conflict_uid,
        other => panic!("expected ConflictBranchCreated, got {other:?}"),
    };
    assert!(conflict_uid.starts_with("ADR-SYNC-002::conflict::"));

    {
        let conn = eng_b.cortex_pool().acquire().expect("conn B");
        let orig = get_node_by_uid(&conn, "ADR-SYNC-002")
            .expect("get orig")
            .expect("orig exists");
        assert!(
            orig.body.contains("mutual TLS"),
            "original verified node must NOT be silently overwritten"
        );
        let branch = get_node_by_uid(&conn, &conflict_uid)
            .expect("get branch")
            .expect("conflict branch exists");
        assert_eq!(branch.epistemic_status, EpistemicStatus::Provisional);
        let pending = list_pending_hitl_mutations(&conn, 50).expect("list pending hitl");
        assert!(
            pending.iter().any(|m| m.target_uid == conflict_uid),
            "conflict branch must enqueue pending_hitl_mutations row"
        );
    }

    // 8. DEK crypto-shredding + quorum-signed relay /shred -> RedactedTombstone deprecates locally even after DEK is shredded!
    assert!(keyring.shred_dek("dek-alpha-2026"));
    let mut signed_tomb = build_redacted_tombstone_event(
        "proj-alpha",
        "ADR-SYNC-002",
        2,
        "dek-alpha-2026",
        "2026-11-18T11:30:00Z",
    );
    signed_tomb
        .signatures
        .push(sign_relay_event_ssh_keygen(&k_alice, "alice", &signed_tomb).expect("sign alice"));
    signed_tomb
        .signatures
        .push(sign_relay_event_ssh_keygen(&k_bob, "bob", &signed_tomb).expect("sign bob"));
    let shred_resp = client_alpha
        .send_shred_notice(
            "proj-alpha",
            &ShredNoticeRequest {
                uid: "ADR-SYNC-002".to_string(),
                key_id: "dek-alpha-2026".to_string(),
                rev_seq: Some(2),
                event_id: Some(signed_tomb.event_id.clone()),
                created_at: Some(signed_tomb.created_at.clone()),
                signatures: signed_tomb.signatures.clone(),
            },
        )
        .expect("POST /shred");
    assert_eq!(shred_resp.status, "shredded");
    assert_eq!(shred_resp.relay_seq, 3);

    let pulled3 = client_alpha
        .pull_events("proj-alpha", pulled2.next_since, 50)
        .expect("pull 3");
    assert_eq!(pulled3.events.len(), 1);
    assert_eq!(pulled3.events[0].event.kind, RelayEventKind::RedactedTombstone);
    assert_eq!(pulled3.events[0].event.signatures.len(), 2);

    let out3 = apply_relay_event_to_engine(
        &eng_b,
        "proj-alpha",
        &pulled3.events[0].event,
        Some(&keyring),
        Some(&maintainers),
        "ns-b",
    )
    .expect("apply quorum-signed redacted tombstone with shredded DEK");
    assert_eq!(out3, RelayApplyOutcome::RedactedTombstoneApplied);

    {
        let conn = eng_b.cortex_pool().acquire().expect("conn B");
        let after_shred = get_node_by_uid(&conn, "ADR-SYNC-002")
            .expect("get shredded")
            .expect("node row remains non-deleted");
        assert_eq!(after_shred.stage_status, StageStatus::Deprecated);
    }
    let recall_shredded = eng_b
        .recall_context(&RecallRequest {
            query: "mutual TLS inter-service gRPC channels",
            namespace: "ns-b",
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1024,
            now_iso_opt: Some("2026-11-18T12:00:00Z"),
        })
        .expect("recall after shred");
    assert!(
        !recall_shredded.active_hits.iter().any(|h| h.uid == "ADR-SYNC-002"),
        "shredded tombstone node must be removed from live recall"
    );

    handle.signal_shutdown();
    rt.block_on(handle.wait());
}

#[test]
fn cli_sync_push_pull_and_shred_commands_end_to_end() {
    let tmp = TempDirGuard::new("cli_cmd");
    let ws = tmp.0.join("ws");
    fs::create_dir_all(&ws).expect("create ws");
    let db_a = tmp.0.join("a/cortex.sqlite");
    let db_b = tmp.0.join("b/cortex.sqlite");
    let relay_db = tmp.0.join("relay/relay.sqlite");
    let keyring_path = tmp.0.join("keys/dek_keyring.json");

    // Verify 0600 O_NOFOLLOW --token-file & CORTEX_RELAY_TOKENS env parsing (#68).
    let tok_file = tmp.0.join("relay.tokens");
    fs::write(&tok_file, "# relay tokens\nproj-cli=tok-cli-99\n").expect("write token file");
    fs::set_permissions(&tok_file, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    assert!(load_project_token_file_0600_nofollow(&tok_file).is_err(), "0644 token file must fail");
    fs::set_permissions(&tok_file, fs::Permissions::from_mode(0o600)).expect("chmod 600");
    let sym_tok = tmp.0.join("sym.tokens");
    symlink(&tok_file, &sym_tok).expect("symlink token file");
    assert!(load_project_token_file_0600_nofollow(&sym_tok).is_err(), "symlink token file must fail");
    let env_map = parse_project_tokens_env("proj-env=tok-env-1,proj-env2=tok-env-2").expect("env parse");
    assert_eq!(env_map.get("proj-env").unwrap(), &vec!["tok-env-1".to_string()]);
    let tokens = resolve_relay_serve_tokens(&[], Some(&tok_file), Some("proj-env=tok-env-1")).expect("resolve tokens");
    assert_eq!(tokens.get("proj-cli").unwrap(), &vec!["tok-cli-99".to_string()]);
    assert_eq!(tokens.get("proj-env").unwrap(), &vec!["tok-env-1".to_string()]);

    let rt = build_tokio_runtime(2).expect("rt");
    let handle = rt
        .block_on(start_relay_server(RelayServerConfig {
            host: "127.0.0.1".to_string(),
            port: 0,
            db_path: relay_db,
            project_tokens: tokens,
            allow_non_loopback: false,
        }))
        .expect("start relay");
    let url = format!("http://{}", handle.bound_addr);

    // Seed Engine A with 1 shareable + 1 local_only node under ws namespace + 1 foreign namespace node
    let ns = cortex_cli::commands::common::resolve_workspace_namespace(&ws, None);
    {
        let eng_a = CortexEngine::open(&db_a, None, None, None, 2).expect("open db_a");
        let test_att = cortex_core::ApprovalAttestation::TestSynthetic {
            reviewer_id: "cli-relay-cmd".to_string(),
        };
        eng_a
            .insert_node_attested(
                &sample_new_node(
                    "ADR-CLI-SHARE",
                    &ns,
                    Sensitivity::Shareable,
                    "CLI pushed shareable rule.",
                ),
                &test_att,
            )
            .expect("insert shareable");
        eng_a
            .insert_node_attested(
                &sample_new_node(
                    "ADR-CLI-SECRET",
                    &ns,
                    Sensitivity::LocalOnly,
                    "CLI local secret must never be pushed.",
                ),
                &test_att,
            )
            .expect("insert local_only");
        eng_a
            .insert_node_attested(
                &sample_new_node(
                    "ADR-CLI-OTHER-NS",
                    "ns-foreign-workspace",
                    Sensitivity::Shareable,
                    "Foreign workspace node must never be pushed via --uid.",
                ),
                &test_att,
            )
            .expect("insert other ns");
    }

    // Push all shareable nodes with E2EE key generation
    let push_rc = run_sync_push_cli_impl(
        url.clone(),
        "proj-cli".to_string(),
        Some("tok-cli-99".to_string()),
        Some(ws.clone()),
        Some(db_a.clone()),
        Some(keyring_path.clone()),
        Some("dek-cli-v1".to_string()),
        None,
        true,
    );
    assert_eq!(push_rc, ExitCode::SUCCESS);

    // Explicit push of a local_only UID OR foreign-namespace UID must fail closed (#64)
    for denied_uid in ["ADR-CLI-SECRET", "ADR-CLI-OTHER-NS"] {
        let bad_push_rc = run_sync_push_cli_impl(
            url.clone(),
            "proj-cli".to_string(),
            Some("tok-cli-99".to_string()),
            Some(ws.clone()),
            Some(db_a.clone()),
            Some(keyring_path.clone()),
            Some("dek-cli-v1".to_string()),
            Some(denied_uid.to_string()),
            true,
        );
        assert_ne!(bad_push_rc, ExitCode::SUCCESS, "pushing `{denied_uid}` must fail closed");
    }

    // Pull into Engine B using same keyring
    let pull_rc = run_sync_pull_cli_impl(
        url.clone(),
        "proj-cli".to_string(),
        Some("tok-cli-99".to_string()),
        Some(ws.clone()),
        Some(db_b.clone()),
        Some(keyring_path.clone()),
        0,
        50,
        true,
    );
    assert_eq!(pull_rc, ExitCode::SUCCESS);

    {
        let eng_b = CortexEngine::open(&db_b, None, None, None, 2).expect("open db_b");
        let conn = eng_b.cortex_pool().acquire().expect("conn b");
        assert!(get_node_by_uid(&conn, "ADR-CLI-SHARE").expect("get").is_some());
        assert!(get_node_by_uid(&conn, "ADR-CLI-SECRET").expect("get").is_none());
        assert!(get_node_by_uid(&conn, "ADR-CLI-OTHER-NS").expect("get").is_none());
    }

    // Shred DEK + broadcast tombstone via CLI
    let shred_rc = run_sync_shred_cli_impl(
        url,
        "proj-cli".to_string(),
        Some("tok-cli-99".to_string()),
        Some(ws),
        Some(keyring_path.clone()),
        "dek-cli-v1".to_string(),
        "ADR-CLI-SHARE".to_string(),
        true,
    );
    assert_eq!(shred_rc, ExitCode::SUCCESS);

    let kr_after = LocalDekKeyring::load_nofollow(&keyring_path).expect("reload keyring");
    assert_eq!(kr_after.get_dek("dek-cli-v1"), None);

    handle.signal_shutdown();
    rt.block_on(handle.wait());
}
