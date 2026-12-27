//! Unit tests for `cortex serve` UDS listener, `HELLO` authentication, and concurrency guards.

#![forbid(unsafe_code)]

use super::*;
use crate::ipc::{
    AdrHealthRequest, AdrHealthResponse, ClientConnectOptions, IngestTranscriptRequest,
    IngestTranscriptResponse, IpcClient, PROTOCOL_VERSION, RecallContextRequest,
    RequestAccessRequest, RunScipRequest, SocraticRequest, SteelmanRequest, TeachRuleRequest,
    compute_binary_build_hash, ensure_ws_cap_token_at_path,
};
use crate::runtime_init::build_tokio_runtime;
use crate::serve::{BackendRecallOutput, BackendRecallParams, CortexCoreBackend, RecallBackend};
use cortex_core::CortexEngine;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::{Condvar, Mutex};
use std::time::Instant;

struct BlockingGateBackend {
    entered_tx: Mutex<std::sync::mpsc::Sender<&'static str>>,
    gate: Arc<(Mutex<bool>, Condvar)>,
}

impl BlockingGateBackend {
    fn wait_gate(&self, op: &'static str) {
        if let Ok(tx) = self.entered_tx.lock() {
            let _ = tx.send(op);
        }
        let (lock, cvar) = &*self.gate;
        let mut released = lock.lock().expect("gate lock");
        while !*released {
            let (guard, timeout) = cvar
                .wait_timeout(released, Duration::from_secs(3))
                .expect("gate wait");
            released = guard;
            if timeout.timed_out() {
                break;
            }
        }
    }
}

impl RecallBackend for BlockingGateBackend {
    fn recall(&self, _params: &BackendRecallParams) -> Result<BackendRecallOutput, String> {
        self.wait_gate("recall");
        Ok(BackendRecallOutput::default())
    }

    fn active_node_count(&self, _namespace: &str) -> Result<usize, String> {
        Ok(7)
    }

    fn ingest_transcript(
        &self,
        _workspace_root: &Path,
        _authorized_namespace: &str,
        _origin_trace_id: Option<&str>,
        _req: &IngestTranscriptRequest,
    ) -> Result<IngestTranscriptResponse, String> {
        self.wait_gate("ingest");
        Ok(IngestTranscriptResponse {
            accepted_count: 1,
            dropped_count: 0,
            watermarked_offset: 64,
            ..IngestTranscriptResponse::default()
        })
    }

    fn adr_health(
        &self,
        _workspace_root: &Path,
        bound_namespace: &str,
        egress_mode: &'static str,
        req: &AdrHealthRequest,
    ) -> Result<AdrHealthResponse, String> {
        self.wait_gate("adr_health");
        Ok(AdrHealthResponse {
            report: cortex_core::adr_health::AdrHealthReport {
                ok: true,
                strict: req.strict,
                summary: cortex_core::adr_health::AdrHealthSummary {
                    docs_adr_present: true,
                    total_files: 0,
                    active_sealed_adrs: 0,
                    provisional_adrs: 0,
                    superseded_or_deprecated_adrs: 0,
                    local_only_skipped_adrs: 0,
                    enforced_in_ci_adrs: 0,
                    advisory_enforced_adrs: 0,
                    error_count: 0,
                    warning_count: 0,
                    info_count: 0,
                    db_sync_status: cortex_core::adr_health::DbSyncStatus::Checked,
                    scip_status: cortex_core::adr_health::ScipHealthStatus::NotIndexed,
                    git_log_truncated: false,
                    shallow_repo: false,
                    scip_detail: None,
                    scip_timed_out: false,
                    scip_timeout_cause: None,
                    db_detail: None,
                    vanilla_mode: false,
                    vanilla_adrs: 0,
                    resolved_adr_dir: None,
                },
                findings: Vec::new(),
                enforcement_badges: Vec::new(),
            },
            effective_egress_mode: egress_mode.to_string(),
            bound_namespace: bound_namespace.to_string(),
            findings_truncated: false,
            total_findings_before_cap: 0,
            offline_stateless: false,
            offline_advisory: None,
            total_latency_us: 1,
        })
    }
}

#[test]
fn offload_classifier_routes_all_seven_heavy_rpcs_to_spawn_blocking() {
    assert!(is_heavy_compute_rpc(&IpcRequest::RecallContext(
        RecallContextRequest {
            query: "q".into(),
            namespace: None,
            token_budget: 256,
            session_id: None,
            active_paths: Vec::new(),
            compaction_epoch: None,
            session_bootstrap: false,
        }
    )));
    assert!(is_heavy_compute_rpc(&IpcRequest::SteelmanChallenge(
        SteelmanRequest {
            decision_summary: "d".into(),
            reversibility: "one_way_door".into(),
            namespace: None,
            changed_files: Vec::new(),
            draft_adr_path: None,
        }
    )));
    assert!(is_heavy_compute_rpc(&IpcRequest::TeachRule(
        TeachRuleRequest {
            title: "t".into(),
            body: "b".into(),
            reversibility: "two_way_door".into(),
            namespace: None,
            supersedes_uid: None,
            polarity_hint: None,
        }
    )));
    assert!(is_heavy_compute_rpc(&IpcRequest::SocraticExplain(
        SocraticRequest {
            concept: "c".into(),
            scip_symbol_opt: None,
            namespace: None,
        }
    )));
    assert!(is_heavy_compute_rpc(&IpcRequest::IngestTranscript(
        IngestTranscriptRequest {
            conversation_id: "conv".into(),
            transcript_path: "/tmp/t.jsonl".into(),
            namespace: None,
            harness: None,
            async_ack: false,
        }
    )));
    assert!(is_heavy_compute_rpc(&IpcRequest::RunScip(
        RunScipRequest::default()
    )));
    assert!(is_heavy_compute_rpc(&IpcRequest::AdrHealth(
        AdrHealthRequest::default()
    )));

    assert!(!is_heavy_compute_rpc(&IpcRequest::Status));
    assert!(is_light_blocking_rpc(&IpcRequest::Status));
    assert!(!is_heavy_compute_rpc(&IpcRequest::Shutdown));
    assert!(!is_light_blocking_rpc(&IpcRequest::Shutdown));
    let ra = IpcRequest::RequestAccess(RequestAccessRequest {
        target: "foo".into(),
        capability: "read".into(),
        recursive: false,
        reason: "r".into(),
        suggested_duration: None,
        session_id: None,
        request_subagent_read: false,
    });
    assert!(!is_heavy_compute_rpc(&ra));
    assert!(is_light_blocking_rpc(&ra));
    assert!(!is_heavy_compute_rpc(&IpcRequest::Hello(HelloFrame {
        version: PROTOCOL_VERSION.into(),
        build_hash: "0".into(),
        schema_version: SCHEMA_VERSION.into(),
        model_id: "m".into(),
        canonical_workspace_root: "/tmp".into(),
        ws_cap_token: "a".repeat(64),
        egress_mode: None,
        origin_trace_id: None,
    })));
}

#[test]
fn concurrent_status_stays_under_10ms_while_recall_and_ingest_block_on_spawn_blocking() {
    let base_tmp = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let base = base_tmp.join(format!("cx-sb-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let ws = base.join("ws");
    let git_cortex = ws.join(".git").join("cortex");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&git_cortex)
        .expect("mkdir git cortex");
    let canon_ws = fs::canonicalize(&ws).expect("canon ws");
    let token_path = canon_ws.join(".git").join("cortex").join("ws_cap.token");
    let _ = ensure_ws_cap_token_at_path(&token_path).expect("provision token");
    let sock_path = base.join("d.sock");

    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<&'static str>();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let backend = Arc::new(BlockingGateBackend {
        entered_tx: Mutex::new(entered_tx),
        gate: Arc::clone(&gate),
    });

    let resolver_ws = canon_ws.clone();
    let resolver_tok = token_path.clone();
    let git_resolver: Arc<crate::serve::GitTokenResolver> =
        Arc::new(move |_: &Path| Ok((resolver_ws.clone(), resolver_tok.clone())));

    let cfg = DaemonConfig {
        socket_path: sock_path.clone(),
        expected_build_hash: compute_binary_build_hash().to_string(),
        ..DaemonConfig::default()
    };
    let state = Arc::new(DaemonState::new(cfg, backend, git_resolver));

    let rt = build_tokio_runtime(2).expect("build 2-worker tokio runtime");
    rt.block_on(async move {
        let listener = acquire_daemon_listener(&state.config).expect("bind uds listener");
        let server_state = Arc::clone(&state);
        let server_handle = tokio::spawn(async move {
            serve_with_listener(listener, server_state)
                .await
                .expect("serve loop");
        });

        let make_opts = || ClientConnectOptions {
            socket_path: sock_path.clone(),
            workspace_dir: canon_ws.clone(),
            requested_egress_mode: None,
            local_endpoint_verified: false,
            origin_trace_id: None,
            timeout: Duration::from_secs(3),
        };
        let resolve_fn = |ws_p: PathBuf, tok_p: PathBuf| move |_: &Path| Ok((ws_p, tok_p));

        let mut recall_client = IpcClient::connect_and_handshake(
            &make_opts(),
            resolve_fn(canon_ws.clone(), token_path.clone()),
        )
        .await
        .expect("connect recall client");
        let mut ingest_client = IpcClient::connect_and_handshake(
            &make_opts(),
            resolve_fn(canon_ws.clone(), token_path.clone()),
        )
        .await
        .expect("connect ingest client");
        let mut ping_client = IpcClient::connect_and_handshake(
            &make_opts(),
            resolve_fn(canon_ws.clone(), token_path.clone()),
        )
        .await
        .expect("connect status client");

        // Warm up ping_client before blocking RPCs start.
        let warm = ping_client.status().await.expect("warmup status");
        assert_eq!(warm.active_nodes, 7);

        // Launch 2 concurrent blocking RPCs (equal to worker_threads=2; inline dispatch
        // would starve every Tokio async worker and deadlock ping_client.status()).
        let recall_task = tokio::spawn(async move {
            recall_client
                .recall_context("blocking recall check", None, 256)
                .await
        });
        let ingest_task = tokio::spawn(async move {
            ingest_client
                .ingest_transcript(IngestTranscriptRequest {
                    conversation_id: "conv-1".into(),
                    transcript_path: "/tmp/nonexistent.jsonl".into(),
                    namespace: None,
                    harness: Some("antigravity".into()),
                    async_ack: false,
                })
                .await
        });

        // Wait until BOTH heavy RPCs are simultaneously inside BlockingGateBackend.
        let mut seen = Vec::with_capacity(2);
        for _ in 0..2 {
            seen.push(
                entered_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("blocking RPC must enter backend"),
            );
        }
        seen.sort_unstable();
        assert_eq!(seen, vec!["ingest", "recall"]);

        // While BOTH blocking RPCs are stuck on the gate, Status must complete in < 10 ms.
        let t0 = Instant::now();
        let st = ping_client
            .status()
            .await
            .expect("Status must not be blocked by spawn_blocking RPCs");
        let status_elapsed = t0.elapsed();
        assert_eq!(st.active_nodes, 7);
        assert!(
            status_elapsed < Duration::from_millis(10),
            "concurrent Status took {status_elapsed:?} (>= 10 ms) while RecallContext + IngestTranscript blocked"
        );

        // Release blocking RPCs and verify both finish cleanly.
        {
            let (lock, cvar) = &*gate;
            *lock.lock().expect("release gate") = true;
            cvar.notify_all();
        }

        let recall_resp = recall_task
            .await
            .expect("recall task join")
            .expect("recall rpc ok");
        assert_eq!(recall_resp.matched_nodes, 0);
        let ingest_resp = ingest_task
            .await
            .expect("ingest task join")
            .expect("ingest rpc ok");
        assert_eq!(ingest_resp.accepted_count, 1);

        state.shutdown_flag.store(true, Ordering::SeqCst);
        server_handle.await.expect("server join");
    });

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn concurrent_status_stays_under_10ms_while_adr_health_blocks_on_spawn_blocking() {
    let base_tmp = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = base_tmp.join(format!("cx-ah-sb-{}", &nonce[..10]));
    let _ = fs::remove_dir_all(&base);
    let ws = base.join("ws");
    let git_cortex = ws.join(".git").join("cortex");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&git_cortex)
        .expect("mkdir git cortex");
    let canon_ws = fs::canonicalize(&ws).expect("canon ws");
    let token_path = canon_ws.join(".git").join("cortex").join("ws_cap.token");
    let _ = ensure_ws_cap_token_at_path(&token_path).expect("provision token");
    let sock_path = base.join("d.sock");

    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<&'static str>();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let backend = Arc::new(BlockingGateBackend {
        entered_tx: Mutex::new(entered_tx),
        gate: Arc::clone(&gate),
    });

    let resolver_ws = canon_ws.clone();
    let resolver_tok = token_path.clone();
    let git_resolver: Arc<crate::serve::GitTokenResolver> =
        Arc::new(move |_: &Path| Ok((resolver_ws.clone(), resolver_tok.clone())));

    let cfg = DaemonConfig {
        socket_path: sock_path.clone(),
        expected_build_hash: compute_binary_build_hash().to_string(),
        ..DaemonConfig::default()
    };
    let state = Arc::new(DaemonState::new(cfg, backend, git_resolver));

    let rt = build_tokio_runtime(2).expect("build 2-worker tokio runtime");
    rt.block_on(async move {
        let listener = acquire_daemon_listener(&state.config).expect("bind uds listener");
        let server_state = Arc::clone(&state);
        let server_handle = tokio::spawn(async move {
            serve_with_listener(listener, server_state)
                .await
                .expect("serve loop");
        });

        let make_opts = || ClientConnectOptions {
            socket_path: sock_path.clone(),
            workspace_dir: canon_ws.clone(),
            requested_egress_mode: None,
            local_endpoint_verified: false,
            origin_trace_id: None,
            timeout: Duration::from_secs(3),
        };
        let resolve_fn = |ws_p: PathBuf, tok_p: PathBuf| move |_: &Path| Ok((ws_p, tok_p));

        let mut health_client_a = IpcClient::connect_and_handshake(
            &make_opts(),
            resolve_fn(canon_ws.clone(), token_path.clone()),
        )
        .await
        .expect("connect health client a");
        let mut health_client_b = IpcClient::connect_and_handshake(
            &make_opts(),
            resolve_fn(canon_ws.clone(), token_path.clone()),
        )
        .await
        .expect("connect health client b");
        let mut ping_client = IpcClient::connect_and_handshake(
            &make_opts(),
            resolve_fn(canon_ws.clone(), token_path.clone()),
        )
        .await
        .expect("connect status client");

        let _ = ping_client.status().await.expect("warmup status");

        let t_a = tokio::spawn(async move {
            health_client_a
                .adr_health(AdrHealthRequest {
                    strict: true,
                    namespace: None,
                })
                .await
        });
        let t_b = tokio::spawn(async move {
            health_client_b
                .adr_health(AdrHealthRequest::default())
                .await
        });

        for _ in 0..2 {
            assert_eq!(
                entered_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("adr_health must enter spawn_blocking backend"),
                "adr_health"
            );
        }

        let t0 = Instant::now();
        let st = ping_client
            .status()
            .await
            .expect("Status must not block behind AdrHealth");
        let elapsed = t0.elapsed();
        assert_eq!(st.active_nodes, 7);
        assert!(
            elapsed < Duration::from_millis(10),
            "concurrent Status took {elapsed:?} (>= 10 ms) while 2 AdrHealth RPCs blocked"
        );

        {
            let (lock, cvar) = &*gate;
            *lock.lock().expect("release gate") = true;
            cvar.notify_all();
        }
        assert!(t_a.await.unwrap().unwrap().report.strict);
        assert!(!t_b.await.unwrap().unwrap().report.strict);

        state.shutdown_flag.store(true, Ordering::SeqCst);
        server_handle.await.expect("server join");
    });

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn validate_hello_frame_downgrades_reserved_internal_prefixes_to_unverified() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-hello-respref-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let ws = base.join("ws");
    let git_cortex = ws.join(".git/cortex");
    fs::create_dir_all(&git_cortex).unwrap();
    let ws_canon = fs::canonicalize(&ws).unwrap();
    let tok_path = ws_canon.join(".git/cortex/ws_cap.token");
    let tok = ensure_ws_cap_token_at_path(&tok_path).expect("ws_cap token");

    let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
    let backend = Arc::new(CortexCoreBackend::new(engine));
    let active_model_id = backend.active_model_id().to_string();
    let ws_clone = ws_canon.clone();
    let tok_clone = tok_path.clone();
    let state = DaemonState::new(
        DaemonConfig {
            socket_path: base.join("test.sock"),
            expected_version: PROTOCOL_VERSION.to_string(),
            expected_build_hash: compute_binary_build_hash().to_string(),
            ..DaemonConfig::default()
        },
        backend,
        Arc::new(move |_: &Path| Ok((ws_clone.clone(), tok_clone.clone()))),
    );

    let self_creds = PeerCredentials {
        uid: crate::ipc::current_euid(),
        pid: Some(std::process::id()),
    };

    for reserved in [
        "__unverified_ancestry__:spoof",
        "__reauth__:REAUTH-1234",
        "__reauth_sub__:REAUTH-1234:sub",
    ] {
        let hello = HelloFrame {
            version: PROTOCOL_VERSION.to_string(),
            build_hash: compute_binary_build_hash().to_string(),
            schema_version: SCHEMA_VERSION.to_string(),
            model_id: active_model_id.clone(),
            canonical_workspace_root: ws_canon.to_string_lossy().into_owned(),
            ws_cap_token: tok.clone(),
            egress_mode: Some("cloud_llm".to_string()),
            origin_trace_id: Some(reserved.to_string()),
        };
        let sess = validate_hello_frame_with_peer(&hello, &state, Some(self_creds))
            .expect("HELLO with reserved prefix returns Unverified session");
        assert!(
            !sess.peer_privilege_verified,
            "reserved prefix {reserved} must not verify privilege"
        );
        assert!(
            !sess.allows_tier_a_human_admin(),
            "reserved prefix {reserved} must fail Tier A"
        );
        assert!(
            !sess.allows_tier_c_provisional_input(),
            "reserved prefix {reserved} must fail Tier C"
        );
        assert!(
            matches!(sess.peer_tier, PeerAncestryTier::Unverified { .. }),
            "reserved prefix {reserved} must downgrade to Unverified, got {:?}",
            sess.peer_tier
        );
        assert!(
            sess.origin_trace_id
                .as_deref()
                .is_some_and(|t| t.starts_with(UNVERIFIED_ANCESTRY_TRACE_PREFIX)),
            "reserved prefix {reserved} must rewrite origin_trace_id to __unverified_ancestry__:*"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn resolve_hello_peer_session_tier_enforces_os_precedence_and_reserved_downgrades() {
    let orphan_root = cortex_sys::proc::ProcInfo {
        pid: 1660,
        ppid: 1,
        pgid: 1660,
        sid: 1660,
        uid: crate::ipc::current_euid(),
        exe_path: Some("/Users/alice/.local/bin/agy".to_string()),
        comm: Some("agy".to_string()),
        has_controlling_tty: false,
        start_time_token: Some(123_456),
    };

    // 1. CleanEnvOrphan without client trace stays CleanEnvOrphan (`origin_trace_id = None`, unprivileged).
    let (tier, trace, priv_ok) = resolve_hello_peer_session_tier(
        PeerAncestryTier::CleanEnvOrphan {
            root_candidate: orphan_root.clone(),
        },
        None,
    );
    assert!(matches!(tier, PeerAncestryTier::CleanEnvOrphan { .. }));
    assert_eq!(trace, None);
    assert!(!priv_ok);

    // 2. CleanEnvOrphan with spoofed non-reserved trace preserves CleanEnvOrphan + client trace (never upgrades).
    let (tier, trace, priv_ok) = resolve_hello_peer_session_tier(
        PeerAncestryTier::CleanEnvOrphan {
            root_candidate: orphan_root.clone(),
        },
        Some("forged-sub".to_string()),
    );
    assert!(matches!(tier, PeerAncestryTier::CleanEnvOrphan { .. }));
    assert_eq!(trace.as_deref(), Some("forged-sub"));
    assert!(!priv_ok);

    // 3. Reserved prefix under CleanEnvOrphan, QuarantinedSubagent, or VerifiedHumanParent
    //    unconditionally downgrades to Unverified (`reserved_client_trace`).
    for os_tier in [
        PeerAncestryTier::CleanEnvOrphan {
            root_candidate: orphan_root,
        },
        PeerAncestryTier::QuarantinedSubagent {
            trace_id: "orch-1".to_string(),
        },
        PeerAncestryTier::VerifiedHumanParent,
    ] {
        let (tier, trace, priv_ok) =
            resolve_hello_peer_session_tier(os_tier, Some("__reauth__:REAUTH-1".to_string()));
        assert!(matches!(
            tier,
            PeerAncestryTier::Unverified { ref reason } if reason == "reserved_client_trace"
        ));
        assert_eq!(
            trace.as_deref(),
            Some("__unverified_ancestry__:reserved_client_trace")
        );
        assert!(!priv_ok);
    }

    // 4. OS Unverified takes precedence over client trace.
    let (tier, trace, priv_ok) = resolve_hello_peer_session_tier(
        PeerAncestryTier::Unverified {
            reason: "depth_exceeded".to_string(),
        },
        Some("forged-sub".to_string()),
    );
    assert!(matches!(
        tier,
        PeerAncestryTier::Unverified { ref reason } if reason == "depth_exceeded"
    ));
    assert_eq!(
        trace.as_deref(),
        Some("__unverified_ancestry__:depth_exceeded")
    );
    assert!(!priv_ok);
}

#[test]
fn hello_prewarm_warms_cold_workspace_and_fails_closed_on_local_only_flip() {
    use cortex_core::db::code_search::{
        PathStatsCacheState, search_code_symbols_for_paths_pooled_budgeted_detailed,
    };
    use cortex_core::{
        DeterministicEmbedder, PolicyControls, PolicyTemplateKind, ScipSymbol, Sensitivity,
        build_constitution_from_template, compute_policy_lock, write_policy_lock_nofollow,
    };

    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-hello-prewarm-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let ws = base.join("ws");
    let git_cortex = ws.join(".git/cortex");
    let cortex_home = base.join("cortex_home");
    fs::create_dir_all(&git_cortex).unwrap();
    fs::create_dir_all(&cortex_home).unwrap();
    let ws_canon = fs::canonicalize(&ws).unwrap();
    let tok_path = ws_canon.join(".git/cortex/ws_cap.token");
    let tok = ensure_ws_cap_token_at_path(&tok_path).expect("ws_cap token");

    // 1. Freshly created workspace (< 50ms mtime window, never cached yet) with Shareable SCIP ceiling.
    let mut c_share =
        build_constitution_from_template(PolicyTemplateKind::Balanced, Some("hello-prewarm"));
    c_share.scip_sensitivity = Some(Sensitivity::Shareable);
    c_share.write_to_workspace_nofollow(&ws_canon).unwrap();
    let lock_share = compute_policy_lock(
        &ws_canon,
        &PolicyControls::from_template(PolicyTemplateKind::Balanced),
        &["org:hello-prewarm".into()],
    )
    .expect("lock share");
    write_policy_lock_nofollow(&ws_canon, &lock_share).unwrap();

    let db_path = cortex_home.join("cortex.sqlite");
    let code_db_path = cortex_home.join("cortex_code.sqlite");
    let engine = Arc::new(
        CortexEngine::open_with_embedder(
            &db_path,
            Some(&code_db_path),
            None,
            None,
            2,
            Arc::new(DeterministicEmbedder::default()),
        )
        .expect("open engine"),
    );
    let ns = crate::ipc::resolve_logical_workspace_namespace(&ws_canon, &tok_path)
        .expect("resolve namespace");
    {
        let cp = engine.code_pool().expect("code pool");
        let conn = cp.acquire().expect("seed conn");
        for f in 0..25usize {
            let fp = format!("src/mod_{f:02}/svc.rs");
            for d in 0..8usize {
                let dn = format!("prewarm_target_{f}_{d}");
                cortex_core::db::upsert_scip_symbol_for_namespace(
                    &conn,
                    &ns,
                    Sensitivity::Shareable,
                    &ScipSymbol {
                        file_path: fp.clone(),
                        symbol: format!("rust-analyzer cargo app 1.0 mod_{f:02}/{dn}()."),
                        kind: "Function".to_string(),
                        display_name: dn,
                        doc_summary: None,
                    },
                )
                .expect("seed sym");
            }
        }
    }

    let backend = Arc::new(CortexCoreBackend::new(Arc::clone(&engine)).with_cortex_home(&cortex_home));
    let active_model_id = backend.active_model_id().to_string();
    let ws_clone = ws_canon.clone();
    let tok_clone = tok_path.clone();
    let state = DaemonState::new(
        DaemonConfig {
            socket_path: base.join("test.sock"),
            expected_version: PROTOCOL_VERSION.to_string(),
            expected_build_hash: compute_binary_build_hash().to_string(),
            local_endpoint_verified: true,
            ..DaemonConfig::default()
        },
        Arc::clone(&backend) as Arc<dyn crate::serve::RecallBackend>,
        Arc::new(move |_: &Path| Ok((ws_clone.clone(), tok_clone.clone()))),
    );
    let self_creds = PeerCredentials {
        uid: crate::ipc::current_euid(),
        pid: Some(std::process::id()),
    };
    let mk_hello = |egress: &str| HelloFrame {
        version: PROTOCOL_VERSION.to_string(),
        build_hash: compute_binary_build_hash().to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        model_id: active_model_id.clone(),
        canonical_workspace_root: ws_canon.to_string_lossy().into_owned(),
        ws_cap_token: tok.clone(),
        egress_mode: Some(egress.to_string()),
        origin_trace_id: None,
    };

    let sess = validate_and_prewarm_hello_with_peer(&mk_hello("cloud_llm"), &state, Some(self_creds))
        .expect("shareable HELLO must succeed");
    assert_eq!(sess.bound_namespace, ns);

    // Wait briefly for the background HELLO warmup worker to populate PathStatsLruCache.
    let cp = engine.code_pool().expect("code pool");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let conn = cp.acquire().expect("conn");
        let (hits, timeout_cause, stats_complete, cache_state) =
            search_code_symbols_for_paths_pooled_budgeted_detailed(
                &conn,
                &ns,
                "cloud_llm",
                "prewarm_target_0_0",
                &[],
                4,
                Some(Instant::now() + Duration::from_millis(80)),
            )
            .expect("budgeted search");
        if timeout_cause.is_none()
            && stats_complete
            && cache_state == Some(PathStatsCacheState::WarmReady)
            && hits.iter().any(|h| h.display_name == "prewarm_target_0_0")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "HELLO prewarm must warm cloud_llm cache on fresh workspace (last state={cache_state:?})"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // 2. Immediately flip scip_sensitivity -> local_only (no sleep / within <50ms mtime window)
    //    and bump code DB write epoch so cache is cold. HELLO for cloud_llm MUST fail closed and
    //    NOT prewarm cloud_llm, whereas strictly_local MUST still prewarm strictly_local.
    let mut c_local =
        build_constitution_from_template(PolicyTemplateKind::Balanced, Some("hello-prewarm"));
    c_local.scip_sensitivity = Some(Sensitivity::LocalOnly);
    c_local.write_to_workspace_nofollow(&ws_canon).unwrap();
    let lock_local = compute_policy_lock(
        &ws_canon,
        &PolicyControls::from_template(PolicyTemplateKind::Balanced),
        &["org:hello-prewarm".into()],
    )
    .expect("lock local");
    write_policy_lock_nofollow(&ws_canon, &lock_local).unwrap();

    {
        let conn = cp.acquire().expect("bump epoch conn");
        cortex_core::db::upsert_scip_symbol_for_namespace(
            &conn,
            &ns,
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "src/mod_99/bump.rs".to_string(),
                symbol: "rust-analyzer cargo app 1.0 mod_99/epoch_bump().".to_string(),
                kind: "Function".to_string(),
                display_name: "epoch_bump".to_string(),
                doc_summary: None,
            },
        )
        .expect("bump epoch");
    }

    validate_and_prewarm_hello_with_peer(&mk_hello("cloud_llm"), &state, Some(self_creds))
        .expect("local_only scip_sensitivity HELLO still authenticates cloud_llm");
    std::thread::sleep(Duration::from_millis(120));
    {
        let conn = cp.acquire().expect("check cold conn");
        let (_, _, _, cache_state) = search_code_symbols_for_paths_pooled_budgeted_detailed(
            &conn,
            &ns,
            "cloud_llm",
            "prewarm_target_0_0",
            &[],
            4,
            Some(Instant::now() + Duration::from_millis(80)),
        )
        .expect("check cloud_llm remained cold");
        assert!(
            matches!(
                cache_state,
                Some(PathStatsCacheState::ColdComplete) | Some(PathStatsCacheState::ColdPartial)
            ),
            "cloud_llm cache must NOT be prewarmed after immediate flip to scip_sensitivity=local_only, got {cache_state:?}"
        );
    }

    validate_and_prewarm_hello_with_peer(&mk_hello("strictly_local"), &state, Some(self_creds))
        .expect("strictly_local HELLO must succeed");
    let deadline_local = Instant::now() + Duration::from_secs(5);
    loop {
        let conn = cp.acquire().expect("local conn");
        let (_, timeout_cause, stats_complete, cache_state) =
            search_code_symbols_for_paths_pooled_budgeted_detailed(
                &conn,
                &ns,
                "strictly_local",
                "prewarm_target_0_0",
                &[],
                4,
                Some(Instant::now() + Duration::from_millis(80)),
            )
            .expect("local search");
        if timeout_cause.is_none()
            && stats_complete
            && cache_state == Some(PathStatsCacheState::WarmReady)
        {
            break;
        }
        assert!(
            Instant::now() < deadline_local,
            "strictly_local HELLO must prewarm strictly_local cache (last state={cache_state:?})"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    cp.cancel_and_drain_warmups(Duration::from_millis(250));
    drop(state);
    drop(backend);
    drop(engine);
    let _ = fs::remove_dir_all(&base);
}
