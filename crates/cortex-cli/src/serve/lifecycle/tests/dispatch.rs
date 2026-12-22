//! Unit tests for authenticated UDS RPC dispatch, tiered peer gating, and live daemon
//! `RecallContext` reauth / revocation / `SessionDedupCache` isolation.

#![forbid(unsafe_code)]

use super::*;
use crate::grants::reauth::mint_reauth_session_in_store;
use crate::grants::{
    classify_target_for_workspace, current_unix_secs, mint_grant_into_store, revoke_grants_in_store,
};
use crate::ipc::peer_process::PeerAncestryTier;
use crate::ipc::{
    IngestTranscriptRequest, RecallContextRequest, RequestAccessRequest, RunScipRequest,
    TeachRuleRequest,
};
use crate::serve::{CortexCoreBackend, DaemonConfig, RecallBackend};
use cortex_core::grants::{
    GrantCapability, GrantDuration, GrantTarget, GrantTier, format_unix_to_rfc3339_utc,
};
use cortex_core::policy_ratchet::{
    PolicyControls, PolicyTemplateKind, compute_policy_lock, write_policy_lock_nofollow,
};
use cortex_core::{Constitution, CortexEngine};
use cortex_sys::proc::ProcInfo;
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[test]
fn df314_16_status_hot_syncs_removed_axioms_and_fails_closed_on_tampered_lock() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-disp-df314-16-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let ws = base.join("ws");
    let ch = base.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();
    let ws_canon = fs::canonicalize(&ws).unwrap();
    let ws_ns = "ws:df31416statustest00000000000000";

    let mut c = Constitution::default_profile();
    c.write_to_workspace_nofollow(&ws_canon).unwrap();

    let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
    let backend = Arc::new(CortexCoreBackend::new(engine).with_cortex_home(&ch));
    let state = DaemonState::new(
        DaemonConfig::default(),
        Arc::clone(&backend) as Arc<dyn RecallBackend>,
        Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
    );
    let sess = AuthenticatedSession {
        canonical_workspace_root: ws_canon.clone(),
        bound_namespace: ws_ns.to_string(),
        effective_egress_mode: "cloud_llm",
        origin_trace_id: None,
        peer_pid: Some(std::process::id()),
        peer_privilege_verified: true,
        peer_tier: PeerAncestryTier::VerifiedHumanParent,
    };
    let creds = PeerCredentials {
        uid: 0,
        pid: Some(std::process::id()),
    };

    // 1. Initial `Status` hot-syncs all 3 axioms from disk.
    let (resp1, _) = dispatch_authenticated_request(&sess, &creds, IpcRequest::Status, &state);
    match resp1 {
        IpcResponse::Status(s) => assert_eq!(s.active_nodes, 3),
        other => panic!("expected Status, got {other:?}"),
    }

    // 2. Remove `AX-002` on disk -> next `Status` immediately reports `active_nodes == 2`.
    c.axioms.retain(|a| a.id != "AX-002");
    c.write_to_workspace_nofollow(&ws_canon).unwrap();
    let (resp2, _) = dispatch_authenticated_request(&sess, &creds, IpcRequest::Status, &state);
    match resp2 {
        IpcResponse::Status(s) => assert_eq!(s.active_nodes, 2),
        other => panic!("expected Status, got {other:?}"),
    }

    // 3. Seal `policy.lock.json`, then remove `AX-003` WITHOUT resealing -> `Status` stays at 2 (fail-closed!).
    let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let lock = compute_policy_lock(&ws_canon, &controls, &["org:test".into()]).unwrap();
    write_policy_lock_nofollow(&ws_canon, &lock).unwrap();
    c.axioms.retain(|a| a.id != "AX-003");
    c.write_to_workspace_nofollow(&ws_canon).unwrap();
    let (resp3, _) = dispatch_authenticated_request(&sess, &creds, IpcRequest::Status, &state);
    match resp3 {
        IpcResponse::Status(s) => assert_eq!(s.active_nodes, 2),
        other => panic!("expected Status, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tiered_dispatch_allows_clean_env_orphan_tier_c_and_denies_tier_a_and_subagents() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-disp-tierc-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let ws = base.join("ws");
    let ch = base.join("ch");
    let home = base.join("home");
    let agy_logs = home.join(".gemini/antigravity/brain/conv-tierc/.system_generated/logs");
    let wf_dir = ws.join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::create_dir_all(&ch).unwrap();
    fs::create_dir_all(&agy_logs).unwrap();
    fs::set_permissions(&ch, fs::Permissions::from_mode(0o700)).unwrap();
    let tp = agy_logs.join("transcript.jsonl");
    fs::write(&tp, "").unwrap();
    let ci_wf = wf_dir.join("ci.yml");
    fs::write(&ci_wf, "name: ci\n").unwrap();
    let ws_canon = fs::canonicalize(&ws).unwrap();
    let ws_ns = "ws:tiereddispatchtest000000000000";

    let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
    let backend = Arc::new(
        CortexCoreBackend::new(engine)
            .with_cortex_home(&ch)
            .with_home_dir(&home),
    );
    let state = DaemonState::new(
        DaemonConfig::default(),
        Arc::clone(&backend) as Arc<dyn RecallBackend>,
        Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
    );
    let creds = PeerCredentials {
        uid: crate::ipc::current_euid(),
        pid: Some(std::process::id()),
    };
    let orphan_root = ProcInfo {
        pid: 1660,
        ppid: 1,
        pgid: 1660,
        sid: 1660,
        uid: creds.uid,
        exe_path: Some("/Users/alice/.local/bin/agy".to_string()),
        comm: Some("agy".to_string()),
        has_controlling_tty: false,
        start_time_token: Some(123_456),
    };
    let clean_orphan_sess = AuthenticatedSession {
        canonical_workspace_root: ws_canon.clone(),
        bound_namespace: ws_ns.to_string(),
        effective_egress_mode: "cloud_llm",
        origin_trace_id: None,
        peer_pid: creds.pid,
        peer_privilege_verified: false,
        peer_tier: PeerAncestryTier::CleanEnvOrphan {
            root_candidate: orphan_root.clone(),
        },
    };

    // 1. CleanEnvOrphan SUCCEEDS on Tier-C TeachRule (`PROVISIONAL` staging).
    let teach_req = TeachRuleRequest {
        title: "Use authoritative passwd lookup".to_string(),
        body: "Always resolve home via getpwuid_r instead of ambient HOME.".to_string(),
        reversibility: "two_way_door".to_string(),
        namespace: None,
        supersedes_uid: None,
        polarity_hint: None,
    };
    let (teach_resp, _) = dispatch_authenticated_request(
        &clean_orphan_sess,
        &creds,
        IpcRequest::TeachRule(teach_req.clone()),
        &state,
    );
    assert!(
        matches!(teach_resp, IpcResponse::TeachRule(_)),
        "CleanEnvOrphan must succeed on Tier-C TeachRule, got {teach_resp:?}"
    );

    // 2. CleanEnvOrphan SUCCEEDS on Tier-C RequestAccess (`PROVISIONAL` grant staging,
    //    respecting `CortexCoreBackend.cortex_home_override`).
    let access_req = RequestAccessRequest {
        target: ".github/workflows/ci.yml".to_string(),
        capability: "write".to_string(),
        recursive: false,
        reason: "Update CI workflow trigger".to_string(),
        suggested_duration: Some("once".to_string()),
        session_id: Some("sess-tierc".to_string()),
        request_subagent_read: false,
    };
    let (access_resp, _) = dispatch_authenticated_request(
        &clean_orphan_sess,
        &creds,
        IpcRequest::RequestAccess(access_req.clone()),
        &state,
    );
    assert!(
        matches!(access_resp, IpcResponse::RequestAccess(_)),
        "CleanEnvOrphan must succeed on Tier-C RequestAccess, got {access_resp:?}"
    );

    // 3. CleanEnvOrphan SUCCEEDS on Tier-C IngestTranscript (NOT `subagent_quarantined`).
    let ingest_req = IngestTranscriptRequest {
        conversation_id: "conv-tierc".to_string(),
        transcript_path: tp.to_string_lossy().into_owned(),
        namespace: None,
        harness: Some("antigravity".to_string()),
        async_ack: false,
    };
    let (ingest_resp, _) = dispatch_authenticated_request(
        &clean_orphan_sess,
        &creds,
        IpcRequest::IngestTranscript(ingest_req.clone()),
        &state,
    );
    match ingest_resp {
        IpcResponse::IngestTranscript(r) => {
            assert_eq!(
                r.subagent_quarantined, 0,
                "CleanEnvOrphan must not be subagent_quarantined"
            );
        }
        other => panic!("expected IngestTranscript response, got {other:?}"),
    }

    // 4. CleanEnvOrphan is DENIED on Tier-A Shutdown and all three privileged RunScip paths
    //    (`custom_cmd`, `timeout > 180s`, and non-`local_only` sensitivity).
    let (shut_resp, _) =
        dispatch_authenticated_request(&clean_orphan_sess, &creds, IpcRequest::Shutdown, &state);
    assert!(
        matches!(shut_resp, IpcResponse::Error { ref code, .. } if code == "PERMISSION_DENIED"),
        "CleanEnvOrphan must be denied Tier-A Shutdown, got {shut_resp:?}"
    );
    assert!(!state.shutdown_flag.load(Ordering::SeqCst));

    for (label, scip_req) in [
        (
            "custom_cmd",
            RunScipRequest {
                custom_cmd: Some("echo pwn".to_string()),
                ..RunScipRequest::default()
            },
        ),
        (
            "timeout>180s",
            RunScipRequest {
                timeout_secs: Some(300),
                ..RunScipRequest::default()
            },
        ),
        (
            "sensitivity=shareable",
            RunScipRequest {
                sensitivity: Some("shareable".to_string()),
                ..RunScipRequest::default()
            },
        ),
    ] {
        let (scip_resp, _) = dispatch_authenticated_request(
            &clean_orphan_sess,
            &creds,
            IpcRequest::RunScip(scip_req),
            &state,
        );
        assert!(
            matches!(scip_resp, IpcResponse::Error { ref code, .. } if code == "PERMISSION_DENIED"),
            "CleanEnvOrphan must be denied Tier-A RunScip({label}), got {scip_resp:?}"
        );
    }

    // 5. CleanEnvOrphan carrying client trace, QuarantinedSubagent, and Unverified are all
    //    DENIED on Tier-A Shutdown / privileged RunScip and Tier-C TeachRule / RequestAccess,
    //    and quarantined on IngestTranscript.
    for denied_sess in [
        AuthenticatedSession {
            origin_trace_id: Some("sub-client".to_string()),
            ..clean_orphan_sess.clone()
        },
        AuthenticatedSession {
            origin_trace_id: Some("orch-sub-1".to_string()),
            peer_tier: PeerAncestryTier::QuarantinedSubagent {
                trace_id: "orch-sub-1".to_string(),
            },
            ..clean_orphan_sess.clone()
        },
        AuthenticatedSession {
            origin_trace_id: None,
            peer_tier: PeerAncestryTier::Unverified {
                reason: "hop1_reparent".to_string(),
            },
            ..clean_orphan_sess.clone()
        },
    ] {
        let (sr, _) =
            dispatch_authenticated_request(&denied_sess, &creds, IpcRequest::Shutdown, &state);
        assert!(
            matches!(sr, IpcResponse::Error { ref code, .. } if code == "PERMISSION_DENIED"),
            "expected PERMISSION_DENIED on Shutdown for {denied_sess:?}, got {sr:?}"
        );
        assert!(!state.shutdown_flag.load(Ordering::SeqCst));
        let (scip_r, _) = dispatch_authenticated_request(
            &denied_sess,
            &creds,
            IpcRequest::RunScip(RunScipRequest {
                custom_cmd: Some("echo pwn".to_string()),
                ..RunScipRequest::default()
            }),
            &state,
        );
        assert!(
            matches!(scip_r, IpcResponse::Error { ref code, .. } if code == "PERMISSION_DENIED"),
            "expected PERMISSION_DENIED on privileged RunScip(custom_cmd) for {denied_sess:?}, got {scip_r:?}"
        );
        let (tr, _) = dispatch_authenticated_request(
            &denied_sess,
            &creds,
            IpcRequest::TeachRule(teach_req.clone()),
            &state,
        );
        assert!(
            matches!(tr, IpcResponse::Error { ref code, .. } if code == "PERMISSION_DENIED"),
            "expected PERMISSION_DENIED on TeachRule for {denied_sess:?}, got {tr:?}"
        );
        let (ar, _) = dispatch_authenticated_request(
            &denied_sess,
            &creds,
            IpcRequest::RequestAccess(access_req.clone()),
            &state,
        );
        assert!(
            matches!(ar, IpcResponse::Error { ref code, .. } if code == "PERMISSION_DENIED"),
            "expected PERMISSION_DENIED on RequestAccess for {denied_sess:?}, got {ar:?}"
        );
        let (ir, _) = dispatch_authenticated_request(
            &denied_sess,
            &creds,
            IpcRequest::IngestTranscript(ingest_req.clone()),
            &state,
        );
        match ir {
            IpcResponse::IngestTranscript(r) => {
                assert_eq!(
                    r.subagent_quarantined, 1,
                    "expected subagent_quarantined=1 for {denied_sess:?}"
                );
            }
            other => panic!("expected IngestTranscript response, got {other:?}"),
        }
    }

    // 6. Whitespace-only `origin_trace_id` falls back to `UNPRIVILEGED_PEER_TRACE` in depth.
    let ws_trace_sess = AuthenticatedSession {
        origin_trace_id: Some("   \t ".to_string()),
        ..clean_orphan_sess
    };
    assert_eq!(
        fallback_unprivileged_trace(false, &ws_trace_sess),
        Some(UNPRIVILEGED_PEER_TRACE)
    );
    assert_eq!(fallback_unprivileged_trace(true, &ws_trace_sess), None);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn clean_env_orphan_daemon_session_recall_grants_reauth_revoke_and_dedup_isolation() {
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-disp-reauth-live-{}", &nonce[..12]));
    let _ = fs::remove_dir_all(&base);
    let ws = base.join("ws");
    let home = base.join("home");
    let cortex_home = home.join(".cortex");
    let grants_dir = cortex_home.join("grants");
    let wf_dir = ws.join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::create_dir_all(&grants_dir).unwrap();
    fs::set_permissions(&cortex_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&grants_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(wf_dir.join("ci.yml"), "name: ci\n").unwrap();

    let mut c = Constitution::default_profile();
    c.axioms[0].statement = "Always bind SQL workflow parameters strictly.".to_string();
    c.write_to_workspace_nofollow(&ws).unwrap();
    let ws_canon = fs::canonicalize(&ws).unwrap();
    let ws_ns = "ws:reauthdaemonrecall000000000000";

    let now = current_unix_secs();
    let now_iso = format_unix_to_rfc3339_utc(now);
    let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
    let backend = Arc::new(
        CortexCoreBackend::with_now_iso(engine, &now_iso)
            .with_home_dir(&home)
            .with_cortex_home(&cortex_home),
    );
    let state = DaemonState::new(
        DaemonConfig::default(),
        Arc::clone(&backend) as Arc<dyn RecallBackend>,
        Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
    );

    let classified = classify_target_for_workspace(
        ".github/workflows/ci.yml",
        &ws_canon,
        Some(&home),
        Some(&cortex_home),
    )
    .expect("classify workflow target");
    let g_write = mint_grant_into_store(
        &grants_dir,
        None,
        ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        GrantTarget::Path {
            canonical_path: classified.canonical_path,
            recursive: false,
            anchor_ancestor: None,
            rel_tail: None,
        },
        GrantDuration::Ttl { ttl_secs: 3600 },
        "Live daemon reauth grant visibility check",
        "human_tty_pin",
        Some(now + 3600),
        Some(format_unix_to_rfc3339_utc(now + 3600)),
        now,
    )
    .expect("mint workflow write grant");

    // Bind `root_candidate` to the real current process so `execute_recall_context` exercises
    // live OS `read_proc_info` + `verify_live_orphan_reauth` with zero mocked proc readers.
    let live_proc = cortex_sys::proc::read_proc_info(std::process::id()).expect("self proc info");
    let canon_exe = fs::canonicalize(live_proc.exe_path.as_deref().expect("self exe path"))
        .expect("canonicalize self exe")
        .to_string_lossy()
        .into_owned();
    let start_token = live_proc.start_time_token.expect("self start_time_token");
    let creds = PeerCredentials {
        uid: live_proc.uid,
        pid: Some(live_proc.pid),
    };
    let orphan_sess = AuthenticatedSession {
        canonical_workspace_root: ws_canon.clone(),
        bound_namespace: ws_ns.to_string(),
        effective_egress_mode: "cloud_llm",
        origin_trace_id: None,
        peer_pid: Some(live_proc.pid),
        peer_privilege_verified: false,
        peer_tier: PeerAncestryTier::CleanEnvOrphan {
            root_candidate: live_proc.clone(),
        },
    };
    let mk_recall = |sid: &str| {
        IpcRequest::RecallContext(RecallContextRequest {
            query: "SQL workflow parameters".to_string(),
            namespace: None,
            session_id: Some(sid.to_string()),
            token_budget: 2048,
            active_paths: vec![],
            compaction_epoch: None,
            session_bootstrap: false,
        })
    };

    // 1. Before reauth: unattested `CleanEnvOrphan` receives 0 active grants (`None`).
    let (r_pre, _) =
        dispatch_authenticated_request(&orphan_sess, &creds, mk_recall("s-live"), &state);
    let pre_nonce = match r_pre {
        IpcResponse::RecallContext(ok) => {
            assert_eq!(ok.active_grants_count, 0, "unattested orphan must see 0 grants");
            assert!(!ok.xml_context.contains(&g_write.grant_id));
            ok.nonce
        }
        other => panic!("expected RecallContext pre-reauth, got {other:?}"),
    };

    // 2. Mint live ADR-0027 attestation -> SAME existing daemon session IMMEDIATELY sees the
    //    seeded grant (`AllWorkspaceGrants`), isolated from any `VerifiedHumanParent` dedup key!
    let events_db = cortex_home.join("events.sqlite");
    let _att = mint_reauth_session_in_store(
        &grants_dir,
        &events_db,
        ws_ns,
        &live_proc,
        &canon_exe,
        start_token,
        3600,
        now,
    )
    .expect("mint live reauth attestation");

    let (r_post, _) =
        dispatch_authenticated_request(&orphan_sess, &creds, mk_recall("s-live"), &state);
    let post_nonce = match r_post {
        IpcResponse::RecallContext(ok) => {
            assert_eq!(
                ok.active_grants_count, 1,
                "reauthenticated orphan must immediately see workspace grant"
            );
            assert!(ok.xml_context.contains(&g_write.grant_id));
            assert_eq!(
                ok.dedup_suppressed_tokens, 0,
                "new reauth dedup scope must not collide with unattested bucket"
            );
            assert_ne!(
                ok.nonce, pre_nonce,
                "reauthenticated orphan must derive a distinct XML nonce from unattested bucket"
            );
            ok.nonce
        }
        other => panic!("expected RecallContext post-reauth, got {other:?}"),
    };

    // 3. A `VerifiedHumanParent` sharing the exact same `session_id` must NOT hit the reauth
    //    orphan's `SessionDedupCache` bucket (`__reauth__:<id>` vs `None`) and gets a distinct nonce.
    let human_sess = AuthenticatedSession {
        peer_privilege_verified: true,
        peer_tier: PeerAncestryTier::VerifiedHumanParent,
        ..orphan_sess.clone()
    };
    let (r_human, _) =
        dispatch_authenticated_request(&human_sess, &creds, mk_recall("s-live"), &state);
    match r_human {
        IpcResponse::RecallContext(ok) => {
            assert_eq!(
                ok.dedup_suppressed_tokens, 0,
                "VerifiedHumanParent must not share SessionDedupCache with reauth orphan"
            );
            assert_ne!(
                ok.nonce, post_nonce,
                "VerifiedHumanParent must derive a distinct XML nonce from reauth orphan"
            );
            assert_eq!(ok.active_grants_count, 1);
        }
        other => panic!("expected RecallContext for human parent, got {other:?}"),
    }

    // 4. `revoke --all` immediately drops the SAME existing daemon session back to 0 grants!
    revoke_grants_in_store(
        &grants_dir,
        Some(&events_db),
        ws_ns,
        None,
        true,
        "tty-test",
        now + 1,
    )
    .expect("revoke all grants & reauth attestations");
    let (r_revoked, _) =
        dispatch_authenticated_request(&orphan_sess, &creds, mk_recall("s-live"), &state);
    match r_revoked {
        IpcResponse::RecallContext(ok) => {
            assert_eq!(
                ok.active_grants_count, 0,
                "revoked orphan must immediately drop to 0 grants"
            );
            assert!(!ok.xml_context.contains(&g_write.grant_id));
        }
        other => panic!("expected RecallContext post-revoke, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&base);
}
