//! Authenticated UDS RPC request dispatcher enforcing subagent/peer privilege gates (`#15`, `#61`)
//! and workspace namespace BOLA boundaries (`#14`, `#16`).

#![forbid(unsafe_code)]

use crate::cli::parse_scip_sensitivity_arg;
use crate::ipc::peer_process::{
    PeerCredentials, UNPRIVILEGED_PEER_TRACE, verify_privileged_human_peer,
};
use crate::ipc::{resolve_authorized_namespace, DaemonStatusResponse, IpcRequest, IpcResponse};
use crate::runtime_init::active_quant_profile_id;
use crate::scip_runner::DEFAULT_SCIP_TIMEOUT;
use crate::serve::rpc_handlers::{execute_recall_context, execute_request_access};
use crate::serve::{AuthenticatedSession, DaemonState};
use cortex_core::Sensitivity;
use std::sync::atomic::Ordering;
use std::sync::Arc;

fn err_resp(code: &str, message: impl Into<String>) -> IpcResponse {
    IpcResponse::Error {
        code: code.to_string(),
        message: message.into(),
    }
}

fn require_session_gate(
    allowed: bool,
    sess: &AuthenticatedSession,
    peer_creds: &PeerCredentials,
    op_label: &str,
) -> Option<IpcResponse> {
    if !allowed {
        return Some(err_resp(
            "PERMISSION_DENIED",
            format!(
                "SelfCorroborationForbidden: {op_label} is forbidden for subagent or unverified peer sessions"
            ),
        ));
    }
    if let Err(msg) = verify_privileged_human_peer(peer_creds, sess.origin_trace_id.as_deref()) {
        return Some(err_resp("PERMISSION_DENIED", msg));
    }
    None
}

fn require_verified_human_session(
    sess: &AuthenticatedSession,
    peer_creds: &PeerCredentials,
    op_label: &str,
) -> Option<IpcResponse> {
    require_session_gate(sess.allows_tier_a_human_admin(), sess, peer_creds, op_label)
}

fn require_tier_c_provisional_session(
    sess: &AuthenticatedSession,
    peer_creds: &PeerCredentials,
    op_label: &str,
) -> Option<IpcResponse> {
    require_session_gate(
        sess.allows_tier_c_provisional_input(),
        sess,
        peer_creds,
        op_label,
    )
}

fn fallback_unprivileged_trace(allowed: bool, sess: &AuthenticatedSession) -> Option<&str> {
    if allowed {
        None
    } else {
        Some(
            sess.origin_trace_id
                .as_deref()
                .unwrap_or(UNPRIVILEGED_PEER_TRACE),
        )
    }
}

/// Dispatch one authenticated `IpcRequest`, returning `(response, close_connection)`.
pub(crate) fn dispatch_authenticated_request(
    sess: &AuthenticatedSession,
    peer_creds: &PeerCredentials,
    req: IpcRequest,
    state: &DaemonState,
) -> (IpcResponse, bool) {
    match req {
        IpcRequest::Hello(_) => (
            err_resp("DUPLICATE_HELLO", "HELLO already completed on this connection"),
            true,
        ),
        IpcRequest::RecallContext(r) => match execute_recall_context(&r, sess, state) {
            Ok(ok) => (IpcResponse::RecallContext(ok), false),
            Err((code, message)) => (IpcResponse::Error { code, message }, false),
        },
        IpcRequest::SteelmanChallenge(r) => {
            let resp = match resolve_authorized_namespace(&sess.bound_namespace, r.namespace.as_deref()) {
                Ok(auth_ns) => match state.backend.steelman_challenge(
                    &sess.canonical_workspace_root,
                    &auth_ns,
                    sess.effective_egress_mode,
                    &r,
                ) {
                    Ok(ok) => IpcResponse::SteelmanChallenge(ok),
                    Err(message) => {
                        let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                            "POLICY_TAMPER_DETECTED"
                        } else if message.starts_with("POLICY_EGRESS_DENIED") {
                            "POLICY_EGRESS_DENIED"
                        } else if message.starts_with("INVALID_REQUEST") {
                            "INVALID_REQUEST"
                        } else {
                            "STEELMAN_BACKEND_ERROR"
                        };
                        err_resp(code, message)
                    }
                },
                Err(msg) => err_resp("NAMESPACE_BOLA_DENIED", msg),
            };
            (resp, false)
        }
        IpcRequest::TeachRule(r) => {
            if let Some(denied) = require_tier_c_provisional_session(sess, peer_creds, "cortex_teach_rule") {
                return (denied, false);
            }
            let resp = match resolve_authorized_namespace(&sess.bound_namespace, r.namespace.as_deref()) {
                Ok(auth_ns) => match state.backend.teach_rule(
                    &sess.canonical_workspace_root,
                    &auth_ns,
                    sess.effective_egress_mode,
                    sess.origin_trace_id.as_deref(),
                    &r,
                ) {
                    Ok(ok) => IpcResponse::TeachRule(ok),
                    Err(message) => {
                        let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                            "POLICY_TAMPER_DETECTED"
                        } else if message.starts_with("POLICY_EGRESS_DENIED") {
                            "POLICY_EGRESS_DENIED"
                        } else if message.contains("PermissionDenied") || message.contains("PERMISSION_DENIED") {
                            "PERMISSION_DENIED"
                        } else {
                            "TEACH_RULE_BACKEND_ERROR"
                        };
                        err_resp(code, message)
                    }
                },
                Err(msg) => err_resp("NAMESPACE_BOLA_DENIED", msg),
            };
            (resp, false)
        }
        IpcRequest::SocraticExplain(r) => {
            let resp = match resolve_authorized_namespace(&sess.bound_namespace, r.namespace.as_deref()) {
                Ok(auth_ns) => match state.backend.socratic_explain(
                    &sess.canonical_workspace_root,
                    &auth_ns,
                    sess.effective_egress_mode,
                    &r,
                ) {
                    Ok(ok) => IpcResponse::SocraticExplain(ok),
                    Err(message) => {
                        let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                            "POLICY_TAMPER_DETECTED"
                        } else if message.starts_with("POLICY_EGRESS_DENIED") {
                            "POLICY_EGRESS_DENIED"
                        } else if message.starts_with("INVALID_REQUEST") {
                            "INVALID_REQUEST"
                        } else {
                            "SOCRATIC_BACKEND_ERROR"
                        };
                        err_resp(code, message)
                    }
                },
                Err(msg) => err_resp("NAMESPACE_BOLA_DENIED", msg),
            };
            (resp, false)
        }
        IpcRequest::RequestAccess(r) => {
            if let Some(denied) = require_tier_c_provisional_session(sess, peer_creds, "cortex_request_access") {
                return (denied, false);
            }
            match execute_request_access(&r, sess, state) {
                Ok(ok) => (IpcResponse::RequestAccess(ok), false),
                Err((code, message)) => (IpcResponse::Error { code, message }, false),
            }
        }
        IpcRequest::IngestTranscript(r) => {
            let effective_ingest_trace =
                fallback_unprivileged_trace(sess.allows_tier_c_provisional_input(), sess);
            let resp = match resolve_authorized_namespace(&sess.bound_namespace, r.namespace.as_deref()) {
                Ok(auth_ns) => match state.backend.ingest_transcript(
                    &sess.canonical_workspace_root,
                    &auth_ns,
                    effective_ingest_trace,
                    &r,
                ) {
                    Ok(ok) => IpcResponse::IngestTranscript(ok),
                    Err(message) => err_resp("INGEST_TRANSCRIPT_ERROR", message),
                },
                Err(msg) => err_resp("NAMESPACE_BOLA_DENIED", msg),
            };
            (resp, false)
        }
        IpcRequest::RunScip(r) => {
            if r.custom_cmd.is_some()
                && let Some(denied) = require_verified_human_session(sess, peer_creds, "run_scip(custom_cmd)")
            {
                return (denied, false);
            }
            if r.timeout_secs.is_some_and(|s| s > DEFAULT_SCIP_TIMEOUT.as_secs())
                && let Some(denied) = require_verified_human_session(sess, peer_creds, "run_scip(timeout>180s)")
            {
                return (denied, false);
            }
            if let Some(ref raw_sens) = r.sensitivity {
                match parse_scip_sensitivity_arg(raw_sens) {
                    Ok(Sensitivity::LocalOnly) => {}
                    Ok(_) => {
                        if let Some(denied) =
                            require_verified_human_session(sess, peer_creds, "run_scip(sensitivity)")
                        {
                            return (denied, false);
                        }
                    }
                    Err(msg) => return (err_resp("INVALID_REQUEST", msg), false),
                }
            }
            let scip_trace =
                fallback_unprivileged_trace(sess.allows_tier_a_human_admin(), sess);
            let resp = match resolve_authorized_namespace(&sess.bound_namespace, r.namespace.as_deref()) {
                Ok(auth_ns) => {
                    let run_res = match state.backend.as_cortex_backend() {
                        Some(cb) => cb.exec_run_scip_with_shutdown(
                            &sess.canonical_workspace_root,
                            &auth_ns,
                            scip_trace,
                            &r,
                            Some(Arc::clone(&state.shutdown_flag)),
                        ),
                        None => state.backend.run_scip(
                            &sess.canonical_workspace_root,
                            &auth_ns,
                            scip_trace,
                            &r,
                        ),
                    };
                    match run_res {
                        Ok(ok) => IpcResponse::RunScip(ok),
                        Err(message) => {
                            let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                                "POLICY_TAMPER_DETECTED"
                            } else if message.starts_with("INVALID_REQUEST") {
                                "INVALID_REQUEST"
                            } else if message.contains("PermissionDenied") || message.contains("PERMISSION_DENIED") {
                                "PERMISSION_DENIED"
                            } else {
                                "RUN_SCIP_BACKEND_ERROR"
                            };
                            err_resp(code, message)
                        }
                    }
                }
                Err(msg) => err_resp("NAMESPACE_BOLA_DENIED", msg),
            };
            (resp, false)
        }
        IpcRequest::Status => {
            if let Some(cb) = state.backend.as_cortex_backend() {
                let _ = cb.sync_verified_workspace_constitution(
                    &sess.canonical_workspace_root,
                    &sess.bound_namespace,
                );
            }
            let active_nodes = state.backend.active_node_count(&sess.bound_namespace).unwrap_or(0);
            let live_model_id: &str = match state.backend.as_cortex_backend() {
                Some(backend) => backend.active_model_id(),
                None => active_quant_profile_id(),
            };
            let embedder_mode = state
                .backend
                .as_cortex_backend()
                .map(|b| b.embedder_mode().as_str().to_string());
            let resp = IpcResponse::Status(DaemonStatusResponse {
                version: crate::CORTEX_CLI_VERSION.to_string(),
                build_version: crate::CORTEX_BUILD_VERSION.to_string(),
                git_sha: crate::CORTEX_GIT_SHA.to_string(),
                protocol_version: state.config.expected_version.clone(),
                schema_version: cortex_core::CORTEX_SCHEMA_VERSION.to_string(),
                model_id: live_model_id.to_string(),
                embedder_mode,
                effective_egress_mode: sess.effective_egress_mode.to_string(),
                bound_namespace: sess.bound_namespace.clone(),
                uptime_secs: state.started_at.elapsed().as_secs(),
                active_nodes,
            });
            (resp, false)
        }
        IpcRequest::Shutdown => {
            if let Some(denied) = require_verified_human_session(sess, peer_creds, "shutdown") {
                return (denied, false);
            }
            state.shutdown_flag.store(true, Ordering::SeqCst);
            (IpcResponse::ShuttingDown, true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve::{CortexCoreBackend, DaemonConfig, RecallBackend};
    use cortex_core::policy_ratchet::{
        PolicyControls, PolicyTemplateKind, compute_policy_lock, write_policy_lock_nofollow,
    };
    use cortex_core::{Constitution, CortexEngine};
    use std::fs;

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
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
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
        use crate::ipc::{
            IngestTranscriptRequest, RequestAccessRequest, RunScipRequest, TeachRuleRequest,
        };
        use crate::ipc::peer_process::PeerAncestryTier;
        use cortex_sys::proc::ProcInfo;
        use std::os::unix::fs::PermissionsExt;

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
                assert_eq!(r.subagent_quarantined, 0, "CleanEnvOrphan must not be subagent_quarantined");
            }
            other => panic!("expected IngestTranscript response, got {other:?}"),
        }

        // 4. CleanEnvOrphan is DENIED on Tier-A Shutdown and all three privileged RunScip paths
        //    (`custom_cmd`, `timeout > 180s`, and non-`local_only` sensitivity).
        let (shut_resp, _) = dispatch_authenticated_request(
            &clean_orphan_sess,
            &creds,
            IpcRequest::Shutdown,
            &state,
        );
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

        // 5. CleanEnvOrphan carrying client trace OR QuarantinedSubagent OR Unverified are all
        //    DENIED on Tier-C TeachRule & RequestAccess and quarantined on IngestTranscript!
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
                    assert_eq!(r.subagent_quarantined, 1, "expected subagent_quarantined=1 for {denied_sess:?}");
                }
                other => panic!("expected IngestTranscript response, got {other:?}"),
            }
        }

        let _ = fs::remove_dir_all(&base);
    }
}
