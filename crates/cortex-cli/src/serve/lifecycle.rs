//! `cortex serve` UDS listener activation, `HELLO` authentication gate (with `D5`
//! `constitution.project_id` logical namespace support), connection loop, and graceful shutdown.

#![forbid(unsafe_code)]

use super::rpc_admin::{
    handle_admin_events, handle_admin_nodes, handle_admin_overview, handle_admin_pending_hitl,
    handle_admin_rules, handle_admin_token_stats, handle_promote_challenge,
    handle_promote_commit,
};
use super::rpc_handlers::execute_recall_context;
use super::{AuthenticatedSession, DaemonConfig, DaemonState};
use crate::ipc::{
    activate_launchd_listener, bind_unix_socket_0600, constant_time_eq, notify_systemd_ready,
    read_ws_cap_token_file, resolve_authorized_namespace, resolve_client_egress_mode,
    resolve_logical_workspace_namespace, try_activate_systemd_listen_fds,
    verify_stream_peer_credentials, DaemonStatusResponse, FramedUdsConn, HelloAck, HelloFrame,
    IpcRequest, IpcResponse, SCHEMA_VERSION,
};
use crate::runtime_init::active_quant_profile_id;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};

/// Acquire the daemon `UnixListener` via `launchd`, `systemd` `LISTEN_FDS`, or direct `0600` bind.
pub fn acquire_daemon_listener(config: &DaemonConfig) -> io::Result<UnixListener> {
    if let Some(name) = config.launchd_socket_name.as_deref() {
        return activate_launchd_listener(name);
    }
    if let Some(inherited) = try_activate_systemd_listen_fds()? {
        return Ok(inherited);
    }
    bind_unix_socket_0600(&config.socket_path)
}

/// Validate a `HELLO` handshake frame against protocol invariants, `ws_cap.token`,
/// `constitution.project_id` logical namespace (`D5`), and fail-closed `egress_mode`.
pub fn validate_hello_frame(
    hello: &HelloFrame,
    state: &DaemonState,
) -> Result<AuthenticatedSession, (String, String)> {
    if hello.version != state.config.expected_version {
        return Err((
            "VERSION_MISMATCH".to_string(),
            format!(
                "HELLO version mismatch: client={}, daemon={}",
                hello.version, state.config.expected_version
            ),
        ));
    }

    if !constant_time_eq(
        hello.build_hash.as_bytes(),
        state.config.expected_build_hash.as_bytes(),
    ) {
        return Err((
            "BUILD_HASH_MISMATCH".to_string(),
            "HELLO build_hash does not match daemon binary digest".to_string(),
        ));
    }

    if hello.schema_version != SCHEMA_VERSION {
        return Err((
            "SCHEMA_VERSION_MISMATCH".to_string(),
            format!(
                "HELLO schema_version mismatch: client={}, daemon={}",
                hello.schema_version, SCHEMA_VERSION
            ),
        ));
    }

    let expected_model = active_quant_profile_id();
    if hello.model_id != expected_model {
        return Err((
            "MODEL_ID_MISMATCH".to_string(),
            format!(
                "HELLO model_id mismatch: client={}, daemon={}",
                hello.model_id, expected_model
            ),
        ));
    }

    let ws_root_input = Path::new(&hello.canonical_workspace_root);
    if !ws_root_input.is_absolute() {
        return Err((
            "WORKSPACE_NOT_CANONICAL".to_string(),
            "canonical_workspace_root must be an absolute path".to_string(),
        ));
    }

    let (resolved_repo_root, token_path) = (state.git_resolver)(ws_root_input)
        .map_err(|e| ("GIT_TOKEN_RESOLVE_FAILED".to_string(), e.to_string()))?;

    let canon_input = fs::canonicalize(ws_root_input)
        .map_err(|e| ("WORKSPACE_CANONICALIZE_FAILED".to_string(), e.to_string()))?;
    if resolved_repo_root != canon_input || ws_root_input != resolved_repo_root {
        return Err((
            "WORKSPACE_ROOT_MISMATCH".to_string(),
            "canonical_workspace_root must equal the canonical Git repository root".to_string(),
        ));
    }

    let expected_token = read_ws_cap_token_file(&token_path)
        .map_err(|e| ("WS_CAP_TOKEN_UNREADABLE".to_string(), e.to_string()))?;
    if !constant_time_eq(
        hello.ws_cap_token.trim().as_bytes(),
        expected_token.as_bytes(),
    ) {
        return Err((
            "WS_CAP_TOKEN_INVALID".to_string(),
            "ws_cap.token authentication failed".to_string(),
        ));
    }

    let bound_namespace = resolve_logical_workspace_namespace(&resolved_repo_root, &token_path)
        .map_err(|e| ("NAMESPACE_DERIVATION_FAILED".to_string(), e.to_string()))?;

    let effective_egress_mode = resolve_client_egress_mode(
        hello.egress_mode.as_deref(),
        state.config.local_endpoint_verified,
    );

    let origin_trace_id = hello
        .origin_trace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    Ok(AuthenticatedSession {
        canonical_workspace_root: resolved_repo_root,
        bound_namespace,
        effective_egress_mode,
        origin_trace_id,
        peer_pid: None,
    })
}

async fn handle_client_connection(stream: UnixStream, state: Arc<DaemonState>) {
    let Ok(peer_creds) = verify_stream_peer_credentials(&stream) else {
        return;
    };

    let mut conn = FramedUdsConn::new(stream);
    let mut session: Option<AuthenticatedSession> = None;

    loop {
        let next_msg = match conn.recv_frame::<IpcRequest>().await {
            Ok(Some(req)) => req,
            Ok(None) | Err(_) => return,
        };

        match (&session, next_msg) {
            (None, IpcRequest::Hello(hello)) => match validate_hello_frame(&hello, &state) {
                Ok(mut verified) => {
                    verified.peer_pid = peer_creds.pid;
                    let ack = HelloAck {
                        ok: true,
                        effective_egress_mode: verified.effective_egress_mode.to_string(),
                        bound_namespace: verified.bound_namespace.clone(),
                        error_code: None,
                        message: None,
                    };
                    session = Some(verified);
                    if conn.send_frame(&IpcResponse::Hello(ack)).await.is_err() {
                        return;
                    }
                }
                Err((code, msg)) => {
                    let ack = HelloAck {
                        ok: false,
                        effective_egress_mode: "cloud_llm".to_string(),
                        bound_namespace: String::new(),
                        error_code: Some(code),
                        message: Some(msg),
                    };
                    let _ = conn.send_frame(&IpcResponse::Hello(ack)).await;
                    return;
                }
            },
            (None, _) => {
                let _ = conn
                    .send_frame(&IpcResponse::Error {
                        code: "HELLO_REQUIRED".to_string(),
                        message: "HELLO handshake must complete before invoking RPC methods"
                            .to_string(),
                    })
                    .await;
                return;
            }
            (Some(_), IpcRequest::Hello(_)) => {
                let _ = conn
                    .send_frame(&IpcResponse::Error {
                        code: "DUPLICATE_HELLO".to_string(),
                        message: "HELLO already completed on this connection".to_string(),
                    })
                    .await;
                return;
            }
            (Some(sess), IpcRequest::RecallContext(req)) => {
                let resp = match execute_recall_context(&req, sess, &state) {
                    Ok(ok) => IpcResponse::RecallContext(ok),
                    Err((code, message)) => IpcResponse::Error { code, message },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::SteelmanChallenge(req)) => {
                let resp = match resolve_authorized_namespace(&sess.bound_namespace, req.namespace.as_deref()) {
                    Ok(auth_ns) => match state.backend.steelman_challenge(
                        &sess.canonical_workspace_root,
                        &auth_ns,
                        sess.effective_egress_mode,
                        &req,
                    ) {
                        Ok(ok) => IpcResponse::SteelmanChallenge(ok),
                        Err(message) => {
                            let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                                "POLICY_TAMPER_DETECTED"
                            } else {
                                "STEELMAN_BACKEND_ERROR"
                            };
                            IpcResponse::Error { code: code.to_string(), message }
                        }
                    },
                    Err(msg) => IpcResponse::Error {
                        code: "NAMESPACE_BOLA_DENIED".to_string(),
                        message: msg.to_string(),
                    },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::TeachRule(req)) => {
                let resp = if sess.is_subagent() {
                    IpcResponse::Error {
                        code: "PERMISSION_DENIED".to_string(),
                        message: "PermissionDenied: cortex_teach_rule is forbidden in subagent sessions (HELLO.origin_trace_id is non-null)".to_string(),
                    }
                } else {
                    match resolve_authorized_namespace(&sess.bound_namespace, req.namespace.as_deref()) {
                        Ok(auth_ns) => match state.backend.teach_rule(
                            &sess.canonical_workspace_root,
                            &auth_ns,
                            sess.origin_trace_id.as_deref(),
                            &req,
                        ) {
                            Ok(ok) => IpcResponse::TeachRule(ok),
                            Err(message) => {
                                let code = if message.contains("PermissionDenied") || message.contains("PERMISSION_DENIED") {
                                    "PERMISSION_DENIED"
                                } else {
                                    "TEACH_RULE_BACKEND_ERROR"
                                };
                                IpcResponse::Error { code: code.to_string(), message }
                            }
                        },
                        Err(msg) => IpcResponse::Error {
                            code: "NAMESPACE_BOLA_DENIED".to_string(),
                            message: msg.to_string(),
                        },
                    }
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::SocraticExplain(req)) => {
                let resp = match resolve_authorized_namespace(&sess.bound_namespace, req.namespace.as_deref()) {
                    Ok(auth_ns) => match state.backend.socratic_explain(
                        &sess.canonical_workspace_root,
                        &auth_ns,
                        sess.effective_egress_mode,
                        &req,
                    ) {
                        Ok(ok) => IpcResponse::SocraticExplain(ok),
                        Err(message) => IpcResponse::Error {
                            code: "SOCRATIC_BACKEND_ERROR".to_string(),
                            message,
                        },
                    },
                    Err(msg) => IpcResponse::Error {
                        code: "NAMESPACE_BOLA_DENIED".to_string(),
                        message: msg.to_string(),
                    },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::IngestTranscript(req)) => {
                let resp = match resolve_authorized_namespace(&sess.bound_namespace, req.namespace.as_deref()) {
                    Ok(auth_ns) => match state.backend.ingest_transcript(
                        &sess.canonical_workspace_root,
                        &auth_ns,
                        sess.origin_trace_id.as_deref(),
                        &req,
                    ) {
                        Ok(ok) => IpcResponse::IngestTranscript(ok),
                        Err(message) => IpcResponse::Error {
                            code: "INGEST_TRANSCRIPT_ERROR".to_string(),
                            message,
                        },
                    },
                    Err(msg) => IpcResponse::Error {
                        code: "NAMESPACE_BOLA_DENIED".to_string(),
                        message: msg.to_string(),
                    },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::RunScip(req)) => {
                let resp = if sess.is_subagent() && req.custom_cmd.is_some() {
                    IpcResponse::Error {
                        code: "PERMISSION_DENIED".to_string(),
                        message: "PermissionDenied: custom SCIP commands are forbidden in subagent sessions (HELLO.origin_trace_id is non-null)".to_string(),
                    }
                } else {
                    match resolve_authorized_namespace(&sess.bound_namespace, req.namespace.as_deref()) {
                        Ok(auth_ns) => match state.backend.run_scip(
                            &sess.canonical_workspace_root,
                            &auth_ns,
                            sess.origin_trace_id.as_deref(),
                            &req,
                        ) {
                            Ok(ok) => IpcResponse::RunScip(ok),
                            Err(message) => {
                                let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                                    "POLICY_TAMPER_DETECTED"
                                } else if message.contains("PermissionDenied") || message.contains("PERMISSION_DENIED") {
                                    "PERMISSION_DENIED"
                                } else {
                                    "RUN_SCIP_BACKEND_ERROR"
                                };
                                IpcResponse::Error { code: code.to_string(), message }
                            }
                        },
                        Err(msg) => IpcResponse::Error {
                            code: "NAMESPACE_BOLA_DENIED".to_string(),
                            message: msg.to_string(),
                        },
                    }
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::AdminOverview) => {
                let resp = match handle_admin_overview(&state, sess) {
                    Ok(ok) => IpcResponse::AdminOverview(ok),
                    Err((code, message)) => IpcResponse::Error { code, message },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::AdminPendingHitl { limit }) => {
                let resp = match handle_admin_pending_hitl(&state, sess, limit.unwrap_or(50)) {
                    Ok(ok) => IpcResponse::AdminPendingHitl(ok),
                    Err((code, message)) => IpcResponse::Error { code, message },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::AdminNodes(req)) => {
                let resp = match handle_admin_nodes(&state, sess, &req) {
                    Ok(ok) => IpcResponse::AdminNodes(ok),
                    Err((code, message)) => IpcResponse::Error { code, message },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::AdminRules) => {
                let resp = match handle_admin_rules(&state, sess) {
                    Ok(ok) => IpcResponse::AdminRules(ok),
                    Err((code, message)) => IpcResponse::Error { code, message },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::AdminEvents(req)) => {
                let resp = match handle_admin_events(&state, sess, &req) {
                    Ok(ok) => IpcResponse::AdminEvents(ok),
                    Err((code, message)) => IpcResponse::Error { code, message },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::AdminTokenStats(req)) => {
                let resp = match handle_admin_token_stats(&state, sess, &req) {
                    Ok(ok) => IpcResponse::AdminTokenStats(ok),
                    Err((code, message)) => IpcResponse::Error { code, message },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::PromoteChallenge(req)) => {
                let resp = match handle_promote_challenge(
                    &state,
                    sess,
                    sess.peer_pid,
                    &state.promote_challenges,
                    &req,
                ) {
                    Ok(ok) => IpcResponse::PromoteChallenge(ok),
                    Err((code, message)) => IpcResponse::Error { code, message },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::PromoteCommit(req)) => {
                let resp = match handle_promote_commit(
                    &state,
                    sess,
                    sess.peer_pid,
                    &state.promote_challenges,
                    None,
                    &[],
                    &req,
                ) {
                    Ok(ok) => IpcResponse::PromoteCommit(ok),
                    Err((code, message)) => IpcResponse::Error { code, message },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::Status) => {
                let active_nodes = state.backend.active_node_count(&sess.bound_namespace).unwrap_or(0);
                let resp = IpcResponse::Status(DaemonStatusResponse {
                    version: crate::CORTEX_CLI_VERSION.to_string(),
                    build_version: crate::CORTEX_BUILD_VERSION.to_string(),
                    git_sha: crate::CORTEX_GIT_SHA.to_string(),
                    protocol_version: state.config.expected_version.clone(),
                    schema_version: cortex_core::CORTEX_SCHEMA_VERSION.to_string(),
                    model_id: active_quant_profile_id().to_string(),
                    effective_egress_mode: sess.effective_egress_mode.to_string(),
                    bound_namespace: sess.bound_namespace.clone(),
                    uptime_secs: state.started_at.elapsed().as_secs(),
                    active_nodes,
                });
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(_), IpcRequest::Shutdown) => {
                state.shutdown_flag.store(true, Ordering::SeqCst);
                let _ = conn.send_frame(&IpcResponse::ShuttingDown).await;
                return;
            }
        }
    }
}

/// Run the `cortex serve` accept loop until `shutdown_flag` is set, then flush `PagedAtomicCounter`,
/// write verified `CXSNAP34` `snapshot.bin`, and ingest `$CORTEX_HOME/queue/events.jsonl`.
pub async fn serve_with_listener(
    listener: UnixListener,
    state: Arc<DaemonState>,
) -> io::Result<()> {
    if state.config.systemd_notify {
        let _ = notify_systemd_ready()?;
    }

    loop {
        if state.shutdown_flag.load(Ordering::SeqCst) {
            break;
        }

        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_client_connection(stream, st).await;
                        });
                    }
                    Err(e) => {
                        if state.shutdown_flag.load(Ordering::SeqCst) {
                            break;
                        }
                        return Err(e);
                    }
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(25)) => {
                if state.shutdown_flag.load(Ordering::SeqCst) {
                    break;
                }
            }
        }
    }

    let _ = state.backend.on_graceful_shutdown();
    Ok(())
}
