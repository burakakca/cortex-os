//! `cortex serve` UDS listener activation, `HELLO` authentication gate with OS peer ancestry
//! `CORTEX_ORIGIN_TRACE_ID` enforcement (`#15`, `#16`), connection loop, and graceful shutdown (`#61`).

#![forbid(unsafe_code)]

mod dispatch;

use super::{AuthenticatedSession, DaemonConfig, DaemonState};
use crate::ipc::peer_process::{
    inspect_peer_process_origin_trace, PeerCredentials, PeerTraceInspection,
};
use crate::ipc::{
    activate_launchd_listener, bind_unix_socket_0600, constant_time_eq, notify_systemd_ready,
    read_ws_cap_token_file, resolve_client_egress_mode, resolve_logical_workspace_namespace,
    try_activate_systemd_listen_fds, verify_stream_peer_credentials, FramedUdsConn, HelloAck,
    HelloFrame, IpcRequest, IpcResponse, SCHEMA_VERSION,
};
use crate::runtime_init::active_quant_profile_id;
use dispatch::dispatch_authenticated_request;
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

/// Validate a `HELLO` handshake frame without OS peer credentials (fail-closed: `peer_privilege_verified = false`).
pub fn validate_hello_frame(
    hello: &HelloFrame,
    state: &DaemonState,
) -> Result<AuthenticatedSession, (String, String)> {
    validate_hello_frame_with_peer(hello, state, None)
}

/// Validate a `HELLO` handshake frame against protocol invariants, `ws_cap.token`, cryptographic
/// workspace namespace (`#16`), fail-closed `egress_mode`, and OS-verified peer process ancestry (`#15`).
pub fn validate_hello_frame_with_peer(
    hello: &HelloFrame,
    state: &DaemonState,
    peer_creds: Option<PeerCredentials>,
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
        let daemon_hash_prefix: String = state.config.expected_build_hash.chars().take(12).collect();
        let client_hash_prefix: String = hello.build_hash.chars().take(12).collect();
        return Err((
            "BUILD_HASH_MISMATCH".to_string(),
            format!(
                "HELLO build_hash does not match daemon binary digest (daemon={}, daemon_hash={}.., client_hash={}..; run `cortex service restart`, reload IDE MCP servers, or pass an isolated `--socket`)",
                crate::CORTEX_BUILD_VERSION,
                daemon_hash_prefix,
                client_hash_prefix,
            ),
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

    let active_model: &str = match state.backend.as_cortex_backend() {
        Some(backend) => backend.active_model_id(),
        None => active_quant_profile_id(),
    };
    let model_compatible = hello.model_id == active_model
        || crate::neural_embed::is_known_cortex_model_id(&hello.model_id);
    if !model_compatible {
        return Err((
            "MODEL_ID_MISMATCH".to_string(),
            format!(
                "HELLO model_id mismatch: client={}, daemon={}",
                hello.model_id, active_model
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

    let local_endpoint_verified = state.config.local_endpoint_verified
        || crate::ipc::verify_local_endpoint_from_config(&resolved_repo_root);
    let effective_egress_mode = resolve_client_egress_mode(
        hello.egress_mode.as_deref(),
        local_endpoint_verified,
    );

    // Enforce verified `policy.lock.json` integrity, `egress_mode` floor, and `required_axiom_ids`
    // fail-closed during `HELLO` (`ADR-0003`). Workspaces without `policy.lock.json` pass cleanly.
    if let Some(lock) = cortex_core::verify_policy_lock_nofollow(&resolved_repo_root)
        .map_err(|msg| ("POLICY_TAMPER_DETECTED".to_string(), msg))?
    {
        cortex_core::check_egress_allowed(&lock.effective_controls, effective_egress_mode)
            .map_err(|msg| ("POLICY_EGRESS_DENIED".to_string(), msg))?;
        let (constitution, _) = cortex_core::Constitution::load_from_workspace(&resolved_repo_root)
            .map_err(|e| {
                (
                    "POLICY_TAMPER_DETECTED".to_string(),
                    format!("constitution load failed under policy.lock.json: {e}"),
                )
            })?;
        let axiom_violations =
            cortex_core::check_required_axioms(&lock.effective_controls, &constitution);
        if !axiom_violations.is_empty() {
            return Err((
                "POLICY_TAMPER_DETECTED".to_string(),
                axiom_violations.join("; "),
            ));
        }
    }

    let client_trace = hello
        .origin_trace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let peer_pid = peer_creds.and_then(|c| c.pid);
    let (os_peer_trace, os_clean) = match peer_pid {
        Some(pid) => match inspect_peer_process_origin_trace(pid) {
            PeerTraceInspection::FoundTrace(trace) => (Some(trace), false),
            PeerTraceInspection::Clean => (None, true),
            PeerTraceInspection::Unverified(_) => (None, false),
        },
        None => (None, false),
    };

    let origin_trace_id = client_trace.or(os_peer_trace);
    let peer_privilege_verified = os_clean && origin_trace_id.is_none();

    Ok(AuthenticatedSession {
        canonical_workspace_root: resolved_repo_root,
        bound_namespace,
        effective_egress_mode,
        origin_trace_id,
        peer_pid,
        peer_privilege_verified,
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
            (None, IpcRequest::Hello(hello)) => {
                match validate_hello_frame_with_peer(&hello, &state, Some(peer_creds)) {
                    Ok(verified) => {
                        let daemon_model_id = state
                            .backend
                            .as_cortex_backend()
                            .map(|b| b.active_model_id().to_string())
                            .unwrap_or_else(|| active_quant_profile_id().to_string());
                        let ack = HelloAck {
                            ok: true,
                            effective_egress_mode: verified.effective_egress_mode.to_string(),
                            bound_namespace: verified.bound_namespace.clone(),
                            error_code: None,
                            message: None,
                            active_model_id: Some(daemon_model_id),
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
                            active_model_id: None,
                        };
                        let _ = conn.send_frame(&IpcResponse::Hello(ack)).await;
                        return;
                    }
                }
            }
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
            (Some(sess), req) => {
                let (resp, close_after) =
                    dispatch_authenticated_request(sess, &peer_creds, req, &state);
                if conn.send_frame(&resp).await.is_err() || close_after {
                    return;
                }
            }
        }
    }
}

/// Run the `cortex serve` accept loop until `shutdown_flag` is set, then compact,
/// write verified `CXSNAP35` `snapshot.bin`, and ingest `$CORTEX_HOME/queue/events.jsonl`.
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
