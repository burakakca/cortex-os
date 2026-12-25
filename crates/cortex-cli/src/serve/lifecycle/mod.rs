//! `cortex serve` UDS listener activation, `HELLO` authentication gate with OS peer ancestry
//! `CORTEX_ORIGIN_TRACE_ID` enforcement (`#15`, `#16`), connection loop, and graceful shutdown (`#61`).

#![forbid(unsafe_code)]

mod dispatch;

use super::{AuthenticatedSession, DaemonConfig, DaemonState};
use crate::ipc::peer_process::{
    PeerAncestryTier, PeerCredentials, RESERVED_CLIENT_TRACE, UNVERIFIED_ANCESTRY_TRACE_PREFIX,
    classify_peer_ancestry_tier, inspect_peer_process_ancestry, is_reserved_internal_trace_prefix,
};
use crate::ipc::{
    activate_launchd_listener, bind_unix_socket_0600, bind_unix_socket_0600_locked,
    constant_time_eq, notify_systemd_ready, read_ws_cap_token_file, resolve_client_egress_mode,
    resolve_logical_workspace_namespace, try_activate_systemd_listen_fds,
    verify_stream_peer_credentials, BoundSocketGuard, FramedUdsConn, HelloAck, HelloFrame,
    IpcRequest, IpcResponse, SCHEMA_VERSION,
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

/// Acquire the daemon `UnixListener` together with an optional [`BoundSocketGuard`] (present for
/// self-bound UDS sockets so the daemon holds its exclusive lock until exit and unlinks its exact
/// socket inode on graceful shutdown; `None` for OS-owned `launchd`/`systemd` sockets).
pub fn acquire_daemon_listener_guarded(
    config: &DaemonConfig,
) -> io::Result<(UnixListener, Option<BoundSocketGuard>)> {
    if let Some(name) = config.launchd_socket_name.as_deref() {
        return Ok((activate_launchd_listener(name)?, None));
    }
    if let Some(inherited) = try_activate_systemd_listen_fds()? {
        return Ok((inherited, None));
    }
    let (listener, guard) = bind_unix_socket_0600_locked(&config.socket_path)?;
    Ok((listener, Some(guard)))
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
    validate_hello_frame_with_peer_and_ceiling(hello, state, peer_creds).map(|(sess, _)| sess)
}

/// Validate a `HELLO` frame and trigger non-blocking `PathStatsLruCache` prewarm for the
/// authenticated workspace using the directly verified repository SCIP ceiling.
pub(super) fn validate_and_prewarm_hello_with_peer(
    hello: &HelloFrame,
    state: &DaemonState,
    peer_creds: Option<PeerCredentials>,
) -> Result<AuthenticatedSession, (String, String)> {
    let (verified, ceiling_opt) =
        validate_hello_frame_with_peer_and_ceiling(hello, state, peer_creds)?;
    if let Some(cb) = state.backend.as_cortex_backend() {
        let suppress = ceiling_opt.map(|c| {
            verified.effective_egress_mode != "strictly_local"
                && c == cortex_core::Sensitivity::LocalOnly
        });
        cb.maybe_prewarm_workspace_path_stats(
            &verified.bound_namespace,
            verified.effective_egress_mode,
            suppress,
        );
    }
    Ok(verified)
}

fn validate_hello_frame_with_peer_and_ceiling(
    hello: &HelloFrame,
    state: &DaemonState,
    peer_creds: Option<PeerCredentials>,
) -> Result<(AuthenticatedSession, Option<cortex_core::Sensitivity>), (String, String)> {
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
    // fail-closed during `HELLO` (reusing `CortexCoreBackend`'s stat-fingerprint policy cache when
    // available). Workspaces without `policy.lock.json` pass cleanly.
    let verified_scip_ceiling = if let Some(cb) = state.backend.as_cortex_backend() {
        cb.verify_hello_policy_lock_cached(&resolved_repo_root, effective_egress_mode)?
    } else if let Some(lock) = cortex_core::verify_policy_lock_nofollow(&resolved_repo_root)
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
        None
    } else {
        None
    };

    let client_trace = hello
        .origin_trace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let peer_pid = peer_creds.and_then(|c| c.pid);
    let os_tier = match peer_pid {
        Some(pid) => {
            let inspection = inspect_peer_process_ancestry(pid);
            classify_peer_ancestry_tier(&inspection)
        }
        None => PeerAncestryTier::Unverified {
            reason: "missing_peer_pid".to_string(),
        },
    };

    let (peer_tier, origin_trace_id, peer_privilege_verified) =
        resolve_hello_peer_session_tier(os_tier, client_trace);

    Ok((
        AuthenticatedSession {
            canonical_workspace_root: resolved_repo_root,
            bound_namespace,
            effective_egress_mode,
            origin_trace_id,
            peer_pid,
            peer_privilege_verified,
            peer_tier,
        },
        verified_scip_ceiling,
    ))
}

fn reserved_client_trace_session() -> (PeerAncestryTier, Option<String>, bool) {
    (
        PeerAncestryTier::Unverified {
            reason: "reserved_client_trace".to_string(),
        },
        Some(RESERVED_CLIENT_TRACE.to_string()),
        false,
    )
}

/// Combine OS peer ancestry verdict with client-supplied `HelloFrame.origin_trace_id` under
/// strict OS precedence and unconditional reserved-prefix downgrade (`ADR-0027`, `ADR-20261222-29EB87`).
fn resolve_hello_peer_session_tier(
    os_tier: PeerAncestryTier,
    client_trace: Option<String>,
) -> (PeerAncestryTier, Option<String>, bool) {
    let client_reserved = client_trace
        .as_deref()
        .is_some_and(is_reserved_internal_trace_prefix);
    match os_tier {
        PeerAncestryTier::Unverified { reason } => (
            PeerAncestryTier::Unverified {
                reason: reason.clone(),
            },
            Some(format!("{UNVERIFIED_ANCESTRY_TRACE_PREFIX}{reason}")),
            false,
        ),
        PeerAncestryTier::QuarantinedSubagent { trace_id }
            if client_reserved || is_reserved_internal_trace_prefix(&trace_id) =>
        {
            reserved_client_trace_session()
        }
        PeerAncestryTier::QuarantinedSubagent { trace_id } => (
            PeerAncestryTier::QuarantinedSubagent {
                trace_id: trace_id.clone(),
            },
            Some(trace_id),
            false,
        ),
        PeerAncestryTier::CleanEnvOrphan { .. } | PeerAncestryTier::VerifiedHumanParent
            if client_reserved =>
        {
            reserved_client_trace_session()
        }
        PeerAncestryTier::CleanEnvOrphan { root_candidate } => (
            PeerAncestryTier::CleanEnvOrphan { root_candidate },
            client_trace,
            false,
        ),
        PeerAncestryTier::VerifiedHumanParent => match client_trace {
            None => (PeerAncestryTier::VerifiedHumanParent, None, true),
            Some(t) => (
                PeerAncestryTier::QuarantinedSubagent {
                    trace_id: t.clone(),
                },
                Some(t),
                false,
            ),
        },
    }
}

const MAX_CONCURRENT_DAEMON_CONNS: usize = 128;
const DAEMON_IDLE_CONN_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Returns `true` for CPU-, neural-, or I/O-heavy RPCs gated behind `heavy_rpc_semaphore`
/// so lightweight `HELLO`, `Status`, `RequestAccess`, and `Shutdown` frames never starve.
#[inline]
fn is_heavy_compute_rpc(req: &IpcRequest) -> bool {
    matches!(
        req,
        IpcRequest::RecallContext(_)
            | IpcRequest::SteelmanChallenge(_)
            | IpcRequest::TeachRule(_)
            | IpcRequest::SocraticExplain(_)
            | IpcRequest::IngestTranscript(_)
            | IpcRequest::RunScip(_)
            | IpcRequest::AdrHealth(_)
    )
}

/// Returns `true` for lightweight RPCs that still perform synchronous filesystem or SQLite I/O
/// and should run on unthrottled Tokio blocking slots rather than on async workers.
#[inline]
fn is_light_blocking_rpc(req: &IpcRequest) -> bool {
    matches!(req, IpcRequest::Status | IpcRequest::RequestAccess(_))
}

async fn handle_client_connection(stream: UnixStream, state: Arc<DaemonState>) {
    let Ok(peer_creds) = verify_stream_peer_credentials(&stream) else {
        return;
    };

    let mut conn = FramedUdsConn::new(stream);
    let mut session: Option<AuthenticatedSession> = None;

    loop {
        let next_msg = match tokio::time::timeout(
            DAEMON_IDLE_CONN_TIMEOUT,
            conn.recv_frame::<IpcRequest>(),
        )
        .await
        {
            Ok(Ok(Some(req))) => req,
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => return,
        };

        match (&session, next_msg) {
            (None, IpcRequest::Hello(hello)) => {
                let state_for_hello = Arc::clone(&state);
                let hello_res = tokio::task::spawn_blocking(move || {
                    validate_and_prewarm_hello_with_peer(&hello, &state_for_hello, Some(peer_creds))
                })
                .await;
                let verified_res = match hello_res {
                    Ok(res) => res,
                    Err(join_err) => Err((
                        "HELLO_WORKER_ERROR".to_string(),
                        format!("HELLO validation worker failed: {join_err}"),
                    )),
                };
                match verified_res {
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
                let heavy = is_heavy_compute_rpc(&req);
                let offload = heavy || is_light_blocking_rpc(&req);
                let (resp, close_after) = if offload {
                    let _heavy_permit = if heavy {
                        match Arc::clone(&state.heavy_rpc_semaphore).acquire_owned().await {
                            Ok(p) => Some(p),
                            Err(_) => return,
                        }
                    } else {
                        None
                    };
                    let mut sess_owned = sess.clone();
                    let state_owned = Arc::clone(&state);
                    match tokio::task::spawn_blocking(move || {
                        // On persistent `strictly_local` sessions, downgrade immediately to
                        // `cloud_llm` if `local_endpoint.json` was revoked after `HELLO`.
                        if sess_owned.effective_egress_mode == "strictly_local"
                            && !state_owned.config.local_endpoint_verified
                            && !crate::ipc::verify_local_endpoint_from_config(
                                &sess_owned.canonical_workspace_root,
                            )
                        {
                            sess_owned.effective_egress_mode = "cloud_llm";
                        }
                        dispatch_authenticated_request(
                            &sess_owned,
                            &peer_creds,
                            req,
                            &state_owned,
                        )
                    })
                    .await
                    {
                        Ok(res) => res,
                        Err(join_err) => (
                            IpcResponse::Error {
                                code: "RPC_WORKER_ERROR".to_string(),
                                message: format!("blocking RPC worker failed: {join_err}"),
                            },
                            false,
                        ),
                    }
                } else {
                    dispatch_authenticated_request(sess, &peer_creds, req, &state)
                };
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
    state
        .backend
        .on_listener_ready(state.config.local_endpoint_verified);

    let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DAEMON_CONNS));

    loop {
        if state.shutdown_flag.load(Ordering::SeqCst) {
            break;
        }

        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        let Ok(conn_permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _permit = conn_permit;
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

#[cfg(test)]
mod tests;
