//! `cortex serve` UDS listener activation, `HELLO` authentication gate with OS peer ancestry
//! `CORTEX_ORIGIN_TRACE_ID` enforcement (`#15`, `#16`), connection loop, and graceful shutdown (`#61`).

#![forbid(unsafe_code)]

mod dispatch;

use super::rpc_handlers::UNVERIFIED_ANCESTRY_TRACE_PREFIX;
use super::{AuthenticatedSession, DaemonConfig, DaemonState};
use crate::ipc::peer_process::{
    PeerAncestryTier, PeerCredentials, classify_peer_ancestry_tier, inspect_peer_process_ancestry,
    is_reserved_internal_trace_prefix,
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
    if let Some(cb) = state.backend.as_cortex_backend() {
        cb.verify_hello_policy_lock_cached(&resolved_repo_root, effective_egress_mode)?;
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
    }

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

    // OS ancestry verdict takes strict precedence over client-supplied trace so an unverified or
    // unattested peer can NEVER spoof `HelloFrame.origin_trace_id` (or reserved internal prefixes)
    // to gain subagent grants or collide on `SessionDedupCache` keys (`ADR-0027`, `ADR-20261222-29EB87`).
    let (peer_tier, origin_trace_id, peer_privilege_verified) = match os_tier {
        PeerAncestryTier::Unverified { reason } => (
            PeerAncestryTier::Unverified {
                reason: reason.clone(),
            },
            Some(format!("{UNVERIFIED_ANCESTRY_TRACE_PREFIX}{reason}")),
            false,
        ),
        PeerAncestryTier::QuarantinedSubagent { trace_id } => (
            PeerAncestryTier::QuarantinedSubagent {
                trace_id: trace_id.clone(),
            },
            Some(trace_id),
            false,
        ),
        PeerAncestryTier::CleanEnvOrphan { root_candidate } => match client_trace {
            None => (
                PeerAncestryTier::CleanEnvOrphan { root_candidate },
                None,
                false,
            ),
            Some(ref t) if is_reserved_internal_trace_prefix(t) => (
                PeerAncestryTier::Unverified {
                    reason: "reserved_client_trace".to_string(),
                },
                Some(format!(
                    "{UNVERIFIED_ANCESTRY_TRACE_PREFIX}reserved_client_trace"
                )),
                false,
            ),
            Some(t) => (
                PeerAncestryTier::CleanEnvOrphan { root_candidate },
                Some(t),
                false,
            ),
        },
        PeerAncestryTier::VerifiedHumanParent => match client_trace {
            None => (PeerAncestryTier::VerifiedHumanParent, None, true),
            Some(ref t) if is_reserved_internal_trace_prefix(t) => (
                PeerAncestryTier::Unverified {
                    reason: "reserved_client_trace".to_string(),
                },
                Some(format!(
                    "{UNVERIFIED_ANCESTRY_TRACE_PREFIX}reserved_client_trace"
                )),
                false,
            ),
            Some(t) => (
                PeerAncestryTier::QuarantinedSubagent {
                    trace_id: t.clone(),
                },
                Some(t),
                false,
            ),
        },
    };

    Ok(AuthenticatedSession {
        canonical_workspace_root: resolved_repo_root,
        bound_namespace,
        effective_egress_mode,
        origin_trace_id,
        peer_pid,
        peer_privilege_verified,
        peer_tier,
    })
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
                    validate_hello_frame_with_peer(&hello, &state_for_hello, Some(peer_creds))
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
mod tests {
    use super::*;
    use crate::ipc::{
        compute_binary_build_hash, ensure_ws_cap_token_at_path, ClientConnectOptions,
        IngestTranscriptRequest, IngestTranscriptResponse, IpcClient, RecallContextRequest,
        RequestAccessRequest, RunScipRequest, SocraticRequest, SteelmanRequest, TeachRuleRequest,
        PROTOCOL_VERSION,
    };
    use crate::runtime_init::build_tokio_runtime;
    use crate::serve::{BackendRecallOutput, BackendRecallParams, RecallBackend};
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
    }

    #[test]
    fn offload_classifier_routes_all_six_heavy_rpcs_to_spawn_blocking() {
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
        let git_resolver: Arc<crate::serve::GitTokenResolver> = Arc::new(move |_: &Path| {
            Ok((resolver_ws.clone(), resolver_tok.clone()))
        });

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
            let resolve_fn = |ws_p: PathBuf, tok_p: PathBuf| {
                move |_: &Path| Ok((ws_p, tok_p))
            };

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
                    .recall_context("blocking recall probe", None, 256)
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
    fn validate_hello_frame_downgrades_reserved_internal_prefixes_to_unverified() {
        use crate::ipc::{PROTOCOL_VERSION, compute_binary_build_hash, ensure_ws_cap_token_at_path};
        use crate::serve::CortexCoreBackend;
        use cortex_core::CortexEngine;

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
}
