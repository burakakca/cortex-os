//! `cortex serve` UDS daemon loop, `HELLO` session gate, `recall_context` handler
//! (`P95 <= 50 ms`, `code_db <= 15 ms`), `cloud_llm` `local_only` privacy wall,
//! and `PROVISIONAL` quarantine enforcement (§5.2 & §5.3, `AC-01.4`).

use crate::ipc::{
    activate_launchd_listener, bind_unix_socket_0600, compute_binary_build_hash, constant_time_eq,
    notify_systemd_ready, read_ws_cap_token_file, resolve_authorized_namespace,
    resolve_client_egress_mode, try_activate_systemd_listen_fds, verify_stream_peer_uid,
    workspace_namespace_from_token_path, DaemonStatusResponse, FramedUdsConn, HelloAck, HelloFrame,
    IpcRequest, IpcResponse, RecallContextRequest, RecallContextResponse, PROTOCOL_VERSION,
    SCHEMA_VERSION,
};
use crate::runtime_init::active_quant_profile_id;
use crate::xml_envelope::{
    generate_csprng_nonce_128, render_cortex_context_xml, CodeSymbolItem, RecallEnvelopeData,
    RecallNodeItem, ReviewReminderItem, RevokedDecisionItem,
};
use cortex_core::{CortexEngine, RecallRequest};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{UnixListener, UnixStream};

/// Parameters passed to the storage/retrieval backend during `recall_context`.
#[derive(Debug, Clone)]
pub struct BackendRecallParams {
    pub query: String,
    pub namespace: String,
    pub egress_mode: &'static str,
    pub token_budget: usize,
    pub code_db_budget: Duration,
}

#[derive(Debug, Clone, Default)]
pub struct BackendRecallOutput {
    pub envelope: RecallEnvelopeData,
    pub code_db_latency_us: u64,
}

/// Pluggable retrieval backend allowing both real `cortex_core` hybrid RRF + `code_db`
/// storage and deterministic fault-injection unit tests.
pub trait RecallBackend: Send + Sync + 'static {
    fn recall(&self, params: &BackendRecallParams) -> Result<BackendRecallOutput, String>;
    fn active_node_count(&self, namespace: &str) -> Result<usize, String>;
}

/// Production `RecallBackend` wired directly to `cortex_core::CortexEngine`
/// (`ArcSwap` RCU cosine + single-query `FTS5 JOIN` BM25 + `2-hop` graph + `RRF k=60`
/// + `<revoked_decisions>` + `cortex_code.sqlite` symbol context + `LRU-4096`).
pub struct CortexCoreBackend {
    engine: Arc<CortexEngine>,
    now_iso_override: Option<String>,
}

impl CortexCoreBackend {
    pub fn new(engine: Arc<CortexEngine>) -> Self {
        Self {
            engine,
            now_iso_override: None,
        }
    }

    pub fn with_now_iso(engine: Arc<CortexEngine>, now_iso: impl Into<String>) -> Self {
        Self {
            engine,
            now_iso_override: Some(now_iso.into()),
        }
    }

    #[inline]
    pub fn engine(&self) -> &Arc<CortexEngine> {
        &self.engine
    }
}

impl RecallBackend for CortexCoreBackend {
    fn recall(&self, params: &BackendRecallParams) -> Result<BackendRecallOutput, String> {
        let core_req = RecallRequest {
            query: &params.query,
            namespace: &params.namespace,
            egress_mode: params.egress_mode,
            top_k: 12,
            token_budget: params.token_budget,
            now_iso_opt: self.now_iso_override.as_deref(),
        };

        let resp = self
            .engine
            .recall_context(&core_req)
            .map_err(|e| format!("cortex_core hybrid recall failed: {e}"))?;

        let revoked_decisions = resp
            .revoked_decisions
            .into_iter()
            .map(|r| RevokedDecisionItem {
                uid: r.uid,
                title: r.title,
                body: r.body,
                sensitivity: r.sensitivity.as_str().to_string(),
            })
            .collect();

        let mut review_reminders = Vec::new();
        let active_nodes = resp
            .active_hits
            .into_iter()
            .map(|h| {
                if h.review_due {
                    review_reminders.push(ReviewReminderItem {
                        uid: h.uid.clone(),
                        title: h.title.clone(),
                        review_horizon_days: h.review_horizon_days,
                    });
                }
                RecallNodeItem {
                    uid: h.uid,
                    node_type: h.node_type.as_str().to_string(),
                    title: h.title,
                    body: h.body,
                    epistemic_status: h.epistemic_status.as_str().to_string(),
                    reversibility: h.reversibility.as_str().to_string(),
                    sensitivity: h.sensitivity.as_str().to_string(),
                }
            })
            .collect();

        let code_symbols = resp
            .code_symbols
            .into_iter()
            .map(|sym| {
                let summary = match (sym.doc_summary, sym.outgoing_relations.is_empty()) {
                    (Some(doc), true) => Some(doc),
                    (Some(doc), false) => {
                        Some(format!("{doc} | relations: {}", sym.outgoing_relations.join(", ")))
                    }
                    (None, false) => Some(format!("relations: {}", sym.outgoing_relations.join(", "))),
                    (None, true) => None,
                };
                CodeSymbolItem {
                    file_path: sym.file_path,
                    symbol: sym.symbol,
                    kind: sym.kind,
                    display_name: sym.display_name,
                    doc_summary: summary,
                }
            })
            .collect();

        Ok(BackendRecallOutput {
            envelope: RecallEnvelopeData {
                revoked_decisions,
                active_nodes,
                code_symbols,
                review_reminders,
            },
            code_db_latency_us: resp.code_db_latency_micros,
        })
    }

    fn active_node_count(&self, namespace: &str) -> Result<usize, String> {
        Ok(self.engine.active_node_count(namespace))
    }
}

/// Git token path resolver function type (`cortex_core::ipc_auth::resolve_cortex_git_token_path`).
pub type GitTokenResolver =
    dyn Fn(&Path) -> io::Result<(PathBuf, PathBuf)> + Send + Sync + 'static;

#[derive(Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub launchd_socket_name: Option<String>,
    pub systemd_notify: bool,
    pub local_endpoint_verified: bool,
    pub expected_version: String,
    pub expected_build_hash: String,
    pub code_db_sub_budget: Duration,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket_path: crate::ipc::resolve_default_socket_path(),
            launchd_socket_name: None,
            systemd_notify: false,
            local_endpoint_verified: false,
            expected_version: PROTOCOL_VERSION.to_string(),
            expected_build_hash: compute_binary_build_hash().to_string(),
            code_db_sub_budget: Duration::from_millis(15),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    pub canonical_workspace_root: PathBuf,
    pub bound_namespace: String,
    pub effective_egress_mode: &'static str,
    pub origin_trace_id: Option<String>,
}

impl AuthenticatedSession {
    #[inline]
    pub fn is_subagent(&self) -> bool {
        self.origin_trace_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
    }
}

pub struct DaemonState {
    pub config: DaemonConfig,
    pub backend: Arc<dyn RecallBackend>,
    pub git_resolver: Arc<GitTokenResolver>,
    pub started_at: Instant,
    pub shutdown_flag: Arc<AtomicBool>,
}

impl DaemonState {
    pub fn new(
        config: DaemonConfig,
        backend: Arc<dyn RecallBackend>,
        git_resolver: Arc<GitTokenResolver>,
    ) -> Self {
        Self {
            config,
            backend,
            git_resolver,
            started_at: Instant::now(),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Construct a production `DaemonState` backed by `cortex_core::CortexEngine` and
    /// `cortex_core::ipc_auth::resolve_cortex_git_token_path`.
    pub fn with_cortex_engine(config: DaemonConfig, engine: Arc<CortexEngine>) -> Self {
        Self::new(
            config,
            Arc::new(CortexCoreBackend::new(engine)),
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        )
    }
}

/// Acquire the daemon `UnixListener` via:
/// 1. macOS `launchd` `launch_activate_socket` (`--launchd-socket <name>`)
/// 2. Linux `systemd --user` `LISTEN_FDS` (`FD 3`)
/// 3. Direct `0600` UDS bind at `config.socket_path`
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
/// and fail-closed `egress_mode`.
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

    let (resolved_repo_root, token_path) =
        (state.git_resolver)(ws_root_input).map_err(|e| ("GIT_TOKEN_RESOLVE_FAILED".to_string(), e.to_string()))?;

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

    let bound_namespace = workspace_namespace_from_token_path(&token_path)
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
    })
}

/// Defense-in-depth post-filter guaranteeing `PROVISIONAL` nodes never leave `recall_context`
/// and `local_only` records never leave when `effective_egress_mode != "strictly_local"`.
fn enforce_epistemic_and_egress_wall(
    mut envelope: RecallEnvelopeData,
    effective_egress_mode: &str,
) -> RecallEnvelopeData {
    let allow_local_only = effective_egress_mode == "strictly_local";
    envelope.active_nodes.retain(|n| {
        let verified = matches!(
            n.epistemic_status.as_str(),
            "HUMAN_VERIFIED" | "CONSTITUTIONAL"
        );
        let sens_ok = allow_local_only || n.sensitivity != "local_only";
        verified && sens_ok
    });
    if !allow_local_only {
        envelope
            .revoked_decisions
            .retain(|r| r.sensitivity != "local_only");
    }
    envelope
}

fn execute_recall_context(
    req: &RecallContextRequest,
    session: &AuthenticatedSession,
    state: &DaemonState,
) -> Result<RecallContextResponse, (String, String)> {
    let started = Instant::now();
    let authorized_ns =
        resolve_authorized_namespace(&session.bound_namespace, req.namespace.as_deref())
            .map_err(|msg| ("NAMESPACE_BOLA_DENIED".to_string(), msg.to_string()))?;

    let params = BackendRecallParams {
        query: req.query.clone(),
        namespace: authorized_ns,
        egress_mode: session.effective_egress_mode,
        token_budget: req.token_budget.max(64),
        code_db_budget: state.config.code_db_sub_budget,
    };

    let raw_out = state
        .backend
        .recall(&params)
        .map_err(|e| ("RECALL_BACKEND_ERROR".to_string(), e))?;

    let sanitized = enforce_epistemic_and_egress_wall(raw_out.envelope, session.effective_egress_mode);
    let nonce = generate_csprng_nonce_128()
        .map_err(|e| ("CSPRNG_ERROR".to_string(), e.to_string()))?;
    let xml_context = render_cortex_context_xml(&nonce, &sanitized, params.token_budget)
        .map_err(|e| ("XML_ENVELOPE_ERROR".to_string(), e.to_string()))?;

    let total_latency_us = started.elapsed().as_micros() as u64;
    Ok(RecallContextResponse {
        xml_context,
        nonce,
        effective_egress_mode: session.effective_egress_mode.to_string(),
        bound_namespace: session.bound_namespace.clone(),
        matched_nodes: sanitized.active_nodes.len(),
        revoked_count: sanitized.revoked_decisions.len(),
        code_symbols_count: sanitized.code_symbols.len(),
        total_latency_us,
        code_db_latency_us: raw_out.code_db_latency_us,
    })
}

async fn handle_client_connection(stream: UnixStream, state: Arc<DaemonState>) {
    if verify_stream_peer_uid(&stream).is_err() {
        return;
    }

    let mut conn = FramedUdsConn::new(stream);
    let mut session: Option<AuthenticatedSession> = None;

    loop {
        let next_msg = match conn.recv_frame::<IpcRequest>().await {
            Ok(Some(req)) => req,
            Ok(None) | Err(_) => return,
        };

        match (&session, next_msg) {
            (None, IpcRequest::Hello(hello)) => match validate_hello_frame(&hello, &state) {
                Ok(verified) => {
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
            (Some(sess), IpcRequest::Status) => {
                let active_nodes = state
                    .backend
                    .active_node_count(&sess.bound_namespace)
                    .unwrap_or(0);
                let resp = IpcResponse::Status(DaemonStatusResponse {
                    version: state.config.expected_version.clone(),
                    schema_version: SCHEMA_VERSION.to_string(),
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

/// Run the `cortex serve` accept loop on an acquired `UnixListener` until `shutdown_flag`
/// is set or SIGINT/SIGTERM is received.
pub async fn serve_with_listener(
    listener: UnixListener,
    state: Arc<DaemonState>,
) -> io::Result<()> {
    if state.config.systemd_notify {
        let _ = notify_systemd_ready()?;
    }

    loop {
        if state.shutdown_flag.load(Ordering::SeqCst) {
            return Ok(());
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
                            return Ok(());
                        }
                        return Err(e);
                    }
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(25)) => {
                if state.shutdown_flag.load(Ordering::SeqCst) {
                    return Ok(());
                }
            }
        }
    }
}
