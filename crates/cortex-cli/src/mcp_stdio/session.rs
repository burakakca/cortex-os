//! Persistent authenticated UDS session cache for `cortex mcp-stdio`.
//!
//! Strictly keys the cached [`IpcClient`] by `(socket_path, workspace_dir, egress_mode,
//! local_endpoint_verified, effective_origin_trace_id)` so parent and subagent calls never share
//! a daemon `HELLO` session (`ADR-0027`), unconditionally drops the connection on any transport
//! or timeout error to prevent framing desynchronization, and restricts automatic reconnect
//! retries strictly to idempotent read-only tools.

#![forbid(unsafe_code)]

use super::McpBridgeConfig;
use crate::ipc::{ClientConnectOptions, HookConnectError, IpcClient};
use std::future::Future;
use std::io;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionKey {
    socket_path: PathBuf,
    workspace_dir: PathBuf,
    egress_mode: String,
    local_endpoint_verified: bool,
    origin_trace_id: Option<String>,
}

impl SessionKey {
    fn from_call(cfg: &McpBridgeConfig, req_origin_trace: Option<&str>) -> Self {
        let ws_chain_ok = cortex_core::verify_no_symlink_chain_full(&cfg.workspace_dir).is_ok();
        let ws_for_probe = if ws_chain_ok {
            std::fs::canonicalize(&cfg.workspace_dir)
                .unwrap_or_else(|_| cfg.workspace_dir.clone())
        } else {
            cfg.workspace_dir.clone()
        };
        let live_local_verified = cfg.local_endpoint_verified
            || (ws_chain_ok && crate::ipc::verify_local_endpoint_from_config(&ws_for_probe));
        let egress_mode = crate::ipc::resolve_client_egress_mode(
            cfg.env_egress_mode.as_deref(),
            live_local_verified,
        );
        Self {
            socket_path: cfg.socket_path.clone(),
            workspace_dir: cfg.workspace_dir.clone(),
            egress_mode: egress_mode.to_string(),
            local_endpoint_verified: live_local_verified,
            origin_trace_id: cfg.effective_origin_trace_id(req_origin_trace),
        }
    }

    fn to_connect_options(&self, cfg: &McpBridgeConfig) -> ClientConnectOptions {
        ClientConnectOptions {
            socket_path: self.socket_path.clone(),
            workspace_dir: self.workspace_dir.clone(),
            requested_egress_mode: Some(self.egress_mode.clone()),
            local_endpoint_verified: self.local_endpoint_verified,
            origin_trace_id: self.origin_trace_id.clone(),
            timeout: cfg.rpc_timeout,
        }
    }
}

/// Returns `true` when `err` indicates a broken, closed, timed-out, or desynchronized UDS stream
/// rather than a synchronized daemon application-level RPC error (`PermissionDenied`, `InvalidInput`).
pub(crate) fn is_transport_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::InvalidData
            | io::ErrorKind::WouldBlock
    )
}

/// Returns `true` strictly for pre-response stale-socket errors (`BrokenPipe`, `ConnectionReset`,
/// `UnexpectedEof`) — excluding `TimedOut` so heavy read-only RPCs never retry on timeout.
pub(crate) fn is_pre_response_stale_socket_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
    )
}

/// Single-slot authenticated UDS session cache scoped strictly by `(socket, workspace, egress, origin_trace)`.
#[derive(Default)]
pub(crate) struct McpUdsSessionPool {
    cached: Option<(SessionKey, IpcClient)>,
}

impl McpUdsSessionPool {
    pub(crate) fn new() -> Self {
        Self { cached: None }
    }

    #[cfg(test)]
    pub(crate) fn is_cached(&self) -> bool {
        self.cached.is_some()
    }

    async fn take_or_connect(
        &mut self,
        cfg: &McpBridgeConfig,
        req_origin_trace: Option<&str>,
    ) -> Result<(SessionKey, IpcClient, bool), HookConnectError> {
        let key = SessionKey::from_call(cfg, req_origin_trace);
        if let Some((cached_key, client)) = self.cached.take()
            && cached_key == key
        {
            return Ok((key, client, true));
        }
        let opts = key.to_connect_options(cfg);
        let client = IpcClient::connect_and_handshake_classified(
            &opts,
            cortex_core::ipc_auth::resolve_cortex_git_token_path,
        )
        .await?;
        Ok((key, client, false))
    }

    fn return_if_healthy(&mut self, key: SessionKey, client: IpcClient, err_opt: Option<&io::Error>) {
        if err_opt.is_none_or(|e| !is_transport_error(e)) {
            self.cached = Some((key, client));
        }
    }

    async fn call_idempotent_with_retry_pred<T, F, Fut>(
        &mut self,
        cfg: &McpBridgeConfig,
        req_origin_trace: Option<&str>,
        retry_on: fn(&io::Error) -> bool,
        mut op: F,
    ) -> Result<io::Result<T>, HookConnectError>
    where
        F: FnMut(IpcClient) -> Fut,
        Fut: Future<Output = (IpcClient, io::Result<T>)>,
    {
        let (key, client, reused) = self.take_or_connect(cfg, req_origin_trace).await?;
        let (client, first_res) = op(client).await;
        match first_res {
            Ok(val) => {
                self.return_if_healthy(key, client, None);
                Ok(Ok(val))
            }
            Err(err) if reused && retry_on(&err) => {
                // Drop stale socket and retry once on a fresh UDS connection.
                drop(client);
                let opts = key.to_connect_options(cfg);
                let fresh = IpcClient::connect_and_handshake_classified(
                    &opts,
                    cortex_core::ipc_auth::resolve_cortex_git_token_path,
                )
                .await?;
                let (fresh, res) = op(fresh).await;
                self.return_if_healthy(key, fresh, res.as_ref().err());
                Ok(res)
            }
            Err(err) => {
                self.return_if_healthy(key, client, Some(&err));
                Ok(Err(err))
            }
        }
    }

    /// Execute an idempotent read-only RPC over a cached session, reconnecting and retrying ONCE
    /// if a previously cached socket hits a transport/EOF/timeout error.
    pub(crate) async fn call_idempotent<T, F, Fut>(
        &mut self,
        cfg: &McpBridgeConfig,
        req_origin_trace: Option<&str>,
        op: F,
    ) -> Result<io::Result<T>, HookConnectError>
    where
        F: FnMut(IpcClient) -> Fut,
        Fut: Future<Output = (IpcClient, io::Result<T>)>,
    {
        self.call_idempotent_with_retry_pred(cfg, req_origin_trace, is_transport_error, op)
            .await
    }

    /// Execute a heavy idempotent read-only RPC (`cortex_adr_health`), retrying once strictly on
    /// pre-response stale-socket errors (`BrokenPipe`/`ConnectionReset`/`UnexpectedEof`) and
    /// never retrying on `TimedOut` (while still evicting the timed-out socket from the pool).
    pub(crate) async fn call_idempotent_no_timeout_retry<T, F, Fut>(
        &mut self,
        cfg: &McpBridgeConfig,
        req_origin_trace: Option<&str>,
        op: F,
    ) -> Result<io::Result<T>, HookConnectError>
    where
        F: FnMut(IpcClient) -> Fut,
        Fut: Future<Output = (IpcClient, io::Result<T>)>,
    {
        self.call_idempotent_with_retry_pred(
            cfg,
            req_origin_trace,
            is_pre_response_stale_socket_error,
            op,
        )
        .await
    }

    /// Execute a mutating RPC (`cortex_teach_rule`, `cortex_request_access`) over a cached session.
    /// Never retries automatically after sending a frame so transport drops cannot duplicate writes;
    /// unconditionally evicts the cached socket on any transport/timeout error.
    pub(crate) async fn call_mutating<T, F, Fut>(
        &mut self,
        cfg: &McpBridgeConfig,
        req_origin_trace: Option<&str>,
        op: F,
    ) -> Result<io::Result<T>, HookConnectError>
    where
        F: FnOnce(IpcClient) -> Fut,
        Fut: Future<Output = (IpcClient, io::Result<T>)>,
    {
        let (key, client, _reused) = self.take_or_connect(cfg, req_origin_trace).await?;
        let (client, res) = op(client).await;
        self.return_if_healthy(key, client, res.as_ref().err());
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn session_key_isolates_subagent_traces_and_classifies_transport_errors() {
        let cfg = McpBridgeConfig {
            socket_path: PathBuf::from("/tmp/cortex.sock"),
            workspace_dir: PathBuf::from("/tmp/ws"),
            env_egress_mode: Some("cloud_llm".to_string()),
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(5),
        };
        let parent_key = SessionKey::from_call(&cfg, None);
        let sub_a = SessionKey::from_call(&cfg, Some("sub-trace-a"));
        let sub_b = SessionKey::from_call(&cfg, Some("sub-trace-b"));
        assert_ne!(parent_key, sub_a);
        assert_ne!(sub_a, sub_b);

        assert!(!McpUdsSessionPool::new().is_cached());
        assert!(is_transport_error(&io::Error::new(io::ErrorKind::TimedOut, "timeout")));
        assert!(is_transport_error(&io::Error::new(io::ErrorKind::BrokenPipe, "eof")));
        assert!(is_transport_error(&io::Error::new(io::ErrorKind::UnexpectedEof, "eof")));
        assert!(!is_transport_error(&io::Error::new(io::ErrorKind::PermissionDenied, "denied")));
        assert!(!is_transport_error(&io::Error::new(io::ErrorKind::InvalidInput, "bad args")));

        // Heavy idempotent RPCs (`cortex_adr_health`) retry strictly on pre-response stale sockets,
        // never on `TimedOut`.
        assert!(is_pre_response_stale_socket_error(&io::Error::new(
            io::ErrorKind::BrokenPipe,
            "broken"
        )));
        assert!(is_pre_response_stale_socket_error(&io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset"
        )));
        assert!(is_pre_response_stale_socket_error(&io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "eof"
        )));
        assert!(!is_pre_response_stale_socket_error(&io::Error::new(
            io::ErrorKind::TimedOut,
            "timeout"
        )));
        assert!(!is_pre_response_stale_socket_error(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "denied"
        )));
    }

    #[test]
    fn adr_health_timeout_on_cached_pool_never_retries_and_evicts_socket() {
        use crate::commands::common::resolve_workspace_namespace;
        use crate::ipc::{
            HelloAck, IpcResponse, RecallContextResponse, compute_binary_build_hash,
            ensure_ws_cap_token_at_path,
        };
        use crate::mcp_stdio::dispatch::handle_mcp_request_with_session_and_hash_probe;
        use crate::mcp_stdio::JSONRPC_INTERNAL_ERROR;
        use crate::runtime_init::build_tokio_runtime;
        use serde_json::{Value, json};
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::fs::DirBuilderExt;
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let base_tmp = if std::path::Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = base_tmp.join(format!("cx-sess-to-{}", &nonce[..10]));
        let _ = std::fs::remove_dir_all(&root);
        let ws = root.join("ws");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(ws.join(".git/cortex"))
            .unwrap();
        let canon_ws = std::fs::canonicalize(&ws).unwrap();
        let tok_path = canon_ws.join(".git/cortex/ws_cap.token");
        let _ = ensure_ws_cap_token_at_path(&tok_path).unwrap();
        let ns = resolve_workspace_namespace(&canon_ws, None);

        let sock_path = root.join("slow.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind slow uds");
        listener.set_nonblocking(true).unwrap();
        let adr_health_calls = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let calls_srv = Arc::clone(&adr_health_calls);
        let stop_srv = Arc::clone(&stop_flag);
        let ns_srv = ns.clone();

        let srv_thread = std::thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_srv.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let calls = Arc::clone(&calls_srv);
                        let stop = Arc::clone(&stop_srv);
                        let ns_local = ns_srv.clone();
                        workers.push(std::thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                            let mut w = stream.try_clone().unwrap();
                            let mut reader = BufReader::new(stream);
                            let mut line = String::new();
                            while !stop.load(Ordering::SeqCst) {
                                line.clear();
                                match reader.read_line(&mut line) {
                                    Ok(0) => break,
                                    Ok(_) => {
                                        let req: Value =
                                            serde_json::from_str(&line).unwrap_or(Value::Null);
                                        match req.get("op").and_then(Value::as_str) {
                                            Some("hello") => {
                                                let ack = IpcResponse::Hello(HelloAck {
                                                    ok: true,
                                                    effective_egress_mode: "cloud_llm".to_string(),
                                                    bound_namespace: ns_local.clone(),
                                                    error_code: None,
                                                    message: None,
                                                    active_model_id: Some(
                                                        "deterministic-hash-v1".to_string(),
                                                    ),
                                                });
                                                let mut s = serde_json::to_string(&ack).unwrap();
                                                s.push('\n');
                                                let _ = w.write_all(s.as_bytes());
                                            }
                                            Some("recall_context") => {
                                                let resp = IpcResponse::RecallContext(
                                                    RecallContextResponse {
                                                        xml_context: "<cortex_context_test />"
                                                            .to_string(),
                                                        nonce: "test".to_string(),
                                                        effective_egress_mode: "cloud_llm"
                                                            .to_string(),
                                                        bound_namespace: ns_local.clone(),
                                                        matched_nodes: 0,
                                                        revoked_count: 0,
                                                        code_symbols_count: 0,
                                                        active_grants_count: 0,
                                                        dedup_suppressed_tokens: 0,
                                                        total_latency_us: 1,
                                                        code_db_latency_us: 0,
                                                        code_db_timed_out: false,
                                                        code_db_timeout_cause: None,
                                                        scip_aug_us: 0,
                                                        scip_aug_timed_out: false,
                                                        code_db_stats_complete: None,
                                                        code_db_path_stats_state: None,
                                                        cache_hit: false,
                                                        chatter_abstained: false,
                                                    },
                                                );
                                                let mut s = serde_json::to_string(&resp).unwrap();
                                                s.push('\n');
                                                let _ = w.write_all(s.as_bytes());
                                            }
                                            Some("adr_health") => {
                                                calls.fetch_add(1, Ordering::SeqCst);
                                                // Stay silent until test finishes (exceeds 15s deadline).
                                                while !stop.load(Ordering::SeqCst) {
                                                    std::thread::sleep(Duration::from_millis(50));
                                                }
                                                break;
                                            }
                                            _ => break,
                                        }
                                    }
                                    Err(e)
                                        if matches!(
                                            e.kind(),
                                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for t in workers {
                let _ = t.join();
            }
        });

        let cfg = McpBridgeConfig {
            socket_path: sock_path,
            workspace_dir: canon_ws,
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_millis(120),
        };
        let rt = build_tokio_runtime(1).expect("tokio rt");
        rt.block_on(async move {
            let mut pool = McpUdsSessionPool::new();
            // Warm the pool so the subsequent call runs on a `reused=true` cached socket.
            let warm = handle_mcp_request_with_session_and_hash_probe(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": "recall_context", "arguments": { "query": "warmup" } }
                }),
                &cfg,
                Some(&mut pool),
                || Ok(compute_binary_build_hash().to_string()),
            )
            .await
            .expect("warmup");
            assert!(warm.get("error").is_none(), "warmup failed: {warm}");
            assert!(pool.is_cached(), "pool must hold cached socket before timeout");

            // Invoke `call_idempotent_no_timeout_retry` directly with `send_raw_request` (`120 ms`
            // timeout) so the test proves real cached-socket `TimedOut` non-retry, eviction, and
            // `TimedOut` JSON-RPC mapping without blocking `cargo test` for 15 seconds.
            let rpc_res = pool
                .call_idempotent_no_timeout_retry(&cfg, None, |mut client| async move {
                    let res = client
                        .send_raw_request(crate::ipc::IpcRequest::AdrHealth(
                            crate::ipc::AdrHealthRequest::default(),
                        ))
                        .await;
                    (client, res)
                })
                .await
                .expect("cached socket connected");
            let err = rpc_res.expect_err("hung server must time out");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);

            let rep = crate::mcp_stdio::adr_health_args::adr_health_uds_error_to_jsonrpc(
                json!(2),
                &err,
                &cfg,
            );
            assert_eq!(rep["error"]["code"], JSONRPC_INTERNAL_ERROR, "{rep}");
            assert_eq!(rep["error"]["data"]["code"], json!("TimedOut"), "{rep}");
            assert_eq!(
                adr_health_calls.load(Ordering::SeqCst),
                1,
                "cortex_adr_health MUST NOT retry on TimedOut"
            );
            assert!(
                !pool.is_cached(),
                "timed-out socket must be evicted from pool"
            );
        });

        stop_flag.store(true, Ordering::SeqCst);
        let _ = srv_thread.join();
        let _ = std::fs::remove_dir_all(&root);
    }
}
