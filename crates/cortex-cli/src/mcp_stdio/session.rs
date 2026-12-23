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

    /// Execute an idempotent read-only RPC over a cached session, reconnecting and retrying ONCE
    /// if a previously cached socket hits a transport/EOF/timeout error.
    pub(crate) async fn call_idempotent<T, F, Fut>(
        &mut self,
        cfg: &McpBridgeConfig,
        req_origin_trace: Option<&str>,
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
            Err(err) if reused && is_transport_error(&err) => {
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
    }
}
