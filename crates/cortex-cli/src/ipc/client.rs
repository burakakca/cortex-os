//! Authenticated `0600` UDS `IpcClient` RPC transport (`0` socket modifications on error).

#![forbid(unsafe_code)]

use super::{
    compute_binary_build_hash, protocol::*, read_ws_cap_token_file, resolve_client_egress_mode,
    transport::FramedUdsConn, verify_stream_peer_uid, PROTOCOL_VERSION, SCHEMA_VERSION,
};
use crate::commands::common::resolve_cortex_home_dir;
use crate::neural_embed::artifacts::detect_expected_local_model_id;
use std::fs;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::UnixStream;

/// Minimum UDS read deadline for `IpcClient::adr_health` (`git ls-files` / `git log` / RO SQLite).
pub(crate) const MIN_ADR_HEALTH_RPC_TIMEOUT: Duration = Duration::from_secs(15);

/// Compute the bounded UDS read timeout for `IpcClient::adr_health` (`base.max(15 s)`).
#[inline]
pub(crate) fn effective_adr_health_timeout(base: Duration) -> Duration {
    base.max(MIN_ADR_HEALTH_RPC_TIMEOUT)
}

/// Hard upper bound on UDS `connect(2)` wait so offline or hung daemons fail fast even when
/// callers pass a longer RPC timeout (e.g., `1500 ms` for cold neural recalls).
pub const MAX_UDS_CONNECT_TIMEOUT: Duration = Duration::from_millis(200);

/// Compute the bounded UDS connect timeout (`rpc_timeout.min(200 ms)`).
#[inline]
pub fn effective_connect_timeout(rpc_timeout: Duration) -> Duration {
    rpc_timeout.min(MAX_UDS_CONNECT_TIMEOUT)
}

#[derive(Debug, Clone)]
pub struct ClientConnectOptions {
    pub socket_path: PathBuf,
    pub workspace_dir: PathBuf,
    pub requested_egress_mode: Option<String>,
    pub local_endpoint_verified: bool,
    pub origin_trace_id: Option<String>,
    pub timeout: Duration,
}

/// Classified UDS connect/handshake error so hook callers only fall back to stateless
/// offline mode when the daemon is genuinely offline (`NotFound` / `ConnectionRefused`).
#[derive(Debug)]
pub enum HookConnectError {
    DaemonOffline(io::Error),
    AuthOrProtocol(io::Error),
}

impl HookConnectError {
    #[inline]
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::DaemonOffline(e) | Self::AuthOrProtocol(e) => e,
        }
    }
}

/// Authenticated UDS IPC client.
/// Never deletes or alters `socket_path` on `ECONNREFUSED` or any failure.
pub struct IpcClient {
    conn: FramedUdsConn,
    ack: HelloAck,
    timeout: Duration,
}

impl IpcClient {
    /// Connect to `cortex serve` over `0600` UDS and authenticate using
    /// `cortex_core::ipc_auth::resolve_cortex_git_token_path`.
    pub async fn connect(opts: &ClientConnectOptions) -> io::Result<Self> {
        Self::connect_and_handshake(
            opts,
            cortex_core::ipc_auth::resolve_cortex_git_token_path,
        )
        .await
    }

    pub async fn connect_and_handshake<F>(
        opts: &ClientConnectOptions,
        resolve_git_token: F,
    ) -> io::Result<Self>
    where
        F: FnOnce(&Path) -> io::Result<(PathBuf, PathBuf)>,
    {
        Self::connect_and_handshake_classified(opts, resolve_git_token)
            .await
            .map_err(HookConnectError::into_io_error)
    }

    pub async fn connect_and_handshake_classified<F>(
        opts: &ClientConnectOptions,
        resolve_git_token: F,
    ) -> Result<Self, HookConnectError>
    where
        F: FnOnce(&Path) -> io::Result<(PathBuf, PathBuf)>,
    {
        let connect_deadline =
            tokio::time::Instant::now() + effective_connect_timeout(opts.timeout);
        // Verify `socket_path` is a non-symlink Unix socket BEFORE calling `connect(2)`.
        // On Linux (`net/unix/af_unix.c`), `connect(AF_UNIX)` on a non-socket inode (`!S_ISSOCK`)
        // returns `ECONNREFUSED`, which would otherwise be misclassified as `DaemonOffline` and
        // downgrade callers to stateless offline fallback.
        match fs::symlink_metadata(&opts.socket_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(HookConnectError::DaemonOffline(e));
            }
            Err(e) => return Err(HookConnectError::AuthOrProtocol(e)),
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_socket() => {
                return Err(HookConnectError::AuthOrProtocol(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "UDS path `{}` is not a non-symlink Unix socket",
                        opts.socket_path.display()
                    ),
                )));
            }
            Ok(_) => {}
        }
        // Connect and verify peer UID BEFORE walking `.git`, reading `ws_cap.token`, or hashing the binary.
        // On macOS, non-blocking `UnixStream::connect` against a stale `S_IFSOCK` inode can surface
        // `ENOTCONN` (`io::ErrorKind::NotConnected`) alongside `ECONNREFUSED`; treat connect-stage
        // `NotConnected` as `DaemonOffline` (non-socket/symlink inodes are already rejected above),
        // while keeping post-connect `verify_stream_peer_uid` errors strictly `AuthOrProtocol` so a
        // live daemon closing the stream never downgrades to stateless offline fallback.
        let stream = match tokio::time::timeout_at(connect_deadline, UnixStream::connect(&opts.socket_path)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::NotConnected
                ) =>
            {
                return Err(HookConnectError::DaemonOffline(e));
            }
            Ok(Err(e)) => return Err(HookConnectError::AuthOrProtocol(e)),
            Err(_) => return Err(HookConnectError::AuthOrProtocol(io::Error::new(io::ErrorKind::TimedOut, "UDS connect timed out"))),
        };
        verify_stream_peer_uid(&stream).map_err(HookConnectError::AuthOrProtocol)?;
        let (canon_repo_root, token_path) = resolve_git_token(&opts.workspace_dir).map_err(HookConnectError::AuthOrProtocol)?;
        let ws_cap_token = read_ws_cap_token_file(&token_path).map_err(HookConnectError::AuthOrProtocol)?;
        let effective_egress = resolve_client_egress_mode(opts.requested_egress_mode.as_deref(), opts.local_endpoint_verified);
        let local_model_id = detect_expected_local_model_id(&resolve_cortex_home_dir());
        let hello = HelloFrame {
            version: PROTOCOL_VERSION.to_string(),
            build_hash: compute_binary_build_hash().to_string(),
            schema_version: SCHEMA_VERSION.to_string(),
            model_id: local_model_id.to_string(),
            canonical_workspace_root: canon_repo_root.to_string_lossy().into_owned(),
            ws_cap_token,
            egress_mode: Some(effective_egress.to_string()),
            origin_trace_id: opts.origin_trace_id.clone(),
        };
        let handshake_deadline = tokio::time::Instant::now() + opts.timeout;
        Self::handshake_on_stream(stream, hello, opts.timeout, handshake_deadline)
            .await
            .map_err(HookConnectError::AuthOrProtocol)
    }

    pub async fn connect_with_custom_hello(
        socket_path: &Path,
        hello: HelloFrame,
        timeout: Duration,
    ) -> io::Result<Self> {
        let connect_deadline = tokio::time::Instant::now() + effective_connect_timeout(timeout);
        let handshake_deadline = tokio::time::Instant::now() + timeout;
        let stream = Self::connect_stream_before(socket_path, connect_deadline).await?;
        Self::handshake_on_stream(stream, hello, timeout, handshake_deadline).await
    }

    async fn connect_stream_before(
        socket_path: &Path,
        deadline: tokio::time::Instant,
    ) -> io::Result<UnixStream> {
        let stream = tokio::time::timeout_at(deadline, UnixStream::connect(socket_path))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDS connect timed out"))??;
        verify_stream_peer_uid(&stream)?;
        Ok(stream)
    }

    async fn handshake_on_stream(
        stream: UnixStream,
        hello: HelloFrame,
        timeout: Duration,
        deadline: tokio::time::Instant,
    ) -> io::Result<Self> {
        let mut conn = FramedUdsConn::new(stream);
        tokio::time::timeout_at(deadline, conn.send_frame(&IpcRequest::Hello(hello)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HELLO write timed out"))??;

        let resp = tokio::time::timeout_at(deadline, conn.recv_frame::<IpcResponse>())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HELLO ack timed out"))??
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "daemon closed stream on HELLO")
            })?;

        match resp {
            IpcResponse::Hello(ack) if ack.ok => Ok(Self { conn, ack, timeout }),
            IpcResponse::Hello(ack) => {
                let code = ack.error_code.as_deref().unwrap_or("AUTH_FAILED");
                let detail = ack.message.as_deref().unwrap_or("handshake failed");
                let msg = if code == "BUILD_HASH_MISMATCH" {
                    format!(
                        "HELLO rejected ({code}): {detail} [client={}] — run `cortex service restart` and reload any long-lived IDE MCP server (`cortex mcp-stdio`)",
                        crate::CORTEX_BUILD_VERSION
                    )
                } else {
                    format!("HELLO rejected ({code}): {detail}")
                };
                Err(io::Error::new(io::ErrorKind::PermissionDenied, msg))
            }
            IpcResponse::Error { code, message } => {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("HELLO error ({code}): {message}")))
            }
            other => Err(io::Error::new(io::ErrorKind::InvalidData, format!("unexpected response to HELLO: {other:?}"))),
        }
    }

    #[inline]
    pub fn hello_ack(&self) -> &HelloAck { &self.ack }

    async fn call_rpc(&mut self, req: IpcRequest, total_timeout: Duration) -> io::Result<IpcResponse> {
        let deadline = tokio::time::Instant::now() + total_timeout;
        tokio::time::timeout_at(deadline, self.conn.send_frame(&req))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC send timed out"))??;
        tokio::time::timeout_at(deadline, self.conn.recv_frame::<IpcResponse>())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC recv timed out"))??
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "daemon closed stream during RPC"))
    }

    pub async fn recall_context(
        &mut self,
        query: impl Into<String>,
        namespace: Option<String>,
        token_budget: usize,
    ) -> io::Result<RecallContextResponse> {
        self.recall_context_with_session(query, namespace, token_budget, None)
            .await
    }

    pub async fn recall_context_with_session(
        &mut self,
        query: impl Into<String>,
        namespace: Option<String>,
        token_budget: usize,
        session_id: Option<String>,
    ) -> io::Result<RecallContextResponse> {
        self.recall_context_with_paths(query, namespace, token_budget, session_id, Vec::new())
            .await
    }

    pub async fn recall_context_with_paths(
        &mut self,
        query: impl Into<String>,
        namespace: Option<String>,
        token_budget: usize,
        session_id: Option<String>,
        active_paths: Vec<String>,
    ) -> io::Result<RecallContextResponse> {
        self.recall_context_with_session_and_epoch(
            query,
            namespace,
            token_budget,
            session_id,
            None,
            active_paths,
        )
        .await
    }

    pub async fn recall_context_with_session_and_epoch(
        &mut self,
        query: impl Into<String>,
        namespace: Option<String>,
        token_budget: usize,
        session_id: Option<String>,
        compaction_epoch: Option<String>,
        active_paths: Vec<String>,
    ) -> io::Result<RecallContextResponse> {
        self.recall_context_request(RecallContextRequest {
            query: query.into(),
            namespace,
            token_budget,
            session_id,
            active_paths,
            compaction_epoch,
            session_bootstrap: false,
        })
        .await
    }

    pub async fn recall_context_bootstrap(
        &mut self,
        namespace: Option<String>,
        token_budget: usize,
        session_id: Option<String>,
        compaction_epoch: Option<String>,
    ) -> io::Result<RecallContextResponse> {
        self.recall_context_request(RecallContextRequest {
            query: String::new(),
            namespace,
            token_budget,
            session_id,
            active_paths: Vec::new(),
            compaction_epoch,
            session_bootstrap: true,
        })
        .await
    }

    async fn recall_context_request(
        &mut self,
        payload: RecallContextRequest,
    ) -> io::Result<RecallContextResponse> {
        let req = IpcRequest::RecallContext(payload);
        match self.call_rpc(req, self.timeout).await? {
            IpcResponse::RecallContext(out) => Ok(out),
            IpcResponse::Error { code, message } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("recall_context failed ({code}): {message}"),
            )),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected recall_context response: {other:?}"),
            )),
        }
    }

    pub async fn status(&mut self) -> io::Result<DaemonStatusResponse> {
        match self.call_rpc(IpcRequest::Status, self.timeout).await? {
            IpcResponse::Status(st) => Ok(st),
            IpcResponse::Error { code, message } => {
                Err(io::Error::other(format!("status failed ({code}): {message}")))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected status response: {other:?}"),
            )),
        }
    }

    pub async fn steelman_challenge(
        &mut self,
        req: SteelmanRequest,
    ) -> io::Result<SteelmanResponse> {
        match self.call_rpc(IpcRequest::SteelmanChallenge(req), self.timeout).await? {
            IpcResponse::SteelmanChallenge(out) => Ok(out),
            IpcResponse::Error { code, message } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("steelman_challenge failed ({code}): {message}"),
            )),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected steelman_challenge response: {other:?}"),
            )),
        }
    }

    pub async fn teach_rule(&mut self, req: TeachRuleRequest) -> io::Result<TeachRuleResponse> {
        match self.call_rpc(IpcRequest::TeachRule(req), self.timeout).await? {
            IpcResponse::TeachRule(out) => Ok(out),
            IpcResponse::Error { code, message } => {
                let kind = if code.contains("PERMISSION_DENIED") || code.contains("BOLA") {
                    io::ErrorKind::PermissionDenied
                } else {
                    io::ErrorKind::InvalidInput
                };
                Err(io::Error::new(
                    kind,
                    format!("PermissionDenied ({code}): {message}"),
                ))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected teach_rule response: {other:?}"),
            )),
        }
    }

    pub async fn socratic_explain(&mut self, req: SocraticRequest) -> io::Result<SocraticResponse> {
        match self.call_rpc(IpcRequest::SocraticExplain(req), self.timeout).await? {
            IpcResponse::SocraticExplain(out) => Ok(out),
            IpcResponse::Error { code, message } => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("socratic_explain failed ({code}): {message}"),
            )),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected socratic_explain response: {other:?}"),
            )),
        }
    }

    pub async fn request_access(
        &mut self,
        req: RequestAccessRequest,
    ) -> io::Result<RequestAccessResponse> {
        match self.call_rpc(IpcRequest::RequestAccess(req), self.timeout).await? {
            IpcResponse::RequestAccess(out) => Ok(out),
            IpcResponse::Error { code, message } => {
                let kind = if code.contains("PERMISSION_DENIED")
                    || code.contains("NON_GRANTABLE")
                    || code.contains("MANAGED_BY_CORTEX_UPGRADE")
                    || code.contains("TAMPER")
                    || code.contains("BREAK_GLASS")
                {
                    io::ErrorKind::PermissionDenied
                } else if code.contains("INVALID_PARAMS") {
                    io::ErrorKind::InvalidInput
                } else {
                    io::ErrorKind::Other
                };
                Err(io::Error::new(kind, format!("{code}: {message}")))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected request_access response: {other:?}"),
            )),
        }
    }

    pub async fn ingest_transcript(
        &mut self,
        req: IngestTranscriptRequest,
    ) -> io::Result<IngestTranscriptResponse> {
        match self.call_rpc(IpcRequest::IngestTranscript(req), self.timeout).await? {
            IpcResponse::IngestTranscript(out) => Ok(out),
            IpcResponse::Error { code, message } => Err(io::Error::other(format!(
                "ingest_transcript failed ({code}): {message}"
            ))),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected ingest_transcript response: {other:?}"),
            )),
        }
    }

    pub async fn run_scip(&mut self, req: RunScipRequest) -> io::Result<RunScipResponse> {
        let effective_secs = req
            .timeout_secs
            .unwrap_or(crate::scip_runner::DEFAULT_SCIP_TIMEOUT.as_secs())
            .clamp(
                crate::scip_runner::MIN_SCIP_TIMEOUT_SECS,
                crate::scip_runner::MAX_SCIP_TIMEOUT_SECS,
            );
        let scip_rpc_timeout = self
            .timeout
            .max(Duration::from_secs(effective_secs.saturating_add(15)));
        match self.call_rpc(IpcRequest::RunScip(req), scip_rpc_timeout).await? {
            IpcResponse::RunScip(out) => Ok(out),
            IpcResponse::Error { code, message } => {
                let kind = if code.contains("PERMISSION_DENIED")
                    || code.contains("BOLA")
                    || code.contains("TAMPER")
                {
                    io::ErrorKind::PermissionDenied
                } else {
                    io::ErrorKind::Other
                };
                Err(io::Error::new(
                    kind,
                    format!("run_scip failed ({code}): {message}"),
                ))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected run_scip response: {other:?}"),
            )),
        }
    }

    pub async fn adr_health(&mut self, req: AdrHealthRequest) -> io::Result<AdrHealthResponse> {
        let rpc_timeout = effective_adr_health_timeout(self.timeout);
        match self.call_rpc(IpcRequest::AdrHealth(req), rpc_timeout).await? {
            IpcResponse::AdrHealth(out) => Ok(out),
            IpcResponse::Error { code, message } => {
                let kind = if code.contains("PERMISSION_DENIED")
                    || code.contains("BOLA")
                    || code.contains("TAMPER")
                    || code.contains("EGRESS_DENIED")
                {
                    io::ErrorKind::PermissionDenied
                } else if code.contains("USAGE")
                    || code.contains("INVALID_PARAMS")
                    || code.contains("INVALID_REQUEST")
                {
                    io::ErrorKind::InvalidInput
                } else {
                    io::ErrorKind::Other
                };
                Err(io::Error::new(
                    kind,
                    format!("adr_health failed ({code}): {message}"),
                ))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected adr_health response: {other:?}"),
            )),
        }
    }

    pub async fn send_raw_request(&mut self, req: IpcRequest) -> io::Result<IpcResponse> {
        self.call_rpc(req, self.timeout).await
    }

    pub async fn request_shutdown(&mut self) -> io::Result<()> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        tokio::time::timeout_at(deadline, self.conn.send_frame(&IpcRequest::Shutdown))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "shutdown send timed out"))??;
        match tokio::time::timeout_at(deadline, self.conn.recv_frame::<IpcResponse>()).await {
            Ok(Ok(Some(IpcResponse::Error { code, message }))) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("shutdown failed ({code}): {message}"),
            )),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_init::build_tokio_runtime;
    use std::os::unix::fs::DirBuilderExt;
    use std::time::Instant;

    #[test]
    fn connect_deadline_caps_at_200ms_and_preserves_shorter_timeouts() {
        assert_eq!(MAX_UDS_CONNECT_TIMEOUT, Duration::from_millis(200));
        assert_eq!(
            effective_connect_timeout(Duration::from_millis(1500)),
            Duration::from_millis(200)
        );
        assert_eq!(
            effective_connect_timeout(Duration::from_millis(200)),
            Duration::from_millis(200)
        );
        assert_eq!(
            effective_connect_timeout(Duration::from_millis(50)),
            Duration::from_millis(50)
        );
        assert_eq!(
            effective_adr_health_timeout(Duration::from_secs(5)),
            Duration::from_secs(15)
        );
        assert_eq!(
            effective_adr_health_timeout(Duration::from_secs(30)),
            Duration::from_secs(30)
        );
    }

    #[test]
    fn offline_stale_and_hung_uds_connect_fail_within_250ms_despite_1500ms_rpc_timeout() {
        let base_tmp = if Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let dir = base_tmp.join(format!("cx-c-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .expect("mkdir temp dir");

        let rt = build_tokio_runtime(1).expect("build tokio runtime");
        rt.block_on(async {
            // 1. Missing socket path fails fast as DaemonOffline well under 250 ms.
            let missing_sock = dir.join("missing.sock");
            let opts = ClientConnectOptions {
                socket_path: missing_sock.clone(),
                workspace_dir: dir.clone(),
                requested_egress_mode: None,
                local_endpoint_verified: false,
                origin_trace_id: None,
                timeout: Duration::from_millis(1500),
            };
            let t0 = Instant::now();
            let err = IpcClient::connect_and_handshake_classified(&opts, |_| {
                panic!("git token resolver must not run when daemon is offline")
            })
            .await
            .err()
            .expect("missing socket must fail");
            assert!(
                matches!(err, HookConnectError::DaemonOffline(_)),
                "expected DaemonOffline, got {err:?}"
            );
            assert!(
                t0.elapsed() <= Duration::from_millis(250),
                "missing UDS connect exceeded 250 ms: {:?}",
                t0.elapsed()
            );

            // 2. Stale unbound socket inode fails fast as DaemonOffline well under 250 ms
            //    and leaves the socket path untouched.
            let stale_sock = dir.join("stale.sock");
            {
                let listener = tokio::net::UnixListener::bind(&stale_sock).expect("bind listener");
                drop(listener);
            }
            assert!(stale_sock.exists(), "dropped listener leaves stale socket inode");
            // Wait out any transient macOS non-atomic socket()/FIOCLEX FD inheritance by parallel
            // test subprocesses so `stale_sock` is deterministically `ConnectionRefused` before probe.
            for _ in 0..100 {
                if std::os::unix::net::UnixStream::connect(&stale_sock)
                    .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let stale_opts = ClientConnectOptions {
                socket_path: stale_sock.clone(),
                ..opts.clone()
            };
            let t1 = Instant::now();
            let stale_err = IpcClient::connect_and_handshake_classified(&stale_opts, |_| {
                panic!("git token resolver must not run on ECONNREFUSED")
            })
            .await
            .err()
            .expect("stale socket must fail");
            assert!(
                matches!(stale_err, HookConnectError::DaemonOffline(_)),
                "expected DaemonOffline on stale socket, got {stale_err:?}"
            );
            assert!(
                t1.elapsed() <= Duration::from_millis(250),
                "stale UDS connect exceeded 250 ms: {:?}",
                t1.elapsed()
            );
            assert!(stale_sock.exists(), "client must never unlink stale socket");

            // 3. Hung connect future capped by effective_connect_timeout(1500ms) times out in <= 250ms.
            let deadline =
                tokio::time::Instant::now() + effective_connect_timeout(Duration::from_millis(1500));
            let t2 = Instant::now();
            let res = tokio::time::timeout_at(deadline, std::future::pending::<io::Result<()>>())
                .await;
            let elapsed = t2.elapsed();
            assert!(res.is_err(), "hung connect must time out at capped deadline");
            assert!(
                elapsed >= Duration::from_millis(180) && elapsed <= Duration::from_millis(250),
                "capped connect deadline fired outside [180ms, 250ms]: {elapsed:?}"
            );
        });

        let _ = fs::remove_dir_all(&dir);
    }
}