//! Loopback-only hardened HTTP/1.1 server for `cortex ui` (`127.0.0.1` bind, 64 KiB cap,
//! active connection cap, DNS-rebinding `Host` guard, `X-Cortex-CSRF`/Bearer auth on ALL `/api/*`,
//! strict CSP/CORP/Referrer-Policy, and WebAuthn Level 2 / `/dev/tty` PIN HITL — `#8`, `#9`, `#10`).

#![forbid(unsafe_code)]

mod parser;
mod routes;

pub use parser::{MAX_HTTP_REQUEST_BYTES, STRICT_CSP_HEADER};

use crate::ipc::peer_process::inspect_current_process_origin_trace;
use crate::ipc::{constant_time_eq, workspace_namespace_from_token_path};
use crate::serve::rpc_admin::{has_controlling_tty, PromoteChallengeStore};
use crate::serve::CortexCoreBackend;
use parser::{
    extract_api_token, is_allowed_host, is_allowed_origin, read_bounded_http_request,
    write_json_err, write_json_err_async,
};
use routes::{handle_get_route, handle_post_route};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio::net::{TcpListener, TcpStream};

pub const MAX_ACTIVE_UI_CONNECTIONS: usize = 64;
pub const UI_OVERLOAD_503_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_UI_OVERLOAD_RESPONDERS: usize = 64;

fn spawn_overload_503_responder<W>(
    mut stream: W,
    overload_responders: &Arc<AtomicUsize>,
    timeout: Duration,
) -> bool
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let Some(ov_guard) =
        ActiveConnGuard::try_acquire(overload_responders, MAX_UI_OVERLOAD_RESPONDERS)
    else {
        return false;
    };
    tokio::spawn(async move {
        let _ov_guard = ov_guard;
        let _ = tokio::time::timeout(
            timeout,
            write_json_err_async(
                &mut stream,
                503,
                "Service Unavailable",
                "CONNECTION_LIMIT",
                "active UI connection cap reached",
            ),
        )
        .await;
    });
    true
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl ActiveConnGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(Arc::clone(counter))),
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone)]
pub struct UiServerConfig {
    pub host: String,
    pub port: u16,
    pub cortex_db_path: PathBuf,
    pub events_db_path: Option<PathBuf>,
    pub workspace_root: PathBuf,
    pub webauthn_store_path: Option<PathBuf>,
    pub authorized_namespace: Option<String>,
    pub local_endpoint_verified: bool,
}

pub struct UiServerHandle {
    pub bound_addr: SocketAddr,
    pub csrf_token: String,
    pub shutdown: Arc<AtomicBool>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl UiServerHandle {
    pub fn signal_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    pub async fn wait(self) {
        let _ = self.join_handle.await;
    }
}

pub(crate) struct UiSharedState {
    pub(crate) config: UiServerConfig,
    pub(crate) bound_port: u16,
    pub(crate) csrf_token: String,
    pub(crate) authorized_namespace: String,
    pub(crate) has_controlling_tty: bool,
    pub(crate) challenges: PromoteChallengeStore,
    backend_slot: Mutex<Option<Arc<CortexCoreBackend>>>,
}

/// Validate that `host` is strictly loopback (`127.0.0.1`, `localhost`, or `::1`) and return `SocketAddr`.
pub fn validate_loopback_bind_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bare.parse::<IpAddr>()
        && ip.is_loopback()
    {
        return Ok(SocketAddr::new(ip, port));
    }
    Err(format!(
        "refusing non-loopback UI bind host '{host}'; only 127.0.0.1 / localhost / ::1 are permitted"
    ))
}

fn generate_csrf_token_256_hex() -> io::Result<String> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/urandom")?;
    let mut bytes = [0u8; 32];
    f.read_exact(&mut bytes)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn resolve_ui_authorized_namespace(config: &UiServerConfig) -> String {
    if let Some(ns) = config
        .authorized_namespace
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ns.to_string();
    }
    if let Ok((_root, tok_path)) =
        cortex_core::ipc_auth::resolve_cortex_git_token_path(&config.workspace_root)
        && let Ok(ns) = workspace_namespace_from_token_path(&tok_path)
    {
        return ns;
    }
    let canon = fs::canonicalize(&config.workspace_root)
        .unwrap_or_else(|_| config.workspace_root.clone());
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-ws-fallback-v3.3:");
    h.update(canon.to_string_lossy().as_bytes());
    let hex = h.finalize().to_hex();
    format!("ws:{}", &hex.as_str()[..32])
}

pub async fn start_ui_server(
    config: UiServerConfig,
    backend_opt: Option<Arc<CortexCoreBackend>>,
) -> Result<UiServerHandle, String> {
    if inspect_current_process_origin_trace().is_some() {
        return Err(
            "SelfCorroborationForbidden: subagent session carrying CORTEX_ORIGIN_TRACE_ID cannot start cortex ui"
                .to_string(),
        );
    }
    let bind_addr = validate_loopback_bind_addr(&config.host, config.port)?;
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed binding UI listener on {bind_addr}: {e}"))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| format!("failed reading UI local_addr: {e}"))?;
    let csrf_token =
        generate_csrf_token_256_hex().map_err(|e| format!("failed generating CSRF token: {e}"))?;
    let authorized_namespace = resolve_ui_authorized_namespace(&config);

    // Print the 256-bit CSRF bootstrap token ONLY to operator stdout (never in HTTP responses).
    println!("Cortex UI listening on http://127.0.0.1:{}", bound_addr.port());
    println!("Cortex UI CSRF Token (X-Cortex-CSRF): {csrf_token}");

    let shutdown = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(UiSharedState {
        config,
        bound_port: bound_addr.port(),
        csrf_token: csrf_token.clone(),
        authorized_namespace,
        has_controlling_tty: has_controlling_tty(),
        challenges: PromoteChallengeStore::new(),
        backend_slot: Mutex::new(backend_opt),
    });
    let active_conns = Arc::new(AtomicUsize::new(0));
    let overload_responders = Arc::new(AtomicUsize::new(0));

    let sd_flag = Arc::clone(&shutdown);
    let join_handle = tokio::spawn(async move {
        loop {
            if sd_flag.load(Ordering::SeqCst) {
                break;
            }
            tokio::select! {
                res = listener.accept() => {
                    if let Ok((stream, _peer)) = res {
                        match ActiveConnGuard::try_acquire(&active_conns, MAX_ACTIVE_UI_CONNECTIONS) {
                            Some(guard) => {
                                let st = Arc::clone(&shared);
                                tokio::spawn(async move {
                                    let _guard = guard;
                                    handle_http_connection(stream, st).await;
                                });
                            }
                            None => {
                                // Never await a 503 write inline in accept() (`M13`): spawn a bounded
                                // short-timeout responder task so a stalled 65th peer cannot stall accept().
                                let _ = spawn_overload_503_responder(
                                    stream,
                                    &overload_responders,
                                    UI_OVERLOAD_503_TIMEOUT,
                                );
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
        }
    });

    Ok(UiServerHandle {
        bound_addr,
        csrf_token,
        shutdown,
        join_handle,
    })
}

pub(crate) fn get_or_open_backend(shared: &UiSharedState) -> Result<Arc<CortexCoreBackend>, String> {
    let mut guard = shared.backend_slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref b) = *guard {
        return Ok(Arc::clone(b));
    }
    let parent = shared
        .config
        .cortex_db_path
        .parent()
        .ok_or("cortex.sqlite missing parent")?;
    let cortex_home = crate::commands::common::resolve_cortex_home_dir();
    let engine = CortexCoreBackend::open_daemon_engine(
        &cortex_home,
        &shared.config.cortex_db_path,
        Some(&parent.join("cortex_code.sqlite")),
        Some(&parent.join("snapshot.bin")),
        Some(&parent.join("snapshot.key")),
        2,
    )?;
    let backend = Arc::new(CortexCoreBackend::new(Arc::new(engine)).with_cortex_home(&cortex_home));
    *guard = Some(Arc::clone(&backend));
    Ok(backend)
}

async fn handle_http_connection(mut stream: TcpStream, shared: Arc<UiSharedState>) {
    let (method, target, headers, body) = match read_bounded_http_request(&mut stream).await {
        Ok(req) => req,
        Err((code, reason, msg)) => {
            write_json_err(&mut stream, code, reason, "HTTP_ERROR", msg).await;
            return;
        }
    };
    if !is_allowed_host(headers.get("host").map(String::as_str), shared.bound_port) {
        write_json_err(&mut stream, 403, "Forbidden", "FORBIDDEN_HOST", "Host header rejected").await;
        return;
    }
    let path = target.split('?').next().unwrap_or("/");
    if path.starts_with("/api/") {
        match extract_api_token(&headers) {
            None => {
                write_json_err(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "UNAUTHORIZED",
                    "X-Cortex-CSRF or Bearer token required for /api/* routes",
                )
                .await;
                return;
            }
            Some(tok) if !constant_time_eq(tok.as_bytes(), shared.csrf_token.as_bytes()) => {
                write_json_err(&mut stream, 403, "Forbidden", "INVALID_CSRF", "X-Cortex-CSRF invalid")
                    .await;
                return;
            }
            Some(_) => {}
        }
    }

    if method == "POST" {
        if !is_allowed_origin(headers.get("origin").map(String::as_str), shared.bound_port) {
            write_json_err(&mut stream, 403, "Forbidden", "FORBIDDEN_ORIGIN", "Origin header rejected")
                .await;
            return;
        }
        if !path.starts_with("/api/") {
            write_json_err(&mut stream, 404, "Not Found", "NOT_FOUND", "unknown POST route").await;
            return;
        }
        handle_post_route(&mut stream, path, &body, &shared).await;
    } else if method == "GET" {
        handle_get_route(&mut stream, path, &shared).await;
    } else {
        write_json_err(&mut stream, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED", "GET/POST only")
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parser::tcp_write_all;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct StalledAsyncWriter;

    impl AsyncWrite for StalledAsyncWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct CaptureAsyncWriter {
        buf: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncWrite for CaptureAsyncWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            src: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.buf.lock().unwrap().extend_from_slice(src);
            Poll::Ready(Ok(src.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn tcp_read_all(stream: &TcpStream) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            stream.readable().await?;
            match stream.try_read(&mut buf) {
                Ok(0) => return Ok(out),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }

    #[test]
    fn m13_ui_65th_stalled_connection_does_not_block_accept_loop() {
        let rt = crate::runtime_init::build_tokio_runtime(2).expect("build test runtime");
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let tmp = std::env::temp_dir().join(format!("cx-ui-overload-{}", &nonce[..12]));
        fs::create_dir_all(&tmp).unwrap();

        rt.block_on(async {
            // 1. Deterministic stalled-writer proof (works identically in sandboxed & unsandboxed CI):
            //    Saturate all 64 active slots, verify 65th slot returns None, dispatch an indefinitely
            //    stalled 65th peer, verify dispatch returns immediately (< 25ms) without blocking,
            //    verify a 66th peer still receives full 503 JSON, and verify the stalled task aborts
            //    at the short timeout and releases its overload guard.
            let active = Arc::new(AtomicUsize::new(0));
            let overload = Arc::new(AtomicUsize::new(0));
            let mut guards = Vec::with_capacity(MAX_ACTIVE_UI_CONNECTIONS);
            for _ in 0..MAX_ACTIVE_UI_CONNECTIONS {
                guards.push(
                    ActiveConnGuard::try_acquire(&active, MAX_ACTIVE_UI_CONNECTIONS)
                        .expect("acquire active slot"),
                );
            }
            assert!(
                ActiveConnGuard::try_acquire(&active, MAX_ACTIVE_UI_CONNECTIONS).is_none(),
                "65th connection must hit MAX_ACTIVE_UI_CONNECTIONS cap"
            );

            let t0 = tokio::time::Instant::now();
            assert!(spawn_overload_503_responder(
                StalledAsyncWriter,
                &overload,
                Duration::from_millis(80),
            ));
            assert!(
                t0.elapsed() < Duration::from_millis(40),
                "detached 503 spawn for stalled 65th peer must return immediately"
            );

            let captured = Arc::new(Mutex::new(Vec::new()));
            assert!(spawn_overload_503_responder(
                CaptureAsyncWriter {
                    buf: Arc::clone(&captured),
                },
                &overload,
                UI_OVERLOAD_503_TIMEOUT,
            ));
            tokio::time::sleep(Duration::from_millis(30)).await;
            let resp_str = String::from_utf8_lossy(&captured.lock().unwrap()).to_string();
            assert!(
                resp_str.starts_with("HTTP/1.1 503 Service Unavailable"),
                "66th peer must receive 503 while 65th is stalled, got: {resp_str}"
            );
            assert!(resp_str.contains("CONNECTION_LIMIT"));

            // Wait past the 80ms timeout and confirm the stalled 65th responder exited cleanly.
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert_eq!(
                overload.load(Ordering::Acquire),
                0,
                "timed-out stalled 503 responder must release its overload slot"
            );

            // Free one of the 64 active slots and confirm accept can immediately acquire again.
            guards.pop();
            assert!(
                ActiveConnGuard::try_acquire(&active, MAX_ACTIVE_UI_CONNECTIONS).is_some(),
                "slot must reopen immediately once one of the 64 connections closes"
            );
            drop(guards);

            // 2. Live loopback TCP verification whenever loopback connect is permitted by host sandbox.
            let handle = start_ui_server(
                UiServerConfig {
                    host: "127.0.0.1".to_string(),
                    port: 0,
                    cortex_db_path: tmp.join("cortex.sqlite"),
                    events_db_path: None,
                    workspace_root: tmp.clone(),
                    webauthn_store_path: None,
                    authorized_namespace: Some("ws:test".to_string()),
                    local_endpoint_verified: false,
                },
                None,
            )
            .await
            .expect("start ui server");

            let addr = handle.bound_addr;
            if let Ok(first) = TcpStream::connect(addr).await {
                let mut held = Vec::with_capacity(MAX_ACTIVE_UI_CONNECTIONS);
                held.push(first);
                for _ in 1..MAX_ACTIVE_UI_CONNECTIONS {
                    held.push(TcpStream::connect(addr).await.expect("connect idle slot"));
                }
                tokio::time::sleep(Duration::from_millis(80)).await;

                let _stalled_65th = TcpStream::connect(addr).await.expect("connect 65th peer");
                let peer_66th = TcpStream::connect(addr).await.expect("connect 66th peer");
                let resp_66 = tokio::time::timeout(Duration::from_secs(1), tcp_read_all(&peer_66th))
                    .await
                    .expect("66th peer must receive 503 promptly")
                    .expect("read 503");
                let resp_66_str = String::from_utf8_lossy(&resp_66);
                assert!(resp_66_str.starts_with("HTTP/1.1 503 Service Unavailable"));
                assert!(resp_66_str.contains("CONNECTION_LIMIT"));

                held.pop();
                tokio::time::sleep(Duration::from_millis(40)).await;
                let healthy = TcpStream::connect(addr).await.expect("connect healthy peer");
                let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", addr.port());
                tcp_write_all(&healthy, req.as_bytes()).await.expect("write GET /");
                let ok_resp = tokio::time::timeout(Duration::from_secs(1), tcp_read_all(&healthy))
                    .await
                    .expect("healthy GET / must complete promptly")
                    .expect("read GET /");
                assert!(String::from_utf8_lossy(&ok_resp).starts_with("HTTP/1.1 200 OK"));
                drop(held);
                drop(_stalled_65th);
            }

            handle.signal_shutdown();
            handle.wait().await;
        });

        let _ = fs::remove_dir_all(&tmp);
    }
}
