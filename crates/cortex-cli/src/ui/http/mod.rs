//! Loopback-only hardened HTTP/1.1 server for `cortex ui` (`127.0.0.1` bind, 64 KiB cap,
//! active connection cap, DNS-rebinding `Host` guard, `X-Cortex-CSRF`/Bearer auth on ALL `/api/*`,
//! strict CSP/CORP/Referrer-Policy, and WebAuthn Level 2 / `/dev/tty` PIN HITL — `#8`, `#9`, `#10`).

#![forbid(unsafe_code)]

mod bootstrap;
mod parser;
mod routes;
mod routes_extra;

pub use bootstrap::{BOOTSTRAP_NONCE_MAX_FAILURES, BOOTSTRAP_NONCE_TTL_SECS};
pub use parser::{MAX_HTTP_REQUEST_BYTES, STRICT_CSP_HEADER};

use crate::commands::common::{compute_workspace_namespace_readonly, try_resolve_cortex_home_dir};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::ipc::constant_time_eq;
use crate::serve::rpc_admin::{has_controlling_tty, PromoteChallengeStore};
use crate::serve::CortexCoreBackend;
use bootstrap::{BootstrapNonceStore, handle_bootstrap_post};
use parser::{
    extract_api_token, is_allowed_host, is_allowed_origin, is_allowed_sec_fetch_site,
    read_bounded_http_request, write_json_err, write_json_err_async,
};
use routes::{handle_get_route, handle_post_route};
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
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
    pub bootstrap_nonce: String,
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
    pub(crate) bootstrap: BootstrapNonceStore,
    pub(crate) authorized_namespace: String,
    pub(crate) has_controlling_tty: bool,
    pub(crate) challenges: PromoteChallengeStore,
    backend_slot: Mutex<Option<Arc<CortexCoreBackend>>>,
}

/// Format an HTTP origin for a bound loopback socket address, bracketing IPv6 addresses (`[::1]`).
pub fn format_ui_origin(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(ip) => format!("http://{ip}:{}", addr.port()),
        IpAddr::V6(ip) => format!("http://[{ip}]:{}", addr.port()),
    }
}

/// Validate that `host` is strictly `127.0.0.1`, `localhost`, or `::1` / `[::1]` and return `SocketAddr`.
/// Rejects non-canonical `127.0.0.2..127.255.255.254` addresses so bound addresses stay aligned
/// with `Host`/`Origin` allowlists and printed URLs (`ADR-20261226-64B33E`).
pub fn validate_loopback_bind_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    let bare_v6 = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bare_v6.parse::<Ipv6Addr>()
        && ip == Ipv6Addr::LOCALHOST
    {
        return Ok(SocketAddr::new(IpAddr::V6(ip), port));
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
    compute_workspace_namespace_readonly(&config.workspace_root)
}

pub async fn start_ui_server(
    config: UiServerConfig,
    backend_opt: Option<Arc<CortexCoreBackend>>,
) -> Result<UiServerHandle, String> {
    ensure_human_non_subagent_process("cortex ui")?;
    let bind_addr = validate_loopback_bind_addr(&config.host, config.port)?;
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed binding UI listener on {bind_addr}: {e}"))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| format!("failed reading UI local_addr: {e}"))?;
    let csrf_token =
        generate_csrf_token_256_hex().map_err(|e| format!("failed generating CSRF token: {e}"))?;
    let mut bootstrap_nonce = generate_csrf_token_256_hex()
        .map_err(|e| format!("failed generating bootstrap nonce: {e}"))?;
    if constant_time_eq(bootstrap_nonce.as_bytes(), csrf_token.as_bytes()) {
        bootstrap_nonce = generate_csrf_token_256_hex()
            .map_err(|e| format!("failed regenerating distinct bootstrap nonce: {e}"))?;
    }
    let authorized_namespace = resolve_ui_authorized_namespace(&config);

    // Print listening origin, single-use 60s fragment bootstrap URL, and fallback CSRF token ONLY
    // to operator stdout (never embedded in HTML/JS; never spawned in external browser argv).
    let origin = format_ui_origin(bound_addr);
    println!("Cortex UI listening on {origin}");
    println!(
        "Cortex UI One-Time Login URL (expires in {}s, burned on first use): {origin}/#bootstrap={bootstrap_nonce}",
        BOOTSTRAP_NONCE_TTL_SECS
    );
    println!("Cortex UI CSRF Token (X-Cortex-CSRF): {csrf_token}");

    let shutdown = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(UiSharedState {
        config,
        bound_port: bound_addr.port(),
        csrf_token: csrf_token.clone(),
        bootstrap: BootstrapNonceStore::new(bootstrap_nonce.clone(), Instant::now()),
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
        bootstrap_nonce,
        shutdown,
        join_handle,
    })
}

pub(crate) fn get_or_open_backend(shared: &UiSharedState) -> Result<Arc<CortexCoreBackend>, String> {
    let mut guard = shared.backend_slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref b) = *guard {
        return Ok(Arc::clone(b));
    }
    let abs_db = if shared.config.cortex_db_path.is_absolute() {
        shared.config.cortex_db_path.clone()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed resolving cwd for cortex.sqlite: {e}"))?
            .join(&shared.config.cortex_db_path)
    };
    let parent = abs_db
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("cortex.sqlite missing parent")?;
    let cortex_home = try_resolve_cortex_home_dir().unwrap_or_else(|_| parent.to_path_buf());
    let engine = CortexCoreBackend::open_daemon_engine(
        &cortex_home,
        &abs_db,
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
    let is_bootstrap_post = method == "POST" && target == "/api/auth/bootstrap";

    if path.starts_with("/api/") && !is_bootstrap_post {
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

    if is_bootstrap_post {
        handle_bootstrap_post(&mut stream, &headers, &body, &shared).await;
        return;
    }
    if path == "/api/auth/bootstrap" {
        write_json_err(
            &mut stream,
            405,
            "Method Not Allowed",
            "METHOD_NOT_ALLOWED",
            "POST only",
        )
        .await;
        return;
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
        let fetch_site = headers.get("sec-fetch-site").map(String::as_str);
        if path == "/" && !is_allowed_sec_fetch_site(fetch_site, true) {
            write_json_err(
                &mut stream,
                403,
                "Forbidden",
                "FORBIDDEN_FETCH_SITE",
                "Sec-Fetch-Site header rejected",
            )
            .await;
            return;
        }
        if path == "/app.js" && !is_allowed_sec_fetch_site(fetch_site, false) {
            write_json_err(
                &mut stream,
                403,
                "Forbidden",
                "FORBIDDEN_FETCH_SITE",
                "Sec-Fetch-Site header rejected",
            )
            .await;
            return;
        }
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
    use std::fs;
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
    fn loopback_bind_ipv6_origin_and_spa_asset_invariants() {
        assert!(validate_loopback_bind_addr("127.0.0.1", 7733).is_ok());
        assert!(validate_loopback_bind_addr("localhost", 7733).is_ok());
        assert!(validate_loopback_bind_addr("::1", 7733).is_ok());
        assert!(validate_loopback_bind_addr("[::1]", 7733).is_ok());
        assert!(validate_loopback_bind_addr("[127.0.0.1]", 7733).is_err());
        assert!(
            validate_loopback_bind_addr("127.0.0.2", 7733).is_err(),
            "non-canonical 127.0.0.2 must be rejected"
        );
        assert!(validate_loopback_bind_addr("0.0.0.0", 7733).is_err());

        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7733);
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 7733);
        assert_eq!(format_ui_origin(v4), "http://127.0.0.1:7733");
        assert_eq!(format_ui_origin(v6), "http://[::1]:7733");

        let js = crate::ui::assets::APP_JS;
        assert!(!js.contains("window.prompt"), "APP_JS must never use window.prompt");
        assert!(!js.contains("innerHTML"), "APP_JS must render strictly via textContent");
        assert!(!js.contains("sessionStorage"), "APP_JS must not reference sessionStorage");
        assert!(!js.contains("localStorage"), "APP_JS must not reference localStorage");
        assert!(js.contains("/api/auth/bootstrap"), "APP_JS must exchange #bootstrap= nonce");
        assert!(js.contains("navigator.credentials.get"), "APP_JS must wire WebAuthn passkeys");
        assert!(js.contains("renderEnforcesCell"), "APP_JS must render rule enforces links");
        assert!(js.contains("enforcement_badges"), "APP_JS must render ADR enforcement badges");
        assert!(js.contains("enforced_in_ci_adrs"), "APP_JS must show enforced-in-CI ADR counts");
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
