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
use cortex_core::CortexEngine;
use parser::{
    extract_api_token, is_allowed_host, is_allowed_origin, read_bounded_http_request,
    write_json_err,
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
use tokio::net::{TcpListener, TcpStream};

pub const MAX_ACTIVE_UI_CONNECTIONS: usize = 64;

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

    let sd_flag = Arc::clone(&shutdown);
    let join_handle = tokio::spawn(async move {
        loop {
            if sd_flag.load(Ordering::SeqCst) {
                break;
            }
            tokio::select! {
                res = listener.accept() => {
                    if let Ok((mut stream, _peer)) = res {
                        match ActiveConnGuard::try_acquire(&active_conns, MAX_ACTIVE_UI_CONNECTIONS) {
                            Some(guard) => {
                                let st = Arc::clone(&shared);
                                tokio::spawn(async move {
                                    let _guard = guard;
                                    handle_http_connection(stream, st).await;
                                });
                            }
                            None => {
                                write_json_err(
                                    &mut stream,
                                    503,
                                    "Service Unavailable",
                                    "CONNECTION_LIMIT",
                                    "active UI connection cap reached",
                                )
                                .await;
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
    let engine = CortexEngine::open(
        &shared.config.cortex_db_path,
        Some(&parent.join("cortex_code.sqlite")),
        Some(&parent.join("snapshot.bin")),
        Some(&parent.join("snapshot.key")),
        2,
    )
    .map_err(|e| format!("failed opening CortexEngine: {e}"))?;
    let backend = Arc::new(CortexCoreBackend::new(Arc::new(engine)));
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
