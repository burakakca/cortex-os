//! Loopback-only hardened HTTP/1.1 server for `cortex ui` (`127.0.0.1` bind, 64 KiB cap,
//! DNS-rebinding `Host` guard, `POST` `Origin` + 256-bit `X-Cortex-CSRF`, strict CSP,
//! and WebAuthn Level 2 / `/dev/tty` PIN HITL promotion).

#![forbid(unsafe_code)]

use super::assets::{APP_JS, INDEX_HTML};
use crate::ipc::constant_time_eq;
use crate::serve::rpc_admin::{
    handle_promote_challenge_with_backend, handle_promote_commit_with_backend,
    handle_promote_reject_with_backend, PromoteChallengeRequest, PromoteChallengeStore,
    PromoteCommitRequest,
};
use crate::serve::CortexCoreBackend;
use cortex_admin::AdminReadStore;
use cortex_core::CortexEngine;
use serde::{de::DeserializeOwned, Deserialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

pub const MAX_HTTP_REQUEST_BYTES: usize = 64 * 1024;
pub const STRICT_CSP_HEADER: &str =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'";

#[derive(Debug, Clone)]
pub struct UiServerConfig {
    pub host: String,
    pub port: u16,
    pub cortex_db_path: PathBuf,
    pub events_db_path: Option<PathBuf>,
    pub workspace_root: PathBuf,
    pub webauthn_store_path: Option<PathBuf>,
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

struct UiSharedState {
    config: UiServerConfig,
    bound_port: u16,
    csrf_token: String,
    challenges: PromoteChallengeStore,
    backend_slot: Mutex<Option<Arc<CortexCoreBackend>>>,
}

#[derive(Debug, Deserialize)]
struct UiRejectBody {
    mutation_id: String,
    challenge_hex: String,
    reviewer_id: String,
    auth_kind: String,
    proof_payload: String,
    reason: String,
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

pub async fn start_ui_server(
    config: UiServerConfig,
    backend_opt: Option<Arc<CortexCoreBackend>>,
) -> Result<UiServerHandle, String> {
    let bind_addr = validate_loopback_bind_addr(&config.host, config.port)?;
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed binding UI listener on {bind_addr}: {e}"))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| format!("failed reading UI local_addr: {e}"))?;
    let csrf_token =
        generate_csrf_token_256_hex().map_err(|e| format!("failed generating CSRF token: {e}"))?;

    // Print the 256-bit CSRF bootstrap token ONLY to operator stdout (never in HTTP responses).
    println!("Cortex UI listening on http://127.0.0.1:{}", bound_addr.port());
    println!("Cortex UI CSRF Token (X-Cortex-CSRF): {csrf_token}");

    let shutdown = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(UiSharedState {
        config,
        bound_port: bound_addr.port(),
        csrf_token: csrf_token.clone(),
        challenges: PromoteChallengeStore::new(),
        backend_slot: Mutex::new(backend_opt),
    });

    let sd_flag = Arc::clone(&shutdown);
    let join_handle = tokio::spawn(async move {
        loop {
            if sd_flag.load(Ordering::SeqCst) {
                break;
            }
            tokio::select! {
                res = listener.accept() => {
                    if let Ok((stream, _peer)) = res {
                        let st = Arc::clone(&shared);
                        tokio::spawn(async move { handle_http_connection(stream, st).await; });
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

async fn tcp_write_all(stream: &TcpStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        stream.writable().await?;
        match stream.try_write(buf) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "zero write")),
            Ok(n) => buf = &buf[n..],
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn tcp_read_some(stream: &TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        stream.readable().await?;
        match stream.try_read(buf) {
            Ok(n) => return Ok(n),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    let head = format!(
        "HTTP/1.1 {status_code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: {STRICT_CSP_HEADER}\r\n\
         X-Frame-Options: DENY\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = tcp_write_all(stream, head.as_bytes()).await;
    let _ = tcp_write_all(stream, body).await;
}

fn json_err(code: &str, message: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "error": code, "message": message }))
        .unwrap_or_else(|_| b"{\"error\":\"INTERNAL\"}".to_vec())
}

async fn write_json_err(stream: &mut TcpStream, status: u16, reason: &str, code: &str, msg: &str) {
    write_http_response(stream, status, reason, "application/json", &json_err(code, msg)).await;
}

async fn read_bounded_http_request(
    stream: &mut TcpStream,
) -> Result<(String, String, HashMap<String, String>, Vec<u8>), (u16, &'static str, &'static str)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HTTP_REQUEST_BYTES {
            return Err((413, "Payload Too Large", "HTTP request headers exceed 64 KiB cap"));
        }
        let n = tokio::time::timeout(Duration::from_secs(5), tcp_read_some(stream, &mut tmp))
            .await
            .map_err(|_| (408, "Request Timeout", "HTTP read timed out"))?
            .map_err(|_| (400, "Bad Request", "socket read failed"))?;
        if n == 0 {
            return Err((400, "Bad Request", "unexpected EOF before HTTP headers"));
        }
        if buf.len() + n > MAX_HTTP_REQUEST_BYTES {
            return Err((413, "Payload Too Large", "HTTP request exceeds 64 KiB cap"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| (400, "Bad Request", "non-UTF8 HTTP headers"))?;
    let mut lines = head_str.split("\r\n");
    let mut parts = lines.next().unwrap_or("").split_whitespace();
    let method = parts.next().ok_or((400, "Bad Request", "missing method"))?.to_string();
    let target = parts.next().ok_or((400, "Bad Request", "missing target"))?.to_string();
    let _version = parts.next().ok_or((400, "Bad Request", "missing HTTP version"))?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    if headers.get("transfer-encoding").is_some_and(|te| te.to_ascii_lowercase().contains("chunked")) {
        return Err((400, "Bad Request", "chunked transfer-encoding unsupported"));
    }
    let content_len: usize = match headers.get("content-length") {
        Some(raw) => raw.parse::<usize>().map_err(|_| (400, "Bad Request", "invalid Content-Length"))?,
        None => 0,
    };
    if header_end.saturating_add(content_len) > MAX_HTTP_REQUEST_BYTES {
        return Err((413, "Payload Too Large", "HTTP request exceeds 64 KiB cap"));
    }

    while buf.len() < header_end + content_len {
        let n = tokio::time::timeout(Duration::from_secs(5), tcp_read_some(stream, &mut tmp))
            .await
            .map_err(|_| (408, "Request Timeout", "HTTP body read timed out"))?
            .map_err(|_| (400, "Bad Request", "HTTP body read failed"))?;
        if n == 0 {
            return Err((400, "Bad Request", "unexpected EOF reading HTTP body"));
        }
        if buf.len() + n > MAX_HTTP_REQUEST_BYTES {
            return Err((413, "Payload Too Large", "HTTP request exceeds 64 KiB cap"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok((method, target, headers, buf[header_end..header_end + content_len].to_vec()))
}

fn is_allowed_host(host_hdr: Option<&str>, port: u16) -> bool {
    host_hdr.map(str::trim).is_some_and(|h| {
        let low = h.to_ascii_lowercase();
        low == format!("127.0.0.1:{port}") || low == format!("localhost:{port}") || low == format!("[::1]:{port}")
    })
}

fn is_allowed_origin(origin_hdr: Option<&str>, port: u16) -> bool {
    origin_hdr.map(str::trim).is_some_and(|o| {
        let low = o.to_ascii_lowercase();
        low == format!("http://127.0.0.1:{port}") || low == format!("http://localhost:{port}") || low == format!("http://[::1]:{port}")
    })
}

fn get_or_open_backend(shared: &UiSharedState) -> Result<Arc<CortexCoreBackend>, String> {
    let mut guard = shared.backend_slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref b) = *guard {
        return Ok(Arc::clone(b));
    }
    let parent = shared.config.cortex_db_path.parent().ok_or("cortex.sqlite missing parent")?;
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
    if method == "POST" {
        if !is_allowed_origin(headers.get("origin").map(String::as_str), shared.bound_port) {
            write_json_err(&mut stream, 403, "Forbidden", "FORBIDDEN_ORIGIN", "Origin header rejected").await;
            return;
        }
        let csrf = headers.get("x-cortex-csrf").map(String::as_str).unwrap_or("");
        if !constant_time_eq(csrf.as_bytes(), shared.csrf_token.as_bytes()) {
            write_json_err(&mut stream, 403, "Forbidden", "INVALID_CSRF", "X-Cortex-CSRF invalid").await;
            return;
        }
        handle_post_route(&mut stream, path, &body, &shared).await;
    } else if method == "GET" {
        handle_get_route(&mut stream, path, &shared).await;
    } else {
        write_json_err(&mut stream, 405, "Method Not Allowed", "METHOD_NOT_ALLOWED", "GET/POST only").await;
    }
}

async fn handle_get_route(stream: &mut TcpStream, path: &str, shared: &UiSharedState) {
    if path == "/" {
        write_http_response(stream, 200, "OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes()).await;
        return;
    }
    if path == "/app.js" {
        write_http_response(stream, 200, "OK", "application/javascript; charset=utf-8", APP_JS.as_bytes()).await;
        return;
    }
    let store = match AdminReadStore::open(
        &shared.config.cortex_db_path,
        shared.config.events_db_path.as_deref(),
        Some(&shared.config.workspace_root),
    ) {
        Ok(s) => s,
        Err(e) => {
            write_json_err(stream, 500, "Internal Server Error", "ADMIN_STORE_ERROR", &e.to_string()).await;
            return;
        }
    };
    let json_res: anyhow::Result<Vec<u8>> = match path {
        "/api/overview" => store.overview().and_then(|v| Ok(serde_json::to_vec(&v)?)),
        "/api/hitl" => store.list_pending_hitl(200).and_then(|v| Ok(serde_json::to_vec(&v)?)),
        "/api/nodes" => store.list_nodes(None, None, None, 200).and_then(|v| Ok(serde_json::to_vec(&v)?)),
        "/api/rules" => store.list_rules().and_then(|v| Ok(serde_json::to_vec(&v)?)),
        "/api/events" => store
            .list_governance_events(100)
            .and_then(|events| Ok((events, store.violation_heatmap(30, 50)?)))
            .and_then(|(events, heatmap)| {
                Ok(serde_json::to_vec(&serde_json::json!({
                    "events": events,
                    "heatmap": heatmap,
                }))?)
            }),
        "/api/finops" => store.finops_report(30).and_then(|v| Ok(serde_json::to_vec(&v)?)),
        _ => {
            write_json_err(stream, 404, "Not Found", "NOT_FOUND", "unknown route").await;
            return;
        }
    };
    match json_res {
        Ok(bytes) => write_http_response(stream, 200, "OK", "application/json", &bytes).await,
        Err(e) => write_json_err(stream, 500, "Internal Server Error", "QUERY_ERROR", &e.to_string()).await,
    }
}

fn parse_json_or_400<T: DeserializeOwned>(body: &[u8]) -> Result<T, (u16, &'static str, &'static str, &'static str)> {
    serde_json::from_slice::<T>(body).map_err(|_| (400, "Bad Request", "BAD_JSON", "invalid request JSON"))
}

async fn write_rpc_result<T: serde::Serialize>(
    stream: &mut TcpStream,
    res: Result<T, (String, String)>,
) {
    match res {
        Ok(val) => {
            let bytes = serde_json::to_vec(&val).unwrap_or_default();
            write_http_response(stream, 200, "OK", "application/json", &bytes).await;
        }
        Err((code, msg)) => {
            let (st, reason) = if code.contains("AUTH") || code.contains("WEBAUTHN") || code.contains("PERMISSION") {
                (403, "Forbidden")
            } else {
                (400, "Bad Request")
            };
            write_json_err(stream, st, reason, &code, &msg).await;
        }
    }
}

async fn handle_post_route(stream: &mut TcpStream, path: &str, body: &[u8], shared: &UiSharedState) {
    let backend = match get_or_open_backend(shared) {
        Ok(b) => b,
        Err(e) => {
            write_json_err(stream, 500, "Internal Server Error", "BACKEND_ERROR", &e).await;
            return;
        }
    };
    let origin_127 = format!("http://127.0.0.1:{}", shared.bound_port);
    let origin_loc = format!("http://localhost:{}", shared.bound_port);
    let origins = [origin_127.as_str(), origin_loc.as_str()];
    let self_pid = Some(std::process::id());
    let wa_store = shared.config.webauthn_store_path.as_deref();

    match path {
        "/api/hitl/challenge" => match parse_json_or_400::<PromoteChallengeRequest>(body) {
            Ok(req) => {
                let res = handle_promote_challenge_with_backend(
                    &backend, &shared.config.workspace_root, None, self_pid, &shared.challenges, &req,
                );
                write_rpc_result(stream, res).await;
            }
            Err((s, r, c, m)) => write_json_err(stream, s, r, c, m).await,
        },
        "/api/hitl/promote" => match parse_json_or_400::<PromoteCommitRequest>(body) {
            Ok(req) => {
                let res = handle_promote_commit_with_backend(
                    &backend, &shared.config.workspace_root, None, self_pid, &shared.challenges, wa_store, &origins, &req,
                );
                write_rpc_result(stream, res).await;
            }
            Err((s, r, c, m)) => write_json_err(stream, s, r, c, m).await,
        },
        "/api/hitl/reject" => match parse_json_or_400::<UiRejectBody>(body) {
            Ok(req) => {
                let commit_req = PromoteCommitRequest {
                    mutation_id: req.mutation_id,
                    challenge_hex: req.challenge_hex,
                    reviewer_id: req.reviewer_id,
                    auth_kind: req.auth_kind,
                    proof_payload: req.proof_payload,
                    target_sensitivity: None,
                    note: None,
                };
                let res = handle_promote_reject_with_backend(
                    &backend, None, self_pid, &shared.challenges, wa_store, &origins, &commit_req, &req.reason,
                );
                write_rpc_result(stream, res).await;
            }
            Err((s, r, c, m)) => write_json_err(stream, s, r, c, m).await,
        },
        _ => write_json_err(stream, 404, "Not Found", "NOT_FOUND", "unknown POST route").await,
    }
}
