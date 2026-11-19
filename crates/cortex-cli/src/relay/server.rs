//! Self-hosted append-only HTTP/1.1 Cortex Relay server backed by `relay.sqlite` (WAL +
//! `TransactionBehavior::Immediate`, per-project constant-time token auth `AX-002`, idempotent
//! event ingestion `AX-001`, strict `local_only` rejection, and cryptographic shred tombstones).

#![forbid(unsafe_code)]

use super::client::{
    PullEventsResponse, PushEventResponse, ShredNoticeRequest, ShredNoticeResponse,
    StoredRelayEvent,
};
use crate::serve::monotonic_iso8601_utc;
use cortex_core::db::apply_connection_init_hook;
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::relay_sync::{
    LOCAL_ONLY_EGRESS_FORBIDDEN, RelaySyncEvent, build_redacted_tombstone_event,
};
use cortex_core::schema::Sensitivity;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

pub const MAX_RELAY_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_RELAY_HEADER_BYTES: usize = 16 * 1024;

const RELAY_SQLITE_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS relay_events (
    relay_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    uid TEXT NOT NULL,
    rev_seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    sensitivity TEXT NOT NULL CHECK (sensitivity IN ('public', 'shareable')),
    event_json TEXT NOT NULL,
    received_at TEXT NOT NULL,
    UNIQUE (project_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_relay_events_project_seq ON relay_events(project_id, relay_seq);
CREATE TABLE IF NOT EXISTS relay_shred_notices (
    shred_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL,
    uid TEXT NOT NULL,
    key_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (project_id, uid, key_id)
);
"#;

#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    pub host: String,
    pub port: u16,
    pub db_path: PathBuf,
    pub project_tokens: BTreeMap<String, Vec<String>>,
    pub allow_non_loopback: bool,
}

pub struct RelayServerHandle {
    pub bound_addr: SocketAddr,
    pub shutdown: Arc<AtomicBool>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl RelayServerHandle {
    pub fn signal_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    pub async fn wait(self) {
        let _ = self.join_handle.await;
    }
}

struct RelaySharedState {
    db: Mutex<Connection>,
    project_tokens: BTreeMap<String, Vec<String>>,
}

/// Validate relay bind host: strictly loopback unless `allow_non_loopback == true` AND at least
/// one non-empty project authentication token is configured.
pub fn validate_relay_bind_addr(
    host: &str,
    port: u16,
    allow_non_loopback: bool,
    project_tokens: &BTreeMap<String, Vec<String>>,
) -> Result<SocketAddr, String> {
    let trimmed = host.trim();
    let ip: IpAddr = if trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        let bare = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(trimmed);
        bare.parse::<IpAddr>().map_err(|_| format!("invalid relay bind host `{host}`"))?
    };
    if !ip.is_loopback() {
        if !allow_non_loopback {
            return Err(format!("refusing non-loopback relay bind host `{host}` without --allow-non-loopback"));
        }
        if !project_tokens.values().flatten().any(|t| !t.trim().is_empty()) {
            return Err("refusing non-loopback relay bind without at least one non-empty project token".to_string());
        }
    }
    Ok(SocketAddr::new(ip, port))
}

fn open_relay_sqlite(db_path: &Path) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("failed opening relay.sqlite at {}: {e}", db_path.display()))?;
    let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0)).map_err(|e| format!("WAL failed: {e}"))?;
    apply_connection_init_hook(&conn).map_err(|e| format!("PRAGMA init failed: {e}"))?;
    conn.execute_batch(RELAY_SQLITE_DDL).map_err(|e| format!("relay DDL failed: {e}"))?;
    Ok(conn)
}

pub async fn start_relay_server(config: RelayServerConfig) -> Result<RelayServerHandle, String> {
    let bind_addr = validate_relay_bind_addr(&config.host, config.port, config.allow_non_loopback, &config.project_tokens)?;
    let conn = open_relay_sqlite(&config.db_path)?;
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| format!("bind {bind_addr} failed: {e}"))?;
    let bound_addr = listener.local_addr().map_err(|e| format!("local_addr failed: {e}"))?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(RelaySharedState { db: Mutex::new(conn), project_tokens: config.project_tokens });
    let sd_flag = Arc::clone(&shutdown);

    let join_handle = tokio::spawn(async move {
        while !sd_flag.load(Ordering::SeqCst) {
            tokio::select! {
                res = listener.accept() => {
                    if let Ok((stream, _)) = res {
                        let st = Arc::clone(&shared);
                        tokio::spawn(async move { handle_connection(stream, st).await; });
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
        }
    });
    Ok(RelayServerHandle { bound_addr, shutdown, join_handle })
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

async fn write_json_response(stream: &mut TcpStream, status: u16, reason: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tcp_write_all(stream, head.as_bytes()).await;
    let _ = tcp_write_all(stream, body).await;
}

async fn write_json_err(stream: &mut TcpStream, status: u16, reason: &str, code: &str, msg: &str) {
    let bytes = serde_json::to_vec(&json!({ "error": code, "message": msg }))
        .unwrap_or_else(|_| b"{\"error\":\"INTERNAL\"}".to_vec());
    write_json_response(stream, status, reason, &bytes).await;
}

async fn read_bounded_http_request(
    stream: &mut TcpStream,
) -> Result<(String, String, HashMap<String, String>, Vec<u8>), (u16, &'static str, &'static str)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let max_total = MAX_RELAY_HEADER_BYTES + MAX_RELAY_REQUEST_BYTES;

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_RELAY_HEADER_BYTES {
            return Err((413, "Payload Too Large", "HTTP headers exceed 16 KiB cap"));
        }
        let n = tokio::time::timeout(Duration::from_secs(10), tcp_read_some(stream, &mut tmp))
            .await
            .map_err(|_| (408, "Request Timeout", "HTTP read timed out"))?
            .map_err(|_| (400, "Bad Request", "socket read failed"))?;
        if n == 0 {
            return Err((400, "Bad Request", "unexpected EOF before HTTP headers"));
        }
        if buf.len() + n > max_total {
            return Err((413, "Payload Too Large", "HTTP request exceeds 1 MiB cap"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    if header_end > MAX_RELAY_HEADER_BYTES {
        return Err((413, "Payload Too Large", "HTTP headers exceed 16 KiB cap"));
    }
    let head_str = std::str::from_utf8(&buf[..header_end]).map_err(|_| (400, "Bad Request", "non-UTF8 headers"))?;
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
    if content_len > MAX_RELAY_REQUEST_BYTES {
        return Err((413, "Payload Too Large", "HTTP body exceeds 1 MiB cap"));
    }
    while buf.len() < header_end + content_len {
        let n = tokio::time::timeout(Duration::from_secs(10), tcp_read_some(stream, &mut tmp))
            .await
            .map_err(|_| (408, "Request Timeout", "HTTP body read timed out"))?
            .map_err(|_| (400, "Bad Request", "HTTP body read failed"))?;
        if n == 0 {
            return Err((400, "Bad Request", "unexpected EOF reading HTTP body"));
        }
        if buf.len() + n > max_total {
            return Err((413, "Payload Too Large", "HTTP request exceeds 1 MiB cap"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok((method, target, headers, buf[header_end..header_end + content_len].to_vec()))
}

fn is_valid_project_id(pid: &str) -> bool {
    !pid.is_empty() && pid.len() <= 128 && pid.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn extract_request_token(headers: &HashMap<String, String>) -> Option<&str> {
    if let Some(auth) = headers.get("authorization") {
        let t = auth.trim();
        if let Some(tok) = t.strip_prefix("Bearer ").or_else(|| t.strip_prefix("bearer ")) {
            let clean = tok.trim();
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    headers.get("x-cortex-relay-token").map(String::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn is_authorized_for_project(
    project_tokens: &BTreeMap<String, Vec<String>>,
    project_id: &str,
    supplied_token: Option<&str>,
) -> bool {
    let (Some(tok), Some(allowed)) = (supplied_token, project_tokens.get(project_id)) else {
        return false;
    };
    let mut matched = false;
    for candidate in allowed {
        let c = candidate.trim();
        if !c.is_empty() && constant_time_eq(c.as_bytes(), tok.as_bytes()) {
            matched = true;
        }
    }
    matched
}

fn parse_query_i64(query: &str, key: &str) -> Option<i64> {
    query.split('&').find_map(|p| p.split_once('=').filter(|(k, _)| *k == key).and_then(|(_, v)| v.parse::<i64>().ok()))
}

async fn handle_connection(mut stream: TcpStream, shared: Arc<RelaySharedState>) {
    let (method, target, headers, body) = match read_bounded_http_request(&mut stream).await {
        Ok(req) => req,
        Err((code, reason, msg)) => {
            write_json_err(&mut stream, code, reason, "HTTP_ERROR", msg).await;
            return;
        }
    };
    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
    if method == "GET" && path == "/health" {
        let bytes = serde_json::to_vec(&json!({ "status": "ok", "service": "cortex-relay" })).unwrap_or_default();
        write_json_response(&mut stream, 200, "OK", &bytes).await;
        return;
    }
    let Some((project_id, endpoint)) = path.strip_prefix("/v1/projects/").and_then(|r| r.split_once('/')) else {
        write_json_err(&mut stream, 404, "Not Found", "NOT_FOUND", "unknown route").await;
        return;
    };
    if !is_valid_project_id(project_id) {
        write_json_err(&mut stream, 400, "Bad Request", "INVALID_PROJECT_ID", "invalid project_id").await;
        return;
    }
    if !is_authorized_for_project(&shared.project_tokens, project_id, extract_request_token(&headers)) {
        write_json_err(&mut stream, 403, "Forbidden", "FORBIDDEN", "unauthorized relay token for project").await;
        return;
    }
    match (method.as_str(), endpoint) {
        ("POST", "events") => handle_post_event(&mut stream, &shared, project_id, &body).await,
        ("GET", "events") => handle_get_events(&mut stream, &shared, project_id, query).await,
        ("POST", "shred") => handle_post_shred(&mut stream, &shared, project_id, &body).await,
        _ => write_json_err(&mut stream, 404, "Not Found", "NOT_FOUND", "unknown project route").await,
    }
}

async fn handle_post_event(stream: &mut TcpStream, shared: &RelaySharedState, project_id: &str, body: &[u8]) {
    let event: RelaySyncEvent = match serde_json::from_slice(body) {
        Ok(ev) => ev,
        Err(e) => return write_json_err(stream, 400, "Bad Request", "BAD_JSON", &format!("invalid event JSON: {e}")).await,
    };
    if event.project_id.trim() != project_id {
        return write_json_err(stream, 400, "Bad Request", "PROJECT_MISMATCH", "event.project_id mismatch").await;
    }
    if event.event_id.trim().is_empty() || event.uid.trim().is_empty() {
        return write_json_err(stream, 400, "Bad Request", "INVALID_EVENT", "event_id and uid required").await;
    }
    let pt_local = event.plaintext.as_ref().is_some_and(|p| p.sensitivity == Sensitivity::LocalOnly);
    if event.sensitivity == Sensitivity::LocalOnly || pt_local {
        return write_json_err(stream, 400, "Bad Request", LOCAL_ONLY_EGRESS_FORBIDDEN, "local_only events forbidden on relay").await;
    }
    let event_json = match serde_json::to_string(&event) {
        Ok(s) => s,
        Err(e) => return write_json_err(stream, 500, "Internal Server Error", "ENCODE_ERROR", &e.to_string()).await,
    };
    let kind_str = serde_json::to_string(&event.kind).unwrap_or_else(|_| "\"upsert_node\"".to_string());
    let received_at = monotonic_iso8601_utc();

    let db_res: Result<PushEventResponse, String> = (|| {
        let mut conn = shared.db.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| format!("tx begin failed: {e}"))?;
        if let Some(seq) = tx
            .query_row("SELECT relay_seq FROM relay_events WHERE project_id=?1 AND event_id=?2", params![project_id, event.event_id], |r| r.get::<_, i64>(0))
            .optional()
            .map_err(|e| format!("idempotency lookup failed: {e}"))?
        {
            tx.commit().map_err(|e| format!("commit failed: {e}"))?;
            return Ok(PushEventResponse { relay_seq: seq, event_id: event.event_id.clone(), duplicate: true });
        }
        tx.execute(
            "INSERT INTO relay_events (project_id, event_id, uid, rev_seq, kind, sensitivity, event_json, received_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![project_id, event.event_id, event.uid, event.rev_seq, kind_str.trim_matches('"'), event.sensitivity.as_str(), event_json, received_at],
        )
        .map_err(|e| format!("insert relay event failed: {e}"))?;
        let seq = tx.last_insert_rowid();
        tx.commit().map_err(|e| format!("commit failed: {e}"))?;
        Ok(PushEventResponse { relay_seq: seq, event_id: event.event_id.clone(), duplicate: false })
    })();

    match db_res {
        Ok(resp) => {
            let (code, reason) = if resp.duplicate { (200, "OK") } else { (201, "Created") };
            write_json_response(stream, code, reason, &serde_json::to_vec(&resp).unwrap_or_default()).await;
        }
        Err(e) => write_json_err(stream, 500, "Internal Server Error", "STORAGE_ERROR", &e).await,
    }
}

async fn handle_get_events(stream: &mut TcpStream, shared: &RelaySharedState, project_id: &str, query: &str) {
    let since = parse_query_i64(query, "since").unwrap_or(0).max(0);
    let limit = parse_query_i64(query, "limit").unwrap_or(100).clamp(1, 500);
    let db_res: Result<PullEventsResponse, String> = (|| {
        let conn = shared.db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare("SELECT relay_seq, event_json, received_at FROM relay_events WHERE project_id=?1 AND relay_seq>?2 ORDER BY relay_seq ASC LIMIT ?3")
            .map_err(|e| format!("prepare pull failed: {e}"))?;
        let rows = stmt
            .query_map(params![project_id, since, limit], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))
            .map_err(|e| format!("query pull failed: {e}"))?;
        let mut events = Vec::new();
        let mut next_since = since;
        for row in rows {
            let (seq, ev_json, received_at) = row.map_err(|e| format!("row decode failed: {e}"))?;
            let event: RelaySyncEvent = serde_json::from_str(&ev_json).map_err(|e| format!("corrupt event json: {e}"))?;
            next_since = next_since.max(seq);
            events.push(StoredRelayEvent { relay_seq: seq, received_at, event });
        }
        Ok(PullEventsResponse { project_id: project_id.to_string(), events, next_since })
    })();
    match db_res {
        Ok(resp) => write_json_response(stream, 200, "OK", &serde_json::to_vec(&resp).unwrap_or_default()).await,
        Err(e) => write_json_err(stream, 500, "Internal Server Error", "STORAGE_ERROR", &e).await,
    }
}

async fn handle_post_shred(stream: &mut TcpStream, shared: &RelaySharedState, project_id: &str, body: &[u8]) {
    let req: ShredNoticeRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return write_json_err(stream, 400, "Bad Request", "BAD_JSON", &format!("invalid shred JSON: {e}")).await,
    };
    if req.uid.trim().is_empty() || req.key_id.trim().is_empty() {
        return write_json_err(stream, 400, "Bad Request", "INVALID_SHRED", "uid and key_id required").await;
    }
    let now_iso = req.created_at.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(monotonic_iso8601_utc);
    let mut tombstone = build_redacted_tombstone_event(project_id, req.uid.trim(), req.rev_seq.unwrap_or(1), req.key_id.trim(), &now_iso);
    if let Some(custom_id) = req.event_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        tombstone.event_id = custom_id.to_string();
    }
    let event_json = match serde_json::to_string(&tombstone) {
        Ok(s) => s,
        Err(e) => return write_json_err(stream, 500, "Internal Server Error", "ENCODE_ERROR", &e.to_string()).await,
    };
    let db_res: Result<ShredNoticeResponse, String> = (|| {
        let mut conn = shared.db.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| format!("tx begin failed: {e}"))?;
        tx.execute(
            "INSERT OR IGNORE INTO relay_shred_notices (project_id, uid, key_id, event_id, created_at) VALUES (?1,?2,?3,?4,?5)",
            params![project_id, req.uid.trim(), req.key_id.trim(), tombstone.event_id, now_iso],
        )
        .map_err(|e| format!("insert shred notice failed: {e}"))?;
        let seq = match tx
            .query_row("SELECT relay_seq FROM relay_events WHERE project_id=?1 AND event_id=?2", params![project_id, tombstone.event_id], |r| r.get::<_, i64>(0))
            .optional()
            .map_err(|e| format!("shred lookup failed: {e}"))?
        {
            Some(s) => s,
            None => {
                tx.execute(
                    "INSERT INTO relay_events (project_id, event_id, uid, rev_seq, kind, sensitivity, event_json, received_at) VALUES (?1,?2,?3,?4,'redacted_tombstone','shareable',?5,?6)",
                    params![project_id, tombstone.event_id, tombstone.uid, tombstone.rev_seq, event_json, now_iso],
                )
                .map_err(|e| format!("insert tombstone failed: {e}"))?;
                tx.last_insert_rowid()
            }
        };
        tx.commit().map_err(|e| format!("commit shred failed: {e}"))?;
        Ok(ShredNoticeResponse { status: "shredded".to_string(), project_id: project_id.to_string(), uid: tombstone.uid, key_id: req.key_id.trim().to_string(), relay_seq: seq, event_id: tombstone.event_id })
    })();
    match db_res {
        Ok(resp) => write_json_response(stream, 200, "OK", &serde_json::to_vec(&resp).unwrap_or_default()).await,
        Err(e) => write_json_err(stream, 500, "Internal Server Error", "STORAGE_ERROR", &e).await,
    }
}
