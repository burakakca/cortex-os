//! Self-hosted append-only HTTP/1.1 Cortex Relay server backed by `relay.sqlite` (WAL +
//! `TransactionBehavior::Immediate`, per-project constant-time token auth `AX-002`, idempotent
//! event ingestion `AX-001`, strict `local_only` rejection, and cryptographic shred tombstones).

#![forbid(unsafe_code)]

use super::client::{
    PullEventsResponse, PushEventResponse, ShredNoticeRequest, ShredNoticeResponse,
    StoredRelayEvent,
};
use super::http_framing::{has_bare_lf, parse_strict_http_request_head, ParsedHttpRequestHead};
use crate::ipc::current_euid;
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
use std::fs::{self, OpenOptions};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;

pub const MAX_RELAY_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_RELAY_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_ACTIVE_RELAY_CONNECTIONS: usize = 64;
pub const RELAY_TOTAL_REQUEST_DEADLINE: Duration = Duration::from_secs(10);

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

pub struct RelaySharedState {
    db: Mutex<Connection>,
    project_tokens: BTreeMap<String, Vec<String>>,
    active_conns: Arc<AtomicUsize>,
}

/// Construct shared relay state backed by `db_path` and configured per-project tokens.
pub fn open_relay_shared_state(
    db_path: &Path,
    project_tokens: BTreeMap<String, Vec<String>>,
) -> Result<Arc<RelaySharedState>, String> {
    let conn = open_relay_sqlite(db_path)?;
    Ok(Arc::new(RelaySharedState {
        db: Mutex::new(conn),
        project_tokens,
        active_conns: Arc::new(AtomicUsize::new(0)),
    }))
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

fn ensure_relay_parent_dir_0700_nofollow(parent: &Path, euid: u32) -> Result<(), String> {
    match fs::symlink_metadata(parent) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|ce| {
                    format!(
                        "failed creating relay parent directory `{}`: {ce}",
                        parent.display()
                    )
                })?;
        }
        Err(e) => {
            return Err(format!(
                "failed inspecting relay parent directory `{}`: {e}",
                parent.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: relay parent directory `{}` must be a real non-symlink directory",
                    parent.display()
                ));
            }
            if meta.uid() != euid {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: relay parent directory `{}` owned by foreign UID {}",
                    parent.display(),
                    meta.uid()
                ));
            }
        }
    }

    let dir_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(parent)
        .map_err(|e| {
            format!(
                "POLICY_TAMPER_DETECTED: relay parent directory `{}` failed O_NOFOLLOW verification: {e}",
                parent.display()
            )
        })?;
    let fmeta = dir_fd.metadata().map_err(|e| {
        format!(
            "failed fstat relay parent directory `{}`: {e}",
            parent.display()
        )
    })?;
    if !fmeta.is_dir() || fmeta.uid() != euid {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: relay parent directory `{}` must be a directory owned by UID {euid}",
            parent.display()
        ));
    }
    dir_fd
        .set_permissions(fs::Permissions::from_mode(0o700))
        .map_err(|e| {
            format!(
                "failed setting 0700 permissions on relay parent directory `{}`: {e}",
                parent.display()
            )
        })?;
    Ok(())
}

fn tighten_relay_file_0600_nofollow(path: &Path, euid: u32, create: bool) -> Result<(), String> {
    if !create && fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    if create {
        opts.create(true);
    }
    let file = opts.open(path).map_err(|e| {
        format!(
            "POLICY_TAMPER_DETECTED: relay SQLite file `{}` failed O_NOFOLLOW open: {e}",
            path.display()
        )
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed fstat relay SQLite file `{}`: {e}", path.display()))?;
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: relay SQLite file `{}` must be a regular file owned by UID {euid}",
            path.display()
        ));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| {
            format!(
                "failed setting 0600 permissions on relay SQLite file `{}`: {e}",
                path.display()
            )
        })?;
    Ok(())
}

fn relay_sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn open_relay_sqlite(db_path: &Path) -> Result<Connection, String> {
    let euid = current_euid();
    if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_relay_parent_dir_0700_nofollow(parent, euid)?;
    }
    let wal_path = relay_sidecar_path(db_path, "-wal");
    let shm_path = relay_sidecar_path(db_path, "-shm");
    for sidecar in [&wal_path, &shm_path] {
        if let Ok(meta) = fs::symlink_metadata(sidecar)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.uid() != euid)
        {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: relay sidecar `{}` must be a regular non-symlink file owned by UID {euid}",
                sidecar.display()
            ));
        }
    }
    tighten_relay_file_0600_nofollow(db_path, euid, true)?;

    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("failed opening relay.sqlite at {}: {e}", db_path.display()))?;
    let _: String = conn.query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0)).map_err(|e| format!("WAL failed: {e}"))?;
    apply_connection_init_hook(&conn).map_err(|e| format!("PRAGMA init failed: {e}"))?;
    conn.execute_batch(RELAY_SQLITE_DDL).map_err(|e| format!("relay DDL failed: {e}"))?;
    tighten_relay_file_0600_nofollow(db_path, euid, false)?;
    tighten_relay_file_0600_nofollow(&wal_path, euid, false)?;
    tighten_relay_file_0600_nofollow(&shm_path, euid, false)?;
    Ok(conn)
}

pub async fn start_relay_server(config: RelayServerConfig) -> Result<RelayServerHandle, String> {
    let bind_addr = validate_relay_bind_addr(&config.host, config.port, config.allow_non_loopback, &config.project_tokens)?;
    if !bind_addr.ip().is_loopback() {
        eprintln!(
            "WARNING: cortex relay listening on non-loopback address `{bind_addr}` over cleartext HTTP; \
             place a TLS-terminating HTTPS reverse proxy in front of this server before exposing it on any network."
        );
    }
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| format!("bind {bind_addr} failed: {e}"))?;
    let bound_addr = listener.local_addr().map_err(|e| format!("local_addr failed: {e}"))?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shared = open_relay_shared_state(&config.db_path, config.project_tokens)?;
    let sd_flag = Arc::clone(&shutdown);

    let join_handle = tokio::spawn(async move {
        while !sd_flag.load(Ordering::SeqCst) {
            tokio::select! {
                res = listener.accept() => {
                    if let Ok((stream, _)) = res {
                        let st = Arc::clone(&shared);
                        tokio::spawn(async move {
                            serve_single_relay_stream(stream, st, RELAY_TOTAL_REQUEST_DEADLINE).await;
                        });
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            }
        }
    });
    Ok(RelayServerHandle { bound_addr, shutdown, join_handle })
}

/// Serve a single accepted relay connection stream under `MAX_ACTIVE_RELAY_CONNECTIONS` and `total_deadline`.
pub async fn serve_single_relay_stream<S>(
    mut stream: S,
    shared: Arc<RelaySharedState>,
    total_deadline: Duration,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(_guard) = ActiveConnGuard::try_acquire(&shared.active_conns, MAX_ACTIVE_RELAY_CONNECTIONS) {
        handle_connection(stream, shared, total_deadline).await;
    } else {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            write_json_err(&mut stream, 503, "Service Unavailable", "OVERLOADED", "too many concurrent relay connections"),
        )
        .await;
    }
}

async fn stream_read_some<S>(stream: &mut S, buf: &mut [u8]) -> io::Result<usize>
where
    S: AsyncRead + Unpin,
{
    poll_fn(|cx| {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *stream).poll_read(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(read_buf.filled().len())),
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

async fn stream_write_all<S>(stream: &mut S, mut data: &[u8]) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    while !data.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, data)).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "zero write"));
        }
        data = &data[n..];
    }
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx)).await
}

async fn write_json_response<S>(stream: &mut S, status: u16, reason: &str, body: &[u8])
where
    S: AsyncWrite + Unpin,
{
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tokio::time::timeout(RELAY_TOTAL_REQUEST_DEADLINE, async {
        stream_write_all(stream, head.as_bytes()).await?;
        stream_write_all(stream, body).await
    })
    .await;
}

async fn write_json_err<S>(stream: &mut S, status: u16, reason: &str, code: &str, msg: &str)
where
    S: AsyncWrite + Unpin,
{
    let bytes = serde_json::to_vec(&json!({ "error": code, "message": msg }))
        .unwrap_or_else(|_| b"{\"error\":\"INTERNAL\"}".to_vec());
    write_json_response(stream, status, reason, &bytes).await;
}

async fn read_bounded_http_head<S>(
    stream: &mut S,
    deadline: tokio::time::Instant,
) -> Result<(ParsedHttpRequestHead, Vec<u8>, usize), (u16, &'static str, &'static str)>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let max_total = MAX_RELAY_HEADER_BYTES + MAX_RELAY_REQUEST_BYTES;

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if has_bare_lf(&buf) {
            return Err((400, "Bad Request", "bare LF forbidden in HTTP headers"));
        }
        if buf.len() >= MAX_RELAY_HEADER_BYTES {
            return Err((413, "Payload Too Large", "HTTP headers exceed 16 KiB cap"));
        }
        let n = tokio::time::timeout_at(deadline, stream_read_some(stream, &mut tmp))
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
    let head = parse_strict_http_request_head(&buf[..header_end - 4], MAX_RELAY_REQUEST_BYTES)?;
    Ok((head, buf, header_end))
}

async fn read_bounded_http_body<S>(
    stream: &mut S,
    mut buf: Vec<u8>,
    header_end: usize,
    content_len: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, (u16, &'static str, &'static str)>
where
    S: AsyncRead + Unpin,
{
    let mut tmp = [0u8; 8192];
    let max_total = MAX_RELAY_HEADER_BYTES + MAX_RELAY_REQUEST_BYTES;
    while buf.len() < header_end + content_len {
        let n = tokio::time::timeout_at(deadline, stream_read_some(stream, &mut tmp))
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
    Ok(buf[header_end..header_end + content_len].to_vec())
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

async fn handle_connection<S>(mut stream: S, shared: Arc<RelaySharedState>, total_deadline: Duration)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = tokio::time::Instant::now() + total_deadline;
    let (head, buf, header_end) = match read_bounded_http_head(&mut stream, deadline).await {
        Ok(res) => res,
        Err((code, reason, msg)) => {
            write_json_err(&mut stream, code, reason, "HTTP_ERROR", msg).await;
            return;
        }
    };
    let (path, query) = head.target.split_once('?').unwrap_or((head.target.as_str(), ""));
    if head.method == "GET" && path == "/health" {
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
    if !is_authorized_for_project(&shared.project_tokens, project_id, extract_request_token(&head.headers)) {
        write_json_err(&mut stream, 403, "Forbidden", "FORBIDDEN", "unauthorized relay token for project").await;
        return;
    }
    let body = match read_bounded_http_body(&mut stream, buf, header_end, head.content_len, deadline).await {
        Ok(b) => b,
        Err((code, reason, msg)) => {
            write_json_err(&mut stream, code, reason, "HTTP_ERROR", msg).await;
            return;
        }
    };
    match (head.method.as_str(), endpoint) {
        ("POST", "events") => handle_post_event(&mut stream, &shared, project_id, &body).await,
        ("GET", "events") => handle_get_events(&mut stream, &shared, project_id, query).await,
        ("POST", "shred") => handle_post_shred(&mut stream, &shared, project_id, &body).await,
        _ => write_json_err(&mut stream, 404, "Not Found", "NOT_FOUND", "unknown project route").await,
    }
}

async fn handle_post_event<S>(stream: &mut S, shared: &RelaySharedState, project_id: &str, body: &[u8])
where
    S: AsyncWrite + Unpin,
{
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

async fn handle_get_events<S>(stream: &mut S, shared: &RelaySharedState, project_id: &str, query: &str)
where
    S: AsyncWrite + Unpin,
{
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

async fn handle_post_shred<S>(stream: &mut S, shared: &RelaySharedState, project_id: &str, body: &[u8])
where
    S: AsyncWrite + Unpin,
{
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
    if !req.signatures.is_empty() {
        tombstone.signatures = req.signatures;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn l13_open_relay_sqlite_enforces_0700_parent_0600_file_and_rejects_symlinks() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let tmp = std::env::temp_dir().join(format!("cx-relay-l13-{}", &nonce[..12]));
        fs::create_dir_all(&tmp).unwrap();

        // 1. Fresh nested parent directory is created 0700 and relay.sqlite is created 0600.
        let nested_parent = tmp.join("priv_relay");
        let db_path = nested_parent.join("relay.sqlite");
        let conn = open_relay_sqlite(&db_path).expect("open fresh relay sqlite");
        let pmeta = fs::symlink_metadata(&nested_parent).expect("lstat parent");
        assert_eq!(pmeta.permissions().mode() & 0o777, 0o700);
        let dmeta = fs::symlink_metadata(&db_path).expect("lstat db");
        assert_eq!(dmeta.permissions().mode() & 0o777, 0o600);
        drop(conn);

        // 2. Pre-existing loose 0755 parent & 0644 sqlite file are tightened to 0700 / 0600.
        fs::set_permissions(&nested_parent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
        let conn2 = open_relay_sqlite(&db_path).expect("reopen relay sqlite");
        assert_eq!(
            fs::symlink_metadata(&nested_parent).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(conn2);

        // 3. Symlinked parent directory MUST be rejected.
        let real_dir = tmp.join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_parent = tmp.join("sym_parent");
        symlink(&real_dir, &sym_parent).unwrap();
        let err_parent = open_relay_sqlite(&sym_parent.join("relay.sqlite"))
            .expect_err("symlinked parent must fail closed");
        assert!(err_parent.contains("POLICY_TAMPER_DETECTED"), "got: {err_parent}");

        // 4. Symlinked relay.sqlite MUST be rejected (O_NOFOLLOW).
        let decoy_file = tmp.join("decoy.sqlite");
        fs::write(&decoy_file, "").unwrap();
        let sym_db = real_dir.join("relay.sqlite");
        symlink(&decoy_file, &sym_db).unwrap();
        let err_db = open_relay_sqlite(&sym_db).expect_err("symlinked relay.sqlite must fail closed");
        assert!(err_db.contains("POLICY_TAMPER_DETECTED"), "got: {err_db}");

        let _ = fs::remove_dir_all(&tmp);
    }
}
