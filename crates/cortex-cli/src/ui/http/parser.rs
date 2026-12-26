//! Bounded HTTP/1.1 request parser with duplicate-header `400` rejection, total request deadline,
//! and strict security response headers (`#9`).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio::net::TcpStream;
use tokio::time::Instant;

pub const MAX_HTTP_REQUEST_BYTES: usize = 64 * 1024;
pub const HTTP_TOTAL_REQUEST_DEADLINE: Duration = Duration::from_secs(5);
pub const STRICT_CSP_HEADER: &str =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'";

pub(super) async fn tcp_write_all(stream: &TcpStream, mut buf: &[u8]) -> io::Result<()> {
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

pub(super) async fn write_http_response(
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
         Cross-Origin-Resource-Policy: same-origin\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = tcp_write_all(stream, head.as_bytes()).await;
    let _ = tcp_write_all(stream, body).await;
}

pub(super) fn json_err(code: &str, message: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "error": code, "message": message }))
        .unwrap_or_else(|_| b"{\"error\":\"INTERNAL\"}".to_vec())
}

pub(super) async fn write_json_err(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    code: &str,
    msg: &str,
) {
    write_http_response(stream, status, reason, "application/json", &json_err(code, msg)).await;
}

async fn async_write_all<W: AsyncWrite + Unpin>(stream: &mut W, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, buf)).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "zero write"));
        }
        buf = &buf[n..];
    }
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx)).await
}

pub(super) async fn write_json_err_async<W: AsyncWrite + Unpin>(
    stream: &mut W,
    status: u16,
    reason: &str,
    code: &str,
    msg: &str,
) {
    let body = json_err(code, msg);
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: {STRICT_CSP_HEADER}\r\n\
         X-Frame-Options: DENY\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = async_write_all(stream, head.as_bytes()).await;
    let _ = async_write_all(stream, &body).await;
}

use cortex_core::util::is_http_tchar;

fn has_bare_lf_or_cr(bytes: &[u8]) -> bool {
    bytes.iter().enumerate().any(|(i, &b)| {
        (b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
            || (b == b'\r' && (i + 1 >= bytes.len() || bytes[i + 1] != b'\n'))
    })
}

type ParsedHeaderBlock = (String, String, HashMap<String, String>, usize);
type HttpReject = (u16, &'static str, &'static str);

pub(super) fn parse_http_request_head(
    head_bytes: &[u8],
    header_end: usize,
) -> Result<ParsedHeaderBlock, HttpReject> {
    if head_bytes.contains(&0) || has_bare_lf_or_cr(head_bytes) {
        return Err((400, "Bad Request", "malformed CRLF or NUL in HTTP headers"));
    }
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| (400, "Bad Request", "non-UTF8 HTTP headers"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or((400, "Bad Request", "missing request line"))?;
    let parts: Vec<&str> = req_line.split(' ').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err((400, "Bad Request", "malformed HTTP request line"));
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if method.len() > 16 || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err((400, "Bad Request", "invalid HTTP method"));
    }
    if !target.starts_with('/') || target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err((400, "Bad Request", "invalid HTTP target"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err((400, "Bad Request", "unsupported HTTP version"));
    }

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() || line.starts_with(' ') || line.starts_with('\t') {
            return Err((400, "Bad Request", "malformed or folded HTTP header"));
        }
        let Some((name_raw, val_raw)) = line.split_once(':') else {
            return Err((400, "Bad Request", "HTTP header missing colon"));
        };
        if name_raw.is_empty() || !name_raw.bytes().all(is_http_tchar) {
            return Err((400, "Bad Request", "invalid HTTP header name"));
        }
        if val_raw.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err((400, "Bad Request", "control byte in HTTP header value"));
        }
        let name = name_raw.to_ascii_lowercase();
        if name == "transfer-encoding" {
            return Err((400, "Bad Request", "Transfer-Encoding unsupported"));
        }
        if headers.contains_key(&name) {
            return Err((400, "Bad Request", "duplicate HTTP header rejected"));
        }
        headers.insert(name, val_raw.trim().to_string());
    }

    let content_len: usize = match headers.get("content-length") {
        Some(raw) => {
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "Bad Request", "invalid Content-Length"));
            }
            raw.parse::<usize>()
                .map_err(|_| (400, "Bad Request", "invalid Content-Length"))?
        }
        None => 0,
    };
    if header_end.saturating_add(content_len) > MAX_HTTP_REQUEST_BYTES {
        return Err((413, "Payload Too Large", "HTTP request exceeds 64 KiB cap"));
    }
    Ok((method.to_string(), target.to_string(), headers, content_len))
}

pub(super) async fn read_bounded_http_request(
    stream: &mut TcpStream,
) -> Result<(String, String, HashMap<String, String>, Vec<u8>), (u16, &'static str, &'static str)> {
    let deadline = Instant::now() + HTTP_TOTAL_REQUEST_DEADLINE;
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HTTP_REQUEST_BYTES {
            return Err((413, "Payload Too Large", "HTTP request headers exceed 64 KiB cap"));
        }
        let n = tokio::time::timeout_at(deadline, tcp_read_some(stream, &mut tmp))
            .await
            .map_err(|_| (408, "Request Timeout", "HTTP request deadline exceeded"))?
            .map_err(|_| (400, "Bad Request", "socket read failed"))?;
        if n == 0 {
            return Err((400, "Bad Request", "unexpected EOF before HTTP headers"));
        }
        if buf.len() + n > MAX_HTTP_REQUEST_BYTES {
            return Err((413, "Payload Too Large", "HTTP request exceeds 64 KiB cap"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let (method, target, headers, content_len) =
        parse_http_request_head(&buf[..header_end - 4], header_end)?;

    while buf.len() < header_end + content_len {
        let n = tokio::time::timeout_at(deadline, tcp_read_some(stream, &mut tmp))
            .await
            .map_err(|_| (408, "Request Timeout", "HTTP request deadline exceeded"))?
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

pub(super) fn is_allowed_host(host_hdr: Option<&str>, port: u16) -> bool {
    host_hdr.map(str::trim).is_some_and(|h| {
        let low = h.to_ascii_lowercase();
        low == format!("127.0.0.1:{port}")
            || low == format!("localhost:{port}")
            || low == format!("[::1]:{port}")
    })
}

pub(super) fn is_allowed_origin(origin_hdr: Option<&str>, port: u16) -> bool {
    origin_hdr.map(str::trim).is_some_and(|o| {
        let low = o.to_ascii_lowercase();
        low == format!("http://127.0.0.1:{port}")
            || low == format!("http://localhost:{port}")
            || low == format!("http://[::1]:{port}")
    })
}

/// Exact-authority loopback `Origin` check matching the request's verified `Host` header
/// (rejecting cross-alias mismatches such as `Host: 127.0.0.1:<port>` + `Origin: http://localhost:<port>`).
pub(super) fn is_exact_matching_origin(
    host_hdr: Option<&str>,
    origin_hdr: Option<&str>,
    port: u16,
) -> bool {
    if !is_allowed_host(host_hdr, port) || !is_allowed_origin(origin_hdr, port) {
        return false;
    }
    let Some(host_low) = host_hdr.map(|h| h.trim().to_ascii_lowercase()) else {
        return false;
    };
    let Some(origin_low) = origin_hdr.map(|o| o.trim().to_ascii_lowercase()) else {
        return false;
    };
    origin_low == format!("http://{host_low}")
}

/// Validate optional `Referer` against the request's verified loopback `Host`.
/// Absent `Referer` is permitted because `GET /` emits `Referrer-Policy: no-referrer`;
/// any present `Referer` (including empty) must equal `http://<host>` or start with `http://<host>/`.
pub(super) fn is_allowed_optional_referer(
    host_hdr: Option<&str>,
    referer_hdr: Option<&str>,
    port: u16,
) -> bool {
    let Some(raw_ref) = referer_hdr else {
        return true;
    };
    if !is_allowed_host(host_hdr, port) {
        return false;
    }
    let Some(host_low) = host_hdr.map(|h| h.trim().to_ascii_lowercase()) else {
        return false;
    };
    let ref_low = raw_ref.trim().to_ascii_lowercase();
    let expected = format!("http://{host_low}");
    ref_low == expected || ref_low.starts_with(&format!("{expected}/"))
}

/// Validate optional `Sec-Fetch-Site` header. Absent is allowed (non-browser/legacy clients);
/// when present, accepts strictly `"same-origin"` (and `"none"` only when `allow_none` is true).
pub(super) fn is_allowed_sec_fetch_site(hdr: Option<&str>, allow_none: bool) -> bool {
    let Some(raw) = hdr else {
        return true;
    };
    let low = raw.trim().to_ascii_lowercase();
    low == "same-origin" || (allow_none && low == "none")
}

/// Validate `Content-Type` media-type essence equals `application/json` (ignoring optional
/// `; charset=...` parameters and rejecting prefix spoofs such as `application/json-patch`).
pub(super) fn is_exact_json_content_type(hdr: Option<&str>) -> bool {
    hdr.and_then(|v| v.split(';').next())
        .map(str::trim)
        .is_some_and(|essence| essence.eq_ignore_ascii_case("application/json"))
}

pub(super) fn extract_api_token(headers: &HashMap<String, String>) -> Option<&str> {
    if let Some(tok) = headers.get("x-cortex-csrf").map(String::as_str).filter(|s| !s.is_empty()) {
        return Some(tok);
    }
    headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_headers_transfer_encoding_and_bare_lf_return_400() {
        let dup = b"GET /api/nodes HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nHost: evil.com";
        assert_eq!(parse_http_request_head(dup, dup.len() + 4).unwrap_err().0, 400);

        let te = b"POST /api/hitl/promote HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked";
        assert_eq!(parse_http_request_head(te, te.len() + 4).unwrap_err().0, 400);

        let bare_lf = b"GET / HTTP/1.1\nHost: 127.0.0.1:8080";
        assert_eq!(parse_http_request_head(bare_lf, bare_lf.len() + 4).unwrap_err().0, 400);

        let ok = b"GET /api/nodes HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Cortex-CSRF: abc";
        let (m, t, hdrs, cl) = parse_http_request_head(ok, ok.len() + 4).unwrap();
        assert_eq!((m.as_str(), t.as_str(), cl), ("GET", "/api/nodes", 0));
        assert_eq!(extract_api_token(&hdrs), Some("abc"));
    }
}
