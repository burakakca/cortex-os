//! Strict HTTP/1.1 request/response framing, CRLF/header-smuggling validation (`#66`),
//! and relay URL / loopback cleartext enforcement (`#63`).

#![forbid(unsafe_code)]

use std::collections::HashMap;

pub const RELAY_CLEARTEXT_FORBIDDEN: &str = "RELAY_CLEARTEXT_FORBIDDEN";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayScheme {
    Http,
    Https,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRelayBaseUrl {
    pub scheme: RelayScheme,
    pub host: String,
    pub host_port: String,
    pub base_path: String,
}

/// Reject `\r`, `\n`, `\0`, or any ASCII control character (`< 0x20` or `0x7f`).
pub fn reject_ctl_or_crlf(label: &str, value: &str) -> Result<(), String> {
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("{label} contains forbidden control or CRLF characters"));
    }
    Ok(())
}

/// Strictly validate `project_id` on client outbound paths (prevents CRLF/path/query injection).
pub fn validate_client_project_id(project_id: &str) -> Result<(), String> {
    reject_ctl_or_crlf("project_id", project_id)?;
    if project_id.is_empty()
        || project_id.len() > 128
        || project_id == "."
        || project_id == ".."
        || !project_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid relay project_id `{project_id}`"));
    }
    Ok(())
}

/// Return `true` ONLY for explicit loopback hosts (`127.0.0.1`, `localhost`, `[::1]`).
pub fn is_loopback_relay_host(host: &str) -> bool {
    let h = host.trim();
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "[::1]"
}

/// Parse an `https://` or loopback-only `http://` relay base URL with strict CRLF/control checks.
pub fn parse_relay_base_url(raw: &str) -> Result<ParsedRelayBaseUrl, String> {
    reject_ctl_or_crlf("relay URL", raw)?;
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
        (RelayScheme::Https, r, 443u16)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (RelayScheme::Http, r, 80u16)
    } else {
        return Err(format!(
            "relay URL must start with https:// or http:// (got `{raw}`)"
        ));
    };
    if rest.is_empty() {
        return Err("relay URL missing host".to_string());
    }
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.bytes().any(|b| b.is_ascii_whitespace() || matches!(b, b'?' | b'#'))
    {
        return Err(format!("invalid relay URL authority `{authority}`"));
    }
    if base_path.bytes().any(|b| b.is_ascii_whitespace() || matches!(b, b'?' | b'#')) {
        return Err(format!("invalid relay URL base path `{base_path}`"));
    }

    let (host, host_port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| format!("unterminated IPv6 host in `{authority}`"))?;
        let h = &authority[..=close];
        let rem = &authority[close + 1..];
        if rem.is_empty() {
            (h.to_string(), format!("{h}:{default_port}"))
        } else if let Some(port_str) = rem.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid relay port `{port_str}`"))?;
            (h.to_string(), authority.to_string())
        } else {
            return Err(format!("malformed IPv6 authority `{authority}`"));
        }
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.is_empty() {
            return Err("relay URL missing host".to_string());
        }
        port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid relay port `{port_str}`"))?;
        (h.to_string(), authority.to_string())
    } else {
        (authority.to_string(), format!("{authority}:{default_port}"))
    };

    if scheme == RelayScheme::Http && !is_loopback_relay_host(&host) {
        return Err(format!(
            "{RELAY_CLEARTEXT_FORBIDDEN}: cleartext http:// relay forbidden for non-loopback host `{host}`; use https://"
        ));
    }

    Ok(ParsedRelayBaseUrl {
        scheme,
        host,
        host_port,
        base_path,
    })
}

/// Escape a string for safe embedding inside a double-quoted `curl --config -` directive.
pub fn curl_config_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 16);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

pub fn has_bare_lf(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
}

pub fn has_bare_cr(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\r' && (i + 1 >= bytes.len() || bytes[i + 1] != b'\n'))
}

pub type HttpHeadError = (u16, &'static str, &'static str);

#[derive(Debug, Clone)]
pub struct ParsedHttpRequestHead {
    pub method: String,
    pub target: String,
    pub headers: HashMap<String, String>,
    pub content_len: usize,
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~'
        )
}

/// Strictly parse HTTP/1.1 request head bytes (before `\r\n\r\n`), rejecting bare `\n`/`\r`,
/// whitespace before `:`, ANY `Transfer-Encoding` header, and duplicate security-sensitive headers.
pub fn parse_strict_http_request_head(
    head_bytes: &[u8],
    max_body_bytes: usize,
) -> Result<ParsedHttpRequestHead, HttpHeadError> {
    if head_bytes.contains(&0) {
        return Err((400, "Bad Request", "NUL byte in HTTP headers"));
    }
    if has_bare_lf(head_bytes) || has_bare_cr(head_bytes) {
        return Err((400, "Bad Request", "strict CRLF required in HTTP headers"));
    }
    let head_str =
        std::str::from_utf8(head_bytes).map_err(|_| (400, "Bad Request", "non-UTF8 headers"))?;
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
        return Err((400, "Bad Request", "invalid HTTP request target"));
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
            return Err((400, "Bad Request", "header line missing colon"));
        };
        if name_raw.is_empty() || !name_raw.bytes().all(is_http_tchar) {
            return Err((400, "Bad Request", "invalid HTTP header name or whitespace before colon"));
        }
        if val_raw.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err((400, "Bad Request", "control character in HTTP header value"));
        }
        let name = name_raw.to_ascii_lowercase();
        if name == "transfer-encoding" {
            return Err((400, "Bad Request", "Transfer-Encoding header forbidden"));
        }
        if matches!(
            name.as_str(),
            "content-length" | "transfer-encoding" | "authorization" | "x-cortex-relay-token" | "host"
        ) && headers.contains_key(&name)
        {
            return Err((400, "Bad Request", "duplicate restricted HTTP header"));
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
    if content_len > max_body_bytes {
        return Err((413, "Payload Too Large", "HTTP body exceeds 1 MiB cap"));
    }
    Ok(ParsedHttpRequestHead {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        content_len,
    })
}

/// Strictly parse an HTTP response (`status`, `body`), rejecting truncated bodies where
/// `Content-Length > body_slice.len()` and skipping interim `1xx` header blocks.
pub fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let mut slice = raw;
    loop {
        let header_end = slice
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response from relay (missing header terminator)".to_string())?;
        let head_bytes = &slice[..header_end];
        if head_bytes.contains(&0) || has_bare_lf(head_bytes) || has_bare_cr(head_bytes) {
            return Err("malformed HTTP response headers from relay".to_string());
        }
        let head_str = std::str::from_utf8(head_bytes)
            .map_err(|_| "non-UTF8 HTTP response headers from relay".to_string())?;
        let mut lines = head_str.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| "empty HTTP response from relay".to_string())?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("malformed HTTP status line: `{status_line}`"))?;
        let rest = &slice[header_end + 4..];
        if (100..200).contains(&status) {
            slice = rest;
            continue;
        }

        let mut content_len: Option<usize> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                let v_trim = v.trim();
                if v_trim.is_empty() || !v_trim.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("malformed Content-Length in relay HTTP response".to_string());
                }
                let parsed = v_trim
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length in relay HTTP response".to_string())?;
                if let Some(prev) = content_len
                    && prev != parsed
                {
                    return Err("conflicting Content-Length headers in relay HTTP response".to_string());
                }
                content_len = Some(parsed);
            }
        }
        let resp_body = match content_len {
            Some(cl) if cl > rest.len() => {
                return Err(format!(
                    "truncated HTTP response from relay: Content-Length {cl} exceeds received {} bytes",
                    rest.len()
                ));
            }
            Some(cl) => rest[..cl].to_vec(),
            None => rest.to_vec(),
        };
        return Ok((status, resp_body));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_loopback_http_and_allows_https_and_loopback_http() {
        assert_eq!(parse_relay_base_url("http://127.0.0.1:7744").unwrap().scheme, RelayScheme::Http);
        assert_eq!(parse_relay_base_url("http://localhost:7744/api").unwrap().base_path, "/api");
        assert_eq!(parse_relay_base_url("http://[::1]:7744").unwrap().host, "[::1]");
        assert_eq!(parse_relay_base_url("https://relay.example.com/v1").unwrap().scheme, RelayScheme::Https);

        for bad in [
            "http://relay.example.com",
            "http://10.0.0.5:7744",
            "http://127.0.0.2:7744",
            "http://127.0.0.1.evil.example:7744",
            "http://[::ffff:127.0.0.1]:7744",
        ] {
            let err = parse_relay_base_url(bad).expect_err("cleartext non-loopback must fail");
            assert!(err.contains(RELAY_CLEARTEXT_FORBIDDEN), "url={bad} err={err}");
        }
        assert!(parse_relay_base_url("http://127.0.0.1:7744\r\nX-Evil: 1").is_err());
        assert!(reject_ctl_or_crlf("token", "abc\r\nEvil: 1").is_err());
        assert!(validate_client_project_id("proj\r\nEvil").is_err());
        assert!(validate_client_project_id("../escape").is_err());
    }

    #[test]
    fn strict_http_head_rejects_smuggling_and_truncated_responses() {
        assert!(parse_strict_http_request_head(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1", 1024).is_ok());
        // Bare LF
        assert_eq!(parse_strict_http_request_head(b"GET /health HTTP/1.1\nHost: 127.0.0.1", 1024).unwrap_err().0, 400);
        // Whitespace before colon
        assert_eq!(parse_strict_http_request_head(b"GET /health HTTP/1.1\r\nHost : 127.0.0.1", 1024).unwrap_err().0, 400);
        // Any Transfer-Encoding (even identity or gzip)
        assert_eq!(parse_strict_http_request_head(b"POST /x HTTP/1.1\r\nTransfer-Encoding: identity", 1024).unwrap_err().0, 400);
        assert_eq!(parse_strict_http_request_head(b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked", 1024).unwrap_err().0, 400);
        // Duplicate sensitive headers
        for dup in [
            &b"POST /x HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2"[..],
            &b"GET /x HTTP/1.1\r\nHost: a\r\nHost: b"[..],
            &b"GET /x HTTP/1.1\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b"[..],
            &b"GET /x HTTP/1.1\r\nX-Cortex-Relay-Token: a\r\nX-Cortex-Relay-Token: b"[..],
        ] {
            assert_eq!(parse_strict_http_request_head(dup, 1024).unwrap_err().0, 400);
        }
        // Truncated client response Content-Length > received bytes
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort").is_err());
        assert_eq!(
            parse_http_response(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap(),
            (200, b"{}".to_vec())
        );
    }
}
