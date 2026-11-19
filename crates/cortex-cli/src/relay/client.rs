//! Synchronous HTTP/1.1 Cortex Relay client with explicit 10s connect/read/write timeouts (`AX-001`).

#![forbid(unsafe_code)]

use cortex_core::relay_sync::RelaySyncEvent;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub const DEFAULT_RELAY_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RELAY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRelayEvent {
    pub relay_seq: i64,
    pub received_at: String,
    pub event: RelaySyncEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushEventResponse {
    pub relay_seq: i64,
    pub event_id: String,
    pub duplicate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullEventsResponse {
    pub project_id: String,
    pub events: Vec<StoredRelayEvent>,
    pub next_since: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShredNoticeRequest {
    pub uid: String,
    pub key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShredNoticeResponse {
    pub status: String,
    pub project_id: String,
    pub uid: String,
    pub key_id: String,
    pub relay_seq: i64,
    pub event_id: String,
}

#[derive(Debug, Clone)]
pub struct RelayClient {
    host_port: String,
    base_path: String,
    token: Option<String>,
    timeout: Duration,
}

fn parse_http_base_url(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| format!("relay URL must start with http:// (got `{raw}`)"))?;
    if rest.is_empty() {
        return Err("relay URL missing host".to_string());
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err("relay URL missing authority".to_string());
    }
    let host_port = if authority.starts_with('[') {
        if authority.contains("]:") {
            authority.to_string()
        } else {
            format!("{authority}:80")
        }
    } else if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Ok((host_port, path))
}

impl RelayClient {
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Result<Self, String> {
        let raw = base_url.into();
        let (host_port, base_path) = parse_http_base_url(&raw)?;
        let clean_token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        Ok(Self {
            host_port,
            base_path,
            token: clean_token,
            timeout: DEFAULT_RELAY_HTTP_TIMEOUT,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn health(&self) -> Result<Value, String> {
        let (status, body) = self.request("GET", "/health", None)?;
        if !(200..300).contains(&status) {
            return Err(format!(
                "relay health HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        serde_json::from_slice(&body).map_err(|e| format!("invalid health JSON: {e}"))
    }

    pub fn push_event(
        &self,
        project_id: &str,
        event: &RelaySyncEvent,
    ) -> Result<PushEventResponse, String> {
        let payload =
            serde_json::to_vec(event).map_err(|e| format!("encode RelaySyncEvent failed: {e}"))?;
        let path = format!("/v1/projects/{project_id}/events");
        let (status, body) = self.request("POST", &path, Some(&payload))?;
        if !(200..300).contains(&status) {
            return Err(format!(
                "relay push HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        serde_json::from_slice(&body).map_err(|e| format!("invalid push response JSON: {e}"))
    }

    pub fn pull_events(
        &self,
        project_id: &str,
        since_seq: i64,
        limit: usize,
    ) -> Result<PullEventsResponse, String> {
        let path = format!(
            "/v1/projects/{project_id}/events?since={}&limit={}",
            since_seq.max(0),
            limit.clamp(1, 500)
        );
        let (status, body) = self.request("GET", &path, None)?;
        if !(200..300).contains(&status) {
            return Err(format!(
                "relay pull HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        serde_json::from_slice(&body).map_err(|e| format!("invalid pull response JSON: {e}"))
    }

    pub fn send_shred_notice(
        &self,
        project_id: &str,
        req: &ShredNoticeRequest,
    ) -> Result<ShredNoticeResponse, String> {
        let payload =
            serde_json::to_vec(req).map_err(|e| format!("encode ShredNoticeRequest failed: {e}"))?;
        let path = format!("/v1/projects/{project_id}/shred");
        let (status, body) = self.request("POST", &path, Some(&payload))?;
        if !(200..300).contains(&status) {
            return Err(format!(
                "relay shred HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        serde_json::from_slice(&body).map_err(|e| format!("invalid shred response JSON: {e}"))
    }

    fn connect_with_timeout(&self) -> Result<TcpStream, String> {
        let addrs: Vec<_> = self
            .host_port
            .to_socket_addrs()
            .map_err(|e| format!("failed resolving relay `{}`: {e}", self.host_port))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("no socket addresses resolved for `{}`", self.host_port));
        }
        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, self.timeout) {
                Ok(stream) => {
                    stream
                        .set_read_timeout(Some(self.timeout))
                        .map_err(|e| format!("set_read_timeout failed: {e}"))?;
                    stream
                        .set_write_timeout(Some(self.timeout))
                        .map_err(|e| format!("set_write_timeout failed: {e}"))?;
                    return Ok(stream);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(format!(
            "failed connecting to relay `{}`: {}",
            self.host_port,
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ))
    }

    fn request(
        &self,
        method: &str,
        rel_path: &str,
        body_opt: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut stream = self.connect_with_timeout()?;
        let body = body_opt.unwrap_or(&[]);
        let target = format!("{}{}", self.base_path, rel_path);

        let mut req_head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n",
            self.host_port
        );
        if let Some(ref tok) = self.token {
            req_head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
            req_head.push_str(&format!("X-Cortex-Relay-Token: {tok}\r\n"));
        }
        if body_opt.is_some() {
            req_head.push_str("Content-Type: application/json\r\n");
            req_head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req_head.push_str("\r\n");

        stream
            .write_all(req_head.as_bytes())
            .map_err(|e| format!("relay write headers failed: {e}"))?;
        if !body.is_empty() {
            stream
                .write_all(body)
                .map_err(|e| format!("relay write body failed: {e}"))?;
        }
        let _ = stream.flush();

        let mut raw = Vec::with_capacity(4096);
        (&mut stream)
            .take((MAX_RELAY_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| format!("relay read response failed: {e}"))?;
        if raw.len() > MAX_RELAY_RESPONSE_BYTES {
            return Err("relay HTTP response exceeded 4 MiB cap".to_string());
        }

        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response from relay (missing header terminator)".to_string())?;
        let head_str = std::str::from_utf8(&raw[..header_end])
            .map_err(|_| "non-UTF8 HTTP response headers from relay".to_string())?;
        let status_line = head_str
            .lines()
            .next()
            .ok_or_else(|| "empty HTTP response from relay".to_string())?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("malformed HTTP status line: `{status_line}`"))?;

        let mut content_len: Option<usize> = None;
        for line in head_str.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().ok();
                }
            }
        }
        let body_slice = &raw[header_end + 4..];
        let resp_body = match content_len {
            Some(cl) if cl <= body_slice.len() => body_slice[..cl].to_vec(),
            _ => body_slice.to_vec(),
        };
        Ok((status, resp_body))
    }
}
