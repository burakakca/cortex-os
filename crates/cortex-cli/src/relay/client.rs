//! Synchronous HTTP/1.1 Cortex Relay client with explicit 10s connect/read/write timeouts (`AX-001`).

#![forbid(unsafe_code)]

use super::http_framing::{
    RelayScheme, curl_config_escape, parse_http_response, parse_relay_base_url, reject_ctl_or_crlf,
    validate_client_project_id,
};
use cortex_core::relay_sync::{RelayEventSignature, RelaySyncEvent};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<RelayEventSignature>,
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
    scheme: RelayScheme,
    host_port: String,
    base_path: String,
    token: Option<String>,
    timeout: Duration,
}

impl RelayClient {
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Result<Self, String> {
        let raw = base_url.into();
        let parsed = parse_relay_base_url(&raw)?;
        let clean_token = match token {
            Some(t) => {
                reject_ctl_or_crlf("relay token", &t)?;
                let trimmed = t.trim().to_string();
                (!trimmed.is_empty()).then_some(trimmed)
            }
            None => None,
        };
        Ok(Self {
            scheme: parsed.scheme,
            host_port: parsed.host_port,
            base_path: parsed.base_path,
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
        validate_client_project_id(project_id)?;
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
        validate_client_project_id(project_id)?;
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
        validate_client_project_id(project_id)?;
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
        reject_ctl_or_crlf("relay request path", rel_path)?;
        match self.scheme {
            RelayScheme::Http => self.request_http_loopback(method, rel_path, body_opt),
            RelayScheme::Https => self.request_https_curl(method, rel_path, body_opt),
        }
    }

    fn request_http_loopback(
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
        parse_http_response(&raw)
    }

    /// Perform TLS >= 1.2 HTTPS transport via `curl --config -` (`stdin`), keeping URL, auth
    /// headers, and request body completely off CLI argv.
    fn request_https_curl(
        &self,
        method: &str,
        rel_path: &str,
        body_opt: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        let full_url = format!("https://{}{}{}", self.host_port, self.base_path, rel_path);
        let max_secs = self.timeout.as_secs().max(1).to_string();
        let max_size = MAX_RELAY_RESPONSE_BYTES.to_string();

        let mut cfg = format!(
            "url = \"{}\"\nrequest = \"{}\"\nheader = \"Accept: application/json\"\n",
            curl_config_escape(&full_url),
            curl_config_escape(method),
        );
        if let Some(ref tok) = self.token {
            cfg.push_str(&format!(
                "header = \"Authorization: Bearer {}\"\n",
                curl_config_escape(tok)
            ));
            cfg.push_str(&format!(
                "header = \"X-Cortex-Relay-Token: {}\"\n",
                curl_config_escape(tok)
            ));
        }
        if let Some(body) = body_opt {
            let body_utf8 = std::str::from_utf8(body)
                .map_err(|_| "HTTPS relay payload must be valid UTF-8 JSON".to_string())?;
            cfg.push_str("header = \"Content-Type: application/json\"\n");
            cfg.push_str(&format!("data-raw = \"{}\"\n", curl_config_escape(body_utf8)));
        }

        let mut child = Command::new("curl")
            .args([
                "--proto",
                "=https",
                "--tlsv1.2",
                "--http1.1",
                "-sS",
                "--max-time",
                &max_secs,
                "--max-filesize",
                &max_size,
                "-i",
                "-K",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed spawning curl for HTTPS relay: {e}"))?;

        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(cfg.as_bytes())
                .map_err(|e| format!("failed writing curl HTTPS config: {e}"))?;
        }

        let mut raw = Vec::with_capacity(4096);
        if let Some(mut sout) = child.stdout.take() {
            (&mut sout)
                .take((MAX_RELAY_RESPONSE_BYTES + 1) as u64)
                .read_to_end(&mut raw)
                .map_err(|e| format!("failed reading curl HTTPS response: {e}"))?;
        }
        if raw.len() > MAX_RELAY_RESPONSE_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            return Err("relay HTTPS response exceeded 4 MiB cap".to_string());
        }
        let mut err_buf = Vec::new();
        if let Some(mut serr) = child.stderr.take() {
            let _ = (&mut serr).take(8192).read_to_end(&mut err_buf);
        }
        let status = child
            .wait()
            .map_err(|e| format!("curl wait failed: {e}"))?;
        if !status.success() {
            return Err(format!(
                "relay HTTPS request failed (curl exit {:?}): {}",
                status.code(),
                String::from_utf8_lossy(&err_buf).trim()
            ));
        }
        parse_http_response(&raw)
    }
}
