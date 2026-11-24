//! Bounded JSON-RPC 2.0 stdio framing (newline-delimited and `Content-Length`) for `cortex mcp-stdio`.

#![forbid(unsafe_code)]

use crate::ipc::MAX_IPC_FRAME_BYTES;
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};

const MAX_MCP_HEADER_LINES: usize = 64;
const MAX_MCP_HEADER_LINE_BYTES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioFraming {
    NewlineDelimited,
    ContentLength,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = reader.take((limit + 1) as u64).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MCP stdio line exceeds 1 MiB limit",
        ));
    }
    let s = String::from_utf8(buf).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in MCP stdio frame")
    })?;
    Ok(Some(s))
}

fn parse_header_line(raw: &str) -> io::Result<(&str, &str)> {
    let stripped = raw.trim_end_matches(['\r', '\n']);
    let Some((name, value)) = stripped.split_once(':') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed header line in MCP stdio stream",
        ));
    };
    let clean_name = name.trim();
    if clean_name.is_empty()
        || !clean_name
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b':')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid header name in MCP stdio stream",
        ));
    }
    Ok((clean_name, value.trim()))
}

fn parse_content_length_value(val: &str) -> io::Result<usize> {
    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Content-Length header in MCP stdio stream",
        ));
    }
    let byte_len: usize = val.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Content-Length header in MCP stdio stream",
        )
    })?;
    if byte_len > MAX_IPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MCP Content-Length exceeds 1 MiB limit",
        ));
    }
    Ok(byte_len)
}

/// Read a single JSON-RPC 2.0 frame from `reader`, auto-detecting either LSP-style
/// `Content-Length: <N>\r\n\r\n` headers or standard MCP newline-delimited JSON.
pub fn read_jsonrpc_message<R: BufRead>(
    reader: &mut R,
) -> io::Result<Option<(Value, StdioFraming)>> {
    loop {
        let Some(line) = read_bounded_line(reader, MAX_IPC_FRAME_BYTES)? else {
            return Ok(None);
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            let parsed: Value = serde_json::from_str(trimmed).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("invalid JSON-RPC: {e}"))
            })?;
            return Ok(Some((parsed, StdioFraming::NewlineDelimited)));
        }

        if line.len() > MAX_MCP_HEADER_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MCP stdio header line exceeds 8 KiB limit",
            ));
        }

        let (first_name, first_val) = parse_header_line(&line)?;
        let mut content_len: Option<usize> = if first_name.eq_ignore_ascii_case("content-length") {
            Some(parse_content_length_value(first_val)?)
        } else {
            None
        };

        let mut seen_blank_line = false;
        for _ in 1..MAX_MCP_HEADER_LINES {
            let Some(header_line) = read_bounded_line(reader, MAX_MCP_HEADER_LINE_BYTES)? else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF inside MCP Content-Length header block",
                ));
            };
            if header_line.trim().is_empty() {
                seen_blank_line = true;
                break;
            }
            let (hname, hval) = parse_header_line(&header_line)?;
            if hname.eq_ignore_ascii_case("content-length") {
                if content_len.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate Content-Length header in MCP stdio stream",
                    ));
                }
                content_len = Some(parse_content_length_value(hval)?);
            }
        }
        if !seen_blank_line {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MCP header block exceeded 64-line cap without blank-line terminator",
            ));
        }
        let Some(byte_len) = content_len else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MCP header block missing required Content-Length header",
            ));
        };

        let mut payload = vec![0u8; byte_len];
        reader.read_exact(&mut payload)?;
        let parsed: Value = serde_json::from_slice(&payload).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid JSON-RPC: {e}"))
        })?;
        return Ok(Some((parsed, StdioFraming::ContentLength)));
    }
}

/// Write a single JSON-RPC 2.0 response matching the client's framing.
pub fn write_jsonrpc_message<W: Write>(
    writer: &mut W,
    msg: &Value,
    framing: StdioFraming,
) -> io::Result<()> {
    let encoded = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    match framing {
        StdioFraming::NewlineDelimited => {
            writer.write_all(&encoded)?;
            writer.write_all(b"\n")?;
        }
        StdioFraming::ContentLength => {
            let header = format!("Content-Length: {}\r\n\r\n", encoded.len());
            writer.write_all(header.as_bytes())?;
            writer.write_all(&encoded)?;
        }
    }
    writer.flush()
}

pub(crate) fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

pub(crate) fn jsonrpc_err(
    id: Value,
    code: i64,
    message: impl Into<String>,
    data: Option<Value>,
) -> Value {
    let mut err_obj = json!({
        "code": code,
        "message": message.into(),
    });
    if let Some(d) = data {
        err_obj["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err_obj
    })
}
