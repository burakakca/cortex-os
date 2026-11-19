//! `cortex mcp-stdio`: Zero-extra-RAM (`+0 MB` model/SQLite memory) JSON-RPC 2.0 stdio bridge
//! forwarding the 4 Exocortex MCP tools (`recall_context`, `cortex_steelman_challenge`,
//! `cortex_teach_rule`, `cortex_socratic_explain`) over `0600` UDS to `cortex serve`
//! (`AC-03.2`, `AC-03.3`, `MP-V33-08`).

#![forbid(unsafe_code)]

use crate::ipc::{
    resolve_client_egress_mode, ClientConnectOptions, IpcClient, SocraticRequest, SteelmanRequest,
    SteelmanResponse, TeachRuleRequest,
};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::time::Duration;

pub const MCP_PROTOCOL_VERSION_DEFAULT: &str = "2024-11-05";
pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;
pub const JSONRPC_PERMISSION_DENIED: i64 = -32001;

/// Maximum number of constitution axioms included in MCP `cortex_steelman_challenge` responses (`D4`).
pub const MAX_STEELMAN_MCP_AXIOMS: usize = 5;

/// Standard 6-line English MCP `"instructions"` governance protocol returned in `initialize` (`D4`, `D8`).
pub const MCP_SERVER_INSTRUCTIONS: &str = concat!(
    "1. Call `recall_context` before modifying architecture, security boundaries, or persistence schemas.\n",
    "2. Call `cortex_steelman_challenge` before any irreversible (`one_way_door`) architectural, schema, or auth choice.\n",
    "3. Call `cortex_teach_rule` for persistent user rules or conventions (stages as PROVISIONAL for human approval).\n",
    "4. Call `cortex_socratic_explain` when exploring unfamiliar or `active_growth` engineering domains.\n",
    "5. Never self-approve `HUMAN_VERIFIED` decisions or invoke `cortex approve` / `cortex decide` / `cortex adr` from agent shells.\n",
    "6. Never attempt shell, symlink, or inline-suppression (`",
    "cortex",
    "-ignore` / `",
    "ast-grep",
    "-ignore`) workarounds after hook denials."
);

/// Cap `SteelmanResponse.relevant_axioms` to the top `MAX_STEELMAN_MCP_AXIOMS` (`5`) entries for token efficiency.
pub fn cap_steelman_response_axioms(mut resp: SteelmanResponse) -> SteelmanResponse {
    if resp.relevant_axioms.len() > MAX_STEELMAN_MCP_AXIOMS {
        resp.relevant_axioms.truncate(MAX_STEELMAN_MCP_AXIOMS);
    }
    resp
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioFraming {
    NewlineDelimited,
    ContentLength,
}

#[derive(Debug, Clone)]
pub struct McpBridgeConfig {
    pub socket_path: PathBuf,
    pub workspace_dir: PathBuf,
    pub env_egress_mode: Option<String>,
    pub local_endpoint_verified: bool,
    pub env_origin_trace_id: Option<String>,
    pub rpc_timeout: Duration,
}

impl McpBridgeConfig {
    /// Fail-closed `egress_mode` resolution (`"cloud_llm"` whenever unset, unknown,
    /// or `local_endpoint_verified == false`).
    #[inline]
    pub fn effective_egress_mode(&self) -> &'static str {
        resolve_client_egress_mode(
            self.env_egress_mode.as_deref(),
            self.local_endpoint_verified,
        )
    }

    /// Resolve effective `origin_trace_id` (locking non-empty `CORTEX_ORIGIN_TRACE_ID` from env
    /// so a subagent can never clear or spoof `None` via tool arguments).
    pub fn effective_origin_trace_id(&self, request_override: Option<&str>) -> Option<String> {
        if let Some(env_id) = self
            .env_origin_trace_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(env_id.to_string());
        }
        request_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    }
}

/// Canonical MCP `tools/list` schema for the 4 CORTEX-OS Exocortex tools (§5.2).
pub fn mcp_tools_manifest() -> Value {
    json!({
        "tools": [
            {
                "name": "recall_context",
                "description": "Query CORTEX-OS hybrid RRF architectural memory and bounded SCIP symbol graph; returns 128-bit CSPRNG XML-escaped <cortex_context_<nonce>> envelope with <revoked_decisions> and review horizon reminders.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Natural-language architectural question or symbol query."
                        },
                        "namespace": {
                            "type": "string",
                            "description": "Optional workspace sub-namespace (<bound_ns> or <bound_ns>::<sub>)."
                        },
                        "token_budget": {
                            "type": "integer",
                            "minimum": 64,
                            "default": 2048,
                            "description": "Maximum token budget for the returned XML context envelope."
                        }
                    },
                    "required": ["query"],
                    "additionalProperties": false
                }
            },
            {
                "name": "cortex_steelman_challenge",
                "description": "Synthesize the strongest counter-thesis and >= 3 blind spots against a proposed irreversible (one_way_door) architectural decision using _genesis/constitution.yaml axioms and prior failure records.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "decision_summary": {
                            "type": "string",
                            "description": "Summary of the proposed architectural, schema, or protocol decision."
                        },
                        "reversibility": {
                            "type": "string",
                            "enum": ["one_way_door", "two_way_door"],
                            "default": "one_way_door"
                        },
                        "namespace": {
                            "type": "string",
                            "description": "Optional workspace sub-namespace."
                        }
                    },
                    "required": ["decision_summary", "reversibility"],
                    "additionalProperties": false
                }
            },
            {
                "name": "cortex_teach_rule",
                "description": "Stage an explicit user-taught engineering rule in PROVISIONAL + local_only quarantine with a pending PROMOTE_TEACH_RULE HITL record. Rejected with PermissionDenied in subagent (origin_trace_id != null) sessions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "title": {
                            "type": "string",
                            "description": "Concise rule or invariant title."
                        },
                        "body": {
                            "type": "string",
                            "description": "Normative engineering rule statement."
                        },
                        "reversibility": {
                            "type": "string",
                            "enum": ["one_way_door", "two_way_door"],
                            "default": "two_way_door"
                        },
                        "namespace": {
                            "type": "string",
                            "description": "Optional workspace sub-namespace."
                        }
                    },
                    "required": ["title", "body"],
                    "additionalProperties": false
                }
            },
            {
                "name": "cortex_socratic_explain",
                "description": "Generate Socratic guiding questions bridging existing mastery domains and SCIP code symbols for active_growth engineering topics instead of emitting boilerplate.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "concept": {
                            "type": "string",
                            "description": "Target concept or architectural mechanism to explore."
                        },
                        "scip_symbol_opt": {
                            "type": "string",
                            "description": "Optional SCIP symbol anchor in cortex_code.sqlite."
                        },
                        "namespace": {
                            "type": "string",
                            "description": "Optional workspace sub-namespace."
                        }
                    },
                    "required": ["concept"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

/// Read a single JSON-RPC 2.0 frame from `reader`, auto-detecting either LSP-style
/// `Content-Length: <N>\r\n\r\n` headers or standard MCP newline-delimited JSON.
pub fn read_jsonrpc_message<R: BufRead>(
    reader: &mut R,
) -> io::Result<Option<(Value, StdioFraming)>> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = trimmed
            .strip_prefix("Content-Length:")
            .or_else(|| trimmed.strip_prefix("content-length:"))
        {
            let byte_len: usize = rest.trim().parse().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Content-Length header in MCP stdio stream",
                )
            })?;
            if byte_len > crate::ipc::MAX_IPC_FRAME_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "MCP Content-Length exceeds 1 MiB limit",
                ));
            }
            // Consume remaining HTTP-style headers until blank line.
            let mut header_line = String::new();
            loop {
                header_line.clear();
                let hn = reader.read_line(&mut header_line)?;
                if hn == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF inside MCP Content-Length header block",
                    ));
                }
                if header_line.trim().is_empty() {
                    break;
                }
            }
            let mut payload = vec![0u8; byte_len];
            reader.read_exact(&mut payload)?;
            let parsed: Value = serde_json::from_slice(&payload).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("invalid JSON-RPC: {e}"))
            })?;
            return Ok(Some((parsed, StdioFraming::ContentLength)));
        }

        let parsed: Value = serde_json::from_str(trimmed).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid JSON-RPC: {e}"))
        })?;
        return Ok(Some((parsed, StdioFraming::NewlineDelimited)));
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

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Value {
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

async fn connect_uds_for_call(
    cfg: &McpBridgeConfig,
    req_origin_trace: Option<&str>,
) -> io::Result<IpcClient> {
    let opts = ClientConnectOptions {
        socket_path: cfg.socket_path.clone(),
        workspace_dir: cfg.workspace_dir.clone(),
        requested_egress_mode: Some(cfg.effective_egress_mode().to_string()),
        local_endpoint_verified: cfg.local_endpoint_verified,
        origin_trace_id: cfg.effective_origin_trace_id(req_origin_trace),
        timeout: cfg.rpc_timeout,
    };
    IpcClient::connect(&opts).await
}

/// Handle a single decoded JSON-RPC 2.0 message (`None` for notifications that require no reply).
pub async fn handle_mcp_request(req: &Value, cfg: &McpBridgeConfig) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str);
    let has_id = req.get("id").is_some() && !req.get("id").unwrap().is_null();
    let id = req.get("id").cloned().unwrap_or(Value::Null);

    let Some(method_name) = method else {
        if has_id {
            return Some(jsonrpc_err(
                id,
                JSONRPC_INVALID_REQUEST,
                "missing JSON-RPC method field",
                None,
            ));
        }
        return None;
    };

    // JSON-RPC notifications (no `id`) never emit a response frame.
    if !has_id && (method_name.starts_with("notifications/") || method_name == "initialized") {
        return None;
    }

    match method_name {
        "initialize" => {
            let client_proto = req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(MCP_PROTOCOL_VERSION_DEFAULT);
            Some(jsonrpc_ok(
                id,
                json!({
                    "protocolVersion": client_proto,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        },
                        "prompts": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "cortex-os",
                        "version": env!("CARGO_PKG_VERSION"),
                        "effectiveEgressMode": cfg.effective_egress_mode()
                    },
                    "instructions": MCP_SERVER_INSTRUCTIONS
                }),
            ))
        }
        "ping" => Some(jsonrpc_ok(id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(id, mcp_tools_manifest())),
        "prompts/list" => Some(jsonrpc_ok(id, crate::mcp_prompts::mcp_prompts_manifest())),
        "prompts/get" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(prompt_name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "missing params.name in prompts/get",
                    None,
                ));
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match crate::mcp_prompts::render_mcp_prompt(prompt_name, &args) {
                Ok(val) => Some(jsonrpc_ok(id, val)),
                Err((code, msg)) => Some(jsonrpc_err(id, code, msg, None)),
            }
        }
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "missing params.name in tools/call",
                    None,
                ));
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let meta_origin = params
                .pointer("/_meta/origin_trace_id")
                .and_then(Value::as_str)
                .or_else(|| args.get("origin_trace_id").and_then(Value::as_str));

            let effective_trace = cfg.effective_origin_trace_id(meta_origin);

            match tool_name {
                "recall_context" => {
                    let Some(query) = args.get("query").and_then(Value::as_str) else {
                        return Some(jsonrpc_err(
                            id,
                            JSONRPC_INVALID_PARAMS,
                            "recall_context requires string `query`",
                            None,
                        ));
                    };
                    let namespace = args
                        .get("namespace")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    let token_budget = args
                        .get("token_budget")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize)
                        .unwrap_or(2048);

                    let mut client = match connect_uds_for_call(cfg, effective_trace.as_deref()).await {
                        Ok(c) => c,
                        Err(e) => {
                            return Some(jsonrpc_err(
                                id,
                                JSONRPC_INTERNAL_ERROR,
                                format!("UDS daemon connection failed: {e}"),
                                None,
                            ));
                        }
                    };

                    match client.recall_context(query, namespace, token_budget).await {
                        Ok(resp) => Some(jsonrpc_ok(
                            id,
                            json!({
                                "content": [
                                    {
                                        "type": "text",
                                        "text": resp.xml_context
                                    }
                                ],
                                "structuredContent": {
                                    "nonce": resp.nonce,
                                    "effective_egress_mode": resp.effective_egress_mode,
                                    "bound_namespace": resp.bound_namespace,
                                    "matched_nodes": resp.matched_nodes,
                                    "revoked_count": resp.revoked_count,
                                    "code_symbols_count": resp.code_symbols_count,
                                    "total_latency_us": resp.total_latency_us,
                                    "code_db_latency_us": resp.code_db_latency_us
                                },
                                "isError": false
                            }),
                        )),
                        Err(e) => Some(jsonrpc_err(
                            id,
                            JSONRPC_PERMISSION_DENIED,
                            format!("recall_context failed: {e}"),
                            None,
                        )),
                    }
                }
                "cortex_steelman_challenge" => {
                    let Some(decision_summary) =
                        args.get("decision_summary").and_then(Value::as_str)
                    else {
                        return Some(jsonrpc_err(
                            id,
                            JSONRPC_INVALID_PARAMS,
                            "cortex_steelman_challenge requires `decision_summary`",
                            None,
                        ));
                    };
                    let reversibility = args
                        .get("reversibility")
                        .and_then(Value::as_str)
                        .unwrap_or("one_way_door")
                        .to_string();
                    let namespace = args
                        .get("namespace")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);

                    let mut client = match connect_uds_for_call(cfg, effective_trace.as_deref()).await {
                        Ok(c) => c,
                        Err(e) => {
                            return Some(jsonrpc_err(
                                id,
                                JSONRPC_INTERNAL_ERROR,
                                format!("UDS daemon connection failed: {e}"),
                                None,
                            ));
                        }
                    };

                    let ipc_req = SteelmanRequest {
                        decision_summary: decision_summary.to_string(),
                        reversibility,
                        namespace,
                    };
                    match client.steelman_challenge(ipc_req).await {
                        Ok(raw_resp) => {
                            let resp = cap_steelman_response_axioms(raw_resp);
                            let rendered = serde_json::to_string(&resp)
                                .unwrap_or_else(|_| resp.counter_thesis.clone());
                            Some(jsonrpc_ok(
                                id,
                                json!({
                                    "content": [
                                        {
                                            "type": "text",
                                            "text": rendered
                                        }
                                    ],
                                    "structuredContent": resp,
                                    "isError": false
                                }),
                            ))
                        }
                        Err(e) => Some(jsonrpc_err(
                            id,
                            JSONRPC_INTERNAL_ERROR,
                            format!("cortex_steelman_challenge failed: {e}"),
                            None,
                        )),
                    }
                }
                "cortex_teach_rule" => {
                    // Defense-in-depth Layer 1 (bridge): subagent sessions (`origin_trace_id != null`)
                    // are deterministically blocked with `PermissionDenied` before and at the UDS gate.
                    if let Some(trace_id) = effective_trace.as_deref() {
                        // Also verify over UDS when daemon is reachable so daemon audit/rejection path
                        // is exercised identically; either way, return canonical PermissionDenied.
                        let _ = connect_uds_for_call(cfg, Some(trace_id)).await;
                        return Some(jsonrpc_err(
                            id,
                            JSONRPC_PERMISSION_DENIED,
                            format!(
                                "PermissionDenied: cortex_teach_rule is forbidden for subagent sessions (origin_trace_id={trace_id})"
                            ),
                            Some(json!({
                                "code": "PermissionDenied",
                                "origin_trace_id": trace_id
                            })),
                        ));
                    }

                    let Some(title) = args.get("title").and_then(Value::as_str) else {
                        return Some(jsonrpc_err(
                            id,
                            JSONRPC_INVALID_PARAMS,
                            "cortex_teach_rule requires `title`",
                            None,
                        ));
                    };
                    let Some(body) = args.get("body").and_then(Value::as_str) else {
                        return Some(jsonrpc_err(
                            id,
                            JSONRPC_INVALID_PARAMS,
                            "cortex_teach_rule requires `body`",
                            None,
                        ));
                    };
                    let reversibility = args
                        .get("reversibility")
                        .and_then(Value::as_str)
                        .unwrap_or("two_way_door")
                        .to_string();
                    let namespace = args
                        .get("namespace")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);

                    let mut client = match connect_uds_for_call(cfg, None).await {
                        Ok(c) => c,
                        Err(e) => {
                            return Some(jsonrpc_err(
                                id,
                                JSONRPC_INTERNAL_ERROR,
                                format!("UDS daemon connection failed: {e}"),
                                None,
                            ));
                        }
                    };

                    let ipc_req = TeachRuleRequest {
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility,
                        namespace,
                    };
                    match client.teach_rule(ipc_req).await {
                        Ok(resp) => {
                            let rendered = serde_json::to_string(&resp)
                                .unwrap_or_else(|_| resp.staged_uid.clone());
                            Some(jsonrpc_ok(
                                id,
                                json!({
                                    "content": [
                                        {
                                            "type": "text",
                                            "text": rendered
                                        }
                                    ],
                                    "structuredContent": resp,
                                    "isError": false
                                }),
                            ))
                        }
                        Err(e) => Some(jsonrpc_err(
                            id,
                            JSONRPC_PERMISSION_DENIED,
                            format!("{e}"),
                            Some(json!({ "code": "PermissionDenied" })),
                        )),
                    }
                }
                "cortex_socratic_explain" => {
                    let Some(concept) = args.get("concept").and_then(Value::as_str) else {
                        return Some(jsonrpc_err(
                            id,
                            JSONRPC_INVALID_PARAMS,
                            "cortex_socratic_explain requires `concept`",
                            None,
                        ));
                    };
                    let scip_symbol_opt = args
                        .get("scip_symbol_opt")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    let namespace = args
                        .get("namespace")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);

                    let mut client = match connect_uds_for_call(cfg, effective_trace.as_deref()).await {
                        Ok(c) => c,
                        Err(e) => {
                            return Some(jsonrpc_err(
                                id,
                                JSONRPC_INTERNAL_ERROR,
                                format!("UDS daemon connection failed: {e}"),
                                None,
                            ));
                        }
                    };

                    let ipc_req = SocraticRequest {
                        concept: concept.to_string(),
                        scip_symbol_opt,
                        namespace,
                    };
                    match client.socratic_explain(ipc_req).await {
                        Ok(resp) => {
                            let rendered = serde_json::to_string(&resp)
                                .unwrap_or_else(|_| resp.synthesis_prompt.clone());
                            Some(jsonrpc_ok(
                                id,
                                json!({
                                    "content": [
                                        {
                                            "type": "text",
                                            "text": rendered
                                        }
                                    ],
                                    "structuredContent": resp,
                                    "isError": false
                                }),
                            ))
                        }
                        Err(e) => Some(jsonrpc_err(
                            id,
                            JSONRPC_INTERNAL_ERROR,
                            format!("cortex_socratic_explain failed: {e}"),
                            None,
                        )),
                    }
                }
                unknown => Some(jsonrpc_err(
                    id,
                    JSONRPC_METHOD_NOT_FOUND,
                    format!("unknown MCP tool: {unknown}"),
                    None,
                )),
            }
        }
        other => Some(jsonrpc_err(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("unsupported JSON-RPC method: {other}"),
            None,
        )),
    }
}

/// Run the stdio JSON-RPC 2.0 bridge loop until EOF on `stdin`.
pub async fn run_mcp_stdio_loop<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    cfg: &McpBridgeConfig,
) -> io::Result<()> {
    loop {
        match read_jsonrpc_message(&mut reader) {
            Ok(Some((msg, framing))) => {
                if let Some(reply) = handle_mcp_request(&msg, cfg).await {
                    write_jsonrpc_message(&mut writer, &reply, framing)?;
                }
            }
            Ok(None) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let err_reply = jsonrpc_err(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    e.to_string(),
                    None,
                );
                write_jsonrpc_message(&mut writer, &err_reply, StdioFraming::NewlineDelimited)?;
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn mcp_manifest_exposes_exact_four_exocortex_tools() {
        let manifest = mcp_tools_manifest();
        let tools = manifest["tools"].as_array().expect("tools array");
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(
            names,
            vec![
                "recall_context",
                "cortex_steelman_challenge",
                "cortex_teach_rule",
                "cortex_socratic_explain"
            ]
        );
    }

    #[test]
    fn mcp_stdio_framing_supports_newline_and_content_length() {
        let raw_nl = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
        let mut cur_nl = Cursor::new(raw_nl.as_bytes());
        let (msg1, f1) = read_jsonrpc_message(&mut cur_nl)
            .expect("read nl")
            .expect("some nl");
        assert_eq!(f1, StdioFraming::NewlineDelimited);
        assert_eq!(msg1["method"], "ping");

        let body = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}";
        let raw_cl = format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
        let mut cur_cl = Cursor::new(raw_cl.as_bytes());
        let (msg2, f2) = read_jsonrpc_message(&mut cur_cl)
            .expect("read cl")
            .expect("some cl");
        assert_eq!(f2, StdioFraming::ContentLength);
        assert_eq!(msg2["method"], "tools/list");
    }

    #[test]
    fn mcp_prompts_list_and_get_roundtrip() {
        let rt = crate::runtime_init::build_tokio_runtime(1).expect("build test runtime");
        let cfg = McpBridgeConfig {
            socket_path: PathBuf::from("/tmp/nonexistent-mcp-prompts.sock"),
            workspace_dir: PathBuf::from("/tmp"),
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(1),
        };
        let init = rt
            .block_on(handle_mcp_request(
                &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
                &cfg,
            ))
            .unwrap();
        assert_eq!(init["result"]["capabilities"]["prompts"]["listChanged"], json!(false));

        let plist = rt
            .block_on(handle_mcp_request(
                &json!({"jsonrpc":"2.0","id":2,"method":"prompts/list"}),
                &cfg,
            ))
            .unwrap();
        assert!(plist["result"]["prompts"].as_array().unwrap().len() >= 5);

        let pget = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc":"2.0",
                    "id":3,
                    "method":"prompts/get",
                    "params":{"name":"cortex-steelman","arguments":{"decision_summary":"Use Postgres"}}
                }),
                &cfg,
            ))
            .unwrap();
        assert!(pget["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("Use Postgres"));
    }

    #[test]
    fn mcp_initialize_includes_concise_six_line_governance_instructions() {
        let rt = crate::runtime_init::build_tokio_runtime(1).expect("build test runtime");
        let cfg = McpBridgeConfig {
            socket_path: PathBuf::from("/tmp/nonexistent-mcp-init.sock"),
            workspace_dir: PathBuf::from("/tmp"),
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(1),
        };
        let reply = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": "2024-11-05" }
                }),
                &cfg,
            ))
            .expect("initialize response");
        let instructions = reply["result"]["instructions"]
            .as_str()
            .expect("result.instructions string");
        assert_eq!(instructions.lines().count(), 6);
        assert!(instructions.contains("cortex_steelman_challenge"));
        assert!(instructions.contains("one_way_door"));
        assert!(instructions.contains("cortex_teach_rule"));
        assert!(instructions.contains("HUMAN_VERIFIED"));
        assert!(instructions.contains("workarounds"));
    }

    #[test]
    fn steelman_axiom_cap_truncates_to_top_five_and_renders_compact_json() {
        let raw = SteelmanResponse {
            counter_thesis: "Counter-thesis".to_string(),
            blind_spots: vec!["B1".to_string(), "B2".to_string(), "B3".to_string()],
            guardian_domains: vec!["Security".to_string()],
            relevant_axioms: (1..=9).map(|i| format!("AX-{i:03}")).collect(),
            prior_failures: vec![],
            reversibility: "one_way_door".to_string(),
            requires_checklist_coverage: true,
        };
        let capped = cap_steelman_response_axioms(raw);
        assert_eq!(capped.relevant_axioms.len(), MAX_STEELMAN_MCP_AXIOMS);
        assert_eq!(
            capped.relevant_axioms,
            vec!["AX-001", "AX-002", "AX-003", "AX-004", "AX-005"]
        );
        let compact = serde_json::to_string(&capped).expect("compact json");
        assert!(!compact.contains('\n'));
    }
}
