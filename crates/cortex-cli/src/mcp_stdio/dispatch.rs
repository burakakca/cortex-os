//! MCP JSON-RPC 2.0 manifest and request dispatch with fail-closed `origin_trace_id` combination (`#62`).

#![forbid(unsafe_code)]

use super::framing::{jsonrpc_err, jsonrpc_ok};
use super::{
    cap_steelman_response_axioms, McpBridgeConfig, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PERMISSION_DENIED,
    MCP_PROTOCOL_VERSION_DEFAULT, MCP_SERVER_INSTRUCTIONS,
};
use crate::ipc::{
    ClientConnectOptions, HookConnectError, IpcClient, RequestAccessRequest, SocraticRequest,
    SteelmanRequest, TeachRuleRequest,
};
use serde_json::{json, Value};
use std::io;

/// Canonical MCP `tools/list` schema for the 5 CORTEX-OS Exocortex tools (`§5.2`, `ADR-0002`).
pub fn mcp_tools_manifest() -> Value {
    json!({
        "tools": [
            {
                "name": "recall_context",
                "description": "Query CORTEX-OS hybrid RRF architectural memory and bounded SCIP symbol graph; returns 128-bit CSPRNG XML-escaped <cortex_context_<nonce>> envelope with <revoked_decisions> and review horizon reminders.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Natural-language architectural question or symbol query." },
                        "namespace": { "type": "string", "description": "Optional workspace sub-namespace (<bound_ns> or <bound_ns>::<sub>)." },
                        "token_budget": { "type": "integer", "minimum": 64, "default": 2048, "description": "Maximum token budget for the returned XML context envelope." },
                        "active_paths": { "type": "array", "items": { "type": "string" }, "maxItems": 32, "description": "Optional workspace-relative active file paths for path_globs scoping and 1.25x RRF boosting." }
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
                        "decision_summary": { "type": "string", "description": "Summary of the proposed architectural, schema, or protocol decision." },
                        "reversibility": { "type": "string", "enum": ["one_way_door", "two_way_door"], "default": "one_way_door" },
                        "namespace": { "type": "string", "description": "Optional workspace sub-namespace." },
                        "changed_files": { "type": "array", "items": { "type": "string" }, "maxItems": 64, "description": "Optional workspace-relative changed file paths for .cortex-pack routing and workspace-scoped SCIP 1-hop neighbor analysis." }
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
                        "title": { "type": "string", "description": "Concise rule or invariant title." },
                        "body": { "type": "string", "description": "Normative engineering rule statement." },
                        "reversibility": { "type": "string", "enum": ["one_way_door", "two_way_door"], "default": "two_way_door" },
                        "namespace": { "type": "string", "description": "Optional workspace sub-namespace." }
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
                        "concept": { "type": "string", "description": "Target concept or architectural mechanism to explore." },
                        "scip_symbol_opt": { "type": "string", "description": "Optional SCIP symbol anchor in cortex_code.sqlite." },
                        "namespace": { "type": "string", "description": "Optional workspace sub-namespace." }
                    },
                    "required": ["concept"],
                    "additionalProperties": false
                }
            },
            {
                "name": "cortex_request_access",
                "description": "Stage a PROVISIONAL Tier-2 access request (FsRead, FsWrite, or GitLocalWrite) for human /dev/tty approval. Never auto-approves; rejects subagents, Tier-1 invariants, and Tier-0 Cortex-managed templates immediately.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string", "description": "Canonical workspace-relative or absolute Tier-2 path (single file only for Tier 2B), or comma-separated safe local git actions ('add,commit,branch,stash') for git_local_write." },
                        "capability": { "type": "string", "enum": ["fs_read", "fs_write", "git_local_write"], "description": "Requested minimal capability." },
                        "recursive": { "type": "boolean", "default": false, "description": "For Tier-2A directory targets only (forbidden for Tier-2B sensitive targets)." },
                        "reason": { "type": "string", "maxLength": 200, "description": "Concise sanitized justification shown to the human operator on /dev/tty." },
                        "suggested_duration": { "type": "string", "enum": ["once", "15m", "1h", "session"], "default": "once", "description": "Advisory duration hint (agents may NEVER request permanent)." }
                    },
                    "required": ["target", "capability", "reason"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

/// Resolve `origin_trace_id` across env (`CORTEX_ORIGIN_TRACE_ID` always takes precedence),
/// `_meta.origin_trace_id`, and `arguments.origin_trace_id` without empty `_meta` shadowing `args` (`#62`).
pub fn resolve_request_origin_trace_id(
    cfg: &McpBridgeConfig,
    params: &Value,
    args: &Value,
) -> Result<Option<String>, String> {
    if let Some(env_id) = cfg
        .env_origin_trace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(Some(env_id.to_string()));
    }
    let meta_id = match params.pointer("/_meta/origin_trace_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        Some(_) => {
            return Err("PermissionDenied: _meta.origin_trace_id must be a string".to_string());
        }
    };
    let arg_id = match args.get("origin_trace_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        Some(_) => {
            return Err("PermissionDenied: arguments.origin_trace_id must be a string".to_string());
        }
    };
    match (meta_id, arg_id) {
        (Some(m), Some(a)) if m != a => Err(format!(
            "PermissionDenied: conflicting origin_trace_id between _meta (`{m}`) and arguments (`{a}`)"
        )),
        (Some(m), _) => Ok(Some(m.to_string())),
        (None, Some(a)) => Ok(Some(a.to_string())),
        (None, None) => Ok(None),
    }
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

fn format_daemon_connect_error(err: &io::Error) -> String {
    format!(
        "UDS daemon connection failed: {err}. Run 'cortex serve' or 'cortex service install' to start the local daemon."
    )
}

fn tool_ok(id: Value, text: String, structured: Value) -> Value {
    jsonrpc_ok(
        id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": structured,
            "isError": false
        }),
    )
}

fn parse_bounded_rel_paths_arg(
    args: &Value,
    field: &str,
    max_items: usize,
) -> Result<Vec<String>, String> {
    let Some(raw_val) = args.get(field) else {
        return Ok(Vec::new());
    };
    if raw_val.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = raw_val.as_array() else {
        return Err(format!("`{field}` must be an array of strings"));
    };
    let mut out = Vec::with_capacity(arr.len().min(max_items));
    for item in arr.iter().take(max_items) {
        let Some(s) = item.as_str() else {
            return Err(format!("every element of `{field}` must be a string"));
        };
        let norm = s.trim().replace('\\', "/");
        let norm = norm.trim_start_matches("./");
        if norm.is_empty()
            || norm.len() > 512
            || norm.starts_with('/')
            || norm.contains('\0')
            || norm.split('/').any(|seg| seg == "..")
        {
            continue;
        }
        if !out.iter().any(|existing| existing == norm) {
            out.push(norm.to_string());
        }
    }
    Ok(out)
}

async fn dispatch_tool_call(
    id: Value,
    tool_name: &str,
    args: &Value,
    effective_trace: Option<&str>,
    cfg: &McpBridgeConfig,
) -> Value {
    match tool_name {
        "recall_context" => {
            let Some(query) = args.get("query").and_then(Value::as_str) else {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "recall_context requires string `query`", None);
            };
            let namespace = args.get("namespace").and_then(Value::as_str).map(ToOwned::to_owned);
            let token_budget = args.get("token_budget").and_then(Value::as_u64).map(|n| n as usize).unwrap_or(2048);
            let active_paths = match parse_bounded_rel_paths_arg(args, "active_paths", 32) {
                Ok(p) => p,
                Err(msg) => return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, msg, None),
            };
            let mut client = match connect_uds_for_call(cfg, effective_trace).await {
                Ok(c) => c,
                Err(e) => return jsonrpc_err(id, JSONRPC_INTERNAL_ERROR, format_daemon_connect_error(&e), None),
            };
            match client
                .recall_context_with_paths(query, namespace, token_budget, None, active_paths)
                .await
            {
                Ok(resp) => tool_ok(
                    id,
                    resp.xml_context,
                    json!({
                        "nonce": resp.nonce,
                        "effective_egress_mode": resp.effective_egress_mode,
                        "bound_namespace": resp.bound_namespace,
                        "matched_nodes": resp.matched_nodes,
                        "revoked_count": resp.revoked_count,
                        "code_symbols_count": resp.code_symbols_count,
                        "total_latency_us": resp.total_latency_us,
                        "code_db_latency_us": resp.code_db_latency_us
                    }),
                ),
                Err(e) => jsonrpc_err(id, JSONRPC_PERMISSION_DENIED, format!("recall_context failed: {e}"), None),
            }
        }
        "cortex_steelman_challenge" => {
            let Some(decision_summary) = args.get("decision_summary").and_then(Value::as_str) else {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_steelman_challenge requires `decision_summary`", None);
            };
            let reversibility = args.get("reversibility").and_then(Value::as_str).unwrap_or("one_way_door").to_string();
            let namespace = args.get("namespace").and_then(Value::as_str).map(ToOwned::to_owned);
            let changed_files = match parse_bounded_rel_paths_arg(args, "changed_files", 64) {
                Ok(p) => p,
                Err(msg) => return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, msg, None),
            };
            let mut client = match connect_uds_for_call(cfg, effective_trace).await {
                Ok(c) => c,
                Err(e) => return jsonrpc_err(id, JSONRPC_INTERNAL_ERROR, format_daemon_connect_error(&e), None),
            };
            let req = SteelmanRequest {
                decision_summary: decision_summary.to_string(),
                reversibility,
                namespace,
                changed_files,
            };
            match client.steelman_challenge(req).await {
                Ok(raw_resp) => {
                    let resp = cap_steelman_response_axioms(raw_resp);
                    let rendered = serde_json::to_string(&resp).unwrap_or_else(|_| resp.counter_thesis.clone());
                    tool_ok(id, rendered, serde_json::to_value(&resp).unwrap_or(Value::Null))
                }
                Err(e) => jsonrpc_err(id, JSONRPC_INTERNAL_ERROR, format!("cortex_steelman_challenge failed: {e}"), None),
            }
        }
        "cortex_teach_rule" => {
            if let Some(trace_id) = effective_trace {
                let _ = connect_uds_for_call(cfg, Some(trace_id)).await;
                return jsonrpc_err(
                    id,
                    JSONRPC_PERMISSION_DENIED,
                    format!("PermissionDenied: cortex_teach_rule is forbidden for subagent sessions (origin_trace_id={trace_id})"),
                    Some(json!({ "code": "PermissionDenied", "origin_trace_id": trace_id })),
                );
            }
            let Some(title) = args.get("title").and_then(Value::as_str) else {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_teach_rule requires `title`", None);
            };
            let Some(body) = args.get("body").and_then(Value::as_str) else {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_teach_rule requires `body`", None);
            };
            let reversibility = args.get("reversibility").and_then(Value::as_str).unwrap_or("two_way_door").to_string();
            let namespace = args.get("namespace").and_then(Value::as_str).map(ToOwned::to_owned);
            let mut client = match connect_uds_for_call(cfg, None).await {
                Ok(c) => c,
                Err(e) => return jsonrpc_err(id, JSONRPC_INTERNAL_ERROR, format_daemon_connect_error(&e), None),
            };
            let req = TeachRuleRequest { title: title.to_string(), body: body.to_string(), reversibility, namespace };
            match client.teach_rule(req).await {
                Ok(resp) => {
                    let rendered = serde_json::to_string(&resp).unwrap_or_else(|_| resp.staged_uid.clone());
                    tool_ok(id, rendered, serde_json::to_value(&resp).unwrap_or(Value::Null))
                }
                Err(e) => jsonrpc_err(id, JSONRPC_PERMISSION_DENIED, format!("{e}"), Some(json!({ "code": "PermissionDenied" }))),
            }
        }
        "cortex_socratic_explain" => {
            let Some(concept) = args.get("concept").and_then(Value::as_str) else {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_socratic_explain requires `concept`", None);
            };
            let scip_symbol_opt = args.get("scip_symbol_opt").and_then(Value::as_str).map(ToOwned::to_owned);
            let namespace = args.get("namespace").and_then(Value::as_str).map(ToOwned::to_owned);
            let mut client = match connect_uds_for_call(cfg, effective_trace).await {
                Ok(c) => c,
                Err(e) => return jsonrpc_err(id, JSONRPC_INTERNAL_ERROR, format_daemon_connect_error(&e), None),
            };
            let req = SocraticRequest { concept: concept.to_string(), scip_symbol_opt, namespace };
            match client.socratic_explain(req).await {
                Ok(resp) => {
                    let rendered = serde_json::to_string(&resp).unwrap_or_else(|_| resp.synthesis_prompt.clone());
                    tool_ok(id, rendered, serde_json::to_value(&resp).unwrap_or(Value::Null))
                }
                Err(e) => jsonrpc_err(id, JSONRPC_INTERNAL_ERROR, format!("cortex_socratic_explain failed: {e}"), None),
            }
        }
        "cortex_request_access" => {
            if let Some(trace_id) = effective_trace {
                let _ = connect_uds_for_call(cfg, Some(trace_id)).await;
                return jsonrpc_err(
                    id,
                    JSONRPC_PERMISSION_DENIED,
                    format!("PermissionDenied: cortex_request_access is forbidden for subagent sessions (origin_trace_id={trace_id})"),
                    Some(json!({ "code": "PermissionDenied", "origin_trace_id": trace_id })),
                );
            }
            if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process("cortex_request_access") {
                return jsonrpc_err(
                    id,
                    JSONRPC_PERMISSION_DENIED,
                    msg,
                    Some(json!({ "code": "PermissionDenied" })),
                );
            }
            let Some(target) = args.get("target").and_then(Value::as_str) else {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_request_access requires string `target`", None);
            };
            let Some(capability) = args.get("capability").and_then(Value::as_str) else {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_request_access requires string `capability`", None);
            };
            let Some(reason) = args.get("reason").and_then(Value::as_str) else {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_request_access requires string `reason`", None);
            };
            let recursive = args.get("recursive").and_then(Value::as_bool).unwrap_or(false);
            let suggested_duration = args
                .get("suggested_duration")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let req = RequestAccessRequest {
                target: target.to_string(),
                capability: capability.to_string(),
                recursive,
                reason: reason.to_string(),
                suggested_duration,
                session_id: None,
            };

            let opts = ClientConnectOptions {
                socket_path: cfg.socket_path.clone(),
                workspace_dir: cfg.workspace_dir.clone(),
                requested_egress_mode: Some(cfg.effective_egress_mode().to_string()),
                local_endpoint_verified: cfg.local_endpoint_verified,
                origin_trace_id: None,
                timeout: cfg.rpc_timeout,
            };
            match IpcClient::connect_and_handshake_classified(
                &opts,
                cortex_core::ipc_auth::resolve_cortex_git_token_path,
            )
            .await
            {
                Ok(mut client) => match client.request_access(req).await {
                    Ok(resp) => {
                        let rendered = serde_json::to_string(&resp)
                            .unwrap_or_else(|_| resp.human_command.clone());
                        tool_ok(id, rendered, serde_json::to_value(&resp).unwrap_or(Value::Null))
                    }
                    Err(e) => {
                        let code = match e.kind() {
                            io::ErrorKind::InvalidInput => JSONRPC_INVALID_PARAMS,
                            io::ErrorKind::PermissionDenied => JSONRPC_PERMISSION_DENIED,
                            _ => JSONRPC_INTERNAL_ERROR,
                        };
                        jsonrpc_err(id, code, format!("{e}"), None)
                    }
                },
                Err(HookConnectError::AuthOrProtocol(e)) => jsonrpc_err(
                    id,
                    JSONRPC_PERMISSION_DENIED,
                    format!("PermissionDenied: daemon auth/protocol failed: {e}"),
                    Some(json!({ "code": "PermissionDenied" })),
                ),
                Err(HookConnectError::DaemonOffline(_)) => {
                    let grants_dir = match crate::grants::resolve_strict_grants_dir() {
                        Ok(d) => d,
                        Err(e) => {
                            return jsonrpc_err(id, JSONRPC_PERMISSION_DENIED, e.to_string(), None);
                        }
                    };
                    let events_db = crate::grants::resolve_strict_events_db_path().ok();
                    let home_opt = crate::commands::common::resolve_home_dir_opt();
                    let ws_ns = crate::commands::common::resolve_workspace_namespace(
                        &cfg.workspace_dir,
                        None,
                    );
                    let stage_in = crate::grants::StageAccessRequestInput {
                        target: req.target,
                        capability: req.capability,
                        recursive: req.recursive,
                        reason: req.reason,
                        suggested_duration: req.suggested_duration,
                        session_id: req.session_id,
                    };
                    match crate::grants::stage_access_request_for_workspace(
                        &grants_dir,
                        events_db.as_deref(),
                        &cfg.workspace_dir,
                        &ws_ns,
                        home_opt.as_deref(),
                        grants_dir.parent(),
                        &stage_in,
                        crate::grants::current_unix_secs(),
                    ) {
                        Ok(out) => {
                            let rendered = serde_json::to_string(&out)
                                .unwrap_or_else(|_| out.human_command.clone());
                            tool_ok(id, rendered, serde_json::to_value(&out).unwrap_or(Value::Null))
                        }
                        Err(crate::grants::StageAccessRequestError::PermissionDenied(m)) => {
                            jsonrpc_err(
                                id,
                                JSONRPC_PERMISSION_DENIED,
                                m,
                                Some(json!({ "code": "PermissionDenied" })),
                            )
                        }
                        Err(crate::grants::StageAccessRequestError::InvalidParams(m)) => {
                            jsonrpc_err(id, JSONRPC_INVALID_PARAMS, m, None)
                        }
                        Err(crate::grants::StageAccessRequestError::ResourceLimit(m)) => {
                            jsonrpc_err(
                                id,
                                JSONRPC_PERMISSION_DENIED,
                                m,
                                Some(json!({ "code": "RESOURCE_LIMIT" })),
                            )
                        }
                        Err(crate::grants::StageAccessRequestError::Internal(m)) => {
                            jsonrpc_err(id, JSONRPC_INTERNAL_ERROR, m, None)
                        }
                    }
                }
            }
        }
        unknown => jsonrpc_err(id, JSONRPC_METHOD_NOT_FOUND, format!("unknown MCP tool: {unknown}"), None),
    }
}

/// Handle a single decoded JSON-RPC 2.0 message (`None` for notifications that require no reply).
pub async fn handle_mcp_request(req: &Value, cfg: &McpBridgeConfig) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str);
    let has_id = req.get("id").is_some_and(|v| !v.is_null());
    let id = req.get("id").cloned().unwrap_or(Value::Null);

    let Some(method_name) = method else {
        return has_id.then(|| jsonrpc_err(id, JSONRPC_INVALID_REQUEST, "missing JSON-RPC method field", None));
    };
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
                        "tools": { "listChanged": false },
                        "prompts": { "listChanged": false }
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
                return Some(jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "missing params.name in prompts/get", None));
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match crate::mcp_prompts::render_mcp_prompt(prompt_name, &args) {
                Ok(val) => Some(jsonrpc_ok(id, val)),
                Err((code, msg)) => Some(jsonrpc_err(id, code, msg, None)),
            }
        }
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "missing params.name in tools/call", None));
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let effective_trace = match resolve_request_origin_trace_id(cfg, params, &args) {
                Ok(t) => t,
                Err(msg) => {
                    return Some(jsonrpc_err(
                        id,
                        JSONRPC_PERMISSION_DENIED,
                        msg,
                        Some(json!({ "code": "PermissionDenied" })),
                    ));
                }
            };
            Some(dispatch_tool_call(id, tool_name, &args, effective_trace.as_deref(), cfg).await)
        }
        other => Some(jsonrpc_err(id, JSONRPC_METHOD_NOT_FOUND, format!("unsupported JSON-RPC method: {other}"), None)),
    }
}
