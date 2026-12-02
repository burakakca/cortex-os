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
                        "reversibility": { "type": "string", "enum": ["one_way_door", "two_way_door"], "description": "Explicit reversibility classification (`one_way_door` or `two_way_door`)." },
                        "namespace": { "type": "string", "description": "Optional workspace sub-namespace." },
                        "changed_files": { "type": "array", "items": { "type": "string" }, "maxItems": 64, "description": "Optional workspace-relative changed file paths for .cortex-pack routing and workspace-scoped SCIP 1-hop neighbor analysis." }
                    },
                    "required": ["decision_summary", "reversibility"],
                    "additionalProperties": false
                }
            },
            {
                "name": "cortex_teach_rule",
                "description": "Stage an explicit user-taught engineering rule in PROVISIONAL + local_only quarantine with a pending PROMOTE_TEACH_RULE HITL record and top-3 similar verified rule hints. Rejected with PermissionDenied in subagent (origin_trace_id != null) sessions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "title": { "type": "string", "description": "Concise rule or invariant title." },
                        "body": { "type": "string", "description": "Normative engineering rule statement." },
                        "reversibility": { "type": "string", "enum": ["one_way_door", "two_way_door"], "default": "two_way_door" },
                        "namespace": { "type": "string", "description": "Optional workspace sub-namespace." },
                        "supersedes_uid": { "type": "string", "description": "Optional UID of an active HUMAN_VERIFIED rule in the same namespace that this rule supersedes." },
                        "polarity_hint": { "type": "string", "enum": ["affirmative", "negative", "revocation"], "description": "Optional polarity metadata from the frontier LLM." }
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
    let raw = err.to_string();
    if crate::commands::service_lifecycle::classify_hello_mismatch_code(&raw).is_some() {
        return format!("UDS daemon handshake failed: {raw}");
    }
    format!(
        "UDS daemon connection failed: {raw}. Run 'cortex serve' or 'cortex service install' to start the local daemon."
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

const MCP_SESSION_ENV_VARS: &[&str] = &[
    "CORTEX_SESSION_ID",
    "CLAUDE_SESSION_ID",
    "GEMINI_SESSION_ID",
    "ANTIGRAVITY_CONVERSATION_ID",
    "CURSOR_SESSION_ID",
    "OPENCODE_SESSION_ID",
    "PI_SESSION_ID",
];

fn resolve_request_session_id_with_env<F>(params: &Value, env_lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    // ADR-0002: NEVER read `arguments.session_id` (`tool_input.session_id`) so an LLM cannot spoof
    // a session ID into a staged grant request. Only host-supplied `_meta` or harness env vars apply.
    for ptr in [
        "/_meta/session_id",
        "/_meta/sessionId",
        "/_meta/conversation_id",
        "/_meta/conversationId",
    ] {
        if let Some(raw) = params.pointer(ptr).and_then(Value::as_str)
            && cortex_core::grants::is_valid_harness_session_id(raw)
        {
            return Some(raw.trim().to_string());
        }
    }
    for var in MCP_SESSION_ENV_VARS {
        if let Some(raw) = env_lookup(var)
            && cortex_core::grants::is_valid_harness_session_id(&raw)
        {
            return Some(raw.trim().to_string());
        }
    }
    None
}

/// Resolve an active, validated harness session ID strictly from top-level MCP `params._meta`
/// or well-known harness session environment variables (`M13`, `ADR-0002`: never `tool_input`).
pub fn resolve_request_session_id(params: &Value) -> Option<String> {
    resolve_request_session_id_with_env(params, |k| std::env::var(k).ok())
}

fn stage_request_access_offline(
    id: Value,
    req: RequestAccessRequest,
    workspace_dir: &std::path::Path,
    grants_dir: &std::path::Path,
    events_db: Option<&std::path::Path>,
    home_opt: Option<&std::path::Path>,
) -> Value {
    let ws_ns = crate::commands::common::resolve_workspace_namespace(workspace_dir, None);
    let stage_in = crate::grants::StageAccessRequestInput {
        target: req.target,
        capability: req.capability,
        recursive: req.recursive,
        reason: req.reason,
        suggested_duration: req.suggested_duration,
        session_id: req.session_id,
    };
    match crate::grants::stage_access_request_for_workspace(
        grants_dir,
        events_db,
        workspace_dir,
        &ws_ns,
        home_opt,
        grants_dir.parent(),
        &stage_in,
        crate::grants::current_unix_secs(),
    ) {
        Ok(out) => {
            let rendered =
                serde_json::to_string(&out).unwrap_or_else(|_| out.human_command.clone());
            tool_ok(id, rendered, serde_json::to_value(&out).unwrap_or(Value::Null))
        }
        Err(crate::grants::StageAccessRequestError::PermissionDenied(m)) => jsonrpc_err(
            id,
            JSONRPC_PERMISSION_DENIED,
            m,
            Some(json!({ "code": "PermissionDenied" })),
        ),
        Err(crate::grants::StageAccessRequestError::InvalidParams(m)) => {
            jsonrpc_err(id, JSONRPC_INVALID_PARAMS, m, None)
        }
        Err(crate::grants::StageAccessRequestError::ResourceLimit(m)) => jsonrpc_err(
            id,
            JSONRPC_PERMISSION_DENIED,
            m,
            Some(json!({ "code": "RESOURCE_LIMIT" })),
        ),
        Err(crate::grants::StageAccessRequestError::Internal(m)) => {
            jsonrpc_err(id, JSONRPC_INTERNAL_ERROR, m, None)
        }
    }
}

/// Enforce `"additionalProperties": false` at runtime for MCP tool `arguments` (`H21`).
fn validate_allowed_argument_keys(
    args: &Value,
    allowed: &[&str],
    tool_name: &str,
) -> Result<(), String> {
    let Some(obj) = args.as_object() else {
        return Err(format!("{tool_name} requires `arguments` to be a JSON object"));
    };
    let mut unexpected: Vec<&str> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    if !unexpected.is_empty() {
        unexpected.sort_unstable();
        return Err(format!(
            "{tool_name} rejects unknown argument key(s) (`additionalProperties: false`): {}",
            unexpected.join(", ")
        ));
    }
    Ok(())
}

/// Redact `local_only` (or unclassified, fail-closed) `related_candidates` titles when egress is
/// not `"strictly_local"` and strip internal `sensitivity` before emitting MCP tool JSON (`ADR-0009`).
pub(crate) fn redact_teach_rule_response_for_egress(
    resp: &mut crate::ipc::TeachRuleResponse,
    effective_egress_mode: &str,
) {
    let allow_local_only = effective_egress_mode == "strictly_local";
    for cand in &mut resp.related_candidates {
        let is_shareable = cand.sensitivity.as_deref().is_some_and(|s| {
            matches!(s.trim().to_ascii_lowercase().as_str(), "public" | "shareable")
        });
        if !allow_local_only && !is_shareable {
            cand.title = "[REDACTED: local_only]".to_string();
        }
        cand.sensitivity = None;
    }
}

async fn dispatch_tool_call(
    id: Value,
    tool_name: &str,
    args: &Value,
    effective_trace: Option<&str>,
    session_id: Option<&str>,
    cfg: &McpBridgeConfig,
) -> Value {
    match tool_name {
        "recall_context" => {
            if let Err(msg) = validate_allowed_argument_keys(
                args,
                &["query", "namespace", "token_budget", "active_paths"],
                "recall_context",
            ) {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, msg, None);
            }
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
                        "active_grants_count": resp.active_grants_count,
                        "total_latency_us": resp.total_latency_us,
                        "code_db_latency_us": resp.code_db_latency_us
                    }),
                ),
                Err(e) => jsonrpc_err(id, JSONRPC_PERMISSION_DENIED, format!("recall_context failed: {e}"), None),
            }
        }
        "cortex_steelman_challenge" => {
            if let Err(msg) = validate_allowed_argument_keys(
                args,
                &["decision_summary", "reversibility", "namespace", "changed_files"],
                "cortex_steelman_challenge",
            ) {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, msg, None);
            }
            let Some(decision_summary) = args.get("decision_summary").and_then(Value::as_str) else {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_steelman_challenge requires `decision_summary`", None);
            };
            let Some(reversibility_str) = args.get("reversibility").and_then(Value::as_str) else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "cortex_steelman_challenge requires string `reversibility` (`one_way_door` or `two_way_door`)",
                    None,
                );
            };
            if !matches!(reversibility_str, "one_way_door" | "two_way_door") {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    format!(
                        "cortex_steelman_challenge invalid `reversibility` `{reversibility_str}` (expected `one_way_door` or `two_way_door`)"
                    ),
                    None,
                );
            }
            let reversibility = reversibility_str.to_string();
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
            if let Err(msg) = validate_allowed_argument_keys(
                args,
                &["title", "body", "reversibility", "namespace", "supersedes_uid", "polarity_hint"],
                "cortex_teach_rule",
            ) {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, msg, None);
            }
            let Some(title) = args.get("title").and_then(Value::as_str) else {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_teach_rule requires `title`", None);
            };
            let Some(body) = args.get("body").and_then(Value::as_str) else {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_teach_rule requires `body`", None);
            };
            let reversibility = match args.get("reversibility") {
                None | Some(Value::Null) => "two_way_door".to_string(),
                Some(Value::String(s)) if matches!(s.as_str(), "one_way_door" | "two_way_door") => s.clone(),
                Some(_) => {
                    return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_teach_rule `reversibility` must be `one_way_door` or `two_way_door`", None);
                }
            };
            let namespace = match args.get("namespace") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_teach_rule `namespace` must be a string", None),
            };
            let supersedes_uid = match args.get("supersedes_uid") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
                Some(_) => return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_teach_rule `supersedes_uid` must be a non-empty string", None),
            };
            let polarity_hint = match args.get("polarity_hint") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if matches!(s.as_str(), "affirmative" | "negative" | "revocation") => Some(s.clone()),
                Some(_) => return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, "cortex_teach_rule `polarity_hint` must be `affirmative`, `negative`, or `revocation`", None),
            };
            let mut client = match connect_uds_for_call(cfg, None).await {
                Ok(c) => c,
                Err(e) => return jsonrpc_err(id, JSONRPC_INTERNAL_ERROR, format_daemon_connect_error(&e), None),
            };
            let egress = if cfg.effective_egress_mode() == "strictly_local"
                && client.hello_ack().effective_egress_mode == "strictly_local"
            {
                "strictly_local"
            } else {
                "cloud_llm"
            };
            let req = TeachRuleRequest {
                title: title.to_string(),
                body: body.to_string(),
                reversibility,
                namespace,
                supersedes_uid,
                polarity_hint,
            };
            match client.teach_rule(req).await {
                Ok(mut resp) => {
                    redact_teach_rule_response_for_egress(&mut resp, egress);
                    let rendered = serde_json::to_string(&resp).unwrap_or_else(|_| resp.staged_uid.clone());
                    tool_ok(id, rendered, serde_json::to_value(&resp).unwrap_or(Value::Null))
                }
                Err(e) => {
                    let raw = e.to_string();
                    if e.kind() == io::ErrorKind::PermissionDenied {
                        jsonrpc_err(id, JSONRPC_PERMISSION_DENIED, raw, Some(json!({ "code": "PermissionDenied" })))
                    } else if let Some((_, detail)) = raw.split_once("INVALID_PARAMS:") {
                        jsonrpc_err(id, JSONRPC_INVALID_PARAMS, detail.trim().to_string(), None)
                    } else if raw.contains("InvalidInput:") {
                        jsonrpc_err(id, JSONRPC_INVALID_PARAMS, raw, None)
                    } else {
                        jsonrpc_err(id, JSONRPC_INTERNAL_ERROR, raw, None)
                    }
                }
            }
        }
        "cortex_socratic_explain" => {
            if let Err(msg) = validate_allowed_argument_keys(
                args,
                &["concept", "scip_symbol_opt", "namespace"],
                "cortex_socratic_explain",
            ) {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, msg, None);
            }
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
            if let Err(msg) = validate_allowed_argument_keys(
                args,
                &[
                    "target",
                    "capability",
                    "recursive",
                    "reason",
                    "suggested_duration",
                ],
                "cortex_request_access",
            ) {
                return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, msg, None);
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
                session_id: session_id.map(ToOwned::to_owned),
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
                    stage_request_access_offline(
                        id,
                        req,
                        &cfg.workspace_dir,
                        &grants_dir,
                        events_db.as_deref(),
                        home_opt.as_deref(),
                    )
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
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v) => v.clone(),
            };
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
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v) => v.clone(),
            };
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
            let session_id = resolve_request_session_id(params);
            let started = std::time::Instant::now();
            let reply = dispatch_tool_call(
                id,
                tool_name,
                &args,
                effective_trace.as_deref(),
                session_id.as_deref(),
                cfg,
            )
            .await;
            let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
            let (active_count, revoked_count, scip_count, active_truncated, tokens_est) =
                if tool_name == "recall_context" {
                    let sc = reply.pointer("/result/structuredContent");
                    let text = reply
                        .pointer("/result/content/0/text")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let active = sc
                        .and_then(|v| v.get("matched_nodes"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    let revoked = sc
                        .and_then(|v| v.get("revoked_count"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    let scip = sc
                        .and_then(|v| v.get("code_symbols_count"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    let active_sec = text
                        .split_once("<active_knowledge>")
                        .and_then(|(_, rest)| rest.split_once("</active_knowledge>"))
                        .map_or("", |(sec, _)| sec);
                    let trunc = active > 0 && active_sec.contains("...");
                    (active, revoked, scip, trunc, text.len().div_ceil(4))
                } else {
                    (0, 0, 0, false, 0)
                };
            let denied_rule_id = reply
                .get("error")
                .and_then(|e| e.get("data"))
                .and_then(|d| d.get("code"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            crate::quality_metrics::record_quality_metric_best_effort(
                crate::quality_metrics::QualityMetricEvent {
                    ts_unix: crate::quality_metrics::current_unix_secs(),
                    event_kind: "mcp_tool".to_string(),
                    harness: "mcp-stdio".to_string(),
                    latency_ms,
                    fastpath_skipped: false,
                    active_count,
                    revoked_count,
                    scip_count,
                    active_truncated,
                    tokens_est,
                    denied_rule_id,
                    mcp_tool_name: Some(tool_name.to_string()),
                },
            );
            Some(reply)
        }
        other => Some(jsonrpc_err(id, JSONRPC_METHOD_NOT_FOUND, format!("unsupported JSON-RPC method: {other}"), None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m13_resolve_request_session_id_ignores_tool_input_and_rejects_sentinels() {
        // 1. `_meta.session_id` takes precedence over env.
        let sid = resolve_request_session_id_with_env(
            &json!({
                "_meta": { "session_id": "sess-meta-42" },
                "arguments": { "session_id": "spoofed-arg-99" }
            }),
            |_| Some("sess-env-1".to_string()),
        );
        assert_eq!(sid.as_deref(), Some("sess-meta-42"));

        // 2. CamelCase `_meta.conversationId` supported.
        let cid = resolve_request_session_id_with_env(
            &json!({ "_meta": { "conversationId": "conv-agy-77" } }),
            |_| None,
        );
        assert_eq!(cid.as_deref(), Some("conv-agy-77"));

        // 3. Env fallback when `_meta` omits session ID.
        let env_sid = resolve_request_session_id_with_env(
            &json!({}),
            |k| (k == "CLAUDE_SESSION_ID").then(|| "claude-sess-88".to_string()),
        );
        assert_eq!(env_sid.as_deref(), Some("claude-sess-88"));

        // 4. ADR-0002 invariant: `arguments.session_id` (`tool_input`) MUST ALWAYS be ignored
        //    when `_meta` and env are absent so an LLM can never spoof session binding.
        let spoofed = resolve_request_session_id_with_env(
            &json!({
                "name": "cortex_request_access",
                "arguments": { "session_id": "spoofed-by-llm-42" }
            }),
            |_| None,
        );
        assert_eq!(spoofed, None);

        // 5. Sentinel / invalid session IDs (`default`, empty, control chars) are rejected -> None.
        let bad = resolve_request_session_id_with_env(
            &json!({ "_meta": { "session_id": "default" } }),
            |_| Some("   ".to_string()),
        );
        assert_eq!(bad, None);
    }

    #[test]
    fn m13_mcp_request_access_threads_meta_session_id_and_blocks_arg_spoof() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let tmp = std::env::temp_dir().join(format!("cx-mcp-sess-{}", &nonce[..12]));
        let home = tmp.join("home");
        let cortex_home = tmp.join("cortex_home");
        let grants_dir = cortex_home.join("grants");
        let ws = tmp.join("ws");
        std::fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
        std::fs::write(ws.join(".github/workflows/build.yml"), "name: build\n").unwrap();

        // 1. Valid `_meta.session_id` threads through offline MCP staging into runnable `--session <SID>`.
        let params_with_meta = json!({
            "_meta": { "session_id": "sess-mcp-threaded-9" },
            "name": "cortex_request_access",
            "arguments": {
                "target": ".github/workflows/deploy.yml",
                "capability": "fs_write",
                "reason": "Update deploy workflow",
                "suggested_duration": "session"
            }
        });
        let sid = resolve_request_session_id_with_env(&params_with_meta, |_| None);
        assert_eq!(sid.as_deref(), Some("sess-mcp-threaded-9"));
        let reply = stage_request_access_offline(
            json!(42),
            RequestAccessRequest {
                target: ".github/workflows/deploy.yml".to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "Update deploy workflow".to_string(),
                suggested_duration: Some("session".to_string()),
                session_id: sid,
            },
            &ws,
            &grants_dir,
            None,
            Some(&home),
        );
        let sc = reply
            .pointer("/result/structuredContent")
            .expect("structuredContent must be present on valid staging");
        assert_eq!(sc["status"], "PROVISIONAL_PENDING_HUMAN_APPROVAL");
        let cmd = sc["human_command"].as_str().expect("human_command string");
        assert!(
            cmd.ends_with("--session sess-mcp-threaded-9"),
            "expected threaded session ID in human_command, got: {cmd}"
        );
        let alts = sc["alternatives"].as_array().expect("alternatives array");
        assert!(
            alts.iter()
                .all(|v| !v.as_str().unwrap_or("").ends_with(" --session")),
            "bare invalid `--session` must never appear in alternatives: {alts:?}"
        );

        // 2. Spoofed `arguments.session_id` without `_meta`/env MUST resolve to `None` and emit
        //    runnable `--ttl 1h` + `--session <SESSION_ID>` (never the spoofed ID or bare `--session`).
        let params_spoof = json!({
            "name": "cortex_request_access",
            "arguments": {
                "target": ".github/workflows/build.yml",
                "capability": "fs_write",
                "reason": "Update build workflow",
                "suggested_duration": "session",
                "session_id": "spoofed-llm-sess"
            }
        });
        let sid_spoof = resolve_request_session_id_with_env(&params_spoof, |_| None);
        assert_eq!(sid_spoof, None);
        let reply_no_sid = stage_request_access_offline(
            json!(43),
            RequestAccessRequest {
                target: ".github/workflows/build.yml".to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "Update build workflow".to_string(),
                suggested_duration: Some("session".to_string()),
                session_id: sid_spoof,
            },
            &ws,
            &grants_dir,
            None,
            Some(&home),
        );
        let sc2 = reply_no_sid
            .pointer("/result/structuredContent")
            .expect("structuredContent must be present");
        let cmd2 = sc2["human_command"].as_str().expect("human_command string");
        assert!(cmd2.ends_with("--ttl 1h"), "expected runnable --ttl 1h fallback, got: {cmd2}");
        assert!(!cmd2.contains("spoofed-llm-sess"));
        let alts2 = sc2["alternatives"].as_array().expect("alternatives array");
        assert!(alts2
            .iter()
            .any(|v| v.as_str().unwrap_or("").ends_with("--session <SESSION_ID>")));
        assert!(alts2
            .iter()
            .all(|v| !v.as_str().unwrap_or("").ends_with(" --session")));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn h21_mcp_dispatch_enforces_additional_properties_false_and_required_reversibility() {
        use std::path::PathBuf;
        use std::time::Duration;

        let rt = crate::runtime_init::build_tokio_runtime(1).expect("build test runtime");
        let cfg = McpBridgeConfig {
            socket_path: PathBuf::from("/tmp/nonexistent-h21-unit.sock"),
            workspace_dir: PathBuf::from("/tmp"),
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(1),
        };

        // 1. Unknown argument keys rejected with JSONRPC_INVALID_PARAMS across all 5 tools.
        for (tool, bad_args) in [
            (
                "recall_context",
                json!({ "query": "auth", "unknown_extra": 1 }),
            ),
            (
                "recall_context",
                json!({ "query": "auth", "origin_trace_id": "trace-1" }),
            ),
            (
                "cortex_steelman_challenge",
                json!({ "decision_summary": "x", "reversibility": "one_way_door", "bogus": true }),
            ),
            (
                "cortex_teach_rule",
                json!({ "title": "t", "body": "b", "extra": "nope" }),
            ),
            (
                "cortex_socratic_explain",
                json!({ "concept": "rcu", "extra": 42 }),
            ),
            (
                "cortex_request_access",
                json!({
                    "target": ".github/workflows/deploy.yml",
                    "capability": "fs_write",
                    "reason": "test",
                    "session_id": "spoofed"
                }),
            ),
        ] {
            let reply = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 100,
                        "method": "tools/call",
                        "params": { "name": tool, "arguments": bad_args }
                    }),
                    &cfg,
                ))
                .expect("reply");
            assert_eq!(
                reply["error"]["code"], JSONRPC_INVALID_PARAMS,
                "expected INVALID_PARAMS for `{tool}` with {bad_args}, got {reply}"
            );
            assert!(
                reply["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("additionalProperties: false"),
                "expected additionalProperties error message for `{tool}`, got {reply}"
            );
        }

        // 2. Non-object `arguments` rejected with JSONRPC_INVALID_PARAMS.
        let non_obj = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "tools/call",
                    "params": { "name": "recall_context", "arguments": ["not-an-object"] }
                }),
                &cfg,
            ))
            .expect("non-object reply");
        assert_eq!(non_obj["error"]["code"], JSONRPC_INVALID_PARAMS);

        // 3. `cortex_steelman_challenge` requires explicit valid `reversibility`.
        for args in [
            json!({ "decision_summary": "Switch DB engine" }),
            json!({ "decision_summary": "Switch DB engine", "reversibility": "invalid_door" }),
        ] {
            let reply = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 102,
                        "method": "tools/call",
                        "params": {
                            "_meta": { "origin_trace_id": "meta-ok" },
                            "name": "cortex_steelman_challenge",
                            "arguments": args
                        }
                    }),
                    &cfg,
                ))
                .expect("steelman reply");
            assert_eq!(
                reply["error"]["code"], JSONRPC_INVALID_PARAMS,
                "missing/invalid reversibility must fail with INVALID_PARAMS: {reply}"
            );
        }
    }

    #[test]
    fn adr0009_mcp_teach_rule_schema_validation_subagent_and_egress_redaction() {
        use crate::ipc::{RelatedRuleCandidateDto, TeachRuleResponse};
        use std::path::PathBuf;
        use std::time::Duration;

        // 1. Manifest exposes `supersedes_uid` and `polarity_hint` enum cleanly.
        let manifest = mcp_tools_manifest();
        let teach_tool = manifest["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "cortex_teach_rule")
            .expect("cortex_teach_rule tool");
        let props = &teach_tool["inputSchema"]["properties"];
        assert_eq!(props["supersedes_uid"]["type"], "string");
        assert_eq!(props["polarity_hint"]["type"], "string");
        assert_eq!(
            props["polarity_hint"]["enum"],
            json!(["affirmative", "negative", "revocation"])
        );
        assert_eq!(teach_tool["inputSchema"]["additionalProperties"], json!(false));

        let rt = crate::runtime_init::build_tokio_runtime(1).expect("build test runtime");
        let cfg = McpBridgeConfig {
            socket_path: PathBuf::from("/tmp/nonexistent-adr0009-teach.sock"),
            workspace_dir: PathBuf::from("/tmp"),
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(1),
        };

        // 2. Invalid `polarity_hint` / `supersedes_uid` / `namespace` -> JSONRPC_INVALID_PARAMS.
        for bad_args in [
            json!({ "title": "T", "body": "B", "polarity_hint": "neutral" }),
            json!({ "title": "T", "body": "B", "polarity_hint": "" }),
            json!({ "title": "T", "body": "B", "polarity_hint": 42 }),
            json!({ "title": "T", "body": "B", "supersedes_uid": "" }),
            json!({ "title": "T", "body": "B", "supersedes_uid": "   " }),
            json!({ "title": "T", "body": "B", "supersedes_uid": 123 }),
            json!({ "title": "T", "body": "B", "namespace": 7 }),
        ] {
            let reply = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 201,
                        "method": "tools/call",
                        "params": { "name": "cortex_teach_rule", "arguments": bad_args }
                    }),
                    &cfg,
                ))
                .expect("invalid params reply");
            assert_eq!(
                reply["error"]["code"], JSONRPC_INVALID_PARAMS,
                "expected INVALID_PARAMS for {bad_args}, got {reply}"
            );
        }

        // 3. Valid `supersedes_uid` + all 3 `polarity_hint` enum values pass validation and reach UDS connect.
        for pol in ["affirmative", "negative", "revocation"] {
            let reply = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 202,
                        "method": "tools/call",
                        "params": {
                            "name": "cortex_teach_rule",
                            "arguments": {
                                "title": "Use bound SQL",
                                "body": "Always bind query parameters.",
                                "reversibility": "one_way_door",
                                "supersedes_uid": "RULE-OLD-1",
                                "polarity_hint": pol
                            }
                        }
                    }),
                    &cfg,
                ))
                .expect("valid params reply");
            assert_eq!(
                reply["error"]["code"], JSONRPC_INTERNAL_ERROR,
                "valid args should pass validation and fail only on offline UDS socket: {reply}"
            );
            assert!(
                reply["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("UDS daemon connection failed"),
                "unexpected error message: {reply}"
            );
        }

        // 4. Subagent rejection (`origin_trace_id`) stays strictly JSONRPC_PERMISSION_DENIED.
        let mut sub_cfg = cfg.clone();
        sub_cfg.env_origin_trace_id = Some("subagent-trace-v5".to_string());
        let sub_reply = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 203,
                    "method": "tools/call",
                    "params": {
                        "name": "cortex_teach_rule",
                        "arguments": {
                            "title": "Subagent rule",
                            "body": "Must be denied",
                            "supersedes_uid": "RULE-OLD-1",
                            "polarity_hint": "revocation"
                        }
                    }
                }),
                &sub_cfg,
            ))
            .expect("subagent reply");
        assert_eq!(sub_reply["error"]["code"], JSONRPC_PERMISSION_DENIED);

        // 5. Fail-closed egress redaction on `related_candidates` titles & clean `{uid,title,cosine}` JSON.
        let sample = TeachRuleResponse {
            staged_uid: "RULE-NEW".into(),
            mutation_id: "HITL-TEACH-1".into(),
            epistemic_status: "PROVISIONAL".into(),
            sensitivity: "local_only".into(),
            requested_action: "PROMOTE_TEACH_RULE".into(),
            draft_rule_path: None,
            supersedes_uid: Some("RULE-PUB".into()),
            polarity_hint: Some("negative".into()),
            related_candidates: vec![
                RelatedRuleCandidateDto {
                    uid: "RULE-PUB".into(),
                    title: "Public bound SQL rule".into(),
                    cosine: 0.92,
                    sensitivity: Some("public".into()),
                },
                RelatedRuleCandidateDto {
                    uid: "RULE-SHARE".into(),
                    title: "Shareable webhook SQL rule".into(),
                    cosine: 0.91,
                    sensitivity: Some("shareable".into()),
                },
                RelatedRuleCandidateDto {
                    uid: "RULE-LOCAL".into(),
                    title: "Secret local billing rule".into(),
                    cosine: 0.89,
                    sensitivity: Some("local_only".into()),
                },
                RelatedRuleCandidateDto {
                    uid: "RULE-UNKNOWN".into(),
                    title: "Unclassified sensitive rule".into(),
                    cosine: 0.85,
                    sensitivity: None,
                },
                RelatedRuleCandidateDto {
                    uid: "RULE-EMPTY".into(),
                    title: "Empty sensitivity rule".into(),
                    cosine: 0.82,
                    sensitivity: Some("  ".into()),
                },
                RelatedRuleCandidateDto {
                    uid: "RULE-UNRECOGNIZED".into(),
                    title: "Unrecognized sensitivity rule".into(),
                    cosine: 0.80,
                    sensitivity: Some("restricted".into()),
                },
            ],
        };

        let mut cloud_resp = sample.clone();
        redact_teach_rule_response_for_egress(&mut cloud_resp, "cloud_llm");
        assert_eq!(cloud_resp.related_candidates[0].title, "Public bound SQL rule");
        assert_eq!(cloud_resp.related_candidates[1].title, "Shareable webhook SQL rule");
        assert_eq!(cloud_resp.related_candidates[2].title, "[REDACTED: local_only]");
        assert_eq!(cloud_resp.related_candidates[3].title, "[REDACTED: local_only]");
        assert_eq!(cloud_resp.related_candidates[4].title, "[REDACTED: local_only]");
        assert_eq!(cloud_resp.related_candidates[5].title, "[REDACTED: local_only]");
        let cloud_json = serde_json::to_value(&cloud_resp).unwrap();
        for item in cloud_json["related_candidates"].as_array().unwrap() {
            let obj = item.as_object().unwrap();
            assert!(!obj.contains_key("sensitivity"));
            assert_eq!(obj.len(), 3);
        }

        let mut local_resp = sample;
        redact_teach_rule_response_for_egress(&mut local_resp, "strictly_local");
        assert_eq!(local_resp.related_candidates[0].title, "Public bound SQL rule");
        assert_eq!(local_resp.related_candidates[1].title, "Shareable webhook SQL rule");
        assert_eq!(local_resp.related_candidates[2].title, "Secret local billing rule");
        assert_eq!(local_resp.related_candidates[3].title, "Unclassified sensitive rule");
        assert_eq!(local_resp.related_candidates[4].title, "Empty sensitivity rule");
        assert_eq!(local_resp.related_candidates[5].title, "Unrecognized sensitivity rule");
        assert!(local_resp.related_candidates.iter().all(|c| c.sensitivity.is_none()));
    }

    #[test]
    fn format_daemon_connect_error_omits_start_hint_on_hello_mismatch_only() {
        let mismatch = io::Error::new(
            io::ErrorKind::InvalidData,
            "HELLO rejected (BUILD_HASH_MISMATCH): daemon binary differs; run `cortex service restart`",
        );
        let mismatch_msg = format_daemon_connect_error(&mismatch);
        assert!(mismatch_msg.contains("BUILD_HASH_MISMATCH"), "msg={mismatch_msg}");
        assert!(
            !mismatch_msg.contains("cortex service install"),
            "mismatch must omit redundant daemon-start suffix: {mismatch_msg}"
        );

        let offline = io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused");
        let offline_msg = format_daemon_connect_error(&offline);
        assert!(offline_msg.contains("cortex serve"), "msg={offline_msg}");
        assert!(offline_msg.contains("cortex service install"), "msg={offline_msg}");
    }
}
