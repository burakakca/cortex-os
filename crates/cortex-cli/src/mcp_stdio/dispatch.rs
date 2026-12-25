//! MCP JSON-RPC 2.0 manifest and request dispatch with fail-closed `origin_trace_id` combination (`#62`).

#![forbid(unsafe_code)]

use super::session::McpUdsSessionPool;
use super::framing::{jsonrpc_err, jsonrpc_ok};
use super::{
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PERMISSION_DENIED, MCP_PROTOCOL_VERSION_DEFAULT,
    MCP_SERVER_INSTRUCTIONS, McpBridgeConfig, cap_steelman_response_axioms,
    format_auth_or_protocol_error_with_hash_probe,
};
use crate::ipc::peer_process::{RESERVED_CLIENT_TRACE, is_reserved_internal_trace_prefix};
use crate::ipc::{
    ClientConnectOptions, HookConnectError, IpcClient, RequestAccessRequest, SocraticRequest,
    TeachRuleRequest,
};
use serde_json::{json, Value};

pub use super::manifest::mcp_tools_manifest;

/// Resolve `origin_trace_id` across env (`CORTEX_ORIGIN_TRACE_ID` takes precedence via
/// [`McpBridgeConfig::effective_origin_trace_id`]), `_meta.origin_trace_id`, and
/// `arguments.origin_trace_id` without empty `_meta` shadowing `args` (`#62`). Startup
/// `Unverified` env traces remain verbatim and idempotent, while any other reserved internal
/// client prefix downgrades to [`RESERVED_CLIENT_TRACE`] (`ADR-20261222-29EB87`).
pub fn resolve_request_origin_trace_id(
    cfg: &McpBridgeConfig,
    params: &Value,
    args: &Value,
) -> Result<Option<String>, String> {
    let meta_id = match params.pointer("/_meta/origin_trace_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() { None } else { Some(trimmed) }
        }
        Some(_) => {
            return Err("PermissionDenied: _meta.origin_trace_id must be a string".to_string());
        }
    };
    let arg_id = match args.get("origin_trace_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() { None } else { Some(trimmed) }
        }
        Some(_) => {
            return Err("PermissionDenied: arguments.origin_trace_id must be a string".to_string());
        }
    };
    if meta_id.is_some_and(is_reserved_internal_trace_prefix)
        || arg_id.is_some_and(is_reserved_internal_trace_prefix)
    {
        return Ok(cfg.effective_origin_trace_id(Some(RESERVED_CLIENT_TRACE)));
    }
    if cfg
        .env_origin_trace_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        return Ok(cfg.effective_origin_trace_id(None));
    }
    match (meta_id, arg_id) {
        (Some(m), Some(a)) if m != a => Err(format!(
            "PermissionDenied: conflicting origin_trace_id between _meta (`{m}`) and arguments (`{a}`)"
        )),
        (Some(m), _) => Ok(Some(m.to_string())),
        (None, Some(a)) => Ok(Some(a.to_string())),
        (None, None) => Ok(None),
    }
}

async fn connect_uds_classified_for_call(
    cfg: &McpBridgeConfig,
    req_origin_trace: Option<&str>,
) -> Result<IpcClient, HookConnectError> {
    let opts = ClientConnectOptions {
        socket_path: cfg.socket_path.clone(),
        workspace_dir: cfg.workspace_dir.clone(),
        requested_egress_mode: Some(cfg.effective_egress_mode().to_string()),
        local_endpoint_verified: cfg.local_endpoint_verified,
        origin_trace_id: cfg.effective_origin_trace_id(req_origin_trace),
        timeout: cfg.rpc_timeout,
    };
    IpcClient::connect_and_handshake_classified(
        &opts,
        cortex_core::ipc_auth::resolve_cortex_git_token_path,
    )
    .await
}

pub(crate) fn tool_ok(id: Value, text: String, structured: Value) -> Value {
    jsonrpc_ok(
        id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": structured,
            "isError": false
        }),
    )
}

pub(super) fn parse_bounded_rel_paths_arg(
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
        request_subagent_read: req.request_subagent_read,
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
pub(super) fn validate_allowed_argument_keys(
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

/// Defense-in-depth egress filter for `cortex_teach_rule` responses (`DF-314-30`, `ADR-0009`):
/// drops `local_only` or unclassified (fail-closed) candidates when `effective_egress_mode != "strictly_local"`
/// (eliminating `uid`/cosine oracles) and strips internal `sensitivity` before emitting MCP JSON.
pub(crate) fn redact_teach_rule_response_for_egress(
    resp: &mut crate::ipc::TeachRuleResponse,
    effective_egress_mode: &str,
) {
    let allow_local_only = effective_egress_mode == "strictly_local";
    let filter_list = |list: &mut Vec<crate::ipc::RelatedRuleCandidateDto>| {
        if !allow_local_only {
            list.retain(|cand| {
                cand.sensitivity.as_deref().is_some_and(|s| {
                    matches!(s.trim().to_ascii_lowercase().as_str(), "public" | "shareable")
                })
            });
        }
        for cand in list.iter_mut() {
            cand.sensitivity = None;
        }
    };
    filter_list(&mut resp.related_candidates);
    filter_list(&mut resp.overlapping_axioms);
    if !allow_local_only {
        resp.adr_unit_conflicts.retain(|c| {
            c.sensitivity.as_deref().is_some_and(|s| {
                matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "public" | "shareable"
                )
            })
        });
    }
    for c in &mut resp.adr_unit_conflicts {
        c.sensitivity = None;
    }
}

async fn dispatch_tool_call_with_hash_probe<F>(
    id: Value,
    tool_name: &str,
    args: &Value,
    (effective_trace, session_id): (Option<&str>, Option<&str>),
    cfg: &McpBridgeConfig,
    session_pool: Option<&mut McpUdsSessionPool>,
    on_disk_hash_probe: F,
) -> Value
where
    F: FnOnce() -> Result<String, String>,
{
    let mut ephemeral_pool = McpUdsSessionPool::new();
    let pool = session_pool.unwrap_or(&mut ephemeral_pool);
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
            let rpc_res = pool
                .call_idempotent(cfg, effective_trace, |mut client| {
                    let q_c = query.to_string();
                    let ns_c = namespace.clone();
                    let paths_c = active_paths.clone();
                    async move {
                        let res = client
                            .recall_context_with_paths(q_c, ns_c, token_budget, None, paths_c)
                            .await;
                        (client, res)
                    }
                })
                .await;
            match rpc_res {
                Err(HookConnectError::DaemonOffline(e)) => super::offline::offline_recall_context(
                    id, query, namespace.as_deref(), effective_trace, cfg, &e,
                ),
                Err(HookConnectError::AuthOrProtocol(e)) => {
                    format_auth_or_protocol_error_with_hash_probe(id, &e, false, on_disk_hash_probe)
                }
                Ok(Ok(resp)) => tool_ok(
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
                        "code_db_latency_us": resp.code_db_latency_us,
                        "code_db_timed_out": resp.code_db_timed_out,
                        "code_db_timeout_cause": resp.code_db_timeout_cause,
                        "scip_aug_us": resp.scip_aug_us,
                        "scip_aug_timed_out": resp.scip_aug_timed_out,
                        "code_db_stats_complete": resp.code_db_stats_complete,
                        "code_db_path_stats_state": resp.code_db_path_stats_state,
                        "cache_hit": resp.cache_hit,
                        "chatter_abstained": resp.chatter_abstained
                    }),
                ),
                Ok(Err(e)) => super::uds_tool_error_to_jsonrpc(id, "recall_context", &e, JSONRPC_PERMISSION_DENIED),
            }
        }
        "cortex_steelman_challenge" => {
            let req = match super::steelman_args::parse_steelman_call_args(args) {
                Ok(parsed) => parsed,
                Err(msg) => return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, msg, None),
            };
            let rpc_res = pool
                .call_idempotent(cfg, effective_trace, |mut client| {
                    let req_c = req.clone();
                    async move {
                        let res = client.steelman_challenge(req_c).await;
                        (client, res)
                    }
                })
                .await;
            match rpc_res {
                Err(HookConnectError::DaemonOffline(_)) => {
                    super::offline::offline_steelman_challenge(id, req, effective_trace, cfg)
                }
                Err(HookConnectError::AuthOrProtocol(e)) => {
                    format_auth_or_protocol_error_with_hash_probe(id, &e, false, on_disk_hash_probe)
                }
                Ok(Ok(raw_resp)) => {
                    let resp = cap_steelman_response_axioms(raw_resp);
                    let rendered = serde_json::to_string(&resp).unwrap_or_else(|_| resp.counter_thesis.clone());
                    tool_ok(id, rendered, serde_json::to_value(&resp).unwrap_or(Value::Null))
                }
                Ok(Err(e)) => super::steelman_args::steelman_uds_error_to_jsonrpc(id, &e.to_string()),
            }
        }
        "cortex_teach_rule" => {
            if let Some(trace_id) = effective_trace {
                let _ = connect_uds_classified_for_call(cfg, Some(trace_id)).await;
                return jsonrpc_err(
                    id,
                    JSONRPC_PERMISSION_DENIED,
                    format!("PermissionDenied: cortex_teach_rule is forbidden for subagent sessions (origin_trace_id={trace_id})"),
                    Some(json!({ "code": "PermissionDenied", "origin_trace_id": trace_id })),
                );
            }
            if let Err(msg) = crate::ipc::peer_process::ensure_tier_c_provisional_process("cortex_teach_rule") {
                return jsonrpc_err(id, JSONRPC_PERMISSION_DENIED, msg, Some(json!({ "code": "PermissionDenied" })));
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
            let req = TeachRuleRequest {
                title: title.to_string(),
                body: body.to_string(),
                reversibility,
                namespace,
                supersedes_uid,
                polarity_hint,
            };
            let live_local_verified = cfg.local_endpoint_verified
                && crate::ipc::verify_local_endpoint_from_config(&cfg.workspace_dir);
            let cfg_egress = if cfg.effective_egress_mode() == "strictly_local" && live_local_verified {
                "strictly_local"
            } else {
                "cloud_llm"
            };
            let rpc_res = pool
                .call_mutating(cfg, None, |mut client| async move {
                    let egress = if cfg_egress == "strictly_local"
                        && client.hello_ack().effective_egress_mode == "strictly_local"
                    {
                        "strictly_local"
                    } else {
                        "cloud_llm"
                    };
                    let res = client.teach_rule(req).await.map(|mut resp| {
                        redact_teach_rule_response_for_egress(&mut resp, egress);
                        resp
                    });
                    (client, res)
                })
                .await;
            match rpc_res {
                Err(HookConnectError::DaemonOffline(e)) => {
                    super::daemon_offline_jsonrpc_err(id, &e)
                }
                Err(HookConnectError::AuthOrProtocol(e)) => {
                    format_auth_or_protocol_error_with_hash_probe(id, &e, false, on_disk_hash_probe)
                }
                Ok(Ok(resp)) => {
                    let rendered = serde_json::to_string(&resp).unwrap_or_else(|_| resp.staged_uid.clone());
                    tool_ok(id, rendered, serde_json::to_value(&resp).unwrap_or(Value::Null))
                }
                Ok(Err(e)) => super::teach_rule_uds_error_to_jsonrpc(id, &e),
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
            let req = SocraticRequest {
                concept: concept.to_string(),
                scip_symbol_opt,
                namespace,
            };
            let rpc_res = pool
                .call_idempotent(cfg, effective_trace, |mut client| {
                    let req_c = req.clone();
                    async move {
                        let res = client.socratic_explain(req_c).await;
                        (client, res)
                    }
                })
                .await;
            match rpc_res {
                Err(HookConnectError::DaemonOffline(_)) => {
                    super::offline::offline_socratic_explain(id, req, cfg)
                }
                Err(HookConnectError::AuthOrProtocol(e)) => {
                    format_auth_or_protocol_error_with_hash_probe(id, &e, false, on_disk_hash_probe)
                }
                Ok(Ok(resp)) => {
                    let rendered = serde_json::to_string(&resp).unwrap_or_else(|_| resp.synthesis_prompt.clone());
                    tool_ok(id, rendered, serde_json::to_value(&resp).unwrap_or(Value::Null))
                }
                Ok(Err(e)) => super::uds_tool_error_to_jsonrpc(id, "cortex_socratic_explain", &e, JSONRPC_INTERNAL_ERROR),
            }
        }
        "cortex_request_access" => {
            if let Some(trace_id) = effective_trace {
                let _ = connect_uds_classified_for_call(cfg, Some(trace_id)).await;
                return jsonrpc_err(
                    id,
                    JSONRPC_PERMISSION_DENIED,
                    format!("PermissionDenied: cortex_request_access is forbidden for subagent sessions (origin_trace_id={trace_id})"),
                    Some(json!({ "code": "PermissionDenied", "origin_trace_id": trace_id })),
                );
            }
            if let Err(msg) = crate::ipc::peer_process::ensure_tier_c_provisional_process("cortex_request_access") {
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
                    "request_subagent_read",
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
            let request_subagent_read = match args.get("request_subagent_read") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(flag)) => *flag,
                Some(_) => {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        "cortex_request_access `request_subagent_read` must be a boolean",
                        None,
                    );
                }
            };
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
                request_subagent_read,
            };
            let req_for_offline = req.clone();
            match pool
                .call_mutating(cfg, None, |mut client| async move {
                    let res = client.request_access(req).await;
                    (client, res)
                })
                .await
            {
                Ok(Ok(resp)) => {
                    let rendered = serde_json::to_string(&resp)
                        .unwrap_or_else(|_| resp.human_command.clone());
                    tool_ok(id, rendered, serde_json::to_value(&resp).unwrap_or(Value::Null))
                }
                Ok(Err(e)) => super::request_access_uds_error_to_jsonrpc(id, &e),
                Err(HookConnectError::AuthOrProtocol(e)) => {
                    format_auth_or_protocol_error_with_hash_probe(id, &e, true, on_disk_hash_probe)
                }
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
                        req_for_offline,
                        &cfg.workspace_dir,
                        &grants_dir,
                        events_db.as_deref(),
                        home_opt.as_deref(),
                    )
                }
            }
        }
        "cortex_adr_health" => {
            let req = match super::adr_health_args::parse_adr_health_call_args(args) {
                Ok(parsed) => parsed,
                Err(msg) => return jsonrpc_err(id, JSONRPC_INVALID_PARAMS, msg, None),
            };
            let rpc_res = pool
                .call_idempotent_no_timeout_retry(cfg, effective_trace, |mut client| {
                    let req_c = req.clone();
                    async move {
                        let res = client.adr_health(req_c).await;
                        (client, res)
                    }
                })
                .await;
            match rpc_res {
                Err(HookConnectError::DaemonOffline(_)) => super::offline::offline_adr_health(id, req, cfg),
                Err(HookConnectError::AuthOrProtocol(e)) => {
                    super::adr_health_args::sanitize_jsonrpc_error_for_cloud_llm(
                        format_auth_or_protocol_error_with_hash_probe(id, &e, false, on_disk_hash_probe),
                        cfg,
                    )
                }
                Ok(Ok(resp)) => super::adr_health_args::adr_health_tool_ok(id, &resp),
                Ok(Err(e)) => super::adr_health_args::adr_health_uds_error_to_jsonrpc(id, &e, cfg),
            }
        }
        unknown => jsonrpc_err(id, JSONRPC_METHOD_NOT_FOUND, format!("unknown MCP tool: {unknown}"), None),
    }
}

/// Handle a single decoded JSON-RPC 2.0 message (`None` for notifications that require no reply).
pub async fn handle_mcp_request(req: &Value, cfg: &McpBridgeConfig) -> Option<Value> {
    handle_mcp_request_with_session_and_hash_probe(
        req,
        cfg,
        None,
        crate::ipc::compute_current_exe_build_hash,
    )
    .await
}

pub(crate) async fn handle_mcp_request_with_session_and_hash_probe<F>(
    req: &Value,
    cfg: &McpBridgeConfig,
    session_pool: Option<&mut McpUdsSessionPool>,
    on_disk_hash_probe: F,
) -> Option<Value>
where
    F: FnOnce() -> Result<String, String>,
{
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
            let reply = dispatch_tool_call_with_hash_probe(
                id,
                tool_name,
                &args,
                (effective_trace.as_deref(), session_id.as_deref()),
                cfg,
                session_pool,
                on_disk_hash_probe,
            )
            .await;
            let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
            crate::quality_metrics::record_mcp_tool_metric(tool_name, &reply, latency_ms);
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
                request_subagent_read: false,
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
                request_subagent_read: false,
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

        // 1. Unknown argument keys rejected with JSONRPC_INVALID_PARAMS across all 6 tools.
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
            (
                "cortex_adr_health",
                json!({ "strict": false, "workspace": "/etc" }),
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
    #[allow(clippy::cognitive_complexity)]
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
            overlapping_axioms: vec![
                RelatedRuleCandidateDto {
                    uid: "AX-001".into(),
                    title: "Constitutional SQL axiom".into(),
                    cosine: 0.90,
                    sensitivity: Some("public".into()),
                },
                RelatedRuleCandidateDto {
                    uid: "AX-LOCAL-PRIV".into(),
                    title: "Private local axiom".into(),
                    cosine: 0.86,
                    sensitivity: Some("local_only".into()),
                },
            ],
            adr_unit_conflicts: vec![
                crate::ipc::TeachAdrUnitConflictDto {
                    uid: "ADR-SHARE-TIMEOUT".into(),
                    title: "Gateway timeout".into(),
                    dimension: "ms".into(),
                    detail: "5000ms vs 1000ms".into(),
                    sensitivity: Some("shareable".into()),
                },
                crate::ipc::TeachAdrUnitConflictDto {
                    uid: "ADR-LOCAL-TIMEOUT".into(),
                    title: "Secret local timeout".into(),
                    dimension: "ms".into(),
                    detail: "5000ms vs 250ms".into(),
                    sensitivity: Some("local_only".into()),
                },
            ],
        };

        // Strict parity (`DF-314-30`): under `cloud_llm`, non-public/non-shareable candidates are
        // dropped completely (zero UID/cosine oracle) and `sensitivity` is stripped on survivors.
        let mut cloud_resp = sample.clone();
        redact_teach_rule_response_for_egress(&mut cloud_resp, "cloud_llm");
        assert_eq!(cloud_resp.related_candidates.len(), 2);
        assert_eq!(cloud_resp.related_candidates[0].uid, "RULE-PUB");
        assert_eq!(cloud_resp.related_candidates[0].title, "Public bound SQL rule");
        assert_eq!(cloud_resp.related_candidates[1].uid, "RULE-SHARE");
        assert_eq!(cloud_resp.related_candidates[1].title, "Shareable webhook SQL rule");
        assert_eq!(cloud_resp.overlapping_axioms.len(), 1);
        assert_eq!(cloud_resp.overlapping_axioms[0].uid, "AX-001");
        assert_eq!(cloud_resp.adr_unit_conflicts.len(), 1);
        assert_eq!(cloud_resp.adr_unit_conflicts[0].uid, "ADR-SHARE-TIMEOUT");
        assert!(cloud_resp.adr_unit_conflicts[0].sensitivity.is_none());
        let cloud_json = serde_json::to_value(&cloud_resp).unwrap();
        let cloud_str = cloud_json.to_string();
        for forbidden in ["RULE-LOCAL", "RULE-UNKNOWN", "RULE-EMPTY", "RULE-UNRECOGNIZED", "AX-LOCAL-PRIV", "ADR-LOCAL-TIMEOUT"] {
            assert!(!cloud_str.contains(forbidden), "cloud_llm leaked {forbidden}: {cloud_str}");
        }
        for key in ["related_candidates", "overlapping_axioms"] {
            for item in cloud_json[key].as_array().unwrap() {
                let obj = item.as_object().unwrap();
                assert!(!obj.contains_key("sensitivity"));
                assert_eq!(obj.len(), 3);
            }
        }

        let mut local_resp = sample;
        redact_teach_rule_response_for_egress(&mut local_resp, "strictly_local");
        assert_eq!(local_resp.related_candidates.len(), 6);
        assert_eq!(local_resp.related_candidates[0].title, "Public bound SQL rule");
        assert_eq!(local_resp.related_candidates[1].title, "Shareable webhook SQL rule");
        assert_eq!(local_resp.related_candidates[2].title, "Secret local billing rule");
        assert_eq!(local_resp.related_candidates[3].title, "Unclassified sensitive rule");
        assert_eq!(local_resp.related_candidates[4].title, "Empty sensitivity rule");
        assert_eq!(local_resp.related_candidates[5].title, "Unrecognized sensitivity rule");
        assert!(local_resp.related_candidates.iter().all(|c| c.sensitivity.is_none()));
        assert_eq!(local_resp.overlapping_axioms.len(), 2);
        assert!(local_resp.overlapping_axioms.iter().all(|c| c.sensitivity.is_none()));
    }

    #[test]
    fn format_daemon_connect_error_omits_start_hint_on_hello_mismatch_only() {
        use super::super::format_daemon_connect_error;
        use std::io;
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

    #[test]
    fn df314_27_and_44_auth_or_protocol_never_falls_back_offline_and_diagnoses_stale_side() {
        use super::super::{
            ACTION_RELOAD_MCP_SERVER, ACTION_RESTART_DAEMON, STALE_SIDE_DAEMON,
            STALE_SIDE_MCP_CLIENT, diagnose_build_hash_mismatch,
        };
        use std::time::Duration;

        // 1. Pure diagnosis classification for both `mcp_client` and `daemon` stale sides.
        let stale_client = diagnose_build_hash_mismatch("in-mem-hash-v1", Ok("on-disk-hash-v2"));
        assert_eq!(stale_client.stale_side, STALE_SIDE_MCP_CLIENT);
        assert_eq!(stale_client.action, ACTION_RELOAD_MCP_SERVER);
        assert!(stale_client.hint.contains("rebuilt"));

        let stale_daemon = diagnose_build_hash_mismatch("same-hash-v2", Ok("same-hash-v2"));
        assert_eq!(stale_daemon.stale_side, STALE_SIDE_DAEMON);
        assert_eq!(stale_daemon.action, ACTION_RESTART_DAEMON);
        assert!(stale_daemon.hint.contains("cortex service restart"));

        let unreadable_disk = diagnose_build_hash_mismatch("in-mem-hash-v1", Err("ENOENT"));
        assert_eq!(unreadable_disk.stale_side, STALE_SIDE_DAEMON);
        assert_eq!(unreadable_disk.action, ACTION_RESTART_DAEMON);

        // 2. AuthOrProtocol (non-socket inode at `socket_path`) MUST NEVER fall back to offline.rs
        //    even when the workspace has a valid `_genesis/constitution.yaml`!
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-mcp-authproto-{}", &nonce[..12]));
        let _ = std::fs::remove_dir_all(&root);
        let ws = root.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let c = cortex_core::build_constitution_from_template(
            cortex_core::PolicyTemplateKind::Balanced,
            Some("authproto"),
        );
        c.write_to_workspace_nofollow(&ws).unwrap();

        let fake_sock = root.join("not-a-socket.sock");
        std::fs::write(&fake_sock, b"regular-file-not-uds").unwrap();
        let cfg = McpBridgeConfig {
            socket_path: fake_sock,
            workspace_dir: ws,
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(1),
        };
        let rt = crate::runtime_init::build_tokio_runtime(1).expect("tokio rt");
        for (tool, args) in [
            ("recall_context", json!({ "query": "SQL payment auth" })),
            (
                "cortex_steelman_challenge",
                json!({ "decision_summary": "SQL auth", "reversibility": "one_way_door" }),
            ),
            (
                "cortex_socratic_explain",
                json!({ "concept": "Rust systems" }),
            ),
            ("cortex_adr_health", json!({ "strict": false })),
        ] {
            let reply = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 900,
                        "method": "tools/call",
                        "params": { "name": tool, "arguments": args }
                    }),
                    &cfg,
                ))
                .expect("auth/protocol reply");
            assert_eq!(
                reply["error"]["code"], JSONRPC_INTERNAL_ERROR,
                "{tool} must NOT fall back offline on AuthOrProtocol: {reply}"
            );
            assert!(
                reply.get("result").is_none(),
                "{tool} must not return offline result on AuthOrProtocol: {reply}"
            );
            assert!(
                reply["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("not a non-symlink Unix socket"),
                "{tool} unexpected AuthOrProtocol error: {reply}"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn adr0027_mcp_request_access_subagent_read_validation_and_advisory_hint() {
        use std::path::PathBuf;
        use std::time::Duration;

        // 1. Manifest exposes boolean `request_subagent_read` on `cortex_request_access`.
        let manifest = mcp_tools_manifest();
        let req_tool = manifest["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "cortex_request_access")
            .expect("cortex_request_access tool");
        assert_eq!(
            req_tool["inputSchema"]["properties"]["request_subagent_read"]["type"],
            json!("boolean")
        );

        // 2. Non-boolean `request_subagent_read` fails closed with `JSONRPC_INVALID_PARAMS`.
        let rt = crate::runtime_init::build_tokio_runtime(1).expect("build test runtime");
        let cfg = McpBridgeConfig {
            socket_path: PathBuf::from("/tmp/nonexistent-adr0027-req.sock"),
            workspace_dir: PathBuf::from("/tmp"),
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(1),
        };
        for bad_val in [json!("true"), json!(1), json!(["yes"])] {
            let reply = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 701,
                        "method": "tools/call",
                        "params": {
                            "name": "cortex_request_access",
                            "arguments": {
                                "target": ".github/workflows/deploy.yml",
                                "capability": "fs_read",
                                "reason": "Subagent read audit",
                                "request_subagent_read": bad_val
                            }
                        }
                    }),
                    &cfg,
                ))
                .expect("non-bool reply");
            assert_eq!(reply["error"]["code"], JSONRPC_INVALID_PARAMS);
        }

        // 3. Valid Tier-2A `fs_read` + `request_subagent_read: true` stages advisory `--allow-subagents`,
        //    while `fs_write`, `git_local_write`, Tier-2B `.env.local`, and `session` fail closed.
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root_tmp = std::env::temp_dir().join(format!("cx-mcp-subro-{}", &nonce[..12]));
        let _ = std::fs::remove_dir_all(&root_tmp);
        let home = root_tmp.join("home");
        let cortex_home = root_tmp.join("cortex_home");
        let grants_dir = cortex_home.join("grants");
        let workspace = root_tmp.join("ws");
        std::fs::create_dir_all(workspace.join(".github/workflows")).unwrap();
        std::fs::create_dir_all(workspace.join("_genesis")).unwrap();
        std::fs::create_dir_all(home.join("audit-refs")).unwrap();
        std::fs::write(workspace.join("_genesis/constitution.yaml"), "axioms: []\n").unwrap();
        std::fs::write(
            workspace.join(".github/workflows/audit.yml"),
            "name: audit\n",
        )
        .unwrap();
        std::fs::write(workspace.join(".env.local"), "SECRET=1\n").unwrap();
        let ext_ref = home.join("audit-refs/prior-findings.json");
        std::fs::write(&ext_ref, "{}\n").unwrap();
        let mut controls = cortex_core::policy_ratchet::PolicyControls::from_template(
            cortex_core::policy_ratchet::PolicyTemplateKind::Balanced,
        );
        controls.external_host_policy =
            Some(cortex_core::policy_ratchet::ExternalHostPolicy::StrictGrantRequired);
        let lock = cortex_core::policy_ratchet::compute_policy_lock(&workspace, &controls, &[])
            .expect("compute policy lock");
        cortex_core::policy_ratchet::write_policy_lock_nofollow(&workspace, &lock)
            .expect("write policy lock");
        let ext_ref_str = ext_ref.to_string_lossy().to_string();

        let ok_reply = stage_request_access_offline(
            json!(702),
            RequestAccessRequest {
                target: ext_ref_str.clone(),
                capability: "fs_read".to_string(),
                recursive: false,
                reason: "Subagent workflow inspection".to_string(),
                suggested_duration: Some("15m".to_string()),
                session_id: None,
                request_subagent_read: true,
            },
            &workspace,
            &grants_dir,
            None,
            Some(&home),
        );
        let ok_sc = ok_reply
            .pointer("/result/structuredContent")
            .expect("valid request_subagent_read structuredContent");
        let ok_cmd = ok_sc["human_command"].as_str().expect("human_command");
        assert!(
            ok_cmd.ends_with("--ttl 15m --allow-subagents"),
            "expected advisory --allow-subagents suffix, got: {ok_cmd}"
        );
        assert!(
            ok_sc["warning"]
                .as_str()
                .unwrap_or("")
                .contains("--allow-subagents")
        );
        let ok_alts = ok_sc["alternatives"].as_array().expect("alternatives");
        assert!(
            ok_alts
                .iter()
                .all(|val| !val.as_str().unwrap_or("").contains("--session")),
            "session alternative must be omitted for request_subagent_read: {ok_alts:?}"
        );

        for invalid_req in [
            RequestAccessRequest {
                target: ".github/workflows/audit.yml".to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "Write disallowed".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: true,
            },
            RequestAccessRequest {
                target: "add,commit".to_string(),
                capability: "git_local_write".to_string(),
                recursive: false,
                reason: "Git local disallowed".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: true,
            },
            RequestAccessRequest {
                target: ".env.local".to_string(),
                capability: "fs_read".to_string(),
                recursive: false,
                reason: "Tier-2B disallowed".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: true,
            },
            RequestAccessRequest {
                target: ext_ref_str,
                capability: "fs_read".to_string(),
                recursive: false,
                reason: "Session duration disallowed".to_string(),
                suggested_duration: Some("session".to_string()),
                session_id: Some("sess-1".to_string()),
                request_subagent_read: true,
            },
        ] {
            let err_reply = stage_request_access_offline(
                json!(703),
                invalid_req,
                &workspace,
                &grants_dir,
                None,
                Some(&home),
            );
            assert_eq!(
                err_reply["error"]["code"], JSONRPC_INVALID_PARAMS,
                "invalid request_subagent_read must fail with INVALID_PARAMS: {err_reply}"
            );
        }

        let _ = std::fs::remove_dir_all(&root_tmp);
    }

    #[test]
    fn online_steelman_error_mapping_preserves_permission_denied_parity() {
        for (raw, expected_code) in [
            ("POLICY_TAMPER_DETECTED: symlink in docs/adr", "POLICY_TAMPER_DETECTED"),
            ("POLICY_EGRESS_DENIED: local only", "POLICY_EGRESS_DENIED"),
            ("NAMESPACE_BOLA_DENIED: foreign ns", "NAMESPACE_BOLA_DENIED"),
            ("PERMISSION_DENIED: unverified peer", "PERMISSION_DENIED"),
        ] {
            let reply = crate::mcp_stdio::steelman_args::steelman_uds_error_to_jsonrpc(json!(42), raw);
            assert_eq!(reply["error"]["code"], JSONRPC_PERMISSION_DENIED);
            assert_eq!(reply["error"]["data"]["code"], json!(expected_code));
        }
        for (raw, expected_code) in [
            ("INVALID_PARAMS: bad draft", "INVALID_PARAMS"),
            ("INVALID_REQUEST: missing summary", "INVALID_REQUEST"),
            ("ADR_LINT_FAILED: [PROMPT_INJECTION_DETECTED@L3]", "ADR_LINT_FAILED"),
        ] {
            let reply = crate::mcp_stdio::steelman_args::steelman_uds_error_to_jsonrpc(json!(44), raw);
            assert_eq!(reply["error"]["code"], JSONRPC_INVALID_PARAMS);
            assert_eq!(reply["error"]["data"]["code"], json!(expected_code));
        }
        let generic =
            crate::mcp_stdio::steelman_args::steelman_uds_error_to_jsonrpc(json!(43), "unexpected db busy");
        assert_eq!(generic["error"]["code"], JSONRPC_INTERNAL_ERROR);
    }
}
