//! `cortex mcp-stdio`: Zero-ML-RAM (`+0 MB` model memory, `SqliteOnlyZeroModel`) JSON-RPC 2.0
//! stdio bridge forwarding the 5 Exocortex MCP tools (`recall_context`, `cortex_steelman_challenge`,
//! `cortex_teach_rule`, `cortex_socratic_explain`, `cortex_request_access`) over `0600` UDS to
//! `cortex serve` (`AC-03.2`, `AC-03.3`, `ADR-0002`, `MP-V33-08`, `#62`).

#![forbid(unsafe_code)]

pub mod dispatch;
pub mod framing;
pub mod manifest;
pub mod offline;
pub(crate) mod session;

pub use dispatch::{handle_mcp_request, resolve_request_origin_trace_id};
pub use framing::{read_jsonrpc_message, write_jsonrpc_message, StdioFraming};
pub use manifest::mcp_tools_manifest;

use crate::ipc::peer_process::{
    RESERVED_CLIENT_TRACE, UNVERIFIED_ANCESTRY_TRACE_PREFIX, is_reserved_internal_trace_prefix,
};
use crate::ipc::{SocraticResponse, SteelmanResponse, resolve_client_egress_mode};
use cortex_core::{ConstitutionAxiom, SocraticExplainResponse, SteelmanChallengeResponse};
use framing::jsonrpc_err;
use serde::Serialize;
use serde_json::{Value, json};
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

/// Standard 6-line English MCP `"instructions"` governance protocol returned in `initialize` (`D4`, `D8`, `H21`).
pub const MCP_SERVER_INSTRUCTIONS: &str = concat!(
    "1. Call `recall_context` before modifying architecture, security boundaries, or persistence schemas.\n",
    "2. Call `cortex_steelman_challenge` before any irreversible (`one_way_door`) architectural, schema, or auth choice.\n",
    "3. Call `cortex_teach_rule` for persistent user rules or conventions (stages as PROVISIONAL for human approval).\n",
    "4. Call `cortex_socratic_explain` for unfamiliar or `active_growth` domains; use `cortex_request_access` to request scoped Tier-2 access grants.\n",
    "5. Never self-approve `HUMAN_VERIFIED` decisions or invoke `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` from agent shells.\n",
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

fn format_cited_axioms(axioms: &[ConstitutionAxiom]) -> Vec<String> {
    axioms
        .iter()
        .map(|a| format!("[{}] {} (weight={:.2})", a.id, a.statement, a.weight))
        .collect()
}

pub(crate) fn format_offline_steelman_response(
    out: SteelmanChallengeResponse,
    suggested_adr_uid: Option<String>,
) -> SteelmanResponse {
    let blind_spots = out
        .blind_spot_rubric
        .iter()
        .map(|b| {
            format!(
                "[{}: {}] {} (Anchor: {})",
                b.slot, b.category, b.challenge_question, b.anchored_evidence
            )
        })
        .chain(out.pack_blind_spots.iter().cloned())
        .chain(out.scip_impact_blind_spots.iter().cloned())
        .chain(out.risk_lens_blind_spots.iter().cloned())
        .collect();
    let guardian_domains = out
        .guardian_alerts
        .iter()
        .map(|g| format!("{} ({})", g.domain, g.sensitivity))
        .chain(
            out.active_pack_ids
                .iter()
                .map(|pid| format!("cartridge:{pid}")),
        )
        .collect();
    cap_steelman_response_axioms(SteelmanResponse {
        counter_thesis: format!(
            "[CORTEX-OS: daemon offline — stateless constitution/pack Steelman active] {}",
            out.counter_thesis
        ),
        blind_spots,
        guardian_domains,
        active_pack_ids: out.active_pack_ids,
        pack_blind_spots: out.pack_blind_spots,
        relevant_axioms: format_cited_axioms(&out.cited_axioms),
        prior_failures: Vec::new(),
        reversibility: out.reversibility.as_str().to_string(),
        requires_checklist_coverage: out.requires_explicit_rationale,
        dropped_pack_ids: out.dropped_pack_ids,
        suggested_adr_uid,
    })
}

pub(crate) fn format_offline_socratic_response(out: SocraticExplainResponse) -> SocraticResponse {
    let target_growth_domain = if out.is_active_growth_topic {
        out.active_growth
            .first()
            .map(|g| format!("{} (target: {})", g.domain, g.target_level))
            .unwrap_or_else(|| "Systems & Protocol Design (ARCHITECT)".to_string())
    } else {
        String::new()
    };
    SocraticResponse {
        concept: out.concept,
        target_growth_domain,
        bridge_mastery_domains: out
            .mastery
            .iter()
            .map(|m| format!("{} ({})", m.domain, m.level))
            .collect(),
        guiding_questions: out.guiding_questions,
        code_anchors: Vec::new(),
        synthesis_prompt: format!(
            "[CORTEX-OS: daemon offline — stateless constitution Socratic bridge active] {}",
            out.analogy_bridge
        ),
        is_active_growth_topic: out.is_active_growth_topic,
        related_axioms: format_cited_axioms(&out.related_axioms),
        related_decisions: Vec::new(),
    }
}

pub(crate) fn finalize_offline_json_reply<T: Serialize>(
    id: Value,
    resp: &T,
    advisory: &str,
    effective_egress: &str,
    constitution_on_disk: bool,
    fallback: &str,
) -> Value {
    let mut structured = serde_json::to_value(resp).unwrap_or_else(|_| json!({}));
    if let Some(obj) = structured.as_object_mut() {
        for (k, v) in [
            ("offline_stateless", json!(true)),
            ("offline_advisory", json!(advisory)),
            ("effective_egress_mode", json!(effective_egress)),
            ("constitution_on_disk", json!(constitution_on_disk)),
        ] {
            obj.insert(k.to_string(), v);
        }
    }
    let rendered = serde_json::to_string(&structured).unwrap_or_else(|_| fallback.to_string());
    dispatch::tool_ok(id, rendered, structured)
}

pub(crate) fn extract_recall_xml_nonce(xml: &str) -> &str {
    xml.split_once("<cortex_context_")
        .and_then(|(_, rest)| rest.split_once('>'))
        .map(|(cand, _)| cand)
        .filter(|c| c.len() == 32 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or("")
}

pub(crate) fn strip_active_grants_xml_section(xml: &str) -> String {
    let (Some(start), Some(end_rel)) = (xml.find("<active_grants>"), xml.find("</active_grants>"))
    else {
        return xml.to_string();
    };
    if end_rel < start {
        return xml.to_string();
    }
    let end = end_rel + "</active_grants>".len();
    let end = end + usize::from(xml.as_bytes().get(end) == Some(&b'\n'));
    format!("{}{}", &xml[..start], &xml[end..])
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

    /// Resolve effective `origin_trace_id`, preserving OS `Unverified` startup traces
    /// (`__unverified_ancestry__:<reason>`) verbatim and idempotently ahead of any client override
    /// (matching daemon `HELLO` precedence), locking non-empty `CORTEX_ORIGIN_TRACE_ID` from env,
    /// and unconditionally downgrading any other reserved internal prefix to
    /// [`RESERVED_CLIENT_TRACE`].
    pub fn effective_origin_trace_id(&self, request_override: Option<&str>) -> Option<String> {
        let env_id = self
            .env_origin_trace_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let req_id = request_override.map(str::trim).filter(|s| !s.is_empty());
        if let Some(env_id) = env_id {
            if env_id.starts_with(UNVERIFIED_ANCESTRY_TRACE_PREFIX) {
                return Some(env_id.to_string());
            }
            if req_id.is_some_and(is_reserved_internal_trace_prefix)
                || is_reserved_internal_trace_prefix(env_id)
            {
                return Some(RESERVED_CLIENT_TRACE.to_string());
            }
            return Some(env_id.to_string());
        }
        if req_id.is_some_and(is_reserved_internal_trace_prefix) {
            return Some(RESERVED_CLIENT_TRACE.to_string());
        }
        req_id.map(ToOwned::to_owned)
    }
}

/// Stale-side diagnostic constants for UDS `HELLO` `BUILD_HASH_MISMATCH` (`DF-314-44`).
pub const STALE_SIDE_MCP_CLIENT: &str = "mcp_client";
pub const STALE_SIDE_DAEMON: &str = "daemon";
pub const ACTION_RELOAD_MCP_SERVER: &str = "reload_mcp_server";
pub const ACTION_RESTART_DAEMON: &str = "restart_daemon";

/// Read-only diagnostic classification of an authenticated `HELLO` `BUILD_HASH_MISMATCH` (`DF-314-44`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildHashMismatchDiagnosis {
    pub stale_side: &'static str,
    pub action: &'static str,
    pub hint: &'static str,
}

/// Compare a fresh read-only on-disk binary digest against the immutable in-memory process
/// `BINARY_BUILD_HASH` (`HELLO.build_hash`) to identify which side is stale (`DF-314-44`).
pub fn diagnose_build_hash_mismatch(
    in_memory_hash: &str,
    on_disk_hash: Result<&str, &str>,
) -> BuildHashMismatchDiagnosis {
    match on_disk_hash {
        Ok(disk) if !crate::ipc::constant_time_eq(disk.as_bytes(), in_memory_hash.as_bytes()) => {
            BuildHashMismatchDiagnosis {
                stale_side: STALE_SIDE_MCP_CLIENT,
                action: ACTION_RELOAD_MCP_SERVER,
                hint: "The `cortex` binary on disk was rebuilt while this long-lived `cortex mcp-stdio` process is still running the older in-memory image. Reload or respawn the `cortex-os` MCP server so the host starts the rebuilt binary.",
            }
        }
        _ => BuildHashMismatchDiagnosis {
            stale_side: STALE_SIDE_DAEMON,
            action: ACTION_RESTART_DAEMON,
            hint: "The running `cortex serve` daemon binary differs from this `cortex` binary. Run `cortex service restart` (or restart `cortex serve`) to align the daemon.",
        },
    }
}

pub(crate) fn format_daemon_connect_error(err: &io::Error) -> String {
    let raw = err.to_string();
    if crate::commands::service_lifecycle::classify_hello_mismatch_code(&raw).is_some() {
        return format!("UDS daemon handshake failed: {raw}");
    }
    format!(
        "UDS daemon connection failed: {raw}. Run 'cortex serve' or 'cortex service install' to start the local daemon."
    )
}

pub(crate) fn format_auth_or_protocol_error_with_hash_probe<F>(
    id: Value,
    err: &io::Error,
    permission_denied_fallback: bool,
    on_disk_hash_probe: F,
) -> Value
where
    F: FnOnce() -> Result<String, String>,
{
    let raw = err.to_string();
    if crate::commands::service_lifecycle::classify_hello_mismatch_code(&raw).as_deref()
        == Some("BUILD_HASH_MISMATCH")
    {
        let on_disk = on_disk_hash_probe();
        let diag = diagnose_build_hash_mismatch(
            crate::ipc::compute_binary_build_hash(),
            on_disk.as_deref().map_err(String::as_str),
        );
        return jsonrpc_err(
            id,
            JSONRPC_INTERNAL_ERROR,
            format!(
                "UDS daemon handshake failed (BUILD_HASH_MISMATCH, stale_side={}): {raw}. {}",
                diag.stale_side, diag.hint
            ),
            Some(json!({
                "code": "BUILD_HASH_MISMATCH",
                "stale_side": diag.stale_side,
                "action": diag.action,
                "hint": diag.hint,
            })),
        );
    }
    if permission_denied_fallback {
        jsonrpc_err(
            id,
            JSONRPC_PERMISSION_DENIED,
            format!("PermissionDenied: daemon auth/protocol failed: {raw}"),
            Some(json!({ "code": "PermissionDenied" })),
        )
    } else {
        let code = if err.kind() == io::ErrorKind::TimedOut {
            "TimedOut"
        } else {
            "AuthOrProtocolError"
        };
        jsonrpc_err(
            id,
            JSONRPC_INTERNAL_ERROR,
            format_daemon_connect_error(err),
            Some(json!({ "code": code })),
        )
    }
}

/// Extract a bounded static error code from an IPC/UDS tool error without exposing raw messages.
pub(crate) fn classify_uds_tool_error_code(err: &io::Error) -> &'static str {
    if err.kind() == io::ErrorKind::TimedOut {
        return "TimedOut";
    }
    let raw = err.to_string();
    for known in [
        "POLICY_TAMPER_DETECTED",
        "POLICY_EGRESS_DENIED",
        "NAMESPACE_BOLA_DENIED",
        "BUILD_HASH_MISMATCH",
        "RECALL_BACKEND_ERROR",
        "INVALID_PARAMS",
        "ERR_DAEMON_OFFLINE",
    ] {
        if raw.contains(known) {
            return known;
        }
    }
    match err.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::NotConnected => "TransportError",
        io::ErrorKind::InvalidInput => "InvalidParams",
        io::ErrorKind::PermissionDenied => "PermissionDenied",
        _ => "InternalError",
    }
}

pub(crate) fn daemon_offline_jsonrpc_err(id: Value, err: &io::Error) -> Value {
    jsonrpc_err(
        id,
        JSONRPC_INTERNAL_ERROR,
        format_daemon_connect_error(err),
        Some(json!({ "code": "ERR_DAEMON_OFFLINE" })),
    )
}

pub(crate) fn uds_tool_error_to_jsonrpc(
    id: Value,
    tool_name: &str,
    err: &io::Error,
    default_jsonrpc_code: i64,
) -> Value {
    let code_str = classify_uds_tool_error_code(err);
    jsonrpc_err(
        id,
        default_jsonrpc_code,
        format!("{tool_name} failed: {err}"),
        Some(json!({ "code": code_str })),
    )
}

pub(crate) fn teach_rule_uds_error_to_jsonrpc(id: Value, err: &io::Error) -> Value {
    let raw = err.to_string();
    if err.kind() == io::ErrorKind::PermissionDenied {
        jsonrpc_err(id, JSONRPC_PERMISSION_DENIED, raw, Some(json!({ "code": "PermissionDenied" })))
    } else if let Some((_, detail)) = raw.split_once("INVALID_PARAMS:") {
        jsonrpc_err(id, JSONRPC_INVALID_PARAMS, detail.trim().to_string(), Some(json!({ "code": "InvalidParams" })))
    } else if raw.contains("InvalidInput:") {
        jsonrpc_err(id, JSONRPC_INVALID_PARAMS, raw, Some(json!({ "code": "InvalidParams" })))
    } else {
        let code_str = classify_uds_tool_error_code(err);
        jsonrpc_err(id, JSONRPC_INTERNAL_ERROR, raw, Some(json!({ "code": code_str })))
    }
}

pub(crate) fn request_access_uds_error_to_jsonrpc(id: Value, err: &io::Error) -> Value {
    let jsonrpc_code = match err.kind() {
        io::ErrorKind::InvalidInput => JSONRPC_INVALID_PARAMS,
        io::ErrorKind::PermissionDenied => JSONRPC_PERMISSION_DENIED,
        _ => JSONRPC_INTERNAL_ERROR,
    };
    let code_str = classify_uds_tool_error_code(err);
    jsonrpc_err(id, jsonrpc_code, format!("{err}"), Some(json!({ "code": code_str })))
}

pub(crate) fn steelman_uds_error_to_jsonrpc(id: Value, msg: &str) -> Value {
    let denied_code = [
        "POLICY_TAMPER_DETECTED",
        "POLICY_EGRESS_DENIED",
        "NAMESPACE_BOLA_DENIED",
    ]
    .into_iter()
    .find(|code| msg.contains(code));
    if let Some(code) = denied_code {
        jsonrpc_err(
            id,
            JSONRPC_PERMISSION_DENIED,
            format!("cortex_steelman_challenge failed: {msg}"),
            Some(json!({ "code": code })),
        )
    } else {
        let code = ["RECALL_BACKEND_ERROR", "INVALID_PARAMS", "TimedOut"]
            .into_iter()
            .find(|c| msg.contains(c))
            .unwrap_or("InternalError");
        jsonrpc_err(
            id,
            JSONRPC_INTERNAL_ERROR,
            format!("cortex_steelman_challenge failed: {msg}"),
            Some(json!({ "code": code })),
        )
    }
}

/// Return `true` ONLY when `reply` is a structured `BUILD_HASH_MISMATCH` error diagnosed as
/// `stale_side == "mcp_client"` (`DF-314-44`).
pub fn reply_requires_mcp_client_reload(reply: &Value) -> bool {
    reply.pointer("/error/data/code").and_then(Value::as_str) == Some("BUILD_HASH_MISMATCH")
        && reply
            .pointer("/error/data/stale_side")
            .and_then(Value::as_str)
            == Some(STALE_SIDE_MCP_CLIENT)
}

/// Run the stdio JSON-RPC 2.0 bridge loop until EOF on `stdin`, exiting cleanly after flushing a
/// `BUILD_HASH_MISMATCH` (`stale_side == "mcp_client"`) error frame so auto-respawning MCP hosts
/// start the rebuilt `cortex mcp-stdio` binary automatically (`DF-314-44`).
pub async fn run_mcp_stdio_loop<R: BufRead, W: Write>(
    reader: R,
    writer: W,
    cfg: &McpBridgeConfig,
) -> io::Result<()> {
    run_mcp_stdio_loop_with_options(reader, writer, cfg, true).await
}

/// Run the stdio JSON-RPC 2.0 bridge loop with an explicit `exit_on_stale_mcp_client` control so
/// tests and non-respawning callers stay deterministic (`DF-314-44`).
pub async fn run_mcp_stdio_loop_with_options<R: BufRead, W: Write>(
    reader: R,
    writer: W,
    cfg: &McpBridgeConfig,
    exit_on_stale_mcp_client: bool,
) -> io::Result<()> {
    run_mcp_stdio_loop_with_hash_probe(
        reader,
        writer,
        cfg,
        exit_on_stale_mcp_client,
        crate::ipc::compute_current_exe_build_hash,
    )
    .await
}

async fn run_mcp_stdio_loop_with_hash_probe<R, W, F>(
    mut reader: R,
    mut writer: W,
    cfg: &McpBridgeConfig,
    exit_on_stale_mcp_client: bool,
    mut on_disk_hash_probe: F,
) -> io::Result<()>
where
    R: BufRead,
    W: Write,
    F: FnMut() -> Result<String, String>,
{
    let mut session_pool = session::McpUdsSessionPool::new();
    loop {
        match read_jsonrpc_message(&mut reader) {
            Ok(Some((msg, framing))) => {
                if let Some(reply) = dispatch::handle_mcp_request_with_session_and_hash_probe(
                    &msg,
                    cfg,
                    Some(&mut session_pool),
                    &mut on_disk_hash_probe,
                )
                .await
                {
                    write_jsonrpc_message(&mut writer, &reply, framing)?;
                    if exit_on_stale_mcp_client && reply_requires_mcp_client_reload(&reply) {
                        return Ok(());
                    }
                }
            }
            Ok(None) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let err_reply = jsonrpc_err(Value::Null, JSONRPC_PARSE_ERROR, e.to_string(), None);
                let _ =
                    write_jsonrpc_message(&mut writer, &err_reply, StdioFraming::NewlineDelimited);
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    fn dummy_cfg(env_trace: Option<&str>) -> McpBridgeConfig {
        McpBridgeConfig {
            socket_path: PathBuf::from("/tmp/nonexistent-mcp-unit.sock"),
            workspace_dir: PathBuf::from("/tmp"),
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: env_trace.map(ToOwned::to_owned),
            rpc_timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn mcp_manifest_exposes_exact_five_exocortex_tools() {
        let manifest = mcp_tools_manifest();
        let tools = manifest["tools"].as_array().expect("tools array");
        let names: Vec<&str> = tools.iter().filter_map(|t| t.get("name").and_then(Value::as_str)).collect();
        assert_eq!(
            names,
            vec![
                "recall_context",
                "cortex_steelman_challenge",
                "cortex_teach_rule",
                "cortex_socratic_explain",
                "cortex_request_access"
            ]
        );
        // Verify `cortex_request_access` schema NEVER permits `"permanent"` in `suggested_duration`.
        let req_tool = tools
            .iter()
            .find(|t| t["name"] == "cortex_request_access")
            .expect("cortex_request_access tool");
        let dur_enum: Vec<&str> = req_tool["inputSchema"]["properties"]["suggested_duration"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(dur_enum, vec!["once", "15m", "1h", "session"]);
        assert!(!dur_enum.contains(&"permanent"));
    }

    #[test]
    fn mcp_request_access_rejects_subagents_tier1_tier0_and_ansi_targets() {
        let rt = crate::runtime_init::build_tokio_runtime(1).expect("build test runtime");

        // 1. Subagent via env or _meta/args rejected with JSONRPC_PERMISSION_DENIED
        let sub_cfg = dummy_cfg(Some("subagent-trace-99"));
        let sub_reply = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "cortex_request_access",
                        "arguments": {
                            "target": "scripts/deploy.sh",
                            "capability": "fs_write",
                            "reason": "Subagent escalation"
                        }
                    }
                }),
                &sub_cfg,
            ))
            .expect("subagent reply");
        assert_eq!(sub_reply["error"]["code"], JSONRPC_PERMISSION_DENIED);

        // 2. Tier-1 & ANSI/Bidi targets rejected with JSONRPC_PERMISSION_DENIED (when offline)
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let tmp_ws = std::env::temp_dir().join(format!("cx-mcp-req-{}", &nonce[..12]));
        std::fs::create_dir_all(tmp_ws.join("scripts")).unwrap();
        let mut manifest = crate::upgrade::manifest::ManagedLockManifest::new("3.6.0");
        manifest.entries.insert(
            "scripts/managed-template.sh".to_string(),
            crate::upgrade::manifest::ManagedEntry {
                managed_version: "3.6.0".to_string(),
                template_hash: cortex_core::sha256_hex(b"managed"),
                mode: crate::upgrade::manifest::ManagedMode::FullTemplate,
                customization: None,
            },
        );
        crate::upgrade::manifest::write_manifest_nofollow(&tmp_ws, &manifest).unwrap();
        let mut cfg = dummy_cfg(None);
        cfg.workspace_dir = tmp_ws.clone();

        for (bad_target, expected_substr) in [
            (".agents/plugins/cortex-os/hooks.json", "NON_GRANTABLE_INVARIANT"),
            (".github/workflows/cortex-ci.yml", "NON_GRANTABLE_INVARIANT"),
            ("scripts/cortex-scip-linux-sandbox.sh", "NON_GRANTABLE_INVARIANT"),
            ("scripts/managed-template.sh", "MANAGED_BY_CORTEX_UPGRADE"),
            (".git/config", "NON_GRANTABLE_INVARIANT"),
            ("scripts/a.sh\x1b[2J", "POLICY_TAMPER_DETECTED"),
            ("scripts/a.sh\u{202e}txt", "POLICY_TAMPER_DETECTED"),
        ] {
            let reply = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 11,
                        "method": "tools/call",
                        "params": {
                            "name": "cortex_request_access",
                            "arguments": {
                                "target": bad_target,
                                "capability": "fs_write",
                                "reason": "Test rejection"
                            }
                        }
                    }),
                    &cfg,
                ))
                .expect("tier1/ansi reply");
            assert_eq!(
                reply["error"]["code"], JSONRPC_PERMISSION_DENIED,
                "expected PERMISSION_DENIED for `{bad_target}`, got {reply}"
            );
            assert!(
                reply["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains(expected_substr),
                "expected `{expected_substr}` in error for `{bad_target}`, got {reply}"
            );
        }

        // 3. Reject `"permanent"` suggested_duration
        let perm_reply = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "cortex_request_access",
                        "arguments": {
                            "target": "scripts/deploy.sh",
                            "capability": "fs_write",
                            "reason": "Try permanent",
                            "suggested_duration": "permanent"
                        }
                    }
                }),
                &cfg,
            ))
            .expect("permanent reply");
        assert_eq!(perm_reply["error"]["code"], JSONRPC_INVALID_PARAMS);

        let _ = std::fs::remove_dir_all(&tmp_ws);
    }

    #[test]
    fn mcp_stdio_framing_supports_newline_and_content_length() {
        let mut cur_nl = Cursor::new(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
        let (msg1, f1) = read_jsonrpc_message(&mut cur_nl).unwrap().unwrap();
        assert_eq!(f1, StdioFraming::NewlineDelimited);
        assert_eq!(msg1["method"], "ping");

        let body = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}";
        let raw_cl = format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
        let mut cur_cl = Cursor::new(raw_cl.as_bytes());
        let (msg2, f2) = read_jsonrpc_message(&mut cur_cl).unwrap().unwrap();
        assert_eq!(f2, StdioFraming::ContentLength);
        assert_eq!(msg2["method"], "tools/list");
    }

    #[test]
    fn empty_or_whitespace_meta_never_shadows_args_origin_trace_id() {
        let rt = crate::runtime_init::build_tokio_runtime(1).expect("build test runtime");
        let cfg = dummy_cfg(None);

        for meta_val in ["", "   ", "\t\n"] {
            let reply = rt
                .block_on(handle_mcp_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "_meta": { "origin_trace_id": meta_val },
                            "name": "cortex_teach_rule",
                            "arguments": {
                                "title": "Bypass attempt",
                                "body": "Must be denied",
                                "origin_trace_id": "trace-sub-62"
                            }
                        }
                    }),
                    &cfg,
                ))
                .expect("reply");
            assert_eq!(reply["error"]["code"], JSONRPC_PERMISSION_DENIED);
            assert!(reply["error"]["message"].as_str().unwrap().contains("trace-sub-62"));
        }

        // Env trace ALWAYS overrides client `_meta`/`args`.
        let cfg_env = dummy_cfg(Some("env-trace-locked"));
        let env_res = resolve_request_origin_trace_id(
            &cfg_env,
            &json!({ "_meta": { "origin_trace_id": "" } }),
            &json!({ "origin_trace_id": "other" }),
        )
        .unwrap();
        assert_eq!(env_res.as_deref(), Some("env-trace-locked"));

        // Conflicting non-empty `_meta` and `args` traces fail closed.
        let conflict = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "_meta": { "origin_trace_id": "trace-a" },
                        "name": "cortex_teach_rule",
                        "arguments": { "title": "X", "body": "Y", "origin_trace_id": "trace-b" }
                    }
                }),
                &cfg,
            ))
            .expect("conflict reply");
        assert_eq!(conflict["error"]["code"], JSONRPC_PERMISSION_DENIED);
    }

    #[test]
    fn mcp_prompts_and_initialize_six_lines_and_axiom_cap() {
        let rt = crate::runtime_init::build_tokio_runtime(1).expect("build test runtime");
        let cfg = dummy_cfg(None);
        let init = rt
            .block_on(handle_mcp_request(
                &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
                &cfg,
            ))
            .unwrap();
        assert_eq!(init["result"]["capabilities"]["prompts"]["listChanged"], json!(false));
        let instructions = init["result"]["instructions"].as_str().unwrap();
        assert_eq!(instructions.lines().count(), 6);
        assert!(instructions.contains("cortex_steelman_challenge"));
        assert!(instructions.contains("cortex_request_access"));
        for forbidden_cli in [
            "approve",
            "decide",
            "reject",
            "adr",
            "grant",
            "policy",
            "init",
            "bootstrap",
            "upgrade",
            "service",
            "calibrate",
        ] {
            assert!(
                instructions.contains(forbidden_cli),
                "MCP_SERVER_INSTRUCTIONS must mention prohibited CLI `{forbidden_cli}`"
            );
        }

        let plist = rt.block_on(handle_mcp_request(&json!({"jsonrpc":"2.0","id":2,"method":"prompts/list"}), &cfg)).unwrap();
        assert!(plist["result"]["prompts"].as_array().unwrap().len() >= 5);

        let pget = rt
            .block_on(handle_mcp_request(
                &json!({"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"cortex-steelman","arguments":{"decision_summary":"Use Postgres"}}}),
                &cfg,
            ))
            .unwrap();
        assert!(pget["result"]["messages"][0]["content"]["text"].as_str().unwrap().contains("Use Postgres"));

        let raw = SteelmanResponse {
            counter_thesis: "Counter-thesis".to_string(),
            blind_spots: vec!["B1".into(), "B2".into(), "B3".into()],
            guardian_domains: vec!["Security".into()],
            active_pack_ids: vec!["security-stride".into()],
            pack_blind_spots: vec!["[security-stride] Check auth".into()],
            relevant_axioms: (1..=9).map(|i| format!("AX-{i:03}")).collect(),
            prior_failures: vec![],
            reversibility: "one_way_door".to_string(),
            requires_checklist_coverage: true,
            dropped_pack_ids: vec![],
            suggested_adr_uid: None,
        };
        let capped = cap_steelman_response_axioms(raw);
        assert_eq!(capped.relevant_axioms.len(), MAX_STEELMAN_MCP_AXIOMS);
        assert_eq!(capped.active_pack_ids, vec!["security-stride".to_string()]);
        assert_eq!(capped.pack_blind_spots.len(), 1);
        let serialized = serde_json::to_string(&capped).unwrap();
        assert!(!serialized.contains('\n'));
        assert!(serialized.contains("\"active_pack_ids\""));
        assert!(serialized.contains("\"pack_blind_spots\""));
    }

    #[test]
    fn df314_44_build_hash_mismatch_stale_client_exits_after_flush_and_stale_daemon_stays_alive() {
        use crate::ipc::{
            FramedUdsConn, HelloAck, IpcRequest, IpcResponse, bind_unix_socket_0600,
            compute_binary_build_hash, ensure_ws_cap_token_at_path,
        };
        use std::os::unix::fs::DirBuilderExt;
        use std::path::Path;
        use std::sync::{Arc, Mutex};

        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base_tmp = if Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let root = base_tmp.join(format!("cx-mcp44-{}", &nonce[..8]));
        let _ = std::fs::remove_dir_all(&root);
        let ws = root.join("ws");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&ws)
            .unwrap();
        assert!(
            std::process::Command::new("git")
                .current_dir(&ws)
                .args(["init", "-q"])
                .status()
                .expect("git init")
                .success()
        );
        let (_, token_path) =
            cortex_core::ipc_auth::resolve_cortex_git_token_path(&ws).expect("git token path");
        ensure_ws_cap_token_at_path(&token_path).expect("seed ws_cap.token");
        let c = cortex_core::build_constitution_from_template(
            cortex_core::PolicyTemplateKind::Balanced,
            Some("mcp44"),
        );
        c.write_to_workspace_nofollow(&ws).unwrap();

        let sock_path = root.join("d.sock");
        let cached_before = compute_binary_build_hash();
        let cached_ptr_before = cached_before.as_ptr();
        let observed_hello_hashes: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let rt = crate::runtime_init::build_tokio_runtime(1).expect("tokio rt");
        rt.block_on(async {
            let listener = bind_unix_socket_0600(&sock_path).expect("bind mock uds");
            let seen_c = Arc::clone(&observed_hello_hashes);
            let server = tokio::spawn(async move {
                for _ in 0..3 {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let mut conn = FramedUdsConn::new(stream);
                    if let Ok(Some(IpcRequest::Hello(hello))) = conn.recv_frame::<IpcRequest>().await
                    {
                        seen_c.lock().unwrap().push(hello.build_hash);
                        let _ = conn
                            .send_frame(&IpcResponse::Hello(HelloAck {
                                ok: false,
                                effective_egress_mode: "cloud_llm".to_string(),
                                bound_namespace: String::new(),
                                error_code: Some("BUILD_HASH_MISMATCH".to_string()),
                                message: Some("daemon binary digest differs".to_string()),
                                active_model_id: None,
                            }))
                            .await;
                    }
                }
            });

            let cfg = McpBridgeConfig {
                socket_path: sock_path.clone(),
                workspace_dir: ws.clone(),
                env_egress_mode: None,
                local_endpoint_verified: false,
                env_origin_trace_id: None,
                rpc_timeout: Duration::from_secs(2),
            };
            let two_frames = concat!(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"recall_context\",\"arguments\":{\"query\":\"SQL payment\"}}}\n",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n"
            );

            // 1. `stale_side == "mcp_client"` (`on_disk != in_memory`) with exit enabled:
            //    flushes structured error frame and exits cleanly BEFORE reading frame 2 (`ping`).
            let mut out_client_exit = Vec::new();
            run_mcp_stdio_loop_with_hash_probe(
                Cursor::new(two_frames.as_bytes()),
                &mut out_client_exit,
                &cfg,
                true,
                || {
                    Ok("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                        .to_string())
                },
            )
            .await
            .expect("stale mcp_client exits cleanly with Ok(())");
            let lines_1: Vec<Value> = String::from_utf8(out_client_exit)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_eq!(
                lines_1.len(),
                1,
                "loop must exit cleanly right after flushing stale mcp_client error: {lines_1:?}"
            );
            assert_eq!(lines_1[0]["error"]["data"]["code"], json!("BUILD_HASH_MISMATCH"));
            assert_eq!(
                lines_1[0]["error"]["data"]["stale_side"],
                json!(STALE_SIDE_MCP_CLIENT)
            );
            assert_eq!(
                lines_1[0]["error"]["data"]["action"],
                json!(ACTION_RELOAD_MCP_SERVER)
            );
            assert!(lines_1[0]["error"]["data"]["hint"]
                .as_str()
                .unwrap()
                .contains("rebuilt"));

            // 2. Same `stale_side == "mcp_client"` with `exit_on_stale_mcp_client = false`:
            //    deterministic opt-out keeps loop alive and processes frame 2 (`ping`).
            let mut out_client_stay = Vec::new();
            run_mcp_stdio_loop_with_hash_probe(
                Cursor::new(two_frames.as_bytes()),
                &mut out_client_stay,
                &cfg,
                false,
                || {
                    Ok("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                        .to_string())
                },
            )
            .await
            .expect("opt-out loop completes at EOF");
            let lines_2: Vec<Value> = String::from_utf8(out_client_stay)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_eq!(lines_2.len(), 2);
            assert_eq!(lines_2[0]["error"]["data"]["stale_side"], json!(STALE_SIDE_MCP_CLIENT));
            assert_eq!(lines_2[1]["id"], json!(2));
            assert!(lines_2[1].get("result").is_some());

            // 3. `stale_side == "daemon"` (`on_disk == in_memory`) with `exit_on_stale_mcp_client = true`:
            //    emits structured `restart_daemon` error AND stays alive for frame 2 (`ping`)!
            let mut out_daemon_stay = Vec::new();
            run_mcp_stdio_loop_with_hash_probe(
                Cursor::new(two_frames.as_bytes()),
                &mut out_daemon_stay,
                &cfg,
                true,
                || Ok(cached_before.to_string()),
            )
            .await
            .expect("stale daemon loop stays alive until EOF");
            let lines_3: Vec<Value> = String::from_utf8(out_daemon_stay)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_eq!(
                lines_3.len(),
                2,
                "loop MUST NOT exit when daemon is the stale side: {lines_3:?}"
            );
            assert_eq!(lines_3[0]["error"]["data"]["code"], json!("BUILD_HASH_MISMATCH"));
            assert_eq!(lines_3[0]["error"]["data"]["stale_side"], json!(STALE_SIDE_DAEMON));
            assert_eq!(lines_3[0]["error"]["data"]["action"], json!(ACTION_RESTART_DAEMON));
            assert!(lines_3[0]["error"]["data"]["hint"]
                .as_str()
                .unwrap()
                .contains("cortex service restart"));
            assert_eq!(lines_3[1]["id"], json!(2));
            assert!(lines_3[1].get("result").is_some());

            server.await.expect("mock server task");
        });

        // Security invariant: EVERY `HELLO` frame sent on the wire used the immutable
        // `BINARY_BUILD_HASH` (never spoofed with `on_disk`), and `OnceLock` was never mutated!
        let seen = observed_hello_hashes.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|h| h == cached_before));
        let cached_after = compute_binary_build_hash();
        assert_eq!(cached_after, cached_before);
        assert_eq!(cached_after.as_ptr(), cached_ptr_before);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uds_tool_error_classifier_attaches_bounded_static_codes_without_raw_message_leak() {
        let backend_err = io::Error::new(
            io::ErrorKind::PermissionDenied,
            "recall_context failed (RECALL_BACKEND_ERROR): /secret/path details",
        );
        let reply = uds_tool_error_to_jsonrpc(
            json!(1),
            "recall_context",
            &backend_err,
            JSONRPC_PERMISSION_DENIED,
        );
        assert_eq!(reply["error"]["code"], json!(JSONRPC_PERMISSION_DENIED));
        assert_eq!(reply["error"]["data"]["code"], json!("RECALL_BACKEND_ERROR"));

        let timeout_err = io::Error::new(io::ErrorKind::TimedOut, "socket read timed out");
        assert_eq!(classify_uds_tool_error_code(&timeout_err), "TimedOut");

        let eof_err = io::Error::new(io::ErrorKind::UnexpectedEof, "eof");
        assert_eq!(classify_uds_tool_error_code(&eof_err), "TransportError");

        let offline = daemon_offline_jsonrpc_err(
            json!(2),
            &io::Error::new(io::ErrorKind::NotFound, "missing sock"),
        );
        assert_eq!(offline["error"]["data"]["code"], json!("ERR_DAEMON_OFFLINE"));

        let invalid = teach_rule_uds_error_to_jsonrpc(
            json!(3),
            &io::Error::new(io::ErrorKind::InvalidInput, "INVALID_PARAMS: bad title"),
        );
        assert_eq!(invalid["error"]["code"], json!(JSONRPC_INVALID_PARAMS));
        assert_eq!(invalid["error"]["data"]["code"], json!("InvalidParams"));
    }
}
