//! `cortex mcp-stdio`: Zero-ML-RAM (`+0 MB` model memory, `SqliteOnlyZeroModel`) JSON-RPC 2.0
//! stdio bridge forwarding the 5 Exocortex MCP tools (`recall_context`, `cortex_steelman_challenge`,
//! `cortex_teach_rule`, `cortex_socratic_explain`, `cortex_request_access`) over `0600` UDS to
//! `cortex serve` (`AC-03.2`, `AC-03.3`, `ADR-0002`, `MP-V33-08`, `#62`).

#![forbid(unsafe_code)]

pub mod dispatch;
pub mod framing;

pub use dispatch::{handle_mcp_request, mcp_tools_manifest, resolve_request_origin_trace_id};
pub use framing::{read_jsonrpc_message, write_jsonrpc_message, StdioFraming};

use crate::ipc::{resolve_client_egress_mode, SteelmanResponse};
use framing::jsonrpc_err;
use serde_json::Value;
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
                let err_reply = jsonrpc_err(Value::Null, JSONRPC_PARSE_ERROR, e.to_string(), None);
                let _ = write_jsonrpc_message(&mut writer, &err_reply, StdioFraming::NewlineDelimited);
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
}
