//! `cortex mcp-stdio`: Zero-extra-RAM (`+0 MB` model/SQLite memory) JSON-RPC 2.0 stdio bridge
//! forwarding the 4 Exocortex MCP tools (`recall_context`, `cortex_steelman_challenge`,
//! `cortex_teach_rule`, `cortex_socratic_explain`) over `0600` UDS to `cortex serve`
//! (`AC-03.2`, `AC-03.3`, `MP-V33-08`, `#62`).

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
    fn mcp_manifest_exposes_exact_four_exocortex_tools() {
        let manifest = mcp_tools_manifest();
        let tools = manifest["tools"].as_array().expect("tools array");
        let names: Vec<&str> = tools.iter().filter_map(|t| t.get("name").and_then(Value::as_str)).collect();
        assert_eq!(names, vec!["recall_context", "cortex_steelman_challenge", "cortex_teach_rule", "cortex_socratic_explain"]);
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
            relevant_axioms: (1..=9).map(|i| format!("AX-{i:03}")).collect(),
            prior_failures: vec![],
            reversibility: "one_way_door".to_string(),
            requires_checklist_coverage: true,
        };
        let capped = cap_steelman_response_axioms(raw);
        assert_eq!(capped.relevant_axioms.len(), MAX_STEELMAN_MCP_AXIOMS);
        assert!(!serde_json::to_string(&capped).unwrap().contains('\n'));
    }
}
