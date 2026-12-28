//! `cortex-cli` library surface for the single-binary CORTEX-OS CLI, daemon, hooks, and PR gate.
//!
//! Compiles under `#![forbid(unsafe_code)]` (all OS FFI lives in `cortex-sys`).
//!
//! ## Subsystems
//! - **CLI, Dispatch & Runtime Policy:** [`cli`] (two-tier root `--help` / `--help --all`),
//!   [`commands`], [`exit_codes`], [`fmt`], [`runtime_init`], [`tty_challenge`].
//! - **Daemon, IPC & MCP Bridge:** [`serve`], [`ipc`] (`0600` UDS + peer ancestry), [`mcp_stdio`]
//!   (`+0 MB` RAM JSON-RPC 2.0 bridge), [`mcp_prompts`], [`xml_envelope`].
//! - **Harnesses, Grants & Governance:** [`harnesses`], [`hook_agy`], [`hook_claude`],
//!   [`hook_cursor`], [`hook_gemini`], [`grants`], [`adr`], [`calibrate`], [`upgrade`], [`doctor`].
//! - **CI Gate, Neural Runtime, SCIP & Sandboxes:** [`ci_check`], [`rule_synth_gate`],
//!   [`neural_embed`], [`model_install`], [`toolchain`], [`scip_runner`], [`orchestrate`].
//! - **Consoles, Relay & Evaluation:** [`tui`], [`ui`], [`relay`], [`quality_metrics`],
//!   [`eval_cmd`], [`eval_quality`], [`eval_agent_ab`], [`eval_ugate_v2`].

#![forbid(unsafe_code)]

pub mod adr;
pub mod bootstrap;
pub mod calibrate;
pub mod calibrate_personal;
pub mod calibrate_personal_io;
pub mod ci_check;
pub mod cli;
pub mod commands;
#[path = "doctor.rs"]
pub mod doctor;
pub mod eval_agent_ab;
pub mod eval_cmd;
pub mod eval_quality;
pub mod eval_ugate_v2;
pub mod exit_codes;
pub mod fmt;
pub mod grants;
pub mod harnesses;
pub mod hook_agy;
pub mod hook_claude;
pub mod hook_cursor;
pub mod hook_gemini;
pub mod ipc;
pub mod mcp_prompts;
pub mod mcp_stdio;
pub mod model_install;
pub mod neural_embed;
pub mod orchestrate;
pub mod quality_metrics;
pub mod relay;
pub mod rule_synth_gate;
pub mod runtime_init;
pub mod scip_runner;
pub mod serve;
pub mod toolchain;
pub mod tty_challenge;
pub mod tui;
pub mod ui;
pub mod upgrade;
pub mod xml_envelope;

/// Axis 1 SSOT SemVer product version from root `[workspace.package].version`.
pub const CORTEX_CLI_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Layer 1 build provenance version (`"<semver>"` on exact clean tag, else `"<semver>+<describe>"`).
pub const CORTEX_BUILD_VERSION: &str = env!("CORTEX_BUILD_VERSION");
/// Layer 1 short Git commit SHA (`10` hex chars, or `"nogit"` in archive/container builds).
pub const CORTEX_GIT_SHA: &str = env!("CORTEX_GIT_SHA");
/// Layer 1 `git describe --tags --match v[0-9]* --always --dirty` output at build time.
pub const CORTEX_GIT_DESCRIBE: &str = env!("CORTEX_GIT_DESCRIBE");

#[cfg(test)]
mod tests {
    use super::{
        CORTEX_BUILD_VERSION, CORTEX_CLI_VERSION, CORTEX_GIT_DESCRIBE, CORTEX_GIT_SHA,
    };
    use crate::bootstrap::{antigravity_plugin_json, gemini_extension_json};
    use crate::cli::Cli;
    use crate::ipc::{PROTOCOL_VERSION, SCHEMA_VERSION};
    use crate::mcp_stdio::{handle_mcp_request, McpBridgeConfig};
    use crate::runtime_init::build_tokio_runtime;
    use clap::CommandFactory;
    use cortex_core::sarif::build_tier1_sarif_log;
    use cortex_core::{CORTEX_SCHEMA_VERSION, CORTEX_VERSION};
    use serde_json::json;
    use std::path::PathBuf;
    use std::time::Duration;

    #[test]
    fn version_ssot_and_schema_contract_parity() {
        let pkg_ver = env!("CARGO_PKG_VERSION");
        let parsed = crate::upgrade::parse_semver(pkg_ver)
            .unwrap_or_else(|| panic!("CARGO_PKG_VERSION `{pkg_ver}` must be valid SemVer"));
        assert!(parsed.0 >= 3, "unexpected major version: {pkg_ver}");
        assert_eq!(CORTEX_CLI_VERSION, pkg_ver);

        // Axis 1: Product & binary SemVer SSOT (`Cargo.toml` -> `env!("CARGO_PKG_VERSION")`)
        assert_eq!(CORTEX_VERSION, pkg_ver);
        assert_eq!(Cli::command().get_version(), Some(pkg_ver));
        assert_eq!(antigravity_plugin_json()["version"].as_str(), Some(pkg_ver));
        assert_eq!(gemini_extension_json()["version"].as_str(), Some(pkg_ver));

        // Layer 1: Build-time Git provenance (`build.rs`)
        assert!(!CORTEX_GIT_SHA.is_empty());
        assert!(
            CORTEX_GIT_SHA == "nogit"
                || (CORTEX_GIT_SHA.len() >= 7
                    && CORTEX_GIT_SHA.bytes().all(|b| b.is_ascii_hexdigit())),
            "unexpected CORTEX_GIT_SHA: {CORTEX_GIT_SHA}"
        );
        assert!(!CORTEX_GIT_DESCRIBE.is_empty());
        assert!(
            !CORTEX_GIT_DESCRIBE.starts_with("models-"),
            "non-release model tags must never pollute CORTEX_GIT_DESCRIBE: `{CORTEX_GIT_DESCRIBE}`"
        );
        assert!(
            CORTEX_BUILD_VERSION == pkg_ver
                || CORTEX_BUILD_VERSION.starts_with(&format!("{pkg_ver}+")),
            "CORTEX_BUILD_VERSION must equal `{pkg_ver}` or `{pkg_ver}+<describe>`, got `{CORTEX_BUILD_VERSION}`"
        );
        assert!(
            !CORTEX_BUILD_VERSION.contains("models-"),
            "non-release model tags must never pollute CORTEX_BUILD_VERSION: `{CORTEX_BUILD_VERSION}`"
        );

        let sarif = build_tier1_sarif_log("cortex-ci", &[], &[]);
        assert_eq!(sarif.runs[0].tool.driver.version, pkg_ver);

        let rt = build_tokio_runtime(1).expect("build test tokio runtime");
        let mcp_cfg = McpBridgeConfig {
            socket_path: PathBuf::from("/tmp/nonexistent-ssot-test.sock"),
            workspace_dir: PathBuf::from("/tmp"),
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(1),
        };
        let init_reply = rt
            .block_on(handle_mcp_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": "2024-11-05" }
                }),
                &mcp_cfg,
            ))
            .expect("initialize reply");
        assert_eq!(
            init_reply["result"]["serverInfo"]["version"].as_str(),
            Some(pkg_ver)
        );

        // Axis 2: Decoupled storage (`3.6.0`, Migration v6) & UDS wire protocol (`3.3.0-FINAL`)
        assert_eq!(CORTEX_SCHEMA_VERSION, "3.6.0");
        assert_eq!(PROTOCOL_VERSION, "3.3.0-FINAL");
        assert_eq!(SCHEMA_VERSION, "3.6.0");
    }
}
