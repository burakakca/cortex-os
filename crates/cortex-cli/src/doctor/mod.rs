//! `cortex doctor` Modular Preflight Auditor (`DOC-01..DOC-13`).
//!
//! Guarantees:
//! - Strictly `StatelessZeroModel` (`heavy_inits == 0`): touches `0` embedding models and `0` SQLite files.
//! - Strictly read-only: creates `0` files or directories in `workspace`, `$CORTEX_HOME`, or `/tmp`.
//! - Enforces canonical exit codes (`64` shallow/config error, `74` toolchain SHA-256 mismatch,
//!   `77` OS sandbox unavailable, `78` permission/symlink/MCP-Scan/manifest/grant-store/policy-lock tamper).

#![forbid(unsafe_code)]

#[path = "env_checks.rs"]
pub mod env_checks;
#[path = "grants_checks.rs"]
pub mod grants_checks;
#[path = "harness_checks.rs"]
pub mod harness_checks;
#[path = "mcp_scan.rs"]
pub mod mcp_scan;
#[path = "sandbox_profiles.rs"]
pub mod sandbox_profiles;
#[path = "storage_checks.rs"]
pub mod storage_checks;
#[path = "upgrade_checks.rs"]
pub mod upgrade_checks;

pub use env_checks::{
    find_binary_in_path, validate_container_use_env_json_str, validate_srt_settings_json_str,
};
pub use grants_checks::{Doc12Result, run_doc12_access_grants_check};
pub use mcp_scan::{
    compute_mcp_server_blake3_pin, scan_workspace_mcp_configs, McpScanFinding, McpScanReport,
    McpServerPin,
};
pub use upgrade_checks::{
    run_doc10_template_drift_check, run_doc11_path_shadowing_check, Doc10Result, Doc11Result,
    PathBinaryEntry,
};

use crate::doctor::env_checks::run_env_checks_doc01_to_doc07;
use crate::doctor::harness_checks::run_doc08_harness_checks;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::current_euid;
use crate::runtime_init::active_quant_profile_id;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorCheckResult {
    pub id: String,
    pub title: String,
    pub status: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub status: String,
    pub exit_code: u8,
    pub version: String,
    pub build_version: String,
    pub git_sha: String,
    pub schema_version: String,
    pub profile: String,
    pub ast_grep: String,
    pub fail_closed_egress: String,
    pub doc08_antigravity_plugin: String,
    pub doc08_gemini_cli: String,
    pub doc08_claude_code: String,
    pub doc08_cursor: String,
    pub doc08_opencode: String,
    pub doc08_pi: String,
    pub doc09_mcp_scan: String,
    #[serde(default)]
    pub doc10_template_drift: String,
    #[serde(default)]
    pub doc11_path_shadowing: String,
    #[serde(default)]
    pub doc12_access_grants: String,
    #[serde(default)]
    pub doc13_policy_lock: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_provisional_adrs: Vec<crate::upgrade::PendingProvisionalAdr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_pins: Vec<McpServerPin>,
    pub heavy_inits: usize,
    pub checks: Vec<DoctorCheckResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl DoctorReport {
    /// Format the canonical single-line `cortex doctor: OK (...)` summary line (`DOC-01..DOC-13`).
    pub fn format_ok_summary_line(&self) -> String {
        format!(
            "cortex doctor: OK (version={}, schema={}, profile={}, ast-grep={}, default_egress={}, doc08_agy_plugin={}, doc08_opencode={}, doc08_pi={}, doc09_mcp_scan={}, doc10_template_drift={}, doc11_path_shadowing={}, doc12_access_grants={}, doc13_policy_lock={}, heavy_inits={})",
            self.version,
            self.schema_version,
            self.profile,
            self.ast_grep,
            self.fail_closed_egress,
            self.doc08_antigravity_plugin,
            self.doc08_opencode,
            self.doc08_pi,
            self.doc09_mcp_scan,
            self.doc10_template_drift,
            self.doc11_path_shadowing,
            self.doc12_access_grants,
            self.doc13_policy_lock,
            self.heavy_inits
        )
    }
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub workspace: PathBuf,
    pub cortex_home: PathBuf,
    pub socket_override: Option<PathBuf>,
    pub heavy_inits: usize,
}

/// Execute the full read-only `DOC-01..DOC-09` audit matrix (`0` files created).
pub fn execute_doctor_checks(opts: &DoctorOptions) -> DoctorReport {
    let euid = current_euid();
    let mut checks = Vec::with_capacity(9);
    let mut first_failure: Option<(CanonicalExitCode, String)> = None;

    // 1. DOC-01..DOC-07: Host Git, AST, OS sandboxes, UDS socket, SCIP/toolchains, & srt/container-use.
    let ast_grep_label = run_env_checks_doc01_to_doc07(opts, euid, &mut checks, &mut first_failure);

    // 2. DOC-08: 5-Harness + GeminiLegacy layouts, `PATH` binary check, fail-closed egress, & self-tests.
    let doc08 = run_doc08_harness_checks(opts, &mut first_failure);
    checks.push(doc08.check);

    // 3. DOC-09: MCP Supply-Chain `BLAKE3` Pinning & Tool-Poisoning Audit (`O_NOFOLLOW`).
    let mcp_scan = scan_workspace_mcp_configs(&opts.workspace, Some(&opts.cortex_home));
    if !mcp_scan.findings.is_empty() {
        let first_msg = mcp_scan.findings[0].detail.clone();
        if first_failure
            .as_ref()
            .is_none_or(|(c, _)| *c != CanonicalExitCode::PolicyTamperDetected)
        {
            first_failure = Some((CanonicalExitCode::PolicyTamperDetected, first_msg.clone()));
        }
        checks.push(DoctorCheckResult {
            id: "DOC-09".to_string(),
            title: "MCP Supply-Chain BLAKE3 Pinning & Tool-Poisoning Scan".to_string(),
            status: "failed".to_string(),
            detail: mcp_scan
                .findings
                .iter()
                .map(|f| f.detail.as_str())
                .collect::<Vec<_>>()
                .join("; "),
            remediation: Some(
                "Remove poisoned/tampered third-party MCP server entries or update verified `~/.cortex/mcp_pins.json`"
                    .to_string(),
            ),
        });
    } else if mcp_scan.scanned_configs > 0 {
        let pin_summaries: Vec<String> = mcp_scan
            .pins
            .iter()
            .map(|p| format!("{}:{}={}", p.config_path, p.server_name, &p.blake3_pin[..12]))
            .collect();
        checks.push(DoctorCheckResult {
            id: "DOC-09".to_string(),
            title: "MCP Supply-Chain BLAKE3 Pinning & Tool-Poisoning Scan".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "scanned_configs={}; servers={}; pins=[{}]",
                mcp_scan.scanned_configs,
                mcp_scan.pins.len(),
                pin_summaries.join(", ")
            ),
            remediation: None,
        });
    }

    // 4. DOC-10 (Workspace Template Drift) & DOC-11 (`PATH` Binary Shadowing).
    let (doc10, doc11) = upgrade_checks::run_doc10_and_doc11(opts, &mut first_failure);
    checks.push(doc10.check);
    checks.push(doc11.check);

    // 5. DOC-12 (Scoped Access Grants Audit: permissions, `O_NOFOLLOW`, MAC, `epoch.lock`, standing grants).
    let doc12 = grants_checks::run_doc12_for_options(opts, &mut first_failure);
    checks.push(doc12.check);

    // 6. DOC-13 (Policy Ratchet Lockfile `policy.lock.json` v1.1 & Required Axioms Integrity, `ADR-0003`).
    let doc13_policy_lock = match cortex_core::verify_policy_lock_nofollow(&opts.workspace) {
        Ok(None) => {
            checks.push(DoctorCheckResult {
                id: "DOC-13".to_string(),
                title: "Policy Ratchet Lockfile & Required Axioms".to_string(),
                status: "ok".to_string(),
                detail: "no policy.lock.json present (standard single-repo mode)".to_string(),
                remediation: None,
            });
            "ok".to_string()
        }
        Ok(Some(lock)) => {
            let axiom_errs = match cortex_core::Constitution::load_from_workspace(&opts.workspace) {
                Ok((c, _)) => cortex_core::check_required_axioms(&lock.effective_controls, &c),
                Err(e) => vec![format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}")],
            };
            if axiom_errs.is_empty() {
                checks.push(DoctorCheckResult {
                    id: "DOC-13".to_string(),
                    title: "Policy Ratchet Lockfile & Required Axioms".to_string(),
                    status: "ok".to_string(),
                    detail: format!(
                        "policy.lock.json v{} verified (rules={}, packs={}, required_axioms={})",
                        lock.schema_version,
                        lock.rules_blake3.len(),
                        lock.packs_blake3.len(),
                        lock.effective_controls.required_axiom_ids.len()
                    ),
                    remediation: None,
                });
                "ok".to_string()
            } else {
                let msg = axiom_errs.join("; ");
                if first_failure
                    .as_ref()
                    .is_none_or(|(c, _)| *c != CanonicalExitCode::PolicyTamperDetected)
                {
                    first_failure = Some((CanonicalExitCode::PolicyTamperDetected, msg.clone()));
                }
                checks.push(DoctorCheckResult {
                    id: "DOC-13".to_string(),
                    title: "Policy Ratchet Lockfile & Required Axioms".to_string(),
                    status: "failed".to_string(),
                    detail: msg,
                    remediation: Some(
                        "Restore required axioms in `_genesis/constitution.yaml` or re-seal `policy.lock.json` via `cortex init --write-policy-lock`."
                            .to_string(),
                    ),
                });
                "failed".to_string()
            }
        }
        Err(msg) => {
            if first_failure
                .as_ref()
                .is_none_or(|(c, _)| *c != CanonicalExitCode::PolicyTamperDetected)
            {
                first_failure = Some((CanonicalExitCode::PolicyTamperDetected, msg.clone()));
            }
            let remediation = if msg.contains("legacy schema_version") {
                "Run `cortex upgrade` (preserves intact v1.0 effective_controls with verified backup) or `cortex init --write-policy-lock` to upgrade `policy.lock.json` to v1.1."
            } else {
                "Restore drifted governance files (`_genesis/constitution.yaml`, `_genesis/maintainers.toml`, `.cortex/rules/**`, `.cortex-pack/*.pack`) or re-seal via `cortex init --write-policy-lock`."
            };
            checks.push(DoctorCheckResult {
                id: "DOC-13".to_string(),
                title: "Policy Ratchet Lockfile & Required Axioms".to_string(),
                status: "failed".to_string(),
                detail: msg,
                remediation: Some(remediation.to_string()),
            });
            "failed".to_string()
        }
    };

    let (status, exit_code, error_symbol, error_message) = match first_failure {
        Some((fail_code, fail_msg)) => (
            "failed".to_string(),
            fail_code.code(),
            Some(fail_code.symbol().to_string()),
            Some(fail_msg),
        ),
        None => ("ok".to_string(), EXIT_OK, None, None),
    };

    DoctorReport {
        status,
        exit_code,
        version: crate::CORTEX_CLI_VERSION.to_string(),
        build_version: crate::CORTEX_BUILD_VERSION.to_string(),
        git_sha: crate::CORTEX_GIT_SHA.to_string(),
        schema_version: cortex_core::CORTEX_SCHEMA_VERSION.to_string(),
        profile: active_quant_profile_id().to_string(),
        ast_grep: ast_grep_label,
        fail_closed_egress: doc08.default_egress,
        doc08_antigravity_plugin: doc08.antigravity_plugin,
        doc08_gemini_cli: doc08.gemini_cli,
        doc08_claude_code: doc08.claude_code,
        doc08_cursor: doc08.cursor,
        doc08_opencode: doc08.opencode,
        doc08_pi: doc08.pi,
        doc09_mcp_scan: mcp_scan.status,
        doc10_template_drift: doc10.summary_label,
        doc11_path_shadowing: doc11.summary_label,
        doc12_access_grants: doc12.summary_label,
        doc13_policy_lock,
        pending_provisional_adrs: doc10.pending_provisional_adrs,
        mcp_pins: mcp_scan.pins,
        heavy_inits: opts.heavy_inits,
        checks,
        error_symbol,
        error_message,
    }
}
