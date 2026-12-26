//! `cortex doctor` Modular Preflight Auditor (`DOC-01..DOC-14`).
//!
//! Guarantees:
//! - Strictly `StatelessZeroModel` (`heavy_inits == 0`): touches `0` embedding models and never creates SQLite files or WAL/SHM sidecars.
//! - Strictly read-only: creates `0` files or directories in `workspace`, `$CORTEX_HOME`, or `/tmp`.
//! - Enforces canonical exit codes (`64` shallow/config error, `74` toolchain SHA-256 mismatch,
//!   `77` OS sandbox unavailable, `78` permission/symlink/MCP-Scan/manifest/grant-store/policy-lock tamper).

#![forbid(unsafe_code)]

#[path = "adr_health_checks.rs"]
pub mod adr_health_checks;
#[path = "daemon_probe.rs"]
pub(crate) mod daemon_probe;
#[path = "env_checks.rs"]
pub mod env_checks;
#[path = "grants_checks.rs"]
pub mod grants_checks;
#[path = "harness_checks.rs"]
pub mod harness_checks;
#[path = "mcp_poison.rs"]
pub(crate) mod mcp_poison;
#[path = "mcp_scan.rs"]
pub mod mcp_scan;
#[path = "sandbox_profiles.rs"]
pub mod sandbox_profiles;
#[path = "scip_checks.rs"]
pub(crate) mod scip_checks;
#[path = "srt_domains.rs"]
pub mod srt_domains;
#[path = "storage_checks.rs"]
pub mod storage_checks;
#[path = "upgrade_checks.rs"]
pub mod upgrade_checks;

pub use env_checks::{
    find_binary_in_path, validate_container_use_env_json_str, validate_srt_settings_json_str,
};
pub use sandbox_profiles::validate_srt_settings_json_str_with_mode;
pub use srt_domains::{
    CURATED_SRT_ALLOWED_DOMAINS, MAX_CURATED_SRT_ALLOWED_DOMAINS, SrtAllowedDomainsMode,
    curated_srt_allowed_domains_for_harness,
};
pub use adr_health_checks::{Doc14Result, run_doc14_adr_health_check};
pub use grants_checks::{Doc12Result, run_doc12_access_grants_check};
pub use mcp_scan::{
    compute_mcp_server_blake3_pin, scan_workspace_mcp_configs, McpScanFinding, McpScanReport,
    McpServerPin,
};
pub use upgrade_checks::{
    run_doc10_template_drift_check, run_doc11_path_shadowing_check,
    run_doc11_path_shadowing_check_with_timeout, Doc10Result, Doc11Result, PathBinaryEntry,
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
    #[serde(default)]
    pub embedder_mode: String,
    #[serde(default)]
    pub effective_model_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passive_ugate_notice: Option<String>,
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
    #[serde(default)]
    pub doc14_adr_health: String,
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
    /// Format the canonical single-line `cortex doctor: OK (...)` summary line (`DOC-01..DOC-14`).
    pub fn format_ok_summary_line(&self) -> String {
        let ugate_suffix = self
            .passive_ugate_notice
            .as_deref()
            .map(|n| format!(", ugate={n}"))
            .unwrap_or_default();
        format!(
            "cortex doctor: OK (version={}, schema={}, profile={}, embedder_mode={}, effective_model_id={}{}, ast-grep={}, default_egress={}, doc08_agy_plugin={}, doc08_opencode={}, doc08_pi={}, doc09_mcp_scan={}, doc10_template_drift={}, doc11_path_shadowing={}, doc12_access_grants={}, doc13_policy_lock={}, doc14_adr_health={}, heavy_inits={})",
            self.version,
            self.schema_version,
            self.profile,
            self.embedder_mode,
            self.effective_model_id,
            ugate_suffix,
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
            self.doc14_adr_health,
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

/// Return `true` iff `err` is strictly an OS sandbox denial (`libc::EPERM`, `os error 1` on
/// macOS Seatbelt / Linux seccomp) rather than symlink (`ELOOP`) or POSIX mode (`EACCES`) tamper (`DF-F`).
pub(crate) fn is_os_sandbox_eperm_io(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(libc::EPERM)
}

/// Return `true` iff a lower-layer filesystem error message reflects OS sandbox `EPERM`
/// (`Operation not permitted (os error 1)`) without any symlink, mode, UID, or MAC tamper indicator (`DF-F`).
pub(crate) fn is_os_sandbox_eperm_msg(msg: &str) -> bool {
    let has_eperm = msg.contains("Operation not permitted") || msg.contains("os error 1)");
    let has_tamper = msg.contains("symlink")
        || msg.contains("ELOOP")
        || msg.contains("MAC")
        || msg.contains("rollback")
        || msg.contains("UID")
        || msg.contains("mode=");
    has_eperm && !has_tamper
}

pub(crate) const SANDBOX_EPERM_REMEDIATION: &str =
    "Run `cortex doctor` from an unsandboxed human terminal (or pass `--cortex-home <DIR>` inside the sandbox) to audit `$CORTEX_HOME` integrity.";

/// Execute the full read-only `DOC-01..DOC-09` audit matrix (`0` files created).
pub fn execute_doctor_checks(opts: &DoctorOptions) -> DoctorReport {
    let euid = current_euid();
    let mut checks = Vec::with_capacity(14);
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
    }
    checks.push(mcp_scan::build_doc09_check_result(&mcp_scan));

    // 4. DOC-10 (Workspace Template Drift) & DOC-11 (`PATH` Binary Shadowing).
    let (doc10, doc11) = upgrade_checks::run_doc10_and_doc11(opts, &mut first_failure);
    checks.push(doc10.check);
    checks.push(doc11.check);

    // 5. DOC-12 (Scoped Access Grants Audit: permissions, `O_NOFOLLOW`, MAC, `epoch.lock`, standing grants).
    let doc12 = grants_checks::run_doc12_for_options(opts, &mut first_failure);
    checks.push(doc12.check);

    // 6. DOC-13 (Policy Ratchet Lockfile `policy.lock.json` v1.1/v1.2/v1.3 & Required Axioms Integrity, `ADR-0003`/`ADR-0011`/`ADR-0020`/`ADR-0021`).
    let doc13_policy_lock = match cortex_core::verify_policy_lock_nofollow(&opts.workspace) {
        Ok(None) => {
            checks.push(DoctorCheckResult {
                id: "DOC-13".to_string(),
                title: "Policy Ratchet Lockfile & Required Axioms".to_string(),
                status: "ok".to_string(),
                detail: "no policy.lock.json present (unlocked workspace defaults active: external_host_policy=hands_off, git_local_write_policy=workspace_allowed; Tier 1 kernel/auth/OS trust & Tier 2B secrets strictly enforced; customize via `/dev/tty` `cortex policy`)"
                    .to_string(),
                remediation: Some(
                    "Optional: seal governance files and policy floors into `policy.lock.json` via `/dev/tty` `cortex init --write-policy-lock` or `cortex policy protect add <GLOB> --tier <1|2a>`."
                        .to_string(),
                ),
            });
            "ok".to_string()
        }
        Ok(Some(lock)) => {
            let axiom_errs = match cortex_core::Constitution::load_from_workspace(&opts.workspace) {
                Ok((c, _)) => cortex_core::check_required_axioms(&lock.effective_controls, &c),
                Err(e) => vec![format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}")],
            };
            if axiom_errs.is_empty() {
                let host_pol = lock.effective_controls.effective_external_host_policy();
                let git_pol = lock.effective_controls.effective_git_local_write_policy();
                checks.push(DoctorCheckResult {
                    id: "DOC-13".to_string(),
                    title: "Policy Ratchet Lockfile & Required Axioms".to_string(),
                    status: "ok".to_string(),
                    detail: format!(
                        "policy.lock.json v{} verified (external_host_policy={}, git_local_write_policy={}, rules={}, packs={}, required_axioms={}, custom_t1={}, custom_t2a={}, relaxed_t2a={}, ci_block_t2a={}; configure via `/dev/tty` `cortex policy`)",
                        lock.schema_version,
                        host_pol.as_str(),
                        git_pol.as_str(),
                        lock.rules_blake3.len(),
                        lock.packs_blake3.len(),
                        lock.effective_controls.required_axiom_ids.len(),
                        lock.effective_controls.protected_paths_tier1.len(),
                        lock.effective_controls.protected_paths_tier2a.len(),
                        lock.effective_controls.relaxed_default_tier2a_paths.len(),
                        lock.effective_controls.ci_block_custom_tier2a,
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
                        "Restore required axioms in `_genesis/constitution.yaml` or inspect/re-seal `policy.lock.json` (v1.1/v1.2/v1.3) via `cortex policy verify` / `cortex policy reseal` (or `cortex init --write-policy-lock`)."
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
                "Run `cortex upgrade` (preserves intact v1.0 effective_controls with verified backup) or `cortex policy reseal` / `cortex init --write-policy-lock` to upgrade `policy.lock.json` to v1.3."
            } else {
                "Restore drifted governance files (`_genesis/constitution.yaml`, `_genesis/maintainers.toml`, `.cortex/rules/**`, `.cortex-pack/*.pack`) or inspect/re-seal `policy.lock.json` (v1.1/v1.2/v1.3) via `cortex policy verify` / `cortex policy reseal` (or `cortex init --write-policy-lock`)."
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

    // 7. DOC-14 (Advisory ADR Reality Drift & Health Audit — strictly `ok | warn`, 0 sidecars).
    let doc14 = adr_health_checks::run_doc14_adr_health_check(opts);
    let doc14_adr_health = doc14.summary_label;
    checks.push(doc14.check);

    let (status, exit_code, error_symbol, error_message) = match first_failure {
        Some((fail_code, fail_msg)) => (
            "failed".to_string(),
            fail_code.code(),
            Some(fail_code.symbol().to_string()),
            Some(fail_msg),
        ),
        None => ("ok".to_string(), EXIT_OK, None, None),
    };

    let (embedder_mode, effective_model_id, passive_ugate_notice) =
        match crate::neural_embed::resolve_embedder_selection_mode(None) {
            Ok(mode) => {
                let eff = crate::neural_embed::artifacts::detect_expected_local_model_id_for_mode(
                    &opts.cortex_home,
                    mode,
                );
                (
                    mode.as_str().to_string(),
                    eff.to_string(),
                    crate::neural_embed::passive_ugate_notice_for_model_id(eff).map(str::to_string),
                )
            }
            Err(_) => (
                "invalid".to_string(),
                "invalid".to_string(),
                Some(crate::neural_embed::PASSIVE_UGATE_DISABLED_NOTICE.to_string()),
            ),
        };

    DoctorReport {
        status,
        exit_code,
        version: crate::CORTEX_CLI_VERSION.to_string(),
        build_version: crate::CORTEX_BUILD_VERSION.to_string(),
        git_sha: crate::CORTEX_GIT_SHA.to_string(),
        schema_version: cortex_core::CORTEX_SCHEMA_VERSION.to_string(),
        profile: active_quant_profile_id().to_string(),
        embedder_mode,
        effective_model_id,
        passive_ugate_notice,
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
        doc14_adr_health,
        pending_provisional_adrs: doc10.pending_provisional_adrs,
        mcp_pins: mcp_scan.pins,
        heavy_inits: opts.heavy_inits,
        checks,
        error_symbol,
        error_message,
    }
}
