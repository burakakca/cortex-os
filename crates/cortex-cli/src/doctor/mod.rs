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
#[path = "render.rs"]
pub mod render;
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
pub use render::DoctorNextAction;
pub use upgrade_checks::{
    run_doc10_template_drift_check, run_doc11_path_shadowing_check,
    run_doc11_path_shadowing_check_with_timeout, Doc10Result, Doc11Result, PathBinaryEntry,
};

use crate::cli::DoctorGroupArg;
use crate::doctor::env_checks::run_env_checks_doc01_to_doc06;
use crate::doctor::harness_checks::run_doc08_harness_checks;
use crate::doctor::render::derive_doctor_action_summary;
use crate::doctor::sandbox_profiles::run_doc07_isolation_check;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::current_euid;
use crate::runtime_init::{THREAD_STACK_BYTES, active_quant_profile_id};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_restricted_ids: Vec<String>,
    #[serde(default)]
    pub workspace_healthy_in_sandbox: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_actions: Vec<DoctorNextAction>,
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

/// Record a doctor failure while ensuring `PolicyTamperDetected` (`EXIT 78`) always preempts
/// non-tamper failures (`EXIT 64`/`74`/`77`) in canonical `DOC-01..DOC-14` order.
pub(crate) fn record_doctor_failure(
    first_failure: &mut Option<(CanonicalExitCode, String)>,
    code: CanonicalExitCode,
    msg: String,
) {
    let should_replace = match first_failure {
        None => true,
        Some((existing, _)) => {
            *existing != CanonicalExitCode::PolicyTamperDetected
                && code == CanonicalExitCode::PolicyTamperDetected
        }
    };
    if should_replace {
        *first_failure = Some((code, msg));
    }
}

fn run_doc13_policy_lock_check(
    opts: &DoctorOptions,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> (String, DoctorCheckResult) {
    match cortex_core::verify_policy_lock_nofollow(&opts.workspace) {
        Ok(None) => (
            "ok".to_string(),
            DoctorCheckResult {
                id: "DOC-13".to_string(),
                title: "Policy Ratchet Lockfile & Required Axioms".to_string(),
                status: "ok".to_string(),
                detail: "no policy.lock.json present (unlocked workspace defaults active: external_host_policy=hands_off, git_local_write_policy=workspace_allowed; Tier 1 kernel/auth/OS trust & Tier 2B secrets strictly enforced; customize via `/dev/tty` `cortex policy`)"
                    .to_string(),
                remediation: Some(
                    "Optional: seal governance files and policy floors into `policy.lock.json` via `/dev/tty` `cortex init --write-policy-lock` or `cortex policy protect add <GLOB> --tier <1|2a>`."
                        .to_string(),
                ),
            },
        ),
        Ok(Some(lock)) => {
            let axiom_errs = match cortex_core::Constitution::load_from_workspace(&opts.workspace) {
                Ok((c, _)) => cortex_core::check_required_axioms(&lock.effective_controls, &c),
                Err(e) => vec![format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}")],
            };
            if axiom_errs.is_empty() {
                let host_pol = lock.effective_controls.effective_external_host_policy();
                let git_pol = lock.effective_controls.effective_git_local_write_policy();
                (
                    "ok".to_string(),
                    DoctorCheckResult {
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
                    },
                )
            } else {
                let msg = axiom_errs.join("; ");
                record_doctor_failure(
                    first_failure,
                    CanonicalExitCode::PolicyTamperDetected,
                    msg.clone(),
                );
                (
                    "failed".to_string(),
                    DoctorCheckResult {
                        id: "DOC-13".to_string(),
                        title: "Policy Ratchet Lockfile & Required Axioms".to_string(),
                        status: "failed".to_string(),
                        detail: msg,
                        remediation: Some(
                            "Restore required axioms in `_genesis/constitution.yaml` or inspect/re-seal `policy.lock.json` (v1.1/v1.2/v1.3) via `cortex policy verify` / `cortex policy reseal` (or `cortex init --write-policy-lock`)."
                                .to_string(),
                        ),
                    },
                )
            }
        }
        Err(msg) => {
            record_doctor_failure(
                first_failure,
                CanonicalExitCode::PolicyTamperDetected,
                msg.clone(),
            );
            let remediation = if msg.contains("legacy schema_version") {
                "Run `cortex upgrade` (preserves intact v1.0 effective_controls with verified backup) or `cortex policy reseal` / `cortex init --write-policy-lock` to upgrade `policy.lock.json` to v1.3."
            } else {
                "Restore drifted governance files (`_genesis/constitution.yaml`, `_genesis/maintainers.toml`, `.cortex/rules/**`, `.cortex-pack/*.pack`) or inspect/re-seal `policy.lock.json` (v1.1/v1.2/v1.3) via `cortex policy verify` / `cortex policy reseal` (or `cortex init --write-policy-lock`)."
            };
            (
                "failed".to_string(),
                DoctorCheckResult {
                    id: "DOC-13".to_string(),
                    title: "Policy Ratchet Lockfile & Required Axioms".to_string(),
                    status: "failed".to_string(),
                    detail: msg,
                    remediation: Some(remediation.to_string()),
                },
            )
        }
    }
}

struct EnvGroupOutput {
    ast_grep_label: String,
    doc01_06: Vec<DoctorCheckResult>,
    doc11: Doc11Result,
    failure: Option<(CanonicalExitCode, String)>,
}

struct HarnessGroupOutput {
    doc07: DoctorCheckResult,
    doc08: harness_checks::Doc08HarnessSummary,
    doc09_check: DoctorCheckResult,
    mcp_scan: McpScanReport,
    doc10: Doc10Result,
    failure: Option<(CanonicalExitCode, String)>,
}

struct GovernanceGroupOutput {
    doc12: Doc12Result,
    doc13_status: String,
    doc13_check: DoctorCheckResult,
    failure: Option<(CanonicalExitCode, String)>,
}

fn spawn_doctor_group<'scope, T: Send + 'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    name: &str,
    work: impl FnOnce() -> T + Send + 'scope,
) -> std::thread::ScopedJoinHandle<'scope, T> {
    std::thread::Builder::new()
        .name(name.to_string())
        .stack_size(THREAD_STACK_BYTES)
        .spawn_scoped(scope, work)
        .expect("spawn scoped doctor worker with 2 MiB stack")
}

fn resolve_doctor_embedder_summary(cortex_home: &std::path::Path) -> (String, String, Option<String>) {
    match crate::neural_embed::resolve_embedder_selection_mode(None) {
        Ok(mode) => {
            let eff = crate::neural_embed::artifacts::detect_expected_local_model_id_for_mode(
                cortex_home,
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
    }
}

fn collect_ordered_checks_and_failure(
    env_out: Option<&EnvGroupOutput>,
    harness_out: Option<&HarnessGroupOutput>,
    gov_out: Option<&GovernanceGroupOutput>,
    adr_out: Option<&Doc14Result>,
) -> (Vec<DoctorCheckResult>, Option<(CanonicalExitCode, String)>) {
    let mut checks = Vec::with_capacity(14);
    let mut first_failure: Option<(CanonicalExitCode, String)> = None;
    if let Some(env) = env_out {
        checks.extend(env.doc01_06.iter().cloned());
        if let Some((code, ref msg)) = env.failure {
            record_doctor_failure(&mut first_failure, code, msg.clone());
        }
    }
    if let Some(har) = harness_out {
        checks.push(har.doc07.clone());
        checks.push(har.doc08.check.clone());
        checks.push(har.doc09_check.clone());
        checks.push(har.doc10.check.clone());
        if let Some((code, ref msg)) = har.failure {
            record_doctor_failure(&mut first_failure, code, msg.clone());
        }
    }
    if let Some(env) = env_out {
        checks.push(env.doc11.check.clone());
    }
    if let Some(gov) = gov_out {
        checks.push(gov.doc12.check.clone());
        checks.push(gov.doc13_check.clone());
        if let Some((code, ref msg)) = gov.failure {
            record_doctor_failure(&mut first_failure, code, msg.clone());
        }
    }
    if let Some(adr) = adr_out {
        checks.push(adr.check.clone());
    }
    (checks, first_failure)
}

fn assemble_doctor_report(
    opts: &DoctorOptions,
    is_filtered: bool,
    selected: &BTreeSet<DoctorGroupArg>,
    env_out: Option<EnvGroupOutput>,
    harness_out: Option<HarnessGroupOutput>,
    gov_out: Option<GovernanceGroupOutput>,
    adr_out: Option<Doc14Result>,
) -> DoctorReport {
    let (checks, first_failure) = collect_ordered_checks_and_failure(
        env_out.as_ref(),
        harness_out.as_ref(),
        gov_out.as_ref(),
        adr_out.as_ref(),
    );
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
        resolve_doctor_embedder_summary(&opts.cortex_home);

    let skipped = || "skipped".to_string();
    let (sandbox_restricted_ids, workspace_healthy_in_sandbox, next_actions) =
        derive_doctor_action_summary(&checks, exit_code);
    let only_groups = if is_filtered {
        selected.iter().map(|g| g.as_str().to_string()).collect()
    } else {
        Vec::new()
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
        ast_grep: env_out.as_ref().map(|e| e.ast_grep_label.clone()).unwrap_or_else(skipped),
        fail_closed_egress: harness_out.as_ref().map(|h| h.doc08.default_egress.clone()).unwrap_or_else(skipped),
        doc08_antigravity_plugin: harness_out.as_ref().map(|h| h.doc08.antigravity_plugin.clone()).unwrap_or_else(skipped),
        doc08_gemini_cli: harness_out.as_ref().map(|h| h.doc08.gemini_cli.clone()).unwrap_or_else(skipped),
        doc08_claude_code: harness_out.as_ref().map(|h| h.doc08.claude_code.clone()).unwrap_or_else(skipped),
        doc08_cursor: harness_out.as_ref().map(|h| h.doc08.cursor.clone()).unwrap_or_else(skipped),
        doc08_opencode: harness_out.as_ref().map(|h| h.doc08.opencode.clone()).unwrap_or_else(skipped),
        doc08_pi: harness_out.as_ref().map(|h| h.doc08.pi.clone()).unwrap_or_else(skipped),
        doc09_mcp_scan: harness_out.as_ref().map(|h| h.mcp_scan.status.clone()).unwrap_or_else(skipped),
        doc10_template_drift: harness_out.as_ref().map(|h| h.doc10.summary_label.clone()).unwrap_or_else(skipped),
        doc11_path_shadowing: env_out.as_ref().map(|e| e.doc11.summary_label.clone()).unwrap_or_else(skipped),
        doc12_access_grants: gov_out.as_ref().map(|g| g.doc12.summary_label.clone()).unwrap_or_else(skipped),
        doc13_policy_lock: gov_out.as_ref().map(|g| g.doc13_status.clone()).unwrap_or_else(skipped),
        doc14_adr_health: adr_out.as_ref().map(|a| a.summary_label.clone()).unwrap_or_else(skipped),
        pending_provisional_adrs: harness_out.as_ref().map(|h| h.doc10.pending_provisional_adrs.clone()).unwrap_or_default(),
        mcp_pins: harness_out.as_ref().map(|h| h.mcp_scan.pins.clone()).unwrap_or_default(),
        only_groups,
        sandbox_restricted_ids,
        workspace_healthy_in_sandbox,
        next_actions,
        heavy_inits: opts.heavy_inits,
        checks,
        error_symbol,
        error_message,
    }
}

/// Execute the full read-only `DOC-01..DOC-14` audit matrix (`0` files created).
pub fn execute_doctor_checks(opts: &DoctorOptions) -> DoctorReport {
    execute_doctor_checks_for_groups(opts, &[])
}

/// Execute read-only `cortex doctor` checks across either all four disjoint groups (`only_groups`
/// empty) or the canonical subset selected by `--only <env|harness|governance|adr>`
/// (`ADR-20261226-DFBCAB` §2). Independent groups run in parallel on `2 MiB` (`THREAD_STACK_BYTES`)
/// scoped worker threads, then assemble and reduce `first_failure` sequentially in canonical
/// `DOC-01..DOC-14` order so any `EXIT 78` tamper verdict preempts non-tamper failures.
pub fn execute_doctor_checks_for_groups(
    opts: &DoctorOptions,
    only_groups: &[DoctorGroupArg],
) -> DoctorReport {
    let euid = current_euid();
    let is_filtered = !only_groups.is_empty();
    let selected: BTreeSet<DoctorGroupArg> = if is_filtered {
        only_groups.iter().copied().collect()
    } else {
        [
            DoctorGroupArg::Env,
            DoctorGroupArg::Harness,
            DoctorGroupArg::Governance,
            DoctorGroupArg::Adr,
        ]
        .into_iter()
        .collect()
    };

    let (env_out, harness_out, gov_out, adr_out) = std::thread::scope(|s| {
        let env_h = selected.contains(&DoctorGroupArg::Env).then(|| {
            spawn_doctor_group(s, "cortex-doc-env", || {
                let mut doc01_06 = Vec::with_capacity(6);
                let mut failure = None;
                let ast_grep_label =
                    run_env_checks_doc01_to_doc06(opts, euid, &mut doc01_06, &mut failure);
                let doc11 = run_doc11_path_shadowing_check(None);
                EnvGroupOutput {
                    ast_grep_label,
                    doc01_06,
                    doc11,
                    failure,
                }
            })
        });
        let harness_h = selected.contains(&DoctorGroupArg::Harness).then(|| {
            spawn_doctor_group(s, "cortex-doc-harness", || {
                let mut failure = None;
                let has_srt_bin = find_binary_in_path("srt").is_some();
                let has_cu_bin = find_binary_in_path("container-use").is_some();
                let doc07 = run_doc07_isolation_check(opts, has_srt_bin, has_cu_bin, &mut failure);
                let doc08 = run_doc08_harness_checks(opts, &mut failure);
                let mcp_scan = scan_workspace_mcp_configs(&opts.workspace, Some(&opts.cortex_home));
                if !mcp_scan.findings.is_empty() {
                    record_doctor_failure(
                        &mut failure,
                        CanonicalExitCode::PolicyTamperDetected,
                        mcp_scan.findings[0].detail.clone(),
                    );
                }
                let doc09_check = mcp_scan::build_doc09_check_result(&mcp_scan);
                let doc10 = upgrade_checks::run_doc10_template_drift_check_with_cortex_home(
                    &opts.workspace,
                    Some(&opts.cortex_home),
                    None,
                    &mut failure,
                );
                HarnessGroupOutput {
                    doc07,
                    doc08,
                    doc09_check,
                    mcp_scan,
                    doc10,
                    failure,
                }
            })
        });
        let gov_h = selected.contains(&DoctorGroupArg::Governance).then(|| {
            spawn_doctor_group(s, "cortex-doc-gov", || {
                let mut failure = None;
                let doc12 = grants_checks::run_doc12_for_options(opts, &mut failure);
                let (doc13_status, doc13_check) = run_doc13_policy_lock_check(opts, &mut failure);
                GovernanceGroupOutput {
                    doc12,
                    doc13_status,
                    doc13_check,
                    failure,
                }
            })
        });
        let adr_h = selected.contains(&DoctorGroupArg::Adr).then(|| {
            spawn_doctor_group(s, "cortex-doc-adr", || {
                adr_health_checks::run_doc14_adr_health_check(opts)
            })
        });

        (
            env_h.map(|h| h.join().expect("env doctor worker")),
            harness_h.map(|h| h.join().expect("harness doctor worker")),
            gov_h.map(|h| h.join().expect("governance doctor worker")),
            adr_h.map(|h| h.join().expect("adr doctor worker")),
        )
    });

    assemble_doctor_report(
        opts,
        is_filtered,
        &selected,
        env_out,
        harness_out,
        gov_out,
        adr_out,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn record_doctor_failure_preempts_non_tamper_with_exit_78() {
        let mut ff = None;
        record_doctor_failure(&mut ff, CanonicalExitCode::SandboxUnavailable, "sandbox".into());
        assert_eq!(ff.as_ref().unwrap().0, CanonicalExitCode::SandboxUnavailable);
        // Second non-tamper failure preserves first.
        record_doctor_failure(&mut ff, CanonicalExitCode::ChecksumMismatch, "sha".into());
        assert_eq!(ff.as_ref().unwrap().0, CanonicalExitCode::SandboxUnavailable);
        // Tamper preempts non-tamper!
        record_doctor_failure(&mut ff, CanonicalExitCode::PolicyTamperDetected, "tamper1".into());
        assert_eq!(ff.as_ref().unwrap().0, CanonicalExitCode::PolicyTamperDetected);
        assert_eq!(ff.as_ref().unwrap().1, "tamper1");
        // Subsequent tamper preserves first tamper in canonical DOC order.
        record_doctor_failure(&mut ff, CanonicalExitCode::PolicyTamperDetected, "tamper2".into());
        assert_eq!(ff.as_ref().unwrap().1, "tamper1");
    }

    #[test]
    fn doctor_only_groups_partition_doc01_to_doc14_disjointly_and_mark_unexecuted_skipped() {
        let base = std::env::temp_dir().join(format!(
            "cx-doc-only-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let ws = base.join("ws");
        let ch = base.join("ch");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&ws).unwrap();
        let _ = Command::new("git").args(["init", "-q"]).current_dir(&ws).status();
        let opts = DoctorOptions {
            workspace: ws.clone(),
            cortex_home: ch.clone(),
            socket_override: None,
            heavy_inits: 0,
        };

        let env_rep = execute_doctor_checks_for_groups(&opts, &[DoctorGroupArg::Env]);
        let env_ids: Vec<&str> = env_rep.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            env_ids,
            vec!["DOC-01", "DOC-02", "DOC-03", "DOC-04", "DOC-05", "DOC-06", "DOC-11"]
        );
        assert_eq!(env_rep.only_groups, vec!["env"]);
        assert_eq!(env_rep.doc09_mcp_scan, "skipped");
        assert_eq!(env_rep.doc12_access_grants, "skipped");
        assert_eq!(env_rep.doc13_policy_lock, "skipped");
        assert_eq!(env_rep.doc14_adr_health, "skipped");

        let har_rep = execute_doctor_checks_for_groups(&opts, &[DoctorGroupArg::Harness]);
        let har_ids: Vec<&str> = har_rep.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(har_ids, vec!["DOC-07", "DOC-08", "DOC-09", "DOC-10"]);
        assert_eq!(har_rep.ast_grep, "skipped");
        assert_eq!(har_rep.doc11_path_shadowing, "skipped");

        let gov_rep = execute_doctor_checks_for_groups(&opts, &[DoctorGroupArg::Governance]);
        let gov_ids: Vec<&str> = gov_rep.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(gov_ids, vec!["DOC-12", "DOC-13"]);

        let adr_rep = execute_doctor_checks_for_groups(&opts, &[DoctorGroupArg::Adr]);
        let adr_ids: Vec<&str> = adr_rep.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(adr_ids, vec!["DOC-14"]);

        let full_rep = execute_doctor_checks(&opts);
        assert!(full_rep.only_groups.is_empty());
        assert_eq!(full_rep.checks.len(), 14);
        let full_ids: Vec<&str> = full_rep.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            full_ids,
            vec![
                "DOC-01", "DOC-02", "DOC-03", "DOC-04", "DOC-05", "DOC-06", "DOC-07",
                "DOC-08", "DOC-09", "DOC-10", "DOC-11", "DOC-12", "DOC-13", "DOC-14"
            ]
        );
        assert!(!ch.exists(), "doctor must remain strictly read-only");
        let _ = fs::remove_dir_all(&base);
    }
}
