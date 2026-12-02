//! OS service stop/start/preflight coordination for `cortex upgrade --restart-service`
//! (`DF-12`, `ADR-0001`).

#![forbid(unsafe_code)]

use super::service_cmd::{ServicePlatform, inspect_service_status};
use super::service_lifecycle::{
    ServiceHelloProbe, inspect_installed_service_bin, probe_daemon_hello_mismatch,
    service_unit_bin_differs_from_current, start_installed_service_verified,
    verify_service_units_regular,
};
use crate::exit_codes::CanonicalExitCode;
use crate::upgrade::{UpgradeError, UpgradeOptions, ensure_daemon_socket_not_listening};
use serde::Serialize;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

/// Read-only inspection summary for `cortex upgrade --restart-service` (`--dry-run` and pre-PIN guard).
#[derive(Debug, Clone, Serialize)]
pub struct UpgradeRestartPlan {
    pub enabled: bool,
    pub platform: ServicePlatform,
    pub service_installed: bool,
    pub daemon_listening: bool,
    pub standalone_daemon_detected: bool,
    pub unit_paths: Vec<PathBuf>,
    pub planned_steps: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_service_bin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_bin: Option<String>,
    pub unit_bin_mismatch: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_bin_warning: Option<String>,
    pub hello_probe: ServiceHelloProbe,
}

/// Inspect installed OS service, unit binary path, and UDS `HELLO` status strictly read-only (`0` side effects).
pub fn inspect_upgrade_restart_plan(
    platform: ServicePlatform,
    home_dir: &Path,
    cortex_home: &Path,
    socket_path: &Path,
    workspace_dir: &Path,
    is_rollback: bool,
    current_bin: Option<&Path>,
) -> Result<UpgradeRestartPlan, String> {
    if fs::symlink_metadata(socket_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlinked daemon socket path `{}`",
            socket_path.display()
        ));
    }
    let status = inspect_service_status(platform, home_dir, cortex_home, socket_path);
    verify_service_units_regular(&status.unit_paths)?;
    let installed_bin = inspect_installed_service_bin(platform, &status.unit_paths)?;
    let resolved_current = current_bin
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_exe().ok());
    let (unit_bin_mismatch, unit_bin_warning) = match (&installed_bin, &resolved_current) {
        (Some(inst), Some(cur)) if service_unit_bin_differs_from_current(inst, cur) => (
            true,
            Some(format!(
                "installed service unit points to `{}` instead of current `cortex` binary `{}`; run `cortex service install` to refresh the unit binary path",
                inst.display(),
                cur.display()
            )),
        ),
        _ => (false, None),
    };
    let hello_probe = probe_daemon_hello_mismatch(socket_path, workspace_dir);
    let standalone_daemon_detected = status.daemon_listening && !status.installed;
    let op = if is_rollback { "rollback" } else { "upgrade" };
    let planned_steps = if standalone_daemon_detected {
        vec![
            "refuse: standalone `cortex serve` detected; stop it manually and re-run `cortex upgrade`"
                .to_string(),
        ]
    } else if status.installed {
        vec![
            "stop installed cortex service".to_string(),
            format!("apply cortex {op}"),
            "start installed cortex service (only if apply succeeds)".to_string(),
        ]
    } else {
        vec![format!(
            "apply cortex {op} (no installed OS service detected; skipping stop/start)"
        )]
    };
    Ok(UpgradeRestartPlan {
        enabled: true,
        platform,
        service_installed: status.installed,
        daemon_listening: status.daemon_listening,
        standalone_daemon_detected,
        unit_paths: status.unit_paths,
        planned_steps,
        installed_service_bin: installed_bin.map(|p| p.display().to_string()),
        current_bin: resolved_current.map(|p| p.display().to_string()),
        unit_bin_mismatch,
        unit_bin_warning,
        hello_probe,
    })
}

/// Fail-fast pre-PIN guard for `cortex upgrade --restart-service`.
pub fn validate_upgrade_restart_pre_pin(
    plan: &UpgradeRestartPlan,
    socket_path: &Path,
) -> Result<(), UpgradeError> {
    if plan.standalone_daemon_detected {
        return Err(UpgradeError::DaemonActive(format!(
            "standalone `cortex serve` detected on `{}`; stop it manually and re-run `cortex upgrade`",
            socket_path.display()
        )));
    }
    Ok(())
}

/// Restart the OS service ONLY if `cortex upgrade --restart-service` stopped it AND the
/// upgrade/rollback succeeded cleanly (never restart after a mid-apply failure).
#[inline]
pub const fn should_restart_service_after_upgrade(
    stopped_service: bool,
    upgrade_succeeded: bool,
) -> bool {
    stopped_service && upgrade_succeeded
}

pub(super) fn classify_restart_plan_err(msg: &str) -> CanonicalExitCode {
    if msg.contains("POLICY_TAMPER_DETECTED") {
        CanonicalExitCode::PolicyTamperDetected
    } else {
        CanonicalExitCode::ShallowRepoOrUsage
    }
}

pub(super) fn maybe_restart_service_after_success(
    stopped_service: bool,
    plan: Option<&UpgradeRestartPlan>,
    cortex_home: &Path,
    socket_path: &Path,
) -> Option<serde_json::Value> {
    if !should_restart_service_after_upgrade(stopped_service, true) {
        return plan.map(|_| json!({ "attempted": false, "started": false }));
    }
    let rp = plan?;
    let uid = crate::ipc::current_euid();
    match start_installed_service_verified(
        rp.platform,
        &rp.unit_paths,
        cortex_home,
        socket_path,
        uid,
    ) {
        Ok((detail, listening)) => Some(json!({
            "attempted": true,
            "started": true,
            "daemon_listening": listening,
            "detail": detail,
        })),
        Err(msg) => {
            eprintln!(
                "warning: upgrade succeeded, but restarting cortex service failed: {msg}; run `cortex service start` manually"
            );
            Some(json!({
                "attempted": true,
                "started": false,
                "error": msg,
            }))
        }
    }
}

/// Fail-fast pre-TTY check verifying no live `cortex serve` daemon is listening on
/// `opts.effective_socket_path()` before prompting for the 4-digit `/dev/tty` PIN (`DF-12`).
///
/// The same check remains inside `apply_upgrade_verified` and `rollback_upgrade_verified` as
/// defense-in-depth.
pub fn preflight_daemon_not_listening_before_tty(
    opts: &UpgradeOptions,
) -> Result<(), UpgradeError> {
    let sock = opts.effective_socket_path();
    match ensure_daemon_socket_not_listening(&sock) {
        Ok(()) => Ok(()),
        Err(UpgradeError::DaemonActive(msg)) if msg.contains("actively listening") => {
            Err(UpgradeError::DaemonActive(format!(
                "cortex serve daemon is actively listening on `{}`; stop it first with `cortex service stop` (or stop `cortex serve`), run `cortex upgrade`, then run `cortex service start`.",
                sock.display()
            )))
        }
        Err(UpgradeError::DaemonActive(msg)) => Err(UpgradeError::DaemonActive(format!(
            "{msg}; stop it first with `cortex service stop` (or stop `cortex serve`), run `cortex upgrade`, then run `cortex service start`."
        ))),
        Err(other) => Err(other),
    }
}
