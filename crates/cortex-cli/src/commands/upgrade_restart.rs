//! OS service stop/start/refresh/preflight coordination for `cortex upgrade --restart-service`
//! and `--refresh-service-unit` (`ADR-0001`).

#![forbid(unsafe_code)]

use super::service_cmd::{ServicePlatform, build_service_units, inspect_service_status};
use super::service_lifecycle::{
    ServiceHelloProbe, inspect_installed_service_bin, probe_daemon_hello_mismatch,
    service_unit_bin_differs_from_current, start_installed_service_verified,
    verify_service_units_regular, verify_socket_path_safe,
};
use crate::exit_codes::CanonicalExitCode;
use crate::harnesses::io_safe::{
    HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK, ensure_real_dir, verify_no_symlink_chain_for_bin,
    write_regular_nofollow,
};
use crate::upgrade::{UpgradeError, UpgradeOptions, ensure_daemon_socket_not_listening};
use serde::Serialize;
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

fn is_forbidden_tmp_service_bin_path(p: &Path) -> bool {
    const FORBIDDEN_PREFIXES: &[&str] = &["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"];
    FORBIDDEN_PREFIXES
        .iter()
        .any(|prefix| p == Path::new(prefix) || p.starts_with(prefix))
}

fn validate_service_bin_path_syntax(p: &Path) -> Result<(), String> {
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: service binary `{}` must not contain `..` traversal",
            p.display()
        ));
    }
    let Some(s) = p.to_str() else {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: service binary `{}` must be valid UTF-8",
            p.display()
        ));
    };
    if s.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                '"' | '\\' | '%' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
            )
    }) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: service binary `{}` contains forbidden control/quote/escape/specifier characters",
            p.display()
        ));
    }
    Ok(())
}

/// Strictly resolve and verify a `cortex` service binary path (`O_NOFOLLOW`, full non-symlink
/// ancestor/leaf chain, regular executable, non-world-writable, unit-safe syntax, and outside `/tmp` / `/var/tmp`).
pub fn resolve_service_bin(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    let raw = match explicit {
        Some(p) => p,
        None => std::env::current_exe()
            .map_err(|e| format!("failed resolving current `cortex` binary path: {e}"))?,
    };
    if !raw.is_absolute() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: service binary `{}` must be an absolute path",
            raw.display()
        ));
    }
    validate_service_bin_path_syntax(&raw)?;
    if is_forbidden_tmp_service_bin_path(&raw) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing service binary inside temporary directory `{}`",
            raw.display()
        ));
    }
    let raw_str = raw.to_string_lossy();
    verify_no_symlink_chain_for_bin(&raw, &raw_str)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK)
        .open(&raw)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked service binary `{}`",
                    raw.display()
                )
            } else {
                format!(
                    "POLICY_TAMPER_DETECTED: failed opening service binary `{}` with O_NOFOLLOW: {e}",
                    raw.display()
                )
            }
        })?;
    let meta = f
        .metadata()
        .map_err(|e| format!("failed fstat on service binary `{}`: {e}", raw.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: service binary `{}` must be a regular file",
            raw.display()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o111) == 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: service binary `{}` is not executable (mode={mode:04o})",
            raw.display()
        ));
    }
    if (mode & 0o002) != 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: service binary `{}` must not be world-writable (mode={mode:04o})",
            raw.display()
        ));
    }
    let canon = fs::canonicalize(&raw).map_err(|e| {
        format!(
            "POLICY_TAMPER_DETECTED: failed canonicalizing verified service binary `{}`: {e}",
            raw.display()
        )
    })?;
    validate_service_bin_path_syntax(&canon)?;
    if is_forbidden_tmp_service_bin_path(&canon) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing canonical service binary inside temporary directory `{}`",
            canon.display()
        ));
    }
    Ok(canon)
}

/// Atomically rewrite installed OS service unit files (`O_NOFOLLOW`) without invoking `launchctl`
/// or `systemctl`. Verifies binary hygiene via [`resolve_service_bin`] and regular non-symlink
/// unit targets via [`verify_service_units_regular`] before writing.
pub fn write_refreshed_service_units_nofollow(
    platform: ServicePlatform,
    home_dir: &Path,
    bin_override: Option<PathBuf>,
    cortex_home: &Path,
    socket_path: &Path,
    existing_unit_paths: &[PathBuf],
) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let verified_bin = resolve_service_bin(bin_override)?;
    verify_service_units_regular(existing_unit_paths)?;
    let units = build_service_units(platform, home_dir, &verified_bin, cortex_home, socket_path);
    let dest_paths: Vec<PathBuf> = units.iter().map(|u| u.path.clone()).collect();
    verify_service_units_regular(&dest_paths)?;
    for u in &units {
        if let Some(parent) = u.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_real_dir(parent).map_err(|e| {
                format!(
                    "POLICY_TAMPER_DETECTED: unsafe service unit parent `{}`: {e}",
                    parent.display()
                )
            })?;
        }
        write_regular_nofollow(&u.path, u.content.as_bytes()).map_err(|e| {
            format!(
                "POLICY_TAMPER_DETECTED: failed refreshing service unit `{}`: {e}",
                u.path.display()
            )
        })?;
    }
    Ok((verified_bin, dest_paths))
}

/// Atomically refresh installed OS service units between stop and start (`--refresh-service-unit`),
/// reloading `systemd --user` on Linux so updated unit definitions take effect before start.
pub fn refresh_installed_service_units_verified(
    platform: ServicePlatform,
    home_dir: &Path,
    bin_override: Option<PathBuf>,
    cortex_home: &Path,
    socket_path: &Path,
    existing_unit_paths: &[PathBuf],
) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let (verified_bin, written) = write_refreshed_service_units_nofollow(
        platform,
        home_dir,
        bin_override,
        cortex_home,
        socket_path,
        existing_unit_paths,
    )?;
    if platform == ServicePlatform::LinuxSystemd {
        let reload = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output()
            .map_err(|e| format!("failed invoking `systemctl --user daemon-reload`: {e}"))?;
        if !reload.status.success() {
            return Err(format!(
                "`systemctl --user daemon-reload` failed ({})",
                String::from_utf8_lossy(&reload.stderr).trim()
            ));
        }
    }
    Ok((verified_bin, written))
}

/// Read-only inspection summary for `cortex upgrade --restart-service` (`--dry-run` and pre-PIN guard).
#[derive(Debug, Clone, Serialize)]
pub struct UpgradeRestartPlan {
    pub enabled: bool,
    pub refresh_service_unit: bool,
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
    inspect_upgrade_restart_plan_with_refresh(
        platform,
        home_dir,
        cortex_home,
        socket_path,
        workspace_dir,
        is_rollback,
        current_bin,
        false,
    )
}

/// Inspect installed OS service with optional `--refresh-service-unit` binary & unit preflight.
#[allow(clippy::too_many_arguments)]
pub fn inspect_upgrade_restart_plan_with_refresh(
    platform: ServicePlatform,
    home_dir: &Path,
    cortex_home: &Path,
    socket_path: &Path,
    workspace_dir: &Path,
    is_rollback: bool,
    current_bin: Option<&Path>,
    refresh_service_unit: bool,
) -> Result<UpgradeRestartPlan, String> {
    verify_socket_path_safe(socket_path)?;
    let status = inspect_service_status(platform, home_dir, cortex_home, socket_path);
    verify_service_units_regular(&status.unit_paths)?;
    let installed_bin = inspect_installed_service_bin(platform, &status.unit_paths)?;
    let resolved_current = if refresh_service_unit {
        Some(resolve_service_bin(current_bin.map(Path::to_path_buf))?)
    } else {
        current_bin
            .map(Path::to_path_buf)
            .or_else(|| std::env::current_exe().ok())
    };
    let (unit_bin_mismatch, unit_bin_warning) = match (&installed_bin, &resolved_current) {
        (Some(inst), Some(cur)) if service_unit_bin_differs_from_current(inst, cur) => (
            true,
            Some(format!(
                "installed service unit points to `{}` instead of current `cortex` binary `{}`; run `cortex service install` (or `cortex upgrade --restart-service --refresh-service-unit`) to refresh the unit binary path",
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
        let mut steps = vec![
            "stop installed cortex service".to_string(),
            format!("apply cortex {op}"),
        ];
        if refresh_service_unit {
            steps.push("refresh installed cortex service unit(s) atomically".to_string());
        }
        steps.push("start installed cortex service (only if apply succeeds)".to_string());
        steps
    } else if refresh_service_unit {
        vec![
            "refuse: `--refresh-service-unit` requires an installed OS service (`cortex service install`)"
                .to_string(),
        ]
    } else {
        vec![format!(
            "apply cortex {op} (no installed OS service detected; skipping stop/start)"
        )]
    };
    Ok(UpgradeRestartPlan {
        enabled: true,
        refresh_service_unit,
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

/// Fail-fast pre-PIN guard for `cortex upgrade --restart-service` (+ optional `--refresh-service-unit`).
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
    if plan.refresh_service_unit && !plan.service_installed {
        return Err(UpgradeError::UsageOrIo(
            "`--refresh-service-unit` requires an installed OS service; run `cortex service install` first"
                .to_string(),
        ));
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
    home_dir: Option<&Path>,
    cortex_home: &Path,
    socket_path: &Path,
) -> Option<serde_json::Value> {
    let rp = plan?;
    let mut unit_refreshed = false;
    let mut refreshed_bin: Option<String> = None;

    if rp.refresh_service_unit && rp.service_installed {
        let Some(home) = home_dir else {
            let msg = "HOME environment variable is unset; skipped service unit refresh".to_string();
            eprintln!("warning: {msg}");
            return Some(json!({
                "attempted": false,
                "started": false,
                "unit_refreshed": false,
                "refresh_error": msg,
            }));
        };
        match refresh_installed_service_units_verified(
            rp.platform,
            home,
            None,
            cortex_home,
            socket_path,
            &rp.unit_paths,
        ) {
            Ok((bin, _written)) => {
                unit_refreshed = true;
                refreshed_bin = Some(bin.display().to_string());
            }
            Err(msg) => {
                eprintln!(
                    "warning: upgrade succeeded, but refreshing cortex service unit failed: {msg}; skipping service start"
                );
                return Some(json!({
                    "attempted": false,
                    "started": false,
                    "unit_refreshed": false,
                    "refresh_error": msg,
                }));
            }
        }
    }

    if !should_restart_service_after_upgrade(stopped_service, true) {
        return Some(json!({
            "attempted": false,
            "started": false,
            "unit_refreshed": unit_refreshed,
            "refreshed_bin": refreshed_bin,
        }));
    }
    let uid = crate::ipc::current_euid();
    match start_installed_service_verified(
        rp.platform,
        &rp.unit_paths,
        cortex_home,
        socket_path,
        uid,
    ) {
        Ok((detail, listening)) => {
            if !listening {
                let log_hint = match rp.platform {
                    ServicePlatform::MacOsLaunchd => format!(
                        "inspect `{}`",
                        cortex_home.join("run/serve.stderr.log").display()
                    ),
                    ServicePlatform::LinuxSystemd => {
                        "inspect `journalctl --user -u cortex-serve.service`".to_string()
                    }
                };
                eprintln!(
                    "warning: upgrade succeeded, but cortex service did not become ready on `{}` ({log_hint}); run `cortex service status`",
                    socket_path.display()
                );
            }
            Some(json!({
                "attempted": true,
                "started": listening,
                "daemon_listening": listening,
                "detail": detail,
                "unit_refreshed": unit_refreshed,
                "refreshed_bin": refreshed_bin,
            }))
        }
        Err(msg) => {
            eprintln!(
                "warning: upgrade succeeded, but restarting cortex service failed: {msg}; run `cortex service start` manually"
            );
            Some(json!({
                "attempted": true,
                "started": false,
                "error": msg,
                "unit_refreshed": unit_refreshed,
                "refreshed_bin": refreshed_bin,
            }))
        }
    }
}

/// Fail-fast pre-TTY check verifying no live `cortex serve` daemon is listening on
/// `opts.effective_socket_path()` before prompting for the 4-digit `/dev/tty` PIN.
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
