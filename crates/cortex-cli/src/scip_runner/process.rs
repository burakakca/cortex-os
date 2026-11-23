//! Host Memory Sizing, `--ci-ephemeral` Gate, Toolchain PATH Builder, and Bounded Subprocess
//! Timeout Runner for SCIP Sandboxes.

#![forbid(unsafe_code)]

use super::exec::SandboxExecOutcome;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const SIXTEEN_GIB_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Detect physical host memory without `unsafe` and return the canonical `NODE_OPTIONS` heap cap.
pub fn recommended_node_options() -> &'static str {
    match detect_host_total_memory_bytes() {
        Some(bytes) if bytes < SIXTEEN_GIB_BYTES => "--max-old-space-size=4096",
        _ => "--max-old-space-size=8192",
    }
}

pub fn detect_host_total_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/sbin/sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().ok()
    }
    #[cfg(target_os = "linux")]
    {
        let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
                return Some(kb.saturating_mul(1024));
            }
        }
        None
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// Validate `--ci-ephemeral` fail-closed rules before invoking any OS sandbox (`MF-R2-2`).
pub fn enforce_ci_ephemeral_gate(
    ci_ephemeral: bool,
    offline: bool,
    ci_env_is_true: bool,
) -> Result<(), (CanonicalExitCode, String)> {
    if ci_ephemeral && !ci_env_is_true {
        return Err((
            CanonicalExitCode::SandboxUnavailable,
            "CORTEX_ERR_SANDBOX_UNAVAILABLE: --ci-ephemeral is strictly forbidden outside CI=true; run 'cortex doctor' on developer workstations.".to_string(),
        ));
    }
    if ci_ephemeral && !offline {
        return Err((
            CanonicalExitCode::SandboxUnavailable,
            "CORTEX_ERR_SANDBOX_UNAVAILABLE: --ci-ephemeral requires --offline to guarantee zero network access.".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn outcome_err(
    code: CanonicalExitCode,
    stderr: String,
    node_options: String,
    scip_output_path: PathBuf,
) -> SandboxExecOutcome {
    SandboxExecOutcome {
        exit_code: code.code(),
        canonical_error: Some(code),
        stdout: String::new(),
        stderr,
        node_options,
        scip_output_path,
    }
}

pub(crate) fn build_toolchains_path(toolchain_roots: &[&Path], inherited_path: &str) -> String {
    let mut parts = Vec::new();
    for toolchains_dir in toolchain_roots {
        if !toolchains_dir.is_dir() {
            continue;
        }
        let s = toolchains_dir.to_string_lossy().into_owned();
        if !parts.contains(&s) {
            parts.push(s);
        }
        if let Ok(entries) = fs::read_dir(toolchains_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    parts.push(p.to_string_lossy().into_owned());
                    if let Ok(ver_entries) = fs::read_dir(&p) {
                        for ver_entry in ver_entries.flatten() {
                            let vp = ver_entry.path();
                            if vp.is_dir() {
                                parts.push(vp.to_string_lossy().into_owned());
                                let bin_sub = vp.join("bin");
                                if bin_sub.is_dir() {
                                    parts.push(bin_sub.to_string_lossy().into_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    parts.push(inherited_path.to_string());
    parts.join(":")
}

fn map_raw_exit_code(raw: i32, stderr: &str) -> (u8, Option<CanonicalExitCode>) {
    match raw {
        0 => (EXIT_OK, None),
        64 => (64, Some(CanonicalExitCode::ShallowRepoOrUsage)),
        65 => (65, Some(CanonicalExitCode::NoProjectMarker)),
        71 => (71, Some(CanonicalExitCode::XnuNestedSeatbelt)),
        74 => (74, Some(CanonicalExitCode::ChecksumMismatch)),
        76 => (76, Some(CanonicalExitCode::IpcProtocolError)),
        77 => (77, Some(CanonicalExitCode::SandboxUnavailable)),
        78 => (78, Some(CanonicalExitCode::PolicyTamperDetected)),
        79 => (79, Some(CanonicalExitCode::SuppressionBypassRequiresApproval)),
        80 => (80, Some(CanonicalExitCode::HitlBypassReview)),
        81 => (81, Some(CanonicalExitCode::NeedsHumanIntervention)),
        other => {
            if stderr.contains("sandbox_apply: Operation not permitted") {
                (71, Some(CanonicalExitCode::XnuNestedSeatbelt))
            } else {
                let clamped = if (1..=255).contains(&other) { other as u8 } else { 1 };
                (clamped, None)
            }
        }
    }
}

pub(crate) fn run_command_with_timeout(
    mut cmd: Command,
    timeout: Duration,
    node_options: String,
    scip_output_path: PathBuf,
) -> SandboxExecOutcome {
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return outcome_err(
                CanonicalExitCode::SandboxUnavailable,
                format!("failed spawning SCIP sandbox process: {e}"),
                node_options,
                scip_output_path,
            );
        }
    };

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut p) = stdout_pipe.take() {
            let _ = (&mut p).take(2 * 1024 * 1024).read_to_string(&mut s);
        }
        s
    });
    let err_handle = thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut p) = stderr_pipe.take() {
            let _ = (&mut p).take(2 * 1024 * 1024).read_to_string(&mut s);
        }
        s
    });

    let started = Instant::now();
    let status_opt = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let mut stderr = err_handle.join().unwrap_or_default();

    let Some(status) = status_opt else {
        let code = CanonicalExitCode::SandboxUnavailable;
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(&format!(
            "SCIP indexer timed out after {}s and was terminated",
            timeout.as_secs()
        ));
        return SandboxExecOutcome {
            exit_code: code.code(),
            canonical_error: Some(code),
            stdout,
            stderr,
            node_options,
            scip_output_path,
        };
    };

    let raw_code = status.code().unwrap_or(1);
    let (exit_code, mut canonical_error) = map_raw_exit_code(raw_code, &stderr);
    if canonical_error == Some(CanonicalExitCode::XnuNestedSeatbelt) {
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(
            "XNU_NESTED_SEATBELT (EXIT:71): nested /usr/bin/sandbox-exec is blocked inside a sandboxed agent shell; invoke `cortex scip index` via unsandboxed `launchd` `cortex serve` over 0600 UDS.",
        );
    } else if canonical_error.is_none()
        && exit_code != EXIT_OK
        && stderr.contains("CORTEX_ERR_SANDBOX_UNAVAILABLE")
    {
        canonical_error = Some(CanonicalExitCode::SandboxUnavailable);
    }

    SandboxExecOutcome {
        exit_code,
        canonical_error,
        stdout,
        stderr,
        node_options,
        scip_output_path,
    }
}
