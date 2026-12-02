//! Host Memory Sizing, `--ci-ephemeral` Gate, and Bounded Subprocess Timeout Runner for SCIP
//! Sandboxes.

#![forbid(unsafe_code)]

use super::exec::SandboxExecOutcome;
use super::os_proc::{
    configure_isolated_process_group, kill_process_group_sigkill, pipe_reader_deadline,
    read_pipe_bounded_cancellable,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
        let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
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
        timed_out: false,
    }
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

enum ChildWaitOutcome {
    Exited(std::process::ExitStatus),
    TimedOut,
    Cancelled,
    WaitError,
}

pub(crate) fn run_command_with_timeout(
    mut cmd: Command,
    timeout: Duration,
    node_options: String,
    scip_output_path: PathBuf,
    detach_session: bool,
    shutdown_flag: Option<&AtomicBool>,
) -> SandboxExecOutcome {
    const MAX_SCIP_STREAM_BYTES: usize = 2 * 1024 * 1024;
    if shutdown_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
        return outcome_err(
            CanonicalExitCode::SandboxUnavailable,
            "SCIP indexer terminated due to daemon shutdown".to_string(),
            node_options,
            scip_output_path,
        );
    }
    configure_isolated_process_group(&mut cmd, detach_session);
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

    let pgid = child.id();
    let started = Instant::now();
    let reader_deadline = pipe_reader_deadline(started, timeout);
    let cancel = Arc::new(AtomicBool::new(false));
    let child_exited = Arc::new(AtomicBool::new(false));

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_cancel = Arc::clone(&cancel);
    let out_exited = Arc::clone(&child_exited);
    let out_handle = thread::spawn(move || {
        stdout_pipe
            .map(|p| {
                let bytes = read_pipe_bounded_cancellable(
                    p,
                    MAX_SCIP_STREAM_BYTES,
                    out_cancel,
                    out_exited,
                    reader_deadline,
                );
                String::from_utf8_lossy(&bytes).into_owned()
            })
            .unwrap_or_default()
    });
    let err_cancel = Arc::clone(&cancel);
    let err_exited = Arc::clone(&child_exited);
    let err_handle = thread::spawn(move || {
        stderr_pipe
            .map(|p| {
                let bytes = read_pipe_bounded_cancellable(
                    p,
                    MAX_SCIP_STREAM_BYTES,
                    err_cancel,
                    err_exited,
                    reader_deadline,
                );
                String::from_utf8_lossy(&bytes).into_owned()
            })
            .unwrap_or_default()
    });

    let wait_outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                child_exited.store(true, Ordering::Release);
                break ChildWaitOutcome::Exited(status);
            }
            Ok(None) => {
                if shutdown_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                    kill_process_group_sigkill(pgid);
                    let _ = child.kill();
                    let _ = child.wait();
                    kill_process_group_sigkill(pgid);
                    cancel.store(true, Ordering::Release);
                    break ChildWaitOutcome::Cancelled;
                }
                if started.elapsed() >= timeout {
                    kill_process_group_sigkill(pgid);
                    let _ = child.kill();
                    let _ = child.wait();
                    kill_process_group_sigkill(pgid);
                    cancel.store(true, Ordering::Release);
                    break ChildWaitOutcome::TimedOut;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                kill_process_group_sigkill(pgid);
                let _ = child.kill();
                let _ = child.wait();
                kill_process_group_sigkill(pgid);
                cancel.store(true, Ordering::Release);
                break ChildWaitOutcome::WaitError;
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let mut stderr = err_handle.join().unwrap_or_default();

    let status = match wait_outcome {
        ChildWaitOutcome::Exited(s) => s,
        ChildWaitOutcome::TimedOut => {
            let code = CanonicalExitCode::SandboxUnavailable;
            if !stderr.is_empty() && !stderr.ends_with('\n') {
                stderr.push('\n');
            }
            stderr.push_str(&format!(
                "SCIP indexer timed out after {}s and was terminated (re-run with `--timeout <SECS>`, e.g. `--timeout 600`; compiled deps in SCIP_TARGET_DIR are preserved)",
                timeout.as_secs()
            ));
            return SandboxExecOutcome {
                exit_code: code.code(),
                canonical_error: Some(code),
                stdout,
                stderr,
                node_options,
                scip_output_path,
                timed_out: true,
            };
        }
        ChildWaitOutcome::Cancelled => {
            let code = CanonicalExitCode::SandboxUnavailable;
            if !stderr.is_empty() && !stderr.ends_with('\n') {
                stderr.push('\n');
            }
            stderr.push_str("SCIP indexer terminated due to daemon shutdown");
            return SandboxExecOutcome {
                exit_code: code.code(),
                canonical_error: Some(code),
                stdout,
                stderr,
                node_options,
                scip_output_path,
                timed_out: false,
            };
        }
        ChildWaitOutcome::WaitError => {
            let code = CanonicalExitCode::SandboxUnavailable;
            if !stderr.is_empty() && !stderr.ends_with('\n') {
                stderr.push('\n');
            }
            stderr.push_str("SCIP indexer wait failed and process was terminated");
            return SandboxExecOutcome {
                exit_code: code.code(),
                canonical_error: Some(code),
                stdout,
                stderr,
                node_options,
                scip_output_path,
                timed_out: false,
            };
        }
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
        timed_out: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    #[test]
    fn scip_timeout_kills_grandchild_pgrp_and_supports_setsid_detachment() {
        let mut hang_cmd = Command::new("/bin/sh");
        hang_cmd
            .args(["-c", "sleep 8 & sleep 8"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let started = Instant::now();
        let out = run_command_with_timeout(
            hang_cmd,
            Duration::from_millis(300),
            "--max-old-space-size=4096".to_string(),
            PathBuf::from("/tmp/index.scip"),
            true,
            None,
        );
        let elapsed = started.elapsed();
        assert_eq!(out.canonical_error, Some(CanonicalExitCode::SandboxUnavailable));
        assert!(out.timed_out);
        assert!(out.stderr.contains("timed out"), "stderr={}", out.stderr);
        assert!(
            elapsed < Duration::from_secs(3),
            "SCIP grandchild pipe hang defeated timeout: took {elapsed:?}"
        );

        // Positive + setsid verification: detached session child has no controlling /dev/tty and
        // succeeds cleanly when not hanging.
        let mut ok_cmd = Command::new("/bin/sh");
        ok_cmd
            .args(["-c", "if (exec >/dev/tty) 2>/dev/null; then echo HAS_TTY; else echo NO_TTY; fi"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let ok_out = run_command_with_timeout(
            ok_cmd,
            Duration::from_secs(5),
            "--max-old-space-size=4096".to_string(),
            PathBuf::from("/tmp/index.scip"),
            true,
            None,
        );
        assert_eq!(ok_out.exit_code, EXIT_OK);
        assert!(!ok_out.timed_out);
        assert_eq!(ok_out.stdout.trim(), "NO_TTY", "setsid child must be detached from /dev/tty");
    }
}
