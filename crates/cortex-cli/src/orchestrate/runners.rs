//! Isolated Subprocess Execution (`srt`, `container-use`, `direct-test`) with Strict Env
//! Allowlist (`#17`), Execution Timeout, Bounded Output Streaming, and UTF-8 Safe Truncation (`#65`).

#![forbid(unsafe_code)]

pub use super::agent_presets::{
    OrchestrateAgentHarness, OrchestrateRunnerKind, build_agy_agent_cmd, build_claude_agent_cmd,
    build_codex_agent_cmd, build_opencode_agent_cmd, build_pi_agent_cmd,
    resolve_orchestrate_agent_cmd, resolve_orchestrate_agent_cmd_and_harness,
};

use super::secret_proxy::SecretEnvSanitizer;
use super::srt_tmpdir::{ScopedSrtFallbackTmp, build_srt_wrapped_shell_cmd};
use crate::exit_codes::{CORTEX_ERR_SANDBOX_UNAVAILABLE, POLICY_TAMPER_DETECTED};
use crate::scip_runner::os_proc::{
    configure_isolated_process_group, kill_process_group_sigkill, pipe_reader_deadline,
    read_pipe_bounded_cancellable,
};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// Maximum bytes retained per child output stream (`stdout` / `stderr`) before draining (`#65`).
pub(crate) const MAX_CHILD_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_COMBINED_OUTPUT_BYTES: usize = 8192;
const DEFAULT_ORCHESTRATE_CMD_TIMEOUT_SECS: u64 = 180;

/// Truncate UTF-8 text to at most `max_bytes` strictly on a valid Unicode scalar boundary (`#65`).
pub(crate) use cortex_core::util::truncate_utf8_bytes;

fn resolve_orchestrate_cmd_timeout() -> Duration {
    let secs = std::env::var("CORTEX_ORCHESTRATE_CMD_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|v| v.clamp(1, 3600))
        .unwrap_or(DEFAULT_ORCHESTRATE_CMD_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

pub(crate) struct SubprocessExecResult {
    pub(crate) exit_code: i32,
    pub(crate) combined_output: String,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn invoke_isolated_shell_cmd(
    runner: OrchestrateRunnerKind,
    workspace: &Path,
    shell_cmd: &str,
    srt_bin_override: Option<&Path>,
    cu_bin_override: Option<&Path>,
    ro_srt_settings: &Path,
    ro_cu_env: Option<&Path>,
    origin_trace_id: &str,
    attempt: u8,
    last_feedback: &str,
    sarif_feedback: Option<&str>,
    secret_sanitizer: Option<&SecretEnvSanitizer>,
    force_strictly_local_egress: bool,
    disable_opencode_share: bool,
) -> Result<SubprocessExecResult, (u8, String)> {
    invoke_isolated_shell_cmd_with_timeout(
        runner,
        workspace,
        shell_cmd,
        srt_bin_override,
        cu_bin_override,
        ro_srt_settings,
        ro_cu_env,
        origin_trace_id,
        attempt,
        last_feedback,
        sarif_feedback,
        secret_sanitizer,
        force_strictly_local_egress,
        disable_opencode_share,
        resolve_orchestrate_cmd_timeout(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn invoke_isolated_shell_cmd_with_timeout(
    runner: OrchestrateRunnerKind,
    workspace: &Path,
    shell_cmd: &str,
    srt_bin_override: Option<&Path>,
    cu_bin_override: Option<&Path>,
    ro_srt_settings: &Path,
    ro_cu_env: Option<&Path>,
    origin_trace_id: &str,
    attempt: u8,
    last_feedback: &str,
    sarif_feedback: Option<&str>,
    secret_sanitizer: Option<&SecretEnvSanitizer>,
    force_strictly_local_egress: bool,
    disable_opencode_share: bool,
    timeout: Duration,
) -> Result<SubprocessExecResult, (u8, String)> {
    let mut srt_tmp_guard = if runner == OrchestrateRunnerKind::Srt {
        Some(ScopedSrtFallbackTmp::prepare(workspace)?)
    } else {
        None
    };

    let mut command = match runner {
        OrchestrateRunnerKind::Srt => {
            let bin = srt_bin_override
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("srt"));
            let nonce = srt_tmp_guard
                .as_ref()
                .map_or("", ScopedSrtFallbackTmp::nonce);
            let wrapped_cmd = build_srt_wrapped_shell_cmd(shell_cmd, nonce)?;
            let mut c = Command::new(bin);
            c.arg("--settings")
                .arg(ro_srt_settings)
                .args(["/bin/sh", "-c", &wrapped_cmd]);
            c
        }
        OrchestrateRunnerKind::ContainerUse => {
            let bin = cu_bin_override
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("container-use"));
            let env_file = ro_cu_env.ok_or_else(|| {
                (
                    CORTEX_ERR_SANDBOX_UNAVAILABLE,
                    "missing staged container-use environment.json".to_string(),
                )
            })?;
            let mut c = Command::new(bin);
            c.arg("run")
                .arg("--env-file")
                .arg(env_file)
                .args(["--", "su", "-s", "/bin/sh", "agent", "-c", shell_cmd]);
            c
        }
        #[cfg(any(test, feature = "unsafe-direct-test"))]
        OrchestrateRunnerKind::DirectTest => {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", shell_cmd]);
            c
        }
        #[cfg(not(any(test, feature = "unsafe-direct-test")))]
        OrchestrateRunnerKind::DirectTest => {
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                "DirectTest runner is disabled in production builds (use `srt` or `container-use`)"
                    .to_string(),
            ));
        }
    };

    // Apply strict child-env allowlist (`env_clear()` + safe keys) BEFORE injecting CORTEX_* vars (`#17`).
    if let Some(sanitizer) = secret_sanitizer {
        sanitizer.apply_to_command(&mut command);
    }

    command
        .current_dir(workspace)
        .env("CORTEX_ORIGIN_TRACE_ID", origin_trace_id)
        .env("CORTEX_EPISTEMIC_DEFAULT", "PROVISIONAL")
        .env("CORTEX_ORCHESTRATE_ATTEMPT", attempt.to_string())
        .env("CORTEX_ORCHESTRATE_LAST_FEEDBACK", last_feedback)
        .env("CORTEX_SRT_SETTINGS_PATH", ro_srt_settings);
    if force_strictly_local_egress {
        command.env("CORTEX_EGRESS_MODE", "strictly_local");
    }
    if disable_opencode_share {
        command.env("OPENCODE_DISABLE_SHARE", "1");
    }
    if let Some(sf) = sarif_feedback.filter(|s| !s.is_empty()) {
        command.env("CORTEX_REPAIR_SARIF_FEEDBACK", sf);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    configure_isolated_process_group(&mut command, false);

    let mut child = command.spawn().map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!(
                    "CORTEX_ERR_SANDBOX_UNAVAILABLE: isolation runner `{}` not found in PATH: {e}",
                    runner.as_str()
                ),
            )
        } else {
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed spawning `{}` runner: {e}", runner.as_str()),
            )
        }
    })?;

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
                read_pipe_bounded_cancellable(
                    p,
                    MAX_CHILD_OUTPUT_BYTES,
                    out_cancel,
                    out_exited,
                    reader_deadline,
                )
            })
            .unwrap_or_default()
    });
    let err_cancel = Arc::clone(&cancel);
    let err_exited = Arc::clone(&child_exited);
    let err_handle = thread::spawn(move || {
        stderr_pipe
            .map(|p| {
                read_pipe_bounded_cancellable(
                    p,
                    MAX_CHILD_OUTPUT_BYTES,
                    err_cancel,
                    err_exited,
                    reader_deadline,
                )
            })
            .unwrap_or_default()
    });

    let status_opt = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // Terminate any surviving background grandchildren in the isolated process group
                // before host-side cleanup or post-step barrier checks inspect the workspace.
                kill_process_group_sigkill(pgid);
                child_exited.store(true, Ordering::Release);
                break Some(status);
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    kill_process_group_sigkill(pgid);
                    let _ = child.kill();
                    let _ = child.wait();
                    kill_process_group_sigkill(pgid);
                    cancel.store(true, Ordering::Release);
                    break None;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                kill_process_group_sigkill(pgid);
                let _ = child.kill();
                let _ = child.wait();
                kill_process_group_sigkill(pgid);
                cancel.store(true, Ordering::Release);
                break None;
            }
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    let cleanup_res = srt_tmp_guard
        .as_mut()
        .map_or(Ok(()), ScopedSrtFallbackTmp::finish);
    if let Err((code, msg)) = &cleanup_res
        && *code == POLICY_TAMPER_DETECTED
    {
        return Err((*code, msg.clone()));
    }

    let Some(status) = status_opt else {
        return Err((
            CORTEX_ERR_SANDBOX_UNAVAILABLE,
            format!(
                "orchestrate `{}` command timed out after {}s and was terminated",
                runner.as_str(),
                timeout.as_secs()
            ),
        ));
    };
    cleanup_res?;

    let code = status.code().unwrap_or(1);
    let mut combined = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let err_s = String::from_utf8_lossy(&stderr_bytes);
    if !err_s.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&err_s);
    }
    if let Some(sanitizer) = secret_sanitizer {
        combined = sanitizer.redact_secrets_in_text(&combined);
    }
    let truncated = truncate_utf8_bytes(&combined, MAX_COMBINED_OUTPUT_BYTES)
        .trim()
        .to_string();
    Ok(SubprocessExecResult {
        exit_code: code,
        combined_output: truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_kills_grandchild_process_group_and_closes_pipes_without_hanging() {
        let tmp = std::env::temp_dir();
        let dummy_srt = tmp.join("nonexistent-srt.json");

        // Negative: background grandchild inheriting stdout/stderr must NOT defeat timeout.
        let started = Instant::now();
        let res = invoke_isolated_shell_cmd_with_timeout(
            OrchestrateRunnerKind::DirectTest,
            &tmp,
            "sleep 8 & sleep 8",
            None,
            None,
            &dummy_srt,
            None,
            "trace-pgkill-test",
            1,
            "",
            None,
            None,
            false,
            false,
            Duration::from_millis(300),
        );
        let elapsed = started.elapsed();
        let (code, msg) = res.err().expect("grandchild hang must time out");
        assert_eq!(code, CORTEX_ERR_SANDBOX_UNAVAILABLE);
        assert!(msg.contains("timed out"), "unexpected msg: {msg}");
        assert!(
            elapsed < Duration::from_secs(3),
            "grandchild pipe inheritance defeated timeout: took {elapsed:?}"
        );

        // Positive: normal command captures stdout + stderr cleanly.
        let ok = invoke_isolated_shell_cmd_with_timeout(
            OrchestrateRunnerKind::DirectTest,
            &tmp,
            "echo out-ok; echo err-ok >&2",
            None,
            None,
            &dummy_srt,
            None,
            "trace-pgkill-ok",
            1,
            "",
            None,
            None,
            false,
            false,
            Duration::from_secs(5),
        )
        .expect("normal command must succeed");
        assert_eq!(ok.exit_code, 0);
        assert!(ok.combined_output.contains("out-ok"));
        assert!(ok.combined_output.contains("err-ok"));
    }
}
