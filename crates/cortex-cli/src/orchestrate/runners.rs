//! Isolated Subprocess Execution (`srt`, `container-use`, `direct-test`) with Strict Env
//! Allowlist (`#17`), Execution Timeout, Bounded Output Streaming, and UTF-8 Safe Truncation (`#65`).

#![forbid(unsafe_code)]

pub use super::agent_presets::{
    OrchestrateAgentHarness, OrchestrateRunnerKind, build_agy_agent_cmd, build_claude_agent_cmd,
    build_codex_agent_cmd, build_opencode_agent_cmd, build_pi_agent_cmd,
    resolve_orchestrate_agent_cmd,
};

use super::secret_proxy::SecretEnvSanitizer;
use crate::exit_codes::CORTEX_ERR_SANDBOX_UNAVAILABLE;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Maximum bytes retained per child output stream (`stdout` / `stderr`) before draining (`#65`).
pub(crate) const MAX_CHILD_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_COMBINED_OUTPUT_BYTES: usize = 8192;
const DEFAULT_ORCHESTRATE_CMD_TIMEOUT_SECS: u64 = 180;

/// Truncate UTF-8 text to at most `max_bytes` strictly on a valid Unicode scalar boundary (`#65`).
pub(crate) fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn read_pipe_bounded<R: Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let _ = (&mut reader).take(cap as u64).read_to_end(&mut kept);
    if kept.len() >= cap {
        let mut sink = [0u8; 8192];
        while let Ok(n) = reader.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
    }
    kept
}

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
    timeout: Duration,
) -> Result<SubprocessExecResult, (u8, String)> {
    let mut command = match runner {
        OrchestrateRunnerKind::Srt => {
            let bin = srt_bin_override
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("srt"));
            let mut c = Command::new(bin);
            c.arg("--settings")
                .arg(ro_srt_settings)
                .args(["/bin/sh", "-c", shell_cmd]);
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
    if let Some(sf) = sarif_feedback.filter(|s| !s.is_empty()) {
        command.env("CORTEX_REPAIR_SARIF_FEEDBACK", sf);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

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

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        stdout_pipe
            .map(|p| read_pipe_bounded(p, MAX_CHILD_OUTPUT_BYTES))
            .unwrap_or_default()
    });
    let err_handle = thread::spawn(move || {
        stderr_pipe
            .map(|p| read_pipe_bounded(p, MAX_CHILD_OUTPUT_BYTES))
            .unwrap_or_default()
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

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();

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
