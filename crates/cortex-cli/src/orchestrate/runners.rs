//! External Isolation Runners (`srt`, `container-use`, `direct-test`) and Post-June-2026
//! 5-Harness Agent Command Builders (`agy`, `claude`, `codex`, `opencode`, `pi`) (`D12`, `D13`).

#![forbid(unsafe_code)]

use super::secret_proxy::SecretEnvSanitizer;
use crate::exit_codes::CORTEX_ERR_SANDBOX_UNAVAILABLE;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OrchestrateRunnerKind {
    Srt,
    ContainerUse,
    DirectTest,
}

impl OrchestrateRunnerKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "srt" => Ok(Self::Srt),
            "container-use" => Ok(Self::ContainerUse),
            "direct-test" => Ok(Self::DirectTest),
            other => Err(format!(
                "unsupported `--runner {other}` (expected `srt`, `container-use`, or `direct-test`)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Srt => "srt",
            Self::ContainerUse => "container-use",
            Self::DirectTest => "direct-test",
        }
    }
}

/// Post-June-2026 first-class agent CLI harness presets for `cortex orchestrate` (`D12`, `D13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OrchestrateAgentHarness {
    /// Google Antigravity CLI (`agy`).
    Agy,
    /// Anthropic Claude Code CLI (`claude`).
    Claude,
    /// OpenAI Codex CLI (`codex`).
    Codex,
    /// OpenCode CLI (`opencode run "<task>" --format json`).
    OpenCode,
    /// Pi Coding Agent CLI (`pi -p "<task>"`).
    Pi,
}

impl OrchestrateAgentHarness {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "agy" | "antigravity" => Ok(Self::Agy),
            "claude" | "claude-code" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "opencode" => Ok(Self::OpenCode),
            "pi" => Ok(Self::Pi),
            other => Err(format!(
                "unsupported agent harness preset `{other}` (expected `agy`, `claude`, `codex`, `opencode`, or `pi`)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Pi => "pi",
        }
    }

    /// Build a non-interactive shell command for the selected agent harness.
    pub fn build_command(self, task: &str) -> Result<String, String> {
        let quoted = quote_shell_double_arg(task)?;
        Ok(match self {
            Self::Agy => format!("agy -p {quoted}"),
            Self::Claude => format!("claude -p {quoted} --output-format json"),
            Self::Codex => format!("codex exec {quoted}"),
            Self::OpenCode => format!("opencode run {quoted} --format json"),
            Self::Pi => format!("pi -p {quoted}"),
        })
    }
}

fn quote_shell_double_arg(task: &str) -> Result<String, String> {
    let trimmed = task.trim();
    if trimmed.is_empty() {
        return Err("agent task prompt must not be empty".to_string());
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("agent task prompt must not contain NUL or raw newline bytes".to_string());
    }
    let mut out = String::with_capacity(trimmed.len() + 4);
    out.push('"');
    for ch in trimmed.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' => out.push_str("\\$"),
            '`' => out.push_str("\\`"),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

pub fn build_agy_agent_cmd(task: &str) -> Result<String, String> {
    OrchestrateAgentHarness::Agy.build_command(task)
}

pub fn build_claude_agent_cmd(task: &str) -> Result<String, String> {
    OrchestrateAgentHarness::Claude.build_command(task)
}

pub fn build_codex_agent_cmd(task: &str) -> Result<String, String> {
    OrchestrateAgentHarness::Codex.build_command(task)
}

pub fn build_opencode_agent_cmd(task: &str) -> Result<String, String> {
    OrchestrateAgentHarness::OpenCode.build_command(task)
}

pub fn build_pi_agent_cmd(task: &str) -> Result<String, String> {
    OrchestrateAgentHarness::Pi.build_command(task)
}

/// Resolve an `orchestrate --cmd` specification: expands optional `preset:<harness>:<task>`
/// shorthand while preserving arbitrary raw `--cmd` shell strings 100% unchanged.
pub fn resolve_orchestrate_agent_cmd(raw_cmd: &str) -> Result<String, String> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return Err("`--cmd` must not be empty".to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("preset:") {
        let Some((harness_str, task_str)) = rest.split_once(':') else {
            return Err(
                "invalid `preset:` syntax in `--cmd` (expected `preset:<agy|claude|codex|opencode|pi>:<task>`)"
                    .to_string(),
            );
        };
        let harness = OrchestrateAgentHarness::parse(harness_str)?;
        return harness.build_command(task_str);
    }
    Ok(raw_cmd.to_string())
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
        OrchestrateRunnerKind::DirectTest => {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", shell_cmd]);
            c
        }
    };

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
    if let Some(sanitizer) = secret_sanitizer {
        sanitizer.apply_to_command(&mut command);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = command.output().map_err(|e| {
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

    let code = out.status.code().unwrap_or(1);
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    let err_s = String::from_utf8_lossy(&out.stderr);
    if !err_s.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&err_s);
    }
    if let Some(sanitizer) = secret_sanitizer {
        combined = sanitizer.redact_secrets_in_text(&combined);
    }
    if combined.len() > 8192 {
        combined.truncate(8192);
    }
    Ok(SubprocessExecResult {
        exit_code: code,
        combined_output: combined.trim().to_string(),
    })
}
