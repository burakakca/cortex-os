//! Runner Kinds and Post-June-2026 5-Harness Agent CLI Command Presets (`D12`, `D13`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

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
            #[cfg(any(test, feature = "unsafe-direct-test"))]
            "direct-test" => Ok(Self::DirectTest),
            other => Err(format!(
                "unsupported `--runner {other}` (expected `srt` or `container-use`)"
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
