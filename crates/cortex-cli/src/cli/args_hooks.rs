//! 5-Harness + `GeminiLegacy` lifecycle hook and `cortex bootstrap` CLI argument structs (`D12`, `D13`).

#![forbid(unsafe_code)]

use clap::{Args, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookAgyEvent {
    #[value(name = "pre-invocation")]
    PreInvocation,
    #[value(name = "pre-tool-use")]
    PreToolUse,
    #[value(name = "stop")]
    Stop,
}

#[derive(Debug, Clone, Args)]
pub struct HookAgyArgs {
    #[arg(value_enum)]
    pub event: Option<HookAgyEvent>,
    #[arg(long = "self-test")]
    pub self_test: bool,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookGeminiEvent {
    #[value(name = "before-agent")]
    BeforeAgent,
    #[value(name = "before-tool")]
    BeforeTool,
    #[value(name = "after-agent")]
    AfterAgent,
}

#[derive(Debug, Clone, Args)]
pub struct HookGeminiArgs {
    #[arg(value_enum)]
    pub event: Option<HookGeminiEvent>,
    #[arg(long = "self-test")]
    pub self_test: bool,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookClaudeEvent {
    #[value(name = "user-prompt-submit")]
    UserPromptSubmit,
    #[value(name = "pre-tool-use")]
    PreToolUse,
    #[value(name = "stop")]
    Stop,
}

#[derive(Debug, Clone, Args)]
pub struct HookClaudeArgs {
    #[arg(value_enum)]
    pub event: Option<HookClaudeEvent>,
    #[arg(long = "self-test")]
    pub self_test: bool,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookCursorEvent {
    #[value(name = "before-prompt")]
    BeforePrompt,
    #[value(name = "before-shell")]
    BeforeShell,
    #[value(name = "pre-tool-use")]
    PreToolUse,
    #[value(name = "stop")]
    Stop,
}

#[derive(Debug, Clone, Args)]
pub struct HookCursorArgs {
    #[arg(value_enum)]
    pub event: Option<HookCursorEvent>,
    #[arg(long = "self-test")]
    pub self_test: bool,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookOpenCodeEvent {
    #[value(name = "pre-invocation")]
    PreInvocation,
    #[value(name = "pre-tool-use")]
    PreToolUse,
    #[value(name = "stop")]
    Stop,
}

#[derive(Debug, Clone, Args)]
pub struct HookOpenCodeArgs {
    #[arg(value_enum)]
    pub event: Option<HookOpenCodeEvent>,
    #[arg(long = "self-test")]
    pub self_test: bool,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookPiEvent {
    #[value(name = "before-agent")]
    BeforeAgent,
    #[value(name = "pre-tool-use")]
    PreToolUse,
    #[value(name = "stop")]
    Stop,
}

#[derive(Debug, Clone, Args)]
pub struct HookPiArgs {
    #[arg(value_enum)]
    pub event: Option<HookPiEvent>,
    #[arg(long = "self-test")]
    pub self_test: bool,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BootstrapTarget {
    #[value(name = "antigravity", alias = "agy")]
    Antigravity,
    #[value(name = "gemini")]
    Gemini,
    #[value(name = "gemini-legacy")]
    GeminiLegacy,
    #[value(name = "claude")]
    Claude,
    #[value(name = "cursor")]
    Cursor,
    #[value(name = "opencode")]
    OpenCode,
    #[value(name = "pi")]
    Pi,
    #[value(name = "all")]
    All,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum BootstrapProfile {
    #[default]
    #[value(name = "default")]
    Default,
    #[value(name = "lean")]
    Lean,
}

#[derive(Debug, Clone, Args)]
pub struct BootstrapArgs {
    #[arg(long, value_enum, default_value_t = BootstrapTarget::Antigravity)]
    pub target: BootstrapTarget,
    /// Pin absolute `/.../cortex` binary path in generated MCP and hook configs (`GAP-01`).
    /// Pass bare `--pin-bin` to auto-resolve the running `cortex` executable, or `--pin-bin <PATH>`.
    #[arg(long = "pin-bin", num_args = 0..=1, default_missing_value = "auto", value_name = "PATH")]
    pub pin_bin: Option<PathBuf>,
    /// Wrap shell hook commands in POSIX `command -v cortex` advisory fallback (`D10`).
    #[arg(long = "oss-contributor")]
    pub oss_contributor: bool,
    /// Rule directive profile (`default` enables proactive Socratic coaching; `lean` omits it).
    #[arg(long, value_enum, default_value_t = BootstrapProfile::Default)]
    pub profile: BootstrapProfile,
    /// Install managed `.git/hooks/pre-commit` and `pre-push` governance bridges (`GAP-05`).
    #[arg(long = "git-hooks")]
    pub git_hooks: bool,
    /// Overwrite existing non-CORTEX `.git/hooks/*` scripts when `--git-hooks` is passed.
    #[arg(long = "force-git-hooks")]
    pub force_git_hooks: bool,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}
