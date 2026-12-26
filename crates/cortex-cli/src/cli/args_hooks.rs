//! 5-Harness + `GeminiLegacy` lifecycle hook and hidden retired `cortex bootstrap` CLI argument structs (`D12`, `D13`).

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
    #[value(name = "session-start")]
    SessionStart,
    #[value(name = "before-prompt")]
    BeforePrompt,
    #[value(name = "before-read-file")]
    BeforeReadFile,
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

impl BootstrapTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Gemini => "gemini",
            Self::GeminiLegacy => "gemini-legacy",
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::OpenCode => "opencode",
            Self::Pi => "pi",
            Self::All => "all",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum BootstrapProfile {
    #[default]
    #[value(name = "default", alias = "socratic")]
    Default,
    #[value(name = "lean")]
    Lean,
}

impl BootstrapProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Lean => "lean",
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct BootstrapArgs {
    /// Target AI harness (retired duplicate command; use `cortex init --target <harness>`).
    #[arg(long, value_enum)]
    pub target: Option<BootstrapTarget>,
    /// Pin absolute `/.../cortex` binary path in generated MCP and hook configs (workstation-scoped).
    /// Pass bare `--pin-bin` to auto-resolve the running `cortex` executable, or `--pin-bin <PATH>`.
    #[arg(
        long = "pin-bin",
        num_args = 0..=1,
        default_missing_value = "auto",
        value_name = "PATH",
        conflicts_with = "no_pin_bin"
    )]
    pub pin_bin: Option<PathBuf>,
    /// Explicitly clear any inherited workstation-scoped `--pin-bin` preference in `local_prefs.json` and render PATH-resolved `"cortex"`.
    #[arg(long = "no-pin-bin")]
    pub no_pin_bin: bool,
    /// Wrap shell hook commands in POSIX `command -v cortex` advisory fallback.
    #[arg(long = "oss-contributor", conflicts_with = "no_oss_contributor")]
    pub oss_contributor: bool,
    /// Explicitly disable POSIX `--oss-contributor` wrapper (overrides inherited `managed.lock.json` profile).
    #[arg(long = "no-oss-contributor")]
    pub no_oss_contributor: bool,
    /// Rule directive profile (`default`/`socratic` enables proactive Socratic coaching; `lean` omits it; omits to inherit existing `managed.lock.json` profile).
    #[arg(long, value_enum)]
    pub profile: Option<BootstrapProfile>,
    /// Install managed `.git/hooks/pre-commit` and `pre-push` governance bridges.
    #[arg(long = "git-hooks")]
    pub git_hooks: bool,
    /// Overwrite existing non-CORTEX `.git/hooks/*` scripts when `--git-hooks` is passed.
    #[arg(long = "force-git-hooks")]
    pub force_git_hooks: bool,
    /// Overwrite reconciled Category B/C customized managed files instead of preserving them.
    #[arg(long)]
    pub force: bool,
    /// Target workspace directory (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Explicit `$CORTEX_HOME` directory override (for out-of-tree `local_prefs.json` and base cache).
    #[arg(long = "cortex-home")]
    pub cortex_home: Option<PathBuf>,
    /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Emit machine-readable JSON output to `stdout`.
    #[arg(long)]
    pub json: bool,
}
