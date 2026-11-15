//! `clap` command-line surface for `cortex` (`serve`, `recall`, `status`, plus
//! subcommand-gated Sprint 2..5 entrypoints).

use crate::runtime_init::CommandInitPolicy;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "cortex",
    version = env!("CARGO_PKG_VERSION"),
    about = "CORTEX-OS v3.3-FINAL Neuro-Symbolic Exocortex & Stateless PR Governance Kernel",
    disable_version_flag = true
)]
pub struct Cli {
    /// Print binary version and active quantization profile.
    #[arg(short = 'V', long = "version", global = false)]
    pub version: bool,

    /// Run in-process `ast-grep-core` smoke verification alongside `--version` (`DOC-02`).
    #[arg(long = "ast-grep", global = false)]
    pub ast_grep: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the `0600` UDS memory & SCIP broker daemon (`launchd` / `systemd` socket activation).
    Serve(ServeArgs),
    /// Query hybrid `recall_context` over `0600` UDS (`<cortex_context_<nonce>>` XML output).
    Recall(RecallArgs),
    /// Inspect authenticated `cortex serve` daemon health and workspace status.
    Status(StatusArgs),
    /// Stateless Tier 1 / Tier 2 PR governance gate (`< 120 MB` RSS, zero model/SQLite init).
    CiCheck(CiCheckArgs),
    /// Preflight environment, socket, toolchain, and Antigravity plugin audit (`DOC-01..08`).
    Doctor(DoctorArgs),
    /// Google Antigravity (`agy` CLI / IDE / 2.0) lifecycle hook bridge.
    HookAgy(HookAgyArgs),
    /// Zero-extra-RAM stdio MCP Exocortex bridge to `cortex serve`.
    McpStdio(McpStdioArgs),
    /// Interactive 12-dilemma engineering constitution calibration (`_genesis/constitution.yaml`).
    Calibrate(CalibrateArgs),
    /// Bootstrap repository decisions and native IDE/agent plugins (`.agents/plugins/cortex-os/`).
    Bootstrap(BootstrapArgs),
    /// Record a direct local human architectural decision (`HUMAN_VERIFIED`).
    Decide(DecideArgs),
    /// Approve a pending HITL mutation (`PROMOTE_TEACH_RULE`, `DEPRECATE`, `MODIFY_CONSTITUTIONAL`).
    Approve(ApproveArgs),
    /// Thin meta-harness over external `srt` / `container-use` isolation.
    Orchestrate(OrchestrateArgs),
    /// Manage `SHA-256` pinned SCIP and model toolchains (`toolchains.lock.json`).
    Toolchain(ToolchainArgs),
}

impl Commands {
    /// Enforce subcommand-gated lazy init policy (§2.3):
    /// `ci-check`, `doctor`, and `hook-agy pre-tool-use` (plus `--self-test`)
    /// touch `0` model files and `0` SQLite connections on startup and execution.
    pub fn init_policy(&self) -> CommandInitPolicy {
        match self {
            Self::CiCheck(_) | Self::Doctor(_) => CommandInitPolicy::StatelessZeroModel,
            Self::HookAgy(args) => {
                if args.self_test || matches!(args.event, Some(HookAgyEvent::PreToolUse)) {
                    CommandInitPolicy::StatelessZeroModel
                } else {
                    CommandInitPolicy::LazyStatefulAllowed
                }
            }
            Self::Serve(_)
            | Self::Recall(_)
            | Self::Status(_)
            | Self::McpStdio(_)
            | Self::Calibrate(_)
            | Self::Bootstrap(_)
            | Self::Decide(_)
            | Self::Approve(_)
            | Self::Orchestrate(_)
            | Self::Toolchain(_) => CommandInitPolicy::LazyStatefulAllowed,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    /// Explicit UDS socket path (defaults to `CORTEX_SOCKET_PATH` or `~/.cortex/run/daemon.sock`).
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// macOS `launchd` `Sockets` dictionary key (e.g. `Listeners`).
    #[arg(long = "launchd-socket")]
    pub launchd_socket: Option<String>,

    /// Send `READY=1` to `NOTIFY_SOCKET` once the UDS listener is active.
    #[arg(long = "systemd-notify")]
    pub systemd_notify: bool,

    /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long)]
    pub db: Option<PathBuf>,

    /// Path to `cortex_code.sqlite` (defaults to `$CORTEX_HOME/cortex_code.sqlite`).
    #[arg(long = "code-db")]
    pub code_db: Option<PathBuf>,

    /// Worker thread budget (`2 MiB` stack per thread).
    #[arg(long, default_value_t = 2)]
    pub workers: usize,

    /// Mark local LLM endpoint verified (allows `strictly_local` when requested; default false = fail-closed `cloud_llm`).
    #[arg(long = "verify-local-endpoint")]
    pub verify_local_endpoint: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RecallArgs {
    /// Natural-language or symbol search query.
    pub query: String,

    /// Workspace directory used to resolve `ws_cap.token` (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// Optional workspace sub-namespace (`<bound_ns>` or `<bound_ns>::<sub>`).
    #[arg(long)]
    pub namespace: Option<String>,

    /// Context token budget cap.
    #[arg(long = "token-budget", default_value_t = 2048)]
    pub token_budget: usize,

    /// Explicit UDS socket path override.
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Emit structured JSON response instead of raw `<cortex_context_<nonce>>` XML.
    #[arg(long)]
    pub json: bool,

    /// Indicate verified local endpoint for `CORTEX_EGRESS_MODE=strictly_local`.
    #[arg(long = "verify-local-endpoint")]
    pub verify_local_endpoint: bool,
}

#[derive(Debug, Clone, Args)]
pub struct StatusArgs {
    /// Workspace directory used to resolve `ws_cap.token` (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,

    /// Explicit UDS socket path override.
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct CiCheckArgs {
    #[arg(long, default_value_t = 1)]
    pub tier: u8,
    #[arg(long)]
    pub base: Option<String>,
    #[arg(long)]
    pub head: Option<String>,
    #[arg(long = "head-tree")]
    pub head_tree: Option<String>,
    #[arg(long = "no-ignore")]
    pub no_ignore: bool,
    #[arg(long = "ci-ephemeral")]
    pub ci_ephemeral: bool,
    #[arg(long)]
    pub offline: bool,
}

#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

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
}

#[derive(Debug, Clone, Args)]
pub struct McpStdioArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct CalibrateArgs {
    #[arg(long)]
    pub workspace: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BootstrapTarget {
    Antigravity,
    Claude,
    Cursor,
    All,
}

#[derive(Debug, Clone, Args)]
pub struct BootstrapArgs {
    #[arg(long, value_enum, default_value_t = BootstrapTarget::Antigravity)]
    pub target: BootstrapTarget,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct DecideArgs {
    #[arg(long)]
    pub title: String,
    #[arg(long)]
    pub body: String,
    #[arg(long, default_value = "two_way_door")]
    pub reversibility: String,
}

#[derive(Debug, Clone, Args)]
pub struct ApproveArgs {
    pub mutation_id: String,
}

#[derive(Debug, Clone, Args)]
pub struct OrchestrateArgs {
    #[arg(long)]
    pub runner: String,
    #[arg(long)]
    pub cmd: String,
    #[arg(long = "max-retries", default_value_t = 2)]
    pub max_retries: u8,
}

#[derive(Debug, Clone, Args)]
pub struct ToolchainArgs {
    #[command(subcommand)]
    pub action: ToolchainSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ToolchainSubcommand {
    Install {
        tool: String,
        #[arg(long, default_value = "toolchains.lock.json")]
        lockfile: PathBuf,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subcommand_policies_gate_stateless_commands() {
        let ci = Cli::try_parse_from(["cortex", "ci-check", "--tier", "1", "--no-ignore"]).unwrap();
        assert_eq!(
            ci.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroModel
        );

        let doc = Cli::try_parse_from(["cortex", "doctor"]).unwrap();
        assert_eq!(
            doc.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroModel
        );

        let pre_tool =
            Cli::try_parse_from(["cortex", "hook-agy", "pre-tool-use"]).unwrap();
        assert_eq!(
            pre_tool.command.unwrap().init_policy(),
            CommandInitPolicy::StatelessZeroModel
        );

        let serve = Cli::try_parse_from(["cortex", "serve"]).unwrap();
        assert_eq!(
            serve.command.unwrap().init_policy(),
            CommandInitPolicy::LazyStatefulAllowed
        );
    }
}
