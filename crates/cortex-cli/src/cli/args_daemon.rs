//! Daemon, retrieval, status, MCP bridge, doctor, and toolchain CLI argument structs.

#![forbid(unsafe_code)]

use clap::{Args, Subcommand};
use std::path::PathBuf;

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

    /// Filter and boost memories scoped to matching workspace relative path globs (`P1-4`).
    #[arg(long = "active-path")]
    pub active_paths: Vec<String>,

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

    /// Filter and boost memories scoped to matching workspace relative path globs (`P1-4`).
    #[arg(long = "active-path")]
    pub active_paths: Vec<String>,

    /// Explicit UDS socket path override.
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long = "cortex-home")]
    pub cortex_home: Option<PathBuf>,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct McpStdioArgs {
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long = "verify-local-endpoint")]
    pub verify_local_endpoint: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ToolchainArgs {
    #[command(subcommand)]
    pub action: ToolchainSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ToolchainSubcommand {
    Install {
        tool: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long, default_value = "toolchains.lock.json")]
        lockfile: PathBuf,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        archive: Option<PathBuf>,
        #[arg(long = "dest-root")]
        dest_root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct TuiArgs {
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long = "events-db")]
    pub events_db: Option<PathBuf>,
    #[arg(long, default_value_t = 30)]
    pub days: u32,
    /// Print single ANSI-free snapshot report and exit immediately.
    #[arg(long)]
    pub snapshot: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UiArgs {
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    #[arg(long, default_value_t = 7733)]
    pub port: u16,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long = "events-db")]
    pub events_db: Option<PathBuf>,
    #[arg(long = "webauthn-store")]
    pub webauthn_store: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct StatsArgs {
    #[command(subcommand)]
    pub action: StatsSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum StatsSubcommand {
    /// Summarize FinOps token usage and deduplication savings from `events.sqlite`.
    Tokens {
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long = "events-db")]
        events_db: Option<PathBuf>,
        #[arg(long, default_value_t = 30)]
        days: u32,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct GcArgs {
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long = "events-db")]
    pub events_db: Option<PathBuf>,
    #[arg(long, default_value_t = 90)]
    pub days: u32,
    #[arg(long)]
    pub json: bool,
}
