//! Daemon, retrieval, status, MCP bridge, doctor, and toolchain CLI argument structs.

#![forbid(unsafe_code)]

use clap::{Args, Subcommand, ValueEnum};
use std::path::PathBuf;

/// Closed lowercase domain allowlist for `cortex lint --only` (`ADR-20261226-DFBCAB`, zero aliases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, ValueEnum)]
pub enum LintDomainArg {
    #[value(name = "adr")]
    Adr,
    #[value(name = "rules")]
    Rules,
    #[value(name = "policy")]
    Policy,
    #[value(name = "health")]
    Health,
    #[value(name = "diff")]
    Diff,
}

impl LintDomainArg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adr => "adr",
            Self::Rules => "rules",
            Self::Policy => "policy",
            Self::Health => "health",
            Self::Diff => "diff",
        }
    }
}

/// Human-only strictly read-only unified governance inbox (`SqliteOnlyZeroModel`, zero sidecars).
#[derive(Debug, Clone, Default, Args)]
pub struct InboxArgs {
    /// Target workspace directory (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Explicit `cortex.sqlite` path override (defaults to `<cortex_home>/cortex.sqlite`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Explicit `$CORTEX_HOME` directory override for grants and default SQLite resolution.
    #[arg(long = "cortex-home")]
    pub cortex_home: Option<PathBuf>,
    /// Emit structured JSON output (compact when piped, pretty on TTY).
    #[arg(long)]
    pub json: bool,
}

/// Unified read-only workspace linter (defaults to `adr`, `rules`, and `policy`).
#[derive(Debug, Clone, Args)]
pub struct LintArgs {
    /// Include read-only ADR reality-drift health audit (`cloud_llm` redacted, zero sidecars).
    #[arg(long)]
    pub health: bool,
    /// Include local working-tree diff AST and inline-suppression lint (distinct from `--base` `ci-check`).
    #[arg(long)]
    pub diff: bool,
    /// Run only selected comma-separated domain(s): `adr`, `rules`, `policy`, `health`, `diff` (max 8 items).
    #[arg(
        long = "only",
        value_delimiter = ',',
        num_args = 1,
        ignore_case = false,
        conflicts_with_all = ["all", "health", "diff"]
    )]
    pub only: Vec<LintDomainArg>,
    /// Promote warnings to non-zero exit (`EXIT 1`) across all executed domains.
    #[arg(long)]
    pub strict: bool,
    /// Run all five lint domains (`adr`, `rules`, `policy`, `health`, `diff`).
    #[arg(long)]
    pub all: bool,
    /// Emit structured JSON output (compact when piped, pretty on TTY).
    #[arg(long)]
    pub json: bool,
    /// Explicit workspace root override (human-only; forbidden in agent shells).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Explicit `cortex.sqlite` path for `--health` DB sync inspection (human-only; forbidden in agent shells).
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    /// Explicit UDS socket path (defaults to `CORTEX_SOCKET_PATH` or `~/.cortex/run/daemon.sock`).
    #[arg(long, help_heading = "Daemon Runtime")]
    pub socket: Option<PathBuf>,

    /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long, help_heading = "Daemon Runtime")]
    pub db: Option<PathBuf>,

    /// Path to `cortex_code.sqlite` (defaults to `$CORTEX_HOME/cortex_code.sqlite`).
    #[arg(long = "code-db", help_heading = "Daemon Runtime")]
    pub code_db: Option<PathBuf>,

    /// Tokio async worker thread budget (`2 MiB` stack per thread, defaults to `2`).
    #[arg(long, help_heading = "Daemon Runtime")]
    pub workers: Option<usize>,

    /// Rayon compute thread budget for neural/index operations (defaults to `RAYON_NUM_THREADS` or host cores clamped to `1..=8`).
    #[arg(long = "compute-threads", help_heading = "Daemon Runtime")]
    pub compute_threads: Option<usize>,

    /// Mark local LLM endpoint verified (allows `strictly_local` when requested; default false = fail-closed `cloud_llm`).
    #[arg(long = "verify-local-endpoint", help_heading = "Daemon Runtime")]
    pub verify_local_endpoint: bool,

    /// Spawn `cortex serve` detached into a new POSIX session (`setsid`) with a scrubbed
    /// environment, `0700` dirs, and `0600` log files (human `/dev/tty` only; blocks agent shells
    /// with `EXIT 78`). Preserves interactive Terminal/IDE TCC lineage on macOS without `launchd`.
    #[arg(long, help_heading = "Detached Session (macOS TCC / Ad-Hoc)")]
    pub detach: bool,

    /// Gracefully stop a running standalone/detached `cortex serve` daemon listening on `--socket`
    /// (human `/dev/tty` only; refuses if an OS service unit is actively managing the socket).
    #[arg(long, help_heading = "Detached Session (macOS TCC / Ad-Hoc)")]
    pub stop: bool,

    /// Paired with `--detach`: gracefully stop any running standalone/detached daemon on `--socket`
    /// (including stale binaries returning `BUILD_HASH_MISMATCH`) before spawning the new binary.
    #[arg(long, help_heading = "Detached Session (macOS TCC / Ad-Hoc)")]
    pub replace: bool,

    /// Emit structured JSON output (valid only with `--detach` or `--stop`).
    #[arg(long, help_heading = "Detached Session (macOS TCC / Ad-Hoc)")]
    pub json: bool,

    /// macOS `launchd` `Sockets` dictionary key (e.g. `Listeners`; use `cortex service` for persistent OS supervision).
    #[arg(long = "launchd-socket", help_heading = "OS Service Activation")]
    pub launchd_socket: Option<String>,

    /// Send `READY=1` to `NOTIFY_SOCKET` once the UDS listener is active (used by `systemd --user`; prefer `cortex service`).
    #[arg(long = "systemd-notify", help_heading = "OS Service Activation")]
    pub systemd_notify: bool,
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

    /// Filter and boost memories scoped to matching workspace relative path globs.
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

    /// Explicit UDS socket path override.
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Closed lowercase group allowlist for `cortex doctor --only` (`ADR-20261226-DFBCAB`, zero aliases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, ValueEnum)]
pub enum DoctorGroupArg {
    #[value(name = "env")]
    Env,
    #[value(name = "harness")]
    Harness,
    #[value(name = "governance")]
    Governance,
    #[value(name = "adr")]
    Adr,
}

impl DoctorGroupArg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::Harness => "harness",
            Self::Governance => "governance",
            Self::Adr => "adr",
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Workspace directory override (defaults to current working directory; human-only).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Override global `$CORTEX_HOME` directory (human-only).
    #[arg(long = "cortex-home")]
    pub cortex_home: Option<PathBuf>,
    /// Explicit UDS daemon socket path override (human-only).
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Run only selected comma-separated check group(s): `env`, `harness`, `governance`, `adr` (max 8 items).
    #[arg(long = "only", value_delimiter = ',', num_args = 1, ignore_case = false)]
    pub only: Vec<DoctorGroupArg>,
    /// Show full raw diagnostic detail fields on interactive terminals (never prints `local_only` or secret payloads).
    #[arg(long)]
    pub verbose: bool,
    /// Emit structured JSON output (compact when piped, pretty on TTY).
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
    /// Verify and install `SHA-256` pinned neural model artifacts (`toolchains.lock.json`).
    Install {
        /// Model ID from `toolchains.lock.json` (e.g. `multilingual-e5-small`).
        #[arg(value_name = "MODEL_ID")]
        tool: Option<String>,
        /// Install all models declared in the active lockfile.
        #[arg(long)]
        all: bool,
        #[arg(long = "include-models", hide = true)]
        include_models: bool,
        #[arg(long)]
        lockfile: Option<PathBuf>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long, hide = true)]
        archive: Option<PathBuf>,
        /// Offline local directory containing pinned model artifacts.
        #[arg(long = "from-dir", conflicts_with = "archive")]
        from_dir: Option<PathBuf>,
        #[arg(long = "dest-root")]
        dest_root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct TuiArgs {
    /// Target workspace directory (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Path to `events.sqlite` (defaults to `$CORTEX_HOME/events.sqlite`).
    #[arg(long = "events-db")]
    pub events_db: Option<PathBuf>,
    /// Rolling telemetry window in days.
    #[arg(long, default_value_t = 30)]
    pub days: u32,
    /// Print single ANSI-free snapshot report and exit immediately.
    #[arg(long)]
    pub snapshot: bool,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UiArgs {
    /// Loopback bind address (`127.0.0.1`, `localhost`, or `::1`).
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Local TCP port for the embedded web console.
    #[arg(long, default_value_t = 7733)]
    pub port: u16,
    /// Target workspace directory (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Path to `events.sqlite` (defaults to `$CORTEX_HOME/events.sqlite`).
    #[arg(long = "events-db")]
    pub events_db: Option<PathBuf>,
    /// Override WebAuthn credentials store file path.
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
        /// Target workspace directory (defaults to current working directory).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
        #[arg(long)]
        db: Option<PathBuf>,
        /// Path to `events.sqlite` (defaults to `$CORTEX_HOME/events.sqlite`).
        #[arg(long = "events-db")]
        events_db: Option<PathBuf>,
        /// Rolling lookback window in days.
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Summarize local hook and MCP quality telemetry from `$CORTEX_HOME/metrics.jsonl`.
    Quality {
        /// Rolling lookback window in days.
        #[arg(long, default_value_t = 7)]
        days: u32,
        /// Override local `metrics.jsonl` path.
        #[arg(long = "metrics-file")]
        metrics_file: Option<PathBuf>,
        /// Filter events to records emitted by the current `cortex` build version.
        #[arg(long = "since-current-build")]
        since_current_build: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct GcArgs {
    /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Path to `events.sqlite` (defaults to `$CORTEX_HOME/events.sqlite`).
    #[arg(long = "events-db")]
    pub events_db: Option<PathBuf>,
    /// Event retention window in days before pruning.
    #[arg(long, default_value_t = 90)]
    pub days: u32,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RelayArgs {
    #[command(subcommand)]
    pub action: RelaySubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum RelaySubcommand {
    /// Start the self-hosted HTTP/1.1 `Cortex Relay` append-only event server.
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 7744)]
        port: u16,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long = "allow-non-loopback")]
        allow_non_loopback: bool,
        /// Deprecated: per-project bearer token spec (`project_id=secret`) on CLI argv.
        /// Prefer `--token-file` (0600) or `CORTEX_RELAY_TOKENS`.
        #[arg(long = "token")]
        tokens: Vec<String>,
        /// Path to a `0600` non-symlink file with newline-separated `project_id=secret` specs.
        #[arg(long = "token-file")]
        token_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct SyncArgs {
    #[command(subcommand)]
    pub action: SyncSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum SyncSubcommand {
    /// Push `shareable`/`public` nodes to a `Cortex Relay` as signed / E2EE events (`local_only` forbidden).
    Push {
        #[arg(long = "relay")]
        relay_url: String,
        #[arg(long)]
        project_id: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        keyring: Option<PathBuf>,
        #[arg(long = "key-id")]
        key_id: Option<String>,
        #[arg(long)]
        uid: Option<String>,
        /// Optional maintainer signer ID from `_genesis/maintainers.toml`.
        #[arg(long)]
        signer: Option<String>,
        /// Optional Ed25519 SSH private key path used to sign pushed relay event(s).
        #[arg(long = "sign-key")]
        sign_key: Option<PathBuf>,
        /// Sign a domain-separated `cortex-adr-veto-v1` veto signature instead of an approval.
        #[arg(long)]
        veto: bool,
        #[arg(long)]
        json: bool,
    },
    /// Pull cursor events from `Cortex Relay`, verify signatures, and re-embed locally.
    Pull {
        #[arg(long = "relay")]
        relay_url: String,
        #[arg(long)]
        project_id: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        keyring: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        since: i64,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Cryptographically shred a DEK (`crypto-shredding`) and publish a `RedactedTombstone`.
    Shred {
        #[arg(long = "relay")]
        relay_url: String,
        #[arg(long)]
        project_id: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        keyring: Option<PathBuf>,
        #[arg(long = "key-id")]
        key_id: String,
        #[arg(long)]
        uid: String,
        /// Optional maintainer signer ID from `_genesis/maintainers.toml`.
        #[arg(long)]
        signer: Option<String>,
        /// Optional Ed25519 SSH private key path used to sign the published `RedactedTombstone`.
        #[arg(long = "sign-key")]
        sign_key: Option<PathBuf>,
        /// Sign a domain-separated `cortex-adr-veto-v1` veto signature instead of an approval.
        #[arg(long)]
        veto: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub action: AuditSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AuditSubcommand {
    /// Verify `BLAKE3` hash-chained integrity of `audit_ledger` in `events.sqlite` (`EXIT 78` on tamper).
    Verify {
        #[arg(long = "events-db")]
        events_db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify and export `audit_ledger` entries as SIEM-ready JSONL via `O_NOFOLLOW`.
    Export {
        #[arg(long = "out")]
        out: PathBuf,
        #[arg(long = "events-db")]
        events_db: Option<PathBuf>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// List versioned node and edge revisions scoped to the current workspace namespace.
    Revisions {
        /// Target workspace directory (defaults to current working directory).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional node UID or edge ID filter.
        #[arg(long = "entity-id")]
        entity_id: Option<String>,
        /// Maximum number of revisions to return.
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct ConsolidateArgs {
    /// Target workspace directory (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Minimum cosine similarity threshold for duplicate consolidation pairs (`0.0..=1.0`, default `0.85`).
    #[arg(long)]
    pub threshold: Option<f64>,
    /// Queue duplicate, expired-horizon, and stale-provisional proposals into `pending_hitl_mutations` (never stages shadow candidates; blocks subagents).
    #[arg(long)]
    pub stage: bool,
    /// Explicitly stage selected active unpromoted shadow candidate IDs into `pending_hitl_mutations` (max `16` per run; repeatable or comma-separated; blocks subagents).
    #[arg(
        long = "stage-shadow",
        value_name = "CANDIDATE_ID",
        value_delimiter = ',',
        num_args = 1..
    )]
    pub stage_shadow: Vec<String>,
    /// Show every uncorroborated single-hit shadow candidate in human stdout instead of a compact preview.
    #[arg(long = "all-shadow")]
    pub all_shadow: bool,
    /// Inspect full untruncated text and provenance metadata for one shadow candidate (read-only, zero model load).
    #[arg(
        long = "show-shadow",
        value_name = "CANDIDATE_ID",
        conflicts_with_all = ["stage", "stage_shadow", "dismiss_shadow", "all_shadow", "threshold"]
    )]
    pub show_shadow: Option<String>,
    /// Explicitly dismiss (delete) selected active unpromoted shadow candidate IDs (max `16` per run; repeatable or comma-separated; zero model load; blocks subagents).
    #[arg(
        long = "dismiss-shadow",
        value_name = "CANDIDATE_ID",
        value_delimiter = ',',
        num_args = 1..,
        conflicts_with_all = ["stage", "stage_shadow", "show_shadow", "all_shadow", "threshold"]
    )]
    pub dismiss_shadow: Vec<String>,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

pub use crate::cli::args_upgrade::{ServiceArgs, ServiceSubcommand, UpgradeArgs};
