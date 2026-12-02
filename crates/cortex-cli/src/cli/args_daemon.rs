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
    /// Summarize local hook and MCP quality telemetry from `$CORTEX_HOME/metrics.jsonl`.
    Quality {
        #[arg(long, default_value_t = 7)]
        days: u32,
        #[arg(long = "metrics-file")]
        metrics_file: Option<PathBuf>,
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

#[derive(Debug, Clone, Args)]
pub struct RelayArgs {
    #[command(subcommand)]
    pub action: RelaySubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum RelaySubcommand {
    /// Start the self-hosted HTTP/1.1 `Cortex Relay` append-only event server (`P2-A`).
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
        /// Optional maintainer signer ID from `_genesis/maintainers.toml` (`ADR-0004`).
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
        /// Optional maintainer signer ID from `_genesis/maintainers.toml` (`ADR-0004`).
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
    /// List versioned node and edge revisions scoped to the current workspace namespace (`DC-6`).
    Revisions {
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        /// Optional node UID or edge ID filter.
        #[arg(long = "entity-id")]
        entity_id: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct ConsolidateArgs {
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Minimum cosine similarity threshold for duplicate consolidation pairs (`0.0..=1.0`, default `0.85`).
    #[arg(long)]
    pub threshold: Option<f64>,
    /// Queue consolidation proposals into `pending_hitl_mutations` (`PROVISIONAL` review; blocks subagents).
    #[arg(long)]
    pub stage: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UpgradeArgs {
    /// Target workspace directory (defaults to current working directory).
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Explicit path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Explicit `$CORTEX_HOME` directory override.
    #[arg(long = "cortex-home")]
    pub cortex_home: Option<PathBuf>,
    /// Explicit `cortex serve` UDS socket path override for active-daemon safety check.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Classify all workspace changes and pending migrations without writing any files.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Adopt a legacy workspace lacking `.cortex/managed.lock.json` using embedded historical hashes.
    #[arg(long)]
    pub adopt: bool,
    /// Roll back to a verified backup under `$CORTEX_HOME/upgrades/<ws>/backups/` (with legacy `.cortex/backups/` fallback; defaults to the newest backup when omitted).
    #[arg(long, num_args = 0..=1, default_missing_value = "latest", value_name = "BACKUP_ID")]
    pub rollback: Option<String>,
    /// Explicit typed target version confirmation required for major SemVer upgrades.
    #[arg(long = "confirm-major", value_name = "VER")]
    pub confirm_major: Option<String>,
    /// Skip SQLite backup and additive schema migrations.
    #[arg(long = "skip-db")]
    pub skip_db: bool,
    /// Force online SQLite backup even when zero SQLite migrations are pending (`ADR-0018` §5).
    #[arg(long = "backup-db")]
    pub backup_db: bool,
    /// Resolve a managed template merge conflict and update `.cortex/managed.lock.json` (`ADR-0018` §3).
    #[arg(long, value_name = "REL_PATH")]
    pub resolve: Option<String>,
    /// With `--resolve`: validate and keep the current local workspace file (deletes `*.cortex-merge`).
    #[arg(long = "accept-local")]
    pub accept_local: bool,
    /// With `--resolve`: validate and promote `<REL_PATH>.cortex-merge` into `<REL_PATH>` (backed up first).
    #[arg(long = "accept-merged")]
    pub accept_merged: bool,
    /// With `--resolve`: back up and overwrite `<REL_PATH>` with the canonical template (deletes `*.cortex-merge`).
    #[arg(long = "accept-template")]
    pub accept_template: bool,
    /// Override workspace rule directive profile (`default`/`socratic` or `lean`; `ADR-0018` §2).
    #[arg(long, value_enum)]
    pub profile: Option<crate::cli::BootstrapProfile>,
    /// Enable POSIX `--oss-contributor` hook wrapper (`ADR-0018` §2).
    #[arg(long = "oss-contributor", conflicts_with = "no_oss_contributor")]
    pub oss_contributor: bool,
    /// Explicitly disable POSIX `--oss-contributor` hook wrapper (`ADR-0018` §2).
    #[arg(long = "no-oss-contributor")]
    pub no_oss_contributor: bool,
    /// Workstation-scoped binary pin stored out-of-tree in `local_prefs.json` (`ADR-0018` §2).
    #[arg(long = "pin-bin", num_args = 0..=1, default_missing_value = "auto", value_name = "PATH", conflicts_with = "no_pin_bin")]
    pub pin_bin: Option<PathBuf>,
    /// Clear workstation-scoped `pin_bin` preference and revert to `PATH`-resolved `"cortex"`.
    #[arg(long = "no-pin-bin")]
    pub no_pin_bin: bool,
    /// Stop the installed OS daemon service before applying/rolling back and restart it only on success.
    #[arg(long = "restart-service")]
    pub restart_service: bool,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ServiceArgs {
    #[command(subcommand)]
    pub action: ServiceSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ServiceSubcommand {
    /// Install macOS `launchd` LaunchAgent (`com.cortex.serve.plist`) or Linux `systemd --user` units.
    Install {
        /// Render service unit file(s) without writing to disk.
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long = "cortex-home")]
        cortex_home: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Explicit path to the `cortex` binary (defaults to current executable).
        #[arg(long)]
        bin: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Unload and remove installed `cortex serve` background service units.
    Uninstall {
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long = "cortex-home")]
        cortex_home: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect installed background service units and live daemon socket status.
    Status {
        #[arg(long = "cortex-home")]
        cortex_home: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Start the installed `cortex serve` background service (`launchd` / `systemd --user`).
    Start {
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long = "cortex-home")]
        cortex_home: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Stop the running `cortex serve` background service (`launchd` / `systemd --user`).
    Stop {
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long = "cortex-home")]
        cortex_home: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Restart the installed `cortex serve` background service (`launchd` / `systemd --user`).
    Restart {
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long = "cortex-home")]
        cortex_home: Option<PathBuf>,
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}
