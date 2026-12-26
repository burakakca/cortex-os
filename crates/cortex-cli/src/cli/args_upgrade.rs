//! CLI argument structs for `cortex upgrade` and `cortex service` (`ADR-0001`, `ADR-0018`).

#![forbid(unsafe_code)]

use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Clone, Args)]
pub struct UpgradeArgs {
    /// Classify all workspace changes and pending migrations without writing any files.
    #[arg(long = "dry-run", help_heading = "Upgrade Modes & Recovery")]
    pub dry_run: bool,
    /// Adopt a legacy workspace lacking `.cortex/managed.lock.json` using embedded historical hashes.
    #[arg(long, help_heading = "Upgrade Modes & Recovery")]
    pub adopt: bool,
    /// Roll back to a verified backup under `$CORTEX_HOME/upgrades/<ws>/backups/` (with legacy `.cortex/backups/` fallback; defaults to the newest backup when omitted).
    #[arg(long, help_heading = "Upgrade Modes & Recovery", num_args = 0..=1, default_missing_value = "latest", value_name = "BACKUP_ID")]
    pub rollback: Option<String>,
    /// Explicit typed target version confirmation required for major SemVer upgrades.
    #[arg(long = "confirm-major", help_heading = "Upgrade Modes & Recovery", value_name = "VER")]
    pub confirm_major: Option<String>,
    /// Skip SQLite backup and additive schema migrations.
    #[arg(long = "skip-db", help_heading = "Upgrade Modes & Recovery")]
    pub skip_db: bool,
    /// Force online SQLite backup even when zero SQLite migrations are pending.
    #[arg(long = "backup-db", help_heading = "Upgrade Modes & Recovery")]
    pub backup_db: bool,
    /// Resolve a managed template merge conflict and update `.cortex/managed.lock.json`.
    #[arg(long, help_heading = "Conflict Resolution", value_name = "REL_PATH")]
    pub resolve: Option<String>,
    /// With `--resolve`: validate and keep the current local workspace file (deletes `*.cortex-merge`).
    #[arg(long = "accept-local", help_heading = "Conflict Resolution")]
    pub accept_local: bool,
    /// With `--resolve`: validate and promote `<REL_PATH>.cortex-merge` into `<REL_PATH>` (backed up first).
    #[arg(long = "accept-merged", help_heading = "Conflict Resolution")]
    pub accept_merged: bool,
    /// With `--resolve`: back up and overwrite `<REL_PATH>` with the canonical template (deletes `*.cortex-merge`).
    #[arg(long = "accept-template", help_heading = "Conflict Resolution")]
    pub accept_template: bool,
    /// Override workspace rule directive profile (`default`/`socratic` or `lean`).
    #[arg(long, value_enum, help_heading = "Profile & Service Options")]
    pub profile: Option<crate::cli::BootstrapProfile>,
    /// Enable POSIX `--oss-contributor` hook wrapper.
    #[arg(long = "oss-contributor", help_heading = "Profile & Service Options", conflicts_with = "no_oss_contributor")]
    pub oss_contributor: bool,
    /// Explicitly disable POSIX `--oss-contributor` hook wrapper.
    #[arg(long = "no-oss-contributor", help_heading = "Profile & Service Options")]
    pub no_oss_contributor: bool,
    /// Workstation-scoped binary pin stored out-of-tree in `local_prefs.json`.
    #[arg(long = "pin-bin", help_heading = "Profile & Service Options", num_args = 0..=1, default_missing_value = "auto", value_name = "PATH", conflicts_with = "no_pin_bin")]
    pub pin_bin: Option<PathBuf>,
    /// Clear workstation-scoped `pin_bin` preference and revert to `PATH`-resolved `"cortex"`.
    #[arg(long = "no-pin-bin", help_heading = "Profile & Service Options")]
    pub no_pin_bin: bool,
    /// Stop the installed OS daemon service before applying/rolling back and restart it only on success.
    #[arg(long = "restart-service", help_heading = "Profile & Service Options")]
    pub restart_service: bool,
    /// With `--restart-service`: atomically rewrite installed OS service unit(s) to point at the
    /// verified current `cortex` binary between stop and start.
    #[arg(long = "refresh-service-unit", help_heading = "Profile & Service Options")]
    pub refresh_service_unit: bool,
    /// Target workspace directory (defaults to current working directory).
    #[arg(long, help_heading = "Paths & Output")]
    pub workspace: Option<PathBuf>,
    /// Explicit path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long, help_heading = "Paths & Output")]
    pub db: Option<PathBuf>,
    /// Explicit `$CORTEX_HOME` directory override.
    #[arg(long = "cortex-home", help_heading = "Paths & Output")]
    pub cortex_home: Option<PathBuf>,
    /// Explicit `cortex serve` UDS socket path override for active-daemon safety check.
    #[arg(long, help_heading = "Paths & Output")]
    pub socket: Option<PathBuf>,
    /// Emit structured JSON output.
    #[arg(long, help_heading = "Paths & Output")]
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
