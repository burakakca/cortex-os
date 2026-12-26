//! `cortex rules` (`lint` and `pack list|verify|install|uninstall|sign`) CLI argument structs
//! (`ADR-0004`, `ADR-0022`, `ADR-0025`).

#![forbid(unsafe_code)]

use clap::{Args, Subcommand};
use std::path::PathBuf;

/// Strictly validate a `--builtin <ID>` starter pack slug (`[a-z0-9-]`, `1..=64` ASCII chars;
/// `ADR-0025` §3.2).
pub fn parse_builtin_pack_slug(raw: &str) -> Result<String, String> {
    if cortex_core::is_valid_builtin_pack_slug(raw) {
        Ok(raw.to_string())
    } else {
        Err(format!(
            "invalid built-in pack slug `{raw}` (expected lowercase ASCII `[a-z0-9-]`, 1..=64 chars)"
        ))
    }
}

#[derive(Debug, Clone, Args)]
pub struct RulesArgs {
    #[command(subcommand)]
    pub action: RulesSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum RulesSubcommand {
    /// Statically lint `.cortex/rules/*.yml` for duplicate IDs, invalid `ast-grep` YAML, and conflicting Tier 2 targets.
    Lint {
        /// Target workspace directory (defaults to current working directory).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Explicit rules directory override.
        #[arg(long = "rules-dir")]
        rules_dir: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List, verify, install, uninstall, or sign acceptance-tested rule/ADR/critic cartridges.
    Pack {
        #[command(subcommand)]
        action: RulesPackSubcommand,
    },
}

#[derive(Debug, Clone, Subcommand)]
pub enum RulesPackSubcommand {
    /// List curated offline built-in starter packs and/or installed workspace rule packs.
    List {
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Show curated offline built-in starter packs only.
        #[arg(long)]
        builtin: bool,
        /// Show installed workspace rule packs (`_cortex/packs/`) only.
        #[arg(long)]
        installed: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify signature (required by default for external packs), run `must_catch`/`must_pass` `ast-grep` fixtures, validate bundled `.cortex-pack` cartridges, and lint ADRs.
    Verify {
        /// Path to a YAML/JSON `RulePackManifest` file (mutually exclusive with `--builtin`).
        #[arg(conflicts_with = "builtin", required_unless_present = "builtin")]
        pack: Option<PathBuf>,
        /// Curated offline built-in starter pack slug (mutually exclusive with `<PACK>`, `--require-signature`, and `--allow-unsigned`).
        #[arg(
            long,
            value_name = "ID",
            value_parser = parse_builtin_pack_slug,
            conflicts_with_all = ["pack", "require_signature", "allow_unsigned"]
        )]
        builtin: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Explicitly require a verified active maintainer signature (default behavior for external packs).
        #[arg(long = "require-signature", conflicts_with = "builtin")]
        require_signature: bool,
        /// Explicitly opt into verifying an unsigned external rule pack without `_genesis/maintainers.toml` signature verification.
        #[arg(long = "allow-unsigned", conflicts_with_all = ["require_signature", "builtin"])]
        allow_unsigned: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify (signature required by default for external packs) and install rules, `PROVISIONAL` quarantined ADRs, and optional `.cortex-pack` cartridges (`CORTEX_ORIGIN_TRACE_ID` blocked).
    Install {
        /// Path to a YAML/JSON `RulePackManifest` file (mutually exclusive with `--builtin`).
        #[arg(conflicts_with = "builtin", required_unless_present = "builtin")]
        pack: Option<PathBuf>,
        /// Curated offline built-in starter pack slug (mutually exclusive with `<PACK>`, `--require-signature`, and `--allow-unsigned`).
        #[arg(
            long,
            value_name = "ID",
            value_parser = parse_builtin_pack_slug,
            conflicts_with_all = ["pack", "require_signature", "allow_unsigned"]
        )]
        builtin: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long = "rules-dir")]
        rules_dir: Option<PathBuf>,
        #[arg(long = "adr-dir")]
        adr_dir: Option<PathBuf>,
        /// Allow overwriting existing rule, ADR, or critic-pack files (requires `/dev/tty` human PIN confirmation).
        #[arg(long)]
        force: bool,
        /// Explicitly require a verified active maintainer signature (default behavior for external packs).
        #[arg(long = "require-signature", conflicts_with = "builtin")]
        require_signature: bool,
        /// Explicitly opt into installing an unsigned external rule pack without `_genesis/maintainers.toml` signature verification.
        #[arg(long = "allow-unsigned", conflicts_with_all = ["require_signature", "builtin"])]
        allow_unsigned: bool,
        #[arg(long)]
        json: bool,
    },
    /// Safely uninstall an installed rule pack by `pack_id` (requires `/dev/tty` human PIN confirmation).
    Uninstall {
        /// Installed pack ID matching `_cortex/packs/<pack_id>.receipt.json`.
        pack_id: String,
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Override BLAKE3 digest checks when installed pack files were modified locally.
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Cryptographically sign a verified `RulePackManifest` (v1.0 or v1.1) using an Ed25519 SSH private key.
    Sign {
        /// Path to a YAML/JSON `RulePackManifest` file to sign.
        pack: PathBuf,
        /// Maintainer signer ID (validated against `_genesis/maintainers.toml` when present).
        #[arg(long)]
        signer: String,
        /// Path to the Ed25519 SSH private key used by `ssh-keygen -Y sign`.
        #[arg(long = "sign-key")]
        sign_key: PathBuf,
        /// Optional output path (defaults to updating `<PACK>` atomically in place).
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}
