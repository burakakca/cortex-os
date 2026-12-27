//! Architectural Decision Record (`cortex adr ...`) CLI argument structs (`ADR-0022` strict, zero aliases).

#![forbid(unsafe_code)]

use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use cortex_core::adr_lifecycle::AdrRevocationKind;
use cortex_core::schema::Sensitivity;
use std::path::PathBuf;

/// Starter template preset for ADR scaffolding (`standard` vs. `lightweight`; zero aliases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AdrPresetArg {
    #[value(name = "standard")]
    Standard,
    #[value(name = "lightweight")]
    Lightweight,
}

impl AdrPresetArg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Lightweight => "lightweight",
        }
    }
}

/// Explicit draft sensitivity tier for newly scaffolded `PROVISIONAL` ADRs (zero aliases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AdrDraftSensitivityArg {
    #[value(name = "local_only")]
    LocalOnly,
    #[value(name = "shareable")]
    Shareable,
    #[value(name = "public")]
    Public,
}

impl AdrDraftSensitivityArg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::Shareable => "shareable",
            Self::Public => "public",
        }
    }
}

impl From<AdrDraftSensitivityArg> for Sensitivity {
    fn from(arg: AdrDraftSensitivityArg) -> Self {
        match arg {
            AdrDraftSensitivityArg::LocalOnly => Self::LocalOnly,
            AdrDraftSensitivityArg::Shareable => Self::Shareable,
            AdrDraftSensitivityArg::Public => Self::Public,
        }
    }
}

/// Arguments for human-only `cortex adr new` scaffolding (zero aliases).
#[derive(Debug, Clone, Args)]
pub struct AdrNewArgs {
    /// Lowercase ASCII kebab-case filename slug (e.g. `storage-encryption`).
    pub slug: String,
    /// Starter MADR preset (`standard` for one-way-door decisions, `lightweight` for two-way-door).
    #[arg(long, value_enum, default_value_t = AdrPresetArg::Standard)]
    pub preset: AdrPresetArg,
    /// Optional human-readable ADR title (derived from `<slug>` when omitted).
    #[arg(long)]
    pub title: Option<String>,
    /// Explicit YAML frontmatter sensitivity classification (`shareable`, `public`, or `local_only`).
    #[arg(long, value_enum, default_value_t = AdrDraftSensitivityArg::Shareable)]
    pub sensitivity: AdrDraftSensitivityArg,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

/// Arguments for human-only `cortex adr import` staging of vanilla Nygard/MADR ADRs (zero aliases).
#[derive(Debug, Clone, Args)]
pub struct AdrImportArgs {
    /// Explicit YAML frontmatter sensitivity tier for newly staged `PROVISIONAL` ADRs (`local_only`, `shareable`, or `public`).
    #[arg(long, value_enum)]
    pub sensitivity: AdrDraftSensitivityArg,
    /// Optional workspace-confined source ADR directory (defaults to auto-discovery).
    #[arg(long)]
    pub dir: Option<PathBuf>,
    /// Preview import actions without writing any files.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

/// Canonical ADR deprecation/revocation reason taxonomy (`ADR-20261222-9807F7`, zero aliases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AdrRevocationKindArg {
    #[value(name = "superseded_by_evolution")]
    SupersededByEvolution,
    #[value(name = "failed_in_production")]
    FailedInProduction,
    #[value(name = "vetoed_security")]
    VetoedSecurity,
    #[value(name = "out_of_scope")]
    OutOfScope,
}

impl From<AdrRevocationKindArg> for AdrRevocationKind {
    fn from(arg: AdrRevocationKindArg) -> Self {
        match arg {
            AdrRevocationKindArg::SupersededByEvolution => Self::SupersededByEvolution,
            AdrRevocationKindArg::FailedInProduction => Self::FailedInProduction,
            AdrRevocationKindArg::VetoedSecurity => Self::VetoedSecurity,
            AdrRevocationKindArg::OutOfScope => Self::OutOfScope,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct AdrArgs {
    #[command(subcommand)]
    pub action: AdrSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AdrSubcommand {
    /// Stamp staged `.md` ADR files with `O_NOFOLLOW` and partial-staging (`git add -p`) protection,
    /// syncing `$CORTEX_HOME/cortex.sqlite` (or `--db <PATH>`) by default; pass `--no-db` for
    /// stateless Git-only / co-signing stamps (`StatelessZeroDb`).
    Stamp {
        /// Stamp all Git-staged `docs/adr/*.md` files (default in interactive DB-sync mode; required with `--no-db`).
        #[arg(long)]
        staged: bool,
        /// Optional maintainer signer ID from `_genesis/maintainers.toml`.
        #[arg(long)]
        signer: Option<String>,
        /// Optional Ed25519 SSH private key (or test-ring key) path to attach `cortex_sig`.
        #[arg(long = "sign-key")]
        sign_key: Option<PathBuf>,
        /// Explicitly allow intentional in-place re-stamping of a modified `HUMAN_VERIFIED` ADR.
        #[arg(long = "allow-restamp")]
        allow_restamp: bool,
        /// Stamp staged `.md` files only with strictly 0 SQLite opens and 0 `/dev/tty` prompts (`StatelessZeroDb`).
        #[arg(long = "no-db", conflicts_with = "db")]
        no_db: bool,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Scaffold a brand-new `PROVISIONAL` ADR file under `docs/adr/` exclusively (`StatelessZeroDb`).
    New(AdrNewArgs),
    /// Stage active unsealed Nygard/MADR ADRs into `docs/adr/` as `PROVISIONAL` drafts (`StatelessZeroDb`).
    Import(AdrImportArgs),
    /// Generate a collision-safe `ADR-YYYYMMDD-<6HEX>` identifier strictly read-only (`StatelessZeroDb`).
    NewId {
        /// Optional starter MADR template printed to stdout with zero disk writes.
        #[arg(long = "template", value_enum)]
        template: Option<AdrPresetArg>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Promote an external `PROVISIONAL` ADR (by UID or `.md` path) to `HUMAN_VERIFIED` after human presence check.
    Adopt {
        uid: String,
        #[arg(long, default_value = "local_only")]
        sensitivity: String,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Retired duplicate command (use `cortex adr review <UID> --deprecate`).
    #[command(hide = true)]
    Revoke {
        uid: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        /// Optional active `HUMAN_VERIFIED` or `CONSTITUTIONAL` replacement ADR/rule UID in the same namespace.
        #[arg(long = "superseded-by")]
        superseded_by: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Import an external ADR path or shallow Git URL strictly under `PROVISIONAL` quarantine.
    Add {
        source: String,
        #[arg(long = "dest-dir")]
        dest_dir: Option<PathBuf>,
        #[arg(long)]
        lockfile: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Lint ADR Markdown files for Trojan-Source Bidi chars, prompt injection, and UID format.
    Lint {
        /// Optional ADR file or directory path (auto-discovers conventional ADR dirs when omitted).
        path: Option<PathBuf>,
        /// Optional workspace-confined ADR directory path (conflicts with positional `[PATH]`).
        #[arg(long, conflicts_with = "path")]
        dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Refresh external ADRs tracked in `_cortex/adr.lock` under `PROVISIONAL` quarantine.
    Update {
        #[arg(long)]
        uid: Option<String>,
        #[arg(long = "dest-dir")]
        dest_dir: Option<PathBuf>,
        #[arg(long)]
        lockfile: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify locked ADRs against `_cortex/adr.lock` BLAKE3 digests and lint checks (`EXIT 78`).
    Audit {
        #[arg(long = "dest-dir")]
        dest_dir: Option<PathBuf>,
        #[arg(long)]
        lockfile: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Audit local ADR reality drift, dead `path_globs`, SCIP symbol drift, churn staleness,
    /// SQLite sync drift, and deterministic clause-level unit conflicts (`StatelessZeroDb`).
    Health {
        /// Exit non-zero (`EXIT 1`) when warnings are present in addition to errors.
        #[arg(long)]
        strict: bool,
        /// Audit unsealed Nygard/MADR ADRs with strictly zero DB/SCIP/host touches.
        #[arg(long, conflicts_with = "db")]
        vanilla: bool,
        /// Optional workspace-confined ADR directory path.
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Build a zero-server static HTML/JSON ADR portal (`shareable`/`public` only, `O_NOFOLLOW`).
    Site {
        #[arg(long = "out", default_value = "cortex-portal")]
        out: PathBuf,
        /// Render unsealed Nygard/MADR ADRs as `VANILLA_UNVERIFIED` with zero DB/host touches.
        #[arg(long, conflicts_with = "db")]
        vanilla: bool,
        /// Optional workspace-confined ADR directory path.
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Sign and record a domain-separated Git ADR veto (`cortex-adr-veto-v1`) on a staged or explicit ADR file.
    Veto {
        /// Explicit ADR Markdown file path (mutually exclusive with `--staged`).
        target: Option<PathBuf>,
        /// Veto staged `.md` ADR files in the Git index.
        #[arg(long)]
        staged: bool,
        /// Maintainer signer ID from `_genesis/maintainers.toml` holding an authorized veto role.
        #[arg(long)]
        signer: String,
        /// Ed25519 SSH private key path used to sign the domain-separated `cortex-adr-veto-v1` veto.
        #[arg(long = "sign-key")]
        sign_key: PathBuf,
        /// Optional concise rationale recorded with the veto signature.
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Record an ADR supersession (`--by <NEW_UID>` supersedes `<OLD_UID>`) in frontmatter and/or SQLite.
    Supersede {
        /// Superseded (older) ADR UID (e.g. `ADR-0001`).
        old_uid: String,
        /// Superseding (newer) ADR UID (e.g. `ADR-0002`).
        #[arg(long = "by")]
        by: String,
        /// Optional superseding ADR Markdown file path whose YAML `supersedes:` list is updated idempotently.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Optional maintainer signer ID from `_genesis/maintainers.toml`.
        #[arg(long)]
        signer: Option<String>,
        /// Optional Ed25519 SSH private key path to co-sign the superseding ADR or SQLite edge.
        #[arg(long = "sign-key")]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Record a non-deprecating ADR amendment (`--by <NEW_UID>` amends `<OLD_UID>`) in frontmatter and/or SQLite.
    Amend {
        /// Amended (existing active `HUMAN_VERIFIED`) ADR UID (e.g. `ADR-0001`).
        old_uid: String,
        /// Amending (newer) ADR UID (e.g. `ADR-0002`).
        #[arg(long = "by")]
        by: String,
        /// Optional amending ADR Markdown file path whose YAML `amends:` list is updated idempotently.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Optional concise amendment rationale recorded in `adr_amendments` / `audit_ledger`.
        #[arg(long)]
        reason: Option<String>,
        /// Optional maintainer signer ID from `_genesis/maintainers.toml`.
        #[arg(long)]
        signer: Option<String>,
        /// Optional Ed25519 SSH private key path to co-sign the amending ADR or SQLite amendment.
        #[arg(long = "sign-key")]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Record an ADR lifecycle review action (`--reaffirm`, `--contest`, `--resolve-contest`,
    /// `--deprecate`, `--co-sign`, or `--import-ledger`) via `/dev/tty` human confirmation.
    #[command(group(
        ArgGroup::new("review_mode")
            .required(true)
            .multiple(false)
            .args([
                "reaffirm",
                "contest",
                "resolve_contest",
                "deprecate",
                "co_sign",
                "import_ledger",
            ])
    ))]
    Review {
        /// Target ADR or decision UID (required for all modes except `--import-ledger`).
        uid: Option<String>,
        /// Reaffirm an uncontested active `HUMAN_VERIFIED` ADR and reset its review/churn anchor.
        #[arg(long, help_heading = "Lifecycle Actions")]
        reaffirm: bool,
        /// Flag an active `HUMAN_VERIFIED` ADR as contested with a mandatory `--reason`.
        #[arg(long, help_heading = "Lifecycle Actions")]
        contest: bool,
        /// Resolve an active contested `HUMAN_VERIFIED` ADR and reset its review/churn anchor.
        #[arg(long = "resolve-contest", help_heading = "Lifecycle Actions")]
        resolve_contest: bool,
        /// Deprecate a `HUMAN_VERIFIED` ADR (or attach `--superseded-by` to an already-deprecated ADR).
        #[arg(long, help_heading = "Lifecycle Actions")]
        deprecate: bool,
        /// Append a maintainer co-signature to an existing `_cortex/adr_lifecycle.json` entry without bumping revision.
        #[arg(long = "co-sign", help_heading = "Lifecycle Actions")]
        co_sign: bool,
        /// Verify and reconcile `_cortex/adr_lifecycle.json` into local SQLite and (in solo mode) write the host pin.
        #[arg(long = "import-ledger", help_heading = "Lifecycle Actions")]
        import_ledger: bool,
        /// Concise rationale (required for `--contest`, optional for `--resolve-contest` and `--deprecate`).
        #[arg(long, help_heading = "Metadata & Deprecation")]
        reason: Option<String>,
        /// Structured revocation taxonomy for `--deprecate`.
        #[arg(long, value_enum, help_heading = "Metadata & Deprecation")]
        kind: Option<AdrRevocationKindArg>,
        /// Replacement verified ADR UID linked via `SUPERSEDES` during `--deprecate`.
        #[arg(long = "superseded-by", help_heading = "Metadata & Deprecation")]
        superseded_by: Option<String>,
        /// Maintainer signer ID from `_genesis/maintainers.toml` (required in team repos).
        #[arg(long, help_heading = "Team Signing")]
        signer: Option<String>,
        /// Ed25519 SSH private key path used to sign `cortex-adr-lifecycle-v1` payloads.
        #[arg(long = "sign-key", help_heading = "Team Signing")]
        sign_key: Option<PathBuf>,
        /// Target workspace directory (defaults to current working directory).
        #[arg(long, help_heading = "Paths & Output")]
        workspace: Option<PathBuf>,
        /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
        #[arg(long, help_heading = "Paths & Output")]
        db: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long, help_heading = "Paths & Output")]
        json: bool,
    },
    /// Declare or resolve a symmetric SQLite-local `CONFLICTS_WITH` edge between two active
    /// `HUMAN_VERIFIED` Decision ADRs via `/dev/tty` human confirmation.
    Conflict(AdrConflictArgs),
}

/// Clap arguments for `cortex adr conflict <UID_A> <UID_B> (--declare | --resolve) --reason <TEXT>`.
#[derive(Debug, Clone, Args)]
#[command(group(
    ArgGroup::new("conflict_mode")
        .required(true)
        .multiple(false)
        .args(["declare", "resolve"])
))]
pub struct AdrConflictArgs {
    /// First ADR UID (case-insensitively resolved to stored exact case in workspace namespace).
    pub uid_a: String,
    /// Second ADR UID (case-insensitively resolved to stored exact case in workspace namespace).
    pub uid_b: String,
    /// Declare an active symmetric `CONFLICTS_WITH` edge between the two ADRs.
    #[arg(long)]
    pub declare: bool,
    /// Soft-deprecate (resolve) an active `CONFLICTS_WITH` edge between the two ADRs.
    #[arg(long)]
    pub resolve: bool,
    /// Mandatory rationale recorded in `edge_revisions` and governance audit log.
    #[arg(long)]
    pub reason: String,
    /// Maintainer signer ID from `_genesis/maintainers.toml` (required in team repos).
    #[arg(long)]
    pub signer: Option<String>,
    /// Ed25519 SSH private key path used to sign the `cortex-adr-conflict-v1` preimage.
    #[arg(long = "sign-key")]
    pub sign_key: Option<PathBuf>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}
