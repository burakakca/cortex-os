//! Governance, contributor `init`, calibration, HITL `decide`/`approve`, team `adr`,
//! `export-rule`, `outbox`, `feedback`, and `ingest-hook` CLI argument structs.

#![forbid(unsafe_code)]

use super::args_adr::AdrDraftSensitivityArg;
use super::args_hooks::{BootstrapProfile, BootstrapTarget};
use super::args_policy::{ExternalHostPolicyArg, GitLocalWritePolicyArg};
use clap::{Args, Subcommand, ValueEnum};
use cortex_core::policy_ratchet::ConstitutionPreset;
use std::path::PathBuf;

/// Canonical repository archetype preset CLI argument (`ADR-0024` §1–§2; zero aliases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConstitutionPresetArg {
    #[value(name = "web-saas")]
    WebSaas,
    #[value(name = "systems-security")]
    SystemsSecurity,
    #[value(name = "library-sdk")]
    LibrarySdk,
    #[value(name = "data-ml")]
    DataMl,
    #[value(name = "minimal")]
    Minimal,
}

impl From<ConstitutionPresetArg> for ConstitutionPreset {
    fn from(arg: ConstitutionPresetArg) -> Self {
        match arg {
            ConstitutionPresetArg::WebSaas => Self::WebSaas,
            ConstitutionPresetArg::SystemsSecurity => Self::SystemsSecurity,
            ConstitutionPresetArg::LibrarySdk => Self::LibrarySdk,
            ConstitutionPresetArg::DataMl => Self::DataMl,
            ConstitutionPresetArg::Minimal => Self::Minimal,
        }
    }
}

#[derive(Debug, Clone, Default, Args)]
pub struct InitArgs {
    /// Zero-friction OSS contributor setup (`0` tracked-file modifications, `0` maintainer keys required).
    #[arg(long, help_heading = "Constitution & Policy")]
    pub contributor: bool,
    /// Alias for `--contributor` (`--oss-contributor`).
    #[arg(long = "oss-contributor", help_heading = "Constitution & Policy")]
    pub oss_contributor: bool,
    /// Governance rigor template (`strict`, `balanced`, or `startup`; defaults to `balanced` when `--preset` is supplied alone).
    #[arg(long, help_heading = "Constitution & Policy")]
    pub template: Option<String>,
    /// Domain archetype constitution preset (`web-saas`, `systems-security`, `library-sdk`, `data-ml`, or `minimal`; orthogonal to `--template`).
    #[arg(long, value_enum, help_heading = "Constitution & Policy")]
    pub preset: Option<ConstitutionPresetArg>,
    /// Parent policy file enforced via monotonic strictness ratchet (`PolicyControls`).
    #[arg(long = "parent-policy", help_heading = "Constitution & Policy")]
    pub parent_policy: Option<PathBuf>,
    /// Compute and write `policy.lock.json` (`BLAKE3`-sealed ratchet lockfile).
    #[arg(long = "write-policy-lock", help_heading = "Constitution & Policy")]
    pub write_policy_lock: bool,
    /// Explicitly reset an existing `policy.lock.json` instead of preserving verified `effective_controls` & `parent_controls_floor`.
    #[arg(long = "force-reset-policy", help_heading = "Constitution & Policy")]
    pub force_reset_policy: bool,
    /// Opt-in Tier-3 external non-secret host path posture (`hands-off`, `readonly-allowed`, `strict-grant-required`).
    #[arg(long = "external-host", value_enum, help_heading = "Constitution & Policy")]
    pub external_host: Option<ExternalHostPolicyArg>,
    /// Opt-in bounded local reversible Git write posture (`workspace-allowed`, `grant-required`).
    #[arg(long = "git-local-write", value_enum, help_heading = "Constitution & Policy")]
    pub git_local_write: Option<GitLocalWritePolicyArg>,
    /// Materialize native harness plugins, hooks, MCP configs, and skills in the same command (`antigravity`, `claude`, `cursor`, `opencode`, `pi`, `all`, or `gemini-legacy`).
    #[arg(long, value_enum, help_heading = "Harness Integration", conflicts_with_all = ["contributor", "oss_contributor"])]
    pub target: Option<BootstrapTarget>,
    /// Rule directive profile for `--target` bootstrap (`default`/`socratic` or `lean`; omits to inherit existing `managed.lock.json` profile).
    #[arg(long, value_enum, help_heading = "Harness Integration", requires = "target", conflicts_with_all = ["contributor", "oss_contributor"])]
    pub profile: Option<BootstrapProfile>,
    /// Install managed `.git/hooks/pre-commit` and `pre-push` governance bridges alongside `--target`.
    #[arg(long = "git-hooks", help_heading = "Harness Integration", requires = "target", conflicts_with_all = ["contributor", "oss_contributor"])]
    pub git_hooks: bool,
    /// Overwrite existing non-CORTEX `.git/hooks/*` scripts when `--git-hooks` is passed.
    #[arg(long = "force-git-hooks", help_heading = "Harness Integration", requires = "git_hooks", conflicts_with_all = ["contributor", "oss_contributor"])]
    pub force_git_hooks: bool,
    /// Wrap generated shell hook commands in POSIX `command -v cortex` fallback so teammates without `cortex` on `PATH` are not blocked.
    #[arg(
        long = "graceful-hooks",
        help_heading = "Harness Integration",
        requires = "target",
        conflicts_with_all = ["contributor", "oss_contributor", "no_graceful_hooks"]
    )]
    pub graceful_hooks: bool,
    /// Explicitly disable POSIX `command -v cortex` hook fallback (overrides inherited `managed.lock.json` profile).
    #[arg(long = "no-graceful-hooks", help_heading = "Harness Integration", requires = "target", conflicts_with_all = ["contributor", "oss_contributor"])]
    pub no_graceful_hooks: bool,
    /// Pin absolute `/.../cortex` binary path in generated MCP and hook configs (workstation-scoped).
    /// Pass bare `--pin-bin` to auto-resolve the running `cortex` executable, or `--pin-bin <PATH>`.
    #[arg(
        long = "pin-bin",
        help_heading = "Harness Integration",
        num_args = 0..=1,
        default_missing_value = "auto",
        value_name = "PATH",
        requires = "target",
        conflicts_with_all = ["contributor", "oss_contributor", "no_pin_bin"]
    )]
    pub pin_bin: Option<PathBuf>,
    /// Explicitly clear any inherited workstation-scoped `--pin-bin` preference in `local_prefs.json` and render PATH-resolved `"cortex"`.
    #[arg(long = "no-pin-bin", help_heading = "Harness Integration", requires = "target", conflicts_with_all = ["contributor", "oss_contributor"])]
    pub no_pin_bin: bool,
    /// Full-Power Setup: PIN-confirmed `scip_sensitivity: shareable` opt-in (only when unset) plus pinned `multilingual-e5-small` install. Works with any `--target` or alone on an existing repository.
    #[arg(long = "full-power", help_heading = "Full-Power Setup", conflicts_with_all = ["contributor", "oss_contributor", "no_full_power"])]
    pub full_power: bool,
    /// Skip the interactive Full-Power Setup offer shown during `--target` bootstrap.
    #[arg(long = "no-full-power", help_heading = "Full-Power Setup", conflicts_with_all = ["contributor", "oss_contributor"])]
    pub no_full_power: bool,
    /// Explicit `$CORTEX_HOME` directory override (personal profile, default SQLite store, `local_prefs.json`, and upgrade base cache).
    #[arg(long = "cortex-home", help_heading = "Paths & Output")]
    pub cortex_home: Option<PathBuf>,
    /// Target workspace directory (defaults to current working directory).
    #[arg(long, help_heading = "Paths & Output")]
    pub workspace: Option<PathBuf>,
    /// Path to `cortex.sqlite` (defaults to `$CORTEX_HOME/cortex.sqlite`).
    #[arg(long, help_heading = "Paths & Output")]
    pub db: Option<PathBuf>,
    /// Emit structured JSON output.
    #[arg(long, help_heading = "Paths & Output")]
    pub json: bool,
}

#[derive(Debug, Clone, Default, Args)]
pub struct CalibrateArgs {
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Use principal-track defaults for all 12 engineering dilemmas without interactive stdin prompts.
    #[arg(long)]
    pub defaults: bool,
    /// Comma-separated 12 answers (`A` or `B`, e.g. `A,A,A,A,A,A,A,A,A,A,A,A`).
    #[arg(long)]
    pub answers: Option<String>,
    /// Write personal ZPD profile (`$CORTEX_HOME/profile.yaml`, `0600`) without touching `_genesis/constitution.yaml`.
    #[arg(long)]
    pub personal: bool,
    /// Explicitly target workspace `_genesis/constitution.yaml` (required with `--force` in team-governed repos).
    #[arg(long)]
    pub project: bool,
    /// Override the team governance guard when updating `_genesis/constitution.yaml` with `--project`.
    #[arg(long)]
    pub force: bool,
    /// Explicitly replace existing `_genesis/constitution.yaml` `axioms` and `guardian_watch` with calibrated values (preserving `project_id` and `scip_sensitivity`).
    #[arg(long = "reset-axioms")]
    pub reset_axioms: bool,
    /// Optional `cortex.sqlite` path to immediately sync calibrated constitutional axioms into SQLite (disallowed with `--personal`).
    #[arg(long = "db")]
    pub db: Option<PathBuf>,
    /// Explicit `$CORTEX_HOME` directory override for `--personal` profile output.
    #[arg(long = "cortex-home")]
    pub cortex_home: Option<PathBuf>,
    /// Personal role/profile title for non-interactive `--personal` calibration.
    #[arg(long)]
    pub profile: Option<String>,
    /// Primary natural language tag (BCP-47, e.g. `en`, `tr`, `en-US`) for non-interactive `--personal` calibration.
    #[arg(long)]
    pub lang: Option<String>,
    /// Disable preserving English technical terms in non-interactive `--personal` calibration.
    #[arg(long = "no-preserve-english-terms")]
    pub no_preserve_english_terms: bool,
    /// Repeatable mastery domain (`<DOMAIN[:LEVEL]>`, default `SENIOR_PLUS`) for non-interactive `--personal` calibration.
    #[arg(long)]
    pub mastery: Vec<String>,
    /// Repeatable active-growth domain (`<DOMAIN[:TARGET_LEVEL]>`, default `ARCHITECT`) for non-interactive `--personal` calibration.
    #[arg(long)]
    pub growth: Vec<String>,
    /// Emit machine-readable JSON output to `stdout`.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct DecideArgs {
    #[arg(long)]
    pub title: String,
    #[arg(long)]
    pub body: String,
    #[arg(long, default_value = "two_way_door")]
    pub reversibility: String,
    #[arg(long, default_value = "local_only")]
    pub sensitivity: String,
    #[arg(long)]
    pub uid: Option<String>,
    #[arg(long)]
    pub namespace: Option<String>,
    /// Optional maintainer signer ID from `_genesis/maintainers.toml`.
    #[arg(long)]
    pub signer: Option<String>,
    /// Optional Ed25519 SSH private key path used to sign the `cortex-hitl-decide-v1` payload.
    #[arg(long = "sign-key")]
    pub sign_key: Option<PathBuf>,
    /// Optional pre-signed Ed25519 SSHSIG armor string for `cortex-hitl-decide-v1`.
    #[arg(long)]
    pub sig: Option<String>,
    /// Optional path to a `.sig` file containing Ed25519 SSHSIG armor for `cortex-hitl-decide-v1`.
    #[arg(long = "sig-file")]
    pub sig_file: Option<PathBuf>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Default, Args)]
pub struct ApproveArgs {
    pub mutation_id: String,
    #[arg(long, default_value = "local_human_cli")]
    pub reviewer: String,
    /// Optional Ed25519 SSHSIG armor string or path to a `.sig` file over canonical HITL approval payload.
    #[arg(long)]
    pub sig: Option<String>,
    /// Optional Ed25519 SSH private key path used to sign the canonical HITL approval payload via `ssh-keygen -Y sign`.
    #[arg(long = "sign-key")]
    pub sign_key: Option<PathBuf>,
    /// Optional minimum M-of-N distinct human quorum count (can ONLY raise, never lower, `_genesis/maintainers.toml` quorum).
    #[arg(long)]
    pub quorum: Option<usize>,
    #[arg(long)]
    pub note: Option<String>,
    /// Target sensitivity when promoting `PROMOTE_TEACH_RULE` (`local_only` default, `shareable`, or `public`).
    #[arg(long, default_value = "local_only")]
    pub sensitivity: String,
    /// Optional active `HUMAN_VERIFIED` rule UID in the same namespace to supersede atomically.
    #[arg(long)]
    pub supersede: Option<String>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RejectArgs {
    pub mutation_id: String,
    #[arg(long, default_value = "local_human_cli")]
    pub reviewer: String,
    #[arg(long)]
    pub reason: String,
    /// Optional maintainer signer ID from `_genesis/maintainers.toml`.
    #[arg(long)]
    pub signer: Option<String>,
    /// Optional Ed25519 SSH private key path used to sign the `cortex-hitl-reject-v1` veto payload.
    #[arg(long = "sign-key")]
    pub sign_key: Option<PathBuf>,
    /// Optional pre-signed Ed25519 SSHSIG armor string for `cortex-hitl-reject-v1`.
    #[arg(long)]
    pub sig: Option<String>,
    /// Optional path to a `.sig` file containing Ed25519 SSHSIG armor for `cortex-hitl-reject-v1`.
    #[arg(long = "sig-file")]
    pub sig_file: Option<PathBuf>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct SpecArgs {
    #[command(subcommand)]
    pub action: SpecSubcommand,
}

#[derive(Debug, Clone, Args)]
pub struct SpecToAdrArgs {
    pub spec: PathBuf,
    #[arg(long)]
    pub uid: Option<String>,
    #[arg(long = "out-dir", default_value = "docs/adr")]
    pub out_dir: PathBuf,
    #[arg(long = "path-glob")]
    pub path_globs: Vec<String>,
    /// Explicit sensitivity tier emitted in frontmatter (defaults fail-closed to `local_only`).
    #[arg(long, value_enum, default_value_t = AdrDraftSensitivityArg::LocalOnly)]
    pub sensitivity: AdrDraftSensitivityArg,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Subcommand)]
pub enum SpecSubcommand {
    /// Convert an EARS Markdown specification into a `PROVISIONAL` ADR.
    #[command(name = "to-adr")]
    ToAdr(SpecToAdrArgs),
}

#[derive(Debug, Clone, Args)]
pub struct DevcontainerArgs {
    #[command(subcommand)]
    pub action: DevcontainerSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum DevcontainerSubcommand {
    /// Generate hardened non-root SCIP devcontainer templates.
    Init {
        #[arg(long = "out-dir")]
        out_dir: Option<PathBuf>,
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct ExportRuleArgs {
    /// Verified rule or decision UID in `cortex.sqlite`.
    pub uid: String,
    /// Optional explicit output file path (`.cortex/rules/<slug>.yml` or `docs/adr/<uid>.md`).
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct OutboxArgs {
    #[command(subcommand)]
    pub action: OutboxSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum OutboxSubcommand {
    /// List queued items in `outbox_queue` (`PENDING`, `PROCESSING`, `COMPLETED`, `FAILED`, or `all`).
    List {
        #[arg(long, default_value = "PENDING")]
        status: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Mark an `outbox_queue` item resolved (`COMPLETED` or `FAILED`).
    Resolve {
        outbox_id: String,
        #[arg(long, default_value = "COMPLETED")]
        status: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct FeedbackArgs {
    /// Optional node/rule UID when recording direct `--useful` / `--noisy` signal.
    pub uid: Option<String>,
    /// Ingest dismissed/flagged SARIF `2.1.0` findings into `PROVISIONAL` `outbox_queue` / rule candidates.
    #[arg(long = "from-sarif")]
    pub from_sarif: Option<PathBuf>,
    #[arg(long)]
    pub useful: bool,
    #[arg(long)]
    pub noisy: bool,
    #[arg(long)]
    pub note: Option<String>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct IngestHookArgs {
    /// Single candidate utterance text to evaluate via U-Gate.
    #[arg(long)]
    pub text: Option<String>,
    /// [DEPRECATED in v3.9.0; scheduled for removal in v4.0.0] Ignored language hint (U-Gate is language-agnostic).
    #[arg(long)]
    pub lang: Option<String>,
    /// Read-only `.md` decision file to ingest without modifying the working-tree file.
    #[arg(long)]
    pub md: Option<PathBuf>,
    /// Verified `.jsonl` session transcript file to sync via `transcript_watermarks`.
    #[arg(long)]
    pub transcript: Option<PathBuf>,
    #[arg(long = "conversation-id")]
    pub conversation_id: Option<String>,
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub socket: Option<PathBuf>,
    #[arg(long = "origin-trace-id")]
    pub origin_trace_id: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct GrantArgs {
    #[command(subcommand)]
    pub action: GrantSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum GrantSubcommand {
    /// Approve a staged `PROVISIONAL` Tier-2 access request via physical `/dev/tty` confirmation.
    Approve {
        /// Pending request ID (e.g. `GRQ-7A4F9C2E`).
        request_id: String,
        /// Single atomic use (`<= 10m` idle cap).
        #[arg(long, help_heading = "Duration & Review")]
        once: bool,
        /// Time-bounded lease (`1m..=8h`; Tier 2B capped at `30m`).
        #[arg(long, help_heading = "Duration & Review")]
        ttl: Option<String>,
        /// Harness session-bound grant (`<= 12h` cap; Tier 2A only).
        #[arg(long, help_heading = "Duration & Review", num_args = 0..=1, default_missing_value = "")]
        session: Option<String>,
        /// Local-only standing grant with mandatory review horizon (Tier 2A only; never `GitLocalWrite`).
        #[arg(long, alias = "standing", help_heading = "Duration & Review")]
        permanent: bool,
        /// Mandatory review horizon in days for `--permanent` (`1..=90`, default `30`).
        #[arg(long = "review-days", help_heading = "Duration & Review")]
        review_days: Option<u16>,
        /// Optional maintainer signer ID from `_genesis/maintainers.toml` (for `--permanent` SSHSIG).
        #[arg(long, help_heading = "Team Signing & Risk")]
        signer: Option<String>,
        /// Optional Ed25519 SSH private key path to sign `--permanent` standing grant approval (`ssh-keygen -Y sign`).
        #[arg(long = "sign-key", help_heading = "Team Signing & Risk")]
        sign_key: Option<PathBuf>,
        /// Optional pre-signed Ed25519 SSHSIG armor string or `.sig` path for `--permanent` standing grant approval.
        #[arg(long, help_heading = "Team Signing & Risk")]
        sig: Option<String>,
        /// Explicit secret/exfiltration risk acknowledgement required for Tier-2B break-glass targets.
        #[arg(long = "ack-secret-risk", help_heading = "Team Signing & Risk")]
        ack_secret_risk: bool,
        /// Opt-in subagent read-only delegation (Tier-2A FsRead path grants only; --once or --ttl <= 2h).
        #[arg(long = "allow-subagents", help_heading = "Team Signing & Risk")]
        allow_subagents: bool,
        /// Target workspace directory (defaults to current working directory).
        #[arg(long, help_heading = "Paths & Output")]
        workspace: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long, help_heading = "Paths & Output")]
        json: bool,
    },
    /// Proactively mint a scoped Tier-2 path or bounded `--git-local` access grant via `/dev/tty`.
    Add {
        /// Canonical or workspace-relative Tier-2 path (mutually exclusive with `--git-local`).
        #[arg(long, help_heading = "Target & Scope")]
        path: Option<String>,
        /// Access mode for `--path` (`read` or `write`).
        #[arg(long, help_heading = "Target & Scope")]
        mode: Option<String>,
        /// For Tier-2A directory targets only: authorize subtree (Tier 1/0/2B still unconditionally denied).
        #[arg(long, help_heading = "Target & Scope")]
        recursive: bool,
        /// Comma-separated safe local git actions (`add,commit,branch,stash`; `--permanent` disallowed).
        #[arg(long = "git-local", help_heading = "Target & Scope")]
        git_local: Option<String>,
        /// Single atomic use (`<= 10m` idle cap).
        #[arg(long, help_heading = "Duration & Review")]
        once: bool,
        /// Time-bounded lease (`1m..=8h`; Tier 2B capped at `30m`).
        #[arg(long, help_heading = "Duration & Review")]
        ttl: Option<String>,
        /// Harness session-bound grant (`<= 12h` cap; Tier 2A only).
        #[arg(long, help_heading = "Duration & Review", num_args = 0..=1, default_missing_value = "")]
        session: Option<String>,
        /// Local-only standing grant with mandatory review horizon (Tier 2A only; never `GitLocalWrite`).
        #[arg(long, alias = "standing", help_heading = "Duration & Review")]
        permanent: bool,
        /// Mandatory review horizon in days for `--permanent` (`1..=90`, default `30`).
        #[arg(long = "review-days", help_heading = "Duration & Review")]
        review_days: Option<u16>,
        /// Optional maintainer signer ID from `_genesis/maintainers.toml` (for `--permanent` SSHSIG).
        #[arg(long, help_heading = "Team Signing & Risk")]
        signer: Option<String>,
        /// Optional Ed25519 SSH private key path to sign `--permanent` standing grant (`ssh-keygen -Y sign`).
        #[arg(long = "sign-key", help_heading = "Team Signing & Risk")]
        sign_key: Option<PathBuf>,
        /// Optional pre-signed Ed25519 SSHSIG armor string or `.sig` path for `--permanent` standing grant.
        #[arg(long, help_heading = "Team Signing & Risk")]
        sig: Option<String>,
        /// Explicit secret/exfiltration risk acknowledgement required for Tier-2B break-glass targets.
        #[arg(long = "ack-secret-risk", help_heading = "Team Signing & Risk")]
        ack_secret_risk: bool,
        /// Opt-in subagent read-only delegation (Tier-2A FsRead path grants only; --once or --ttl <= 2h).
        #[arg(long = "allow-subagents", help_heading = "Team Signing & Risk")]
        allow_subagents: bool,
        /// Optional concise justification recorded in `audit_ledger`.
        #[arg(long, help_heading = "Target & Scope")]
        reason: Option<String>,
        /// Target workspace directory (defaults to current working directory).
        #[arg(long, help_heading = "Paths & Output")]
        workspace: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long, help_heading = "Paths & Output")]
        json: bool,
    },
    /// Renew an active or overdue `--permanent` standing grant via `/dev/tty` (+ SSHSIG if maintainers active).
    Review {
        /// Standing grant ID to renew (e.g. `GRT-9B12E04A`).
        grant_id: String,
        /// Optional updated review horizon in days (`1..=90`; defaults to existing horizon).
        #[arg(long = "review-days")]
        review_days: Option<u16>,
        /// Optional maintainer signer ID from `_genesis/maintainers.toml` (when maintainers.toml is active).
        #[arg(long)]
        signer: Option<String>,
        /// Optional Ed25519 SSH private key path to sign standing grant renewal (`ssh-keygen -Y sign`).
        #[arg(long = "sign-key")]
        sign_key: Option<PathBuf>,
        /// Optional pre-signed Ed25519 SSHSIG armor string or `.sig` path for standing grant renewal.
        #[arg(long)]
        sig: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List active grants and staged pending requests for the current workspace (read-only).
    List {
        /// Show pending requests only.
        #[arg(long)]
        pending: bool,
        /// Include expired, consumed, and revoked grants.
        #[arg(long)]
        expired: bool,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Immediately revoke one grant or all active grants (`--all`) via `/dev/tty` PIN.
    Revoke {
        /// Grant ID to revoke (e.g. `GRT-9B12E04A`).
        grant_id: Option<String>,
        /// Emergency kill-switch revoking all active grants for the current workspace.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Garbage-collect expired/consumed/revoked grants and stale pending requests.
    Prune {
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Re-authenticate a legitimate PID-1 / systemd --user orphan parent session via `/dev/tty` PIN.
    #[command(name = "reauth-session")]
    ReauthSession {
        /// Live target parent process PID to attest (mutually exclusive with `--revoke`/`--revoke-all`).
        #[arg(long)]
        pid: Option<u32>,
        /// Attestation lifetime (`1m..=8h`, default `2h`; valid only with `--pid`).
        #[arg(long)]
        ttl: Option<String>,
        /// Revoke a specific re-authentication attestation ID (e.g. `REAUTH-7A4F9C2E`).
        #[arg(long)]
        revoke: Option<String>,
        /// Revoke all re-authentication attestations for the current workspace.
        #[arg(long = "revoke-all")]
        revoke_all: bool,
        /// Target workspace directory (defaults to current working directory).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}
