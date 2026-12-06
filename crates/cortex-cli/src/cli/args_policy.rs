//! `cortex policy` CLI argument structs and `PolicyControls` v1.3 posture enums
//! (`ADR-0011`, `ADR-0020`, `ADR-0021`).

#![forbid(unsafe_code)]

use clap::{Args, Subcommand, ValueEnum};
use cortex_core::policy_ratchet::{ExternalHostPolicy, GitLocalWritePolicy};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PolicyListOp {
    Add,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PolicyToggleOp {
    On,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExternalHostPolicyArg {
    #[value(name = "hands-off")]
    HandsOff,
    #[value(name = "readonly-allowed")]
    ReadonlyAllowed,
    #[value(name = "strict-grant-required")]
    StrictGrantRequired,
}

impl From<ExternalHostPolicyArg> for ExternalHostPolicy {
    fn from(arg: ExternalHostPolicyArg) -> Self {
        match arg {
            ExternalHostPolicyArg::HandsOff => Self::HandsOff,
            ExternalHostPolicyArg::ReadonlyAllowed => Self::ReadonlyAllowed,
            ExternalHostPolicyArg::StrictGrantRequired => Self::StrictGrantRequired,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GitLocalWritePolicyArg {
    #[value(name = "workspace-allowed")]
    WorkspaceAllowed,
    #[value(name = "grant-required")]
    GrantRequired,
}

impl From<GitLocalWritePolicyArg> for GitLocalWritePolicy {
    fn from(arg: GitLocalWritePolicyArg) -> Self {
        match arg {
            GitLocalWritePolicyArg::WorkspaceAllowed => Self::WorkspaceAllowed,
            GitLocalWritePolicyArg::GrantRequired => Self::GrantRequired,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub action: PolicySubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum PolicySubcommand {
    /// Inspect the verified `policy.lock.json` controls, Tier 1–3 posture, and path-policy globs.
    Show {
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Cryptographically verify `policy.lock.json`, digests, axioms, and optional `--parent-policy` floor.
    Verify {
        #[arg(long = "parent-policy")]
        parent_policy: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Re-seal `policy.lock.json` digests while preserving `effective_controls`, `hierarchy`, and `parent_controls_floor`.
    Reseal {
        #[arg(long = "parent-policy")]
        parent_policy: Option<PathBuf>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add or remove a custom protected path glob (`--tier 1` or `--tier 2a`).
    Protect {
        action: PolicyListOp,
        pattern: String,
        #[arg(long)]
        tier: String,
        #[arg(long = "parent-policy")]
        parent_policy: Option<PathBuf>,
        #[arg(long = "sign-key")]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long = "init-baseline")]
        init_baseline: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Add or remove a `.github/workflows/**` (non-`cortex-ci.yml`) default Tier-2A relaxation glob.
    #[command(name = "relax-default")]
    RelaxDefault {
        action: PolicyListOp,
        pattern: String,
        #[arg(long = "parent-policy")]
        parent_policy: Option<PathBuf>,
        #[arg(long = "sign-key")]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long = "init-baseline")]
        init_baseline: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Toggle whether `cortex ci-check` blocks (`EXIT 78`) or audits (SARIF `note`) custom `protected_paths_tier2a` hits.
    #[command(name = "ci-block-tier2a")]
    CiBlockTier2a {
        action: PolicyToggleOp,
        #[arg(long = "parent-policy")]
        parent_policy: Option<PathBuf>,
        #[arg(long = "sign-key")]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long = "init-baseline")]
        init_baseline: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Set Tier-3 external non-secret host path posture (`hands-off`, `readonly-allowed`, `strict-grant-required`; `ADR-0020`).
    #[command(name = "external-host")]
    ExternalHost {
        #[arg(value_enum)]
        mode: ExternalHostPolicyArg,
        #[arg(long = "parent-policy")]
        parent_policy: Option<PathBuf>,
        #[arg(long = "sign-key")]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long = "init-baseline")]
        init_baseline: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Set bounded local reversible Git write posture (`workspace-allowed`, `grant-required`; `ADR-0021`).
    #[command(name = "git-local-write")]
    GitLocalWrite {
        #[arg(value_enum)]
        mode: GitLocalWritePolicyArg,
        #[arg(long = "parent-policy")]
        parent_policy: Option<PathBuf>,
        #[arg(long = "sign-key")]
        sign_key: Option<PathBuf>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long = "init-baseline")]
        init_baseline: Option<String>,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Append a maintainer Ed25519 SSHSIG co-signature to `policy.lock.json.sigs` for `(base -> current)` ratchet changes.
    Sign {
        #[arg(long)]
        base: String,
        #[arg(long = "sign-key")]
        sign_key: PathBuf,
        #[arg(long)]
        workspace: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}
