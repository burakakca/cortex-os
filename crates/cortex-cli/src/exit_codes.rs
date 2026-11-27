//! Canonical exit codes (`0`, `1`, `64..81`) shared across `cortex` CLI subcommands,
//! CI workflows, and external isolation wrappers (DevOps §5.5 & Mimari §7.2).

pub const EXIT_OK: u8 = 0;

/// Blocking architectural, AST policy, route-guard, or SCIP reachability violation in `ci-check` / `synthesize-rule`.
pub const EXIT_CI_VIOLATION: u8 = 1;

/// `.git/shallow` detected or invalid CLI flag / architecture (`EX_USAGE`).
pub const CORTEX_ERR_SHALLOW_REPO: u8 = 64;
/// Alias for CLI argument / usage errors sharing canonical code `64`.
pub const CLI_USAGE_ERROR: u8 = 64;

/// Supported project manifest (`Cargo.toml`, `tsconfig.json`, `pyproject.toml`, `go.mod`) missing.
pub const CORTEX_ERR_NO_PROJECT_MARKER: u8 = 65;

/// Nested macOS XNU Seatbelt invocation rejected (`EX_OSERR`); requires `launchd` `cortex serve`.
pub const XNU_NESTED_SEATBELT: u8 = 71;

/// Downloaded toolchain archive `SHA-256` did not match `toolchains.lock.json` (`EX_IOERR`, fail-closed).
pub const CORTEX_ERR_CHECKSUM_MISMATCH: u8 = 74;

/// UDS IPC `HELLO` protocol / version / model mismatch (`EX_PROTOCOL`).
pub const CORTEX_ERR_IPC_PROTOCOL: u8 = 76;

/// Workstation isolation (`bwrap`+`OverlayFS` / `fuse-overlayfs`) or capability unavailable (`EX_NOPERM`).
pub const CORTEX_ERR_SANDBOX_UNAVAILABLE: u8 = 77;

/// Protected `--base` governance, plugin, workflow, or `.env*` path modified without approval.
pub const POLICY_TAMPER_DETECTED: u8 = 78;

/// Unapproved inline `// cortex-ignore` or `// ast-grep-ignore` suppression added in PR diff.
pub const SUPPRESSION_BYPASS_REQUIRES_APPROVAL: u8 = 79;

/// Inline suppression comment caught in `cortex orchestrate` snapshot diff; routed to human review.
pub const HITL_BYPASS_REVIEW: u8 = 80;

/// `cortex orchestrate` circuit breaker tripped after `1 + max_retries` failed verification rounds.
pub const NEEDS_HUMAN_INTERVENTION: u8 = 81;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CanonicalExitCode {
    Ok = EXIT_OK,
    CiViolation = EXIT_CI_VIOLATION,
    ShallowRepoOrUsage = CORTEX_ERR_SHALLOW_REPO,
    NoProjectMarker = CORTEX_ERR_NO_PROJECT_MARKER,
    XnuNestedSeatbelt = XNU_NESTED_SEATBELT,
    ChecksumMismatch = CORTEX_ERR_CHECKSUM_MISMATCH,
    IpcProtocolError = CORTEX_ERR_IPC_PROTOCOL,
    SandboxUnavailable = CORTEX_ERR_SANDBOX_UNAVAILABLE,
    PolicyTamperDetected = POLICY_TAMPER_DETECTED,
    SuppressionBypassRequiresApproval = SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
    HitlBypassReview = HITL_BYPASS_REVIEW,
    NeedsHumanIntervention = NEEDS_HUMAN_INTERVENTION,
}

impl CanonicalExitCode {
    #[inline]
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::CiViolation => "EXIT_CI_VIOLATION",
            Self::ShallowRepoOrUsage => "CORTEX_ERR_SHALLOW_REPO",
            Self::NoProjectMarker => "CORTEX_ERR_NO_PROJECT_MARKER",
            Self::XnuNestedSeatbelt => "XNU_NESTED_SEATBELT",
            Self::ChecksumMismatch => "CORTEX_ERR_CHECKSUM_MISMATCH",
            Self::IpcProtocolError => "CORTEX_ERR_IPC_PROTOCOL",
            Self::SandboxUnavailable => "CORTEX_ERR_SANDBOX_UNAVAILABLE",
            Self::PolicyTamperDetected => "POLICY_TAMPER_DETECTED",
            Self::SuppressionBypassRequiresApproval => "SUPPRESSION_BYPASS_REQUIRES_APPROVAL",
            Self::HitlBypassReview => "HITL_BYPASS_REVIEW",
            Self::NeedsHumanIntervention => "NEEDS_HUMAN_INTERVENTION",
        }
    }

    pub const fn from_u8(code: u8) -> Option<Self> {
        match code {
            EXIT_OK => Some(Self::Ok),
            EXIT_CI_VIOLATION => Some(Self::CiViolation),
            CORTEX_ERR_SHALLOW_REPO => Some(Self::ShallowRepoOrUsage),
            CORTEX_ERR_NO_PROJECT_MARKER => Some(Self::NoProjectMarker),
            XNU_NESTED_SEATBELT => Some(Self::XnuNestedSeatbelt),
            CORTEX_ERR_CHECKSUM_MISMATCH => Some(Self::ChecksumMismatch),
            CORTEX_ERR_IPC_PROTOCOL => Some(Self::IpcProtocolError),
            CORTEX_ERR_SANDBOX_UNAVAILABLE => Some(Self::SandboxUnavailable),
            POLICY_TAMPER_DETECTED => Some(Self::PolicyTamperDetected),
            SUPPRESSION_BYPASS_REQUIRES_APPROVAL => Some(Self::SuppressionBypassRequiresApproval),
            HITL_BYPASS_REVIEW => Some(Self::HitlBypassReview),
            NEEDS_HUMAN_INTERVENTION => Some(Self::NeedsHumanIntervention),
            _ => None,
        }
    }
}

impl From<CanonicalExitCode> for std::process::ExitCode {
    fn from(value: CanonicalExitCode) -> Self {
        std::process::ExitCode::from(value.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_exit_codes_match_frozen_table() {
        assert_eq!(EXIT_OK, 0);
        assert_eq!(EXIT_CI_VIOLATION, 1);
        assert_eq!(CORTEX_ERR_SHALLOW_REPO, 64);
        assert_eq!(CORTEX_ERR_NO_PROJECT_MARKER, 65);
        assert_eq!(XNU_NESTED_SEATBELT, 71);
        assert_eq!(CORTEX_ERR_CHECKSUM_MISMATCH, 74);
        assert_eq!(CORTEX_ERR_IPC_PROTOCOL, 76);
        assert_eq!(CORTEX_ERR_SANDBOX_UNAVAILABLE, 77);
        assert_eq!(POLICY_TAMPER_DETECTED, 78);
        assert_eq!(SUPPRESSION_BYPASS_REQUIRES_APPROVAL, 79);
        assert_eq!(HITL_BYPASS_REVIEW, 80);
        assert_eq!(NEEDS_HUMAN_INTERVENTION, 81);
        assert_eq!(
            CanonicalExitCode::from_u8(1),
            Some(CanonicalExitCode::CiViolation)
        );
        assert_eq!(CanonicalExitCode::CiViolation.symbol(), "EXIT_CI_VIOLATION");

        for code in [0u8, 1, 64, 65, 71, 74, 76, 77, 78, 79, 80, 81] {
            let parsed = CanonicalExitCode::from_u8(code).expect("canonical code must parse");
            assert_eq!(parsed.code(), code);
            assert!(!parsed.symbol().is_empty());
        }
    }
}
