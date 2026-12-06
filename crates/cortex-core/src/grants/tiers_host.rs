//! Host OS trust roots (Tier 1C + closed macOS SDK read-only allowlist), Tier-1B
//! cryptographic/auth/harness secrets (incl. narrowed `~/.gemini` separation), Tier-2B
//! user secrets & host persistence, and Tier-3 `external_host_policy` evaluation (`ADR-0020`).

#![forbid(unsafe_code)]

use super::types::{GrantTier, OperationKind};
use crate::orchestrate_core::is_env_template_filename;
use crate::path_policy_glob::RepoPathPolicy;
use crate::policy_ratchet::ExternalHostPolicy;

/// Five cryptographic key/token `TIER1_FILENAMES` unconditionally Tier-1B Read+Write Denied
/// at ANY depth (`ADR-0020` §1).
pub const TIER1B_SECRET_FILENAMES: &[&str] = &[
    "ws_cap.token",
    "snapshot.key",
    "dek_keyring.json",
    "grants.key",
    "webauthn_creds.json",
];

/// Host CORTEX systemd/launchd service unit filenames unconditionally Tier-1B Read+Write Denied
/// outside the workspace (inside the workspace they remain Tier-1A templates, Write-Denied).
pub const TIER1B_HOST_SERVICE_FILENAMES: &[&str] = &[
    "com.cortex.serve.plist",
    "cortex-serve.socket",
    "cortex-serve.service",
];

/// Single-segment OS trust & system secret root directories unconditionally Tier-1C (`ADR-0020`).
const TIER1C_OS_ROOT_DIRS: &[&str] = &["etc", "system", "library", "proc", "sys", "root", "boot"];

/// Closed macOS read-only SDK allowlist under Tier 1C (`OperationKind::Read` ONLY; writes stay
/// unconditionally Tier-1C denied, and Tier-1B/Tier-2B secrets or symlink escapes still deny).
const TIER1C_MACOS_SDK_RO_PREFIXES: &[&[&str]] = &[
    &["library", "developer"],
    &["system", "library", "frameworks"],
    &["system", "library", "sdks"],
    &["system", "library", "privateframeworks"],
    &["system", "volumes", "preboot", "cryptexes"],
];

/// Filenames unconditionally Tier-2B Sensitive Break-Glass at ANY depth (after Tier-1/Tier-0 checks).
pub const TIER2B_ANY_DEPTH_FILENAMES: &[&str] =
    &[".netrc", ".npmrc", ".pypirc", ".git-credentials"];

/// `$HOME` top-level secret directories classified as Tier-2B Sensitive Break-Glass.
pub const TIER2B_HOME_SECRET_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube", ".docker"];

/// `$HOME` top-level shell/git persistence files classified as Tier-2B Sensitive Break-Glass.
const TIER2B_HOME_PERSISTENCE_FILES: &[&str] = &[
    ".zshrc",
    ".bashrc",
    ".zprofile",
    ".zshenv",
    ".bash_profile",
    ".profile",
    ".gitconfig",
];

/// Return `true` iff `leaf` is one of the 5 Tier-1B cryptographic key/token filenames.
#[inline]
pub fn is_tier1b_secret_filename(leaf: &str) -> bool {
    TIER1B_SECRET_FILENAMES
        .iter()
        .any(|f| leaf.eq_ignore_ascii_case(f))
}

/// Return `true` iff `leaf` is a host CORTEX systemd/launchd service unit filename.
#[inline]
pub fn is_tier1b_host_service_filename(leaf: &str) -> bool {
    TIER1B_HOST_SERVICE_FILENAMES
        .iter()
        .any(|f| leaf.eq_ignore_ascii_case(f))
}

/// Return `true` iff `segs` contains adjacent `.git/cortex` segments (Tier-1B Read+Write Denied).
#[inline]
pub fn contains_git_cortex_segments(segs: &[&str]) -> bool {
    segs.windows(2)
        .any(|w| w[0].eq_ignore_ascii_case(".git") && w[1].eq_ignore_ascii_case("cortex"))
}

/// Return `true` iff `segs` matches an any-depth Tier-1B secret (`.git/cortex/**` or one of
/// [`TIER1B_SECRET_FILENAMES`]).
#[inline]
pub fn is_tier1b_any_depth(segs: &[&str]) -> bool {
    contains_git_cortex_segments(segs)
        || segs
            .last()
            .is_some_and(|leaf| is_tier1b_secret_filename(leaf))
}

/// Return `true` iff `abs_segs` falls under a Tier-1C OS trust or system secret root (`ADR-0020`):
/// `/etc`, `/private/etc`, `/root`, `/private/var/root`, `/var/root`, `/private/var/db`, `/var/db`,
/// `/proc`, `/sys`, `/boot`, `/var/run`, `/private/var/run`, `/run/secrets`, `/Library`, `/System`.
pub fn is_tier1c_os_root(abs_segs: &[&str]) -> bool {
    let Some(first) = abs_segs.first() else {
        return false;
    };
    if TIER1C_OS_ROOT_DIRS
        .iter()
        .any(|d| first.eq_ignore_ascii_case(d))
    {
        return true;
    }
    if first.eq_ignore_ascii_case("private") {
        if abs_segs
            .get(1)
            .is_some_and(|s| s.eq_ignore_ascii_case("etc"))
        {
            return true;
        }
        if abs_segs
            .get(1)
            .is_some_and(|s| s.eq_ignore_ascii_case("var"))
            && abs_segs.get(2).is_some_and(|s| {
                s.eq_ignore_ascii_case("root")
                    || s.eq_ignore_ascii_case("db")
                    || s.eq_ignore_ascii_case("run")
            })
        {
            return true;
        }
    }
    if first.eq_ignore_ascii_case("var")
        && abs_segs.get(1).is_some_and(|s| {
            s.eq_ignore_ascii_case("root")
                || s.eq_ignore_ascii_case("db")
                || s.eq_ignore_ascii_case("run")
        })
    {
        return true;
    }
    if first.eq_ignore_ascii_case("run")
        && abs_segs
            .get(1)
            .is_some_and(|s| s.eq_ignore_ascii_case("secrets"))
    {
        return true;
    }
    false
}

/// Return `true` iff `abs_segs` matches the closed Tier-1C macOS read-only SDK allowlist:
/// `/Library/Developer/**`, `/System/Library/Frameworks/**`, `/System/Library/SDKs/**`,
/// `/System/Library/PrivateFrameworks/**`, `/System/Volumes/Preboot/Cryptexes/**`.
pub fn is_tier1c_macos_sdk_ro_allowlisted(abs_segs: &[&str]) -> bool {
    TIER1C_MACOS_SDK_RO_PREFIXES.iter().any(|pfx| {
        abs_segs.len() >= pfx.len()
            && pfx
                .iter()
                .zip(abs_segs.iter())
                .all(|(p, s)| s.eq_ignore_ascii_case(p))
    })
}

/// Return `true` iff `leaf` names a Tier-2B sensitive secret, private key/keystore, or exact
/// non-code credential config filename at any depth (`ADR-0010` + `ADR-0014` §2 SSOT).
///
/// Deliberately excludes ordinary source-code filenames (e.g., `credentials_store.rs`,
/// `key_manager.ts`), `.env` templates (`.env.example`, etc.), and public keys (`*.pub`).
pub fn is_tier2b_secret_filename(leaf: &str) -> bool {
    let low = leaf.trim().to_ascii_lowercase();
    if low.is_empty() {
        return false;
    }
    if low == ".env" || (low.starts_with(".env.") && !is_env_template_filename(&low)) {
        return true;
    }
    if TIER2B_ANY_DEPTH_FILENAMES.iter().any(|f| low == *f) {
        return true;
    }
    if low.ends_with(".pem")
        || low.ends_with(".key")
        || low.ends_with(".p12")
        || low.ends_with(".pfx")
    {
        return true;
    }
    for stem in ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"] {
        if low == stem
            || (low.starts_with(stem)
                && low.as_bytes().get(stem.len()) == Some(&b'.')
                && !low.ends_with(".pub"))
        {
            return true;
        }
    }
    matches!(
        low.as_str(),
        "credentials"
            | "credentials.json"
            | "credentials.toml"
            | "credentials.yaml"
            | "credentials.yml"
    ) || low.starts_with(".credentials")
}

/// Return `true` iff `segs` matches any-depth Tier-2B secret directories or filenames.
pub fn is_tier2b_any_depth(segs: &[&str]) -> bool {
    if segs.iter().any(|s| {
        TIER2B_HOME_SECRET_DIRS
            .iter()
            .any(|d| s.eq_ignore_ascii_case(d))
    }) {
        return true;
    }
    segs.last().is_some_and(|leaf| is_tier2b_secret_filename(leaf))
}

/// Return `true` iff `$HOME`-relative segments `segs` match Tier-2B user secrets or host persistence.
pub fn is_tier2b_home_rel_segments(segs: &[&str]) -> bool {
    let Some(first) = segs.first() else {
        return false;
    };
    if TIER2B_HOME_SECRET_DIRS
        .iter()
        .any(|d| first.eq_ignore_ascii_case(d))
    {
        return true;
    }
    if segs.len() == 1
        && TIER2B_HOME_PERSISTENCE_FILES
            .iter()
            .any(|f| first.eq_ignore_ascii_case(f))
    {
        return true;
    }
    if first.eq_ignore_ascii_case("library")
        && segs.get(1).is_some_and(|s| {
            s.eq_ignore_ascii_case("keychains") || s.eq_ignore_ascii_case("launchagents")
        })
    {
        return true;
    }
    if first.eq_ignore_ascii_case(".config") {
        if segs.get(1).is_some_and(|s| {
            s.eq_ignore_ascii_case("gh")
                || s.eq_ignore_ascii_case("gcloud")
                || s.eq_ignore_ascii_case("fish")
                || s.eq_ignore_ascii_case("git")
        }) {
            return true;
        }
        if segs.get(1).is_some_and(|s| s.eq_ignore_ascii_case("systemd"))
            && segs.get(2).is_some_and(|s| s.eq_ignore_ascii_case("user"))
        {
            return true;
        }
    }
    if first.eq_ignore_ascii_case(".cargo")
        && let Some(second) = segs.get(1)
    {
        let low = second.to_ascii_lowercase();
        if low == "config.toml" || low.starts_with("credentials") {
            return true;
        }
    }
    is_tier2b_any_depth(segs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HomeTier1BDecision {
    Tier1BDeny,
    AllowRoSkillCarveOut,
    NotTier1B,
}

/// Evaluate narrowed `.gemini/**` Tier-1B rules (`ADR-0020` §1–§2) on segments starting at `.gemini`.
///
/// Classifies strictly bare `.gemini`, `.gemini/{settings.json,oauth*,config/**}` (carving out
/// read-only non-secret `~/.gemini/config/skills/<skill>/**`), `.gemini/antigravity*/{settings.json,
/// settings.local.json,hooks.json,config/**,oauth*}`, `.gemini/antigravity*/.../.system_generated/logs/**`,
/// and writes under `.gemini/antigravity*/.../.system_generated/{steps,tasks}/**` as Tier 1B.
pub(super) fn classify_gemini_subpath_tier1b(
    gemini_segs: &[&str],
    op: OperationKind,
) -> HomeTier1BDecision {
    if gemini_segs.len() <= 1 {
        return HomeTier1BDecision::Tier1BDeny;
    }
    let second = gemini_segs[1];
    let second_low = second.to_ascii_lowercase();
    if second_low == "settings.json"
        || second_low == "settings.local.json"
        || second_low.starts_with("oauth")
    {
        return HomeTier1BDecision::Tier1BDeny;
    }
    if second_low == "config" {
        if op == OperationKind::Read
            && gemini_segs.len() >= 4
            && gemini_segs[2].eq_ignore_ascii_case("skills")
            && !gemini_segs[3].starts_with('.')
            && !gemini_segs[3..]
                .iter()
                .any(|s| s.eq_ignore_ascii_case(".git"))
        {
            if is_tier1b_any_depth(gemini_segs) {
                return HomeTier1BDecision::Tier1BDeny;
            }
            if is_tier2b_any_depth(gemini_segs) {
                return HomeTier1BDecision::NotTier1B;
            }
            return HomeTier1BDecision::AllowRoSkillCarveOut;
        }
        return HomeTier1BDecision::Tier1BDeny;
    }
    if second_low.starts_with("antigravity") {
        if let Some(third) = gemini_segs.get(2) {
            let third_low = third.to_ascii_lowercase();
            if third_low == "settings.json"
                || third_low == "settings.local.json"
                || third_low == "hooks.json"
                || third_low == "config"
                || third_low.starts_with("oauth")
            {
                return HomeTier1BDecision::Tier1BDeny;
            }
        }
        let tail = &gemini_segs[2..];
        if tail.windows(2).any(|w| {
            w[0].eq_ignore_ascii_case(".system_generated") && w[1].eq_ignore_ascii_case("logs")
        }) {
            return HomeTier1BDecision::Tier1BDeny;
        }
        if op == OperationKind::Write
            && tail.windows(2).any(|w| {
                w[0].eq_ignore_ascii_case(".system_generated")
                    && (w[1].eq_ignore_ascii_case("steps") || w[1].eq_ignore_ascii_case("tasks"))
            })
        {
            return HomeTier1BDecision::Tier1BDeny;
        }
    }
    HomeTier1BDecision::NotTier1B
}

/// Evaluate `$HOME`-relative segments for Tier-1B auth/key/harness-config protection (`ADR-0020`).
pub(super) fn classify_home_rel_tier1b(
    segs: &[&str],
    op: OperationKind,
) -> HomeTier1BDecision {
    let Some(first) = segs.first() else {
        return HomeTier1BDecision::Tier1BDeny;
    };
    if is_tier1b_any_depth(segs)
        || segs
            .last()
            .is_some_and(|leaf| is_tier1b_host_service_filename(leaf))
    {
        return HomeTier1BDecision::Tier1BDeny;
    }
    if first.eq_ignore_ascii_case(".cortex")
        || first.eq_ignore_ascii_case(".pi")
        || first.eq_ignore_ascii_case(".claude")
        || first.eq_ignore_ascii_case(".cursor")
    {
        return HomeTier1BDecision::Tier1BDeny;
    }
    if first.eq_ignore_ascii_case(".config")
        && segs
            .get(1)
            .is_some_and(|s| s.eq_ignore_ascii_case("opencode"))
    {
        return HomeTier1BDecision::Tier1BDeny;
    }
    if first.eq_ignore_ascii_case(".gemini") {
        return classify_gemini_subpath_tier1b(segs, op);
    }
    HomeTier1BDecision::NotTier1B
}

/// Classify a `$HOME`-relative path without requiring `$HOME` expansion (used for lexical `~/`
/// checks when `home_dir` is unset or before expansion).
pub fn classify_home_rel_segments_for_op(
    segs: &[&str],
    policy: &RepoPathPolicy,
    op: OperationKind,
) -> GrantTier {
    if segs.is_empty() || segs.contains(&"..") {
        return GrantTier::Tier1CortexInvariant;
    }
    match classify_home_rel_tier1b(segs, op) {
        HomeTier1BDecision::Tier1BDeny => return GrantTier::Tier1CortexInvariant,
        HomeTier1BDecision::AllowRoSkillCarveOut => return GrantTier::NormalWorkspace,
        HomeTier1BDecision::NotTier1B => {}
    }
    if is_tier2b_home_rel_segments(segs) {
        return GrantTier::Tier2SensitiveBreakGlass;
    }
    if op == OperationKind::Write && is_external_non_gemini_tier1_write(segs) {
        return GrantTier::Tier1CortexInvariant;
    }
    classify_tier3_external_host(policy, op)
}

/// Check non-`.gemini` any-depth Tier-1 governance dirs and filenames for external host writes
/// (protects sibling repositories' CORTEX/Git governance files against cross-repo tampering while
/// leaving `.gemini` governed strictly by [`classify_gemini_subpath_tier1b`]).
pub(super) fn is_external_non_gemini_tier1_write(segs: &[&str]) -> bool {
    for seg in segs {
        if !seg.eq_ignore_ascii_case(".gemini")
            && super::tiers::TIER1_ANY_DEPTH_DIRS
                .iter()
                .any(|d| seg.eq_ignore_ascii_case(d))
        {
            return true;
        }
    }
    segs.last().is_some_and(|leaf| {
        super::tiers::TIER1_FILENAMES
            .iter()
            .any(|f| leaf.eq_ignore_ascii_case(f))
    })
}

/// Classify an external non-secret host path (Tier 3) according to `policy.external_host_policy()`
/// and `op` (`ADR-0020` §1, §3).
#[inline]
pub fn classify_tier3_external_host(policy: &RepoPathPolicy, op: OperationKind) -> GrantTier {
    match (policy.external_host_policy(), op) {
        (ExternalHostPolicy::HandsOff, _) => GrantTier::NormalWorkspace,
        (ExternalHostPolicy::ReadonlyAllowed, OperationKind::Read) => GrantTier::NormalWorkspace,
        (ExternalHostPolicy::ReadonlyAllowed, OperationKind::Write) => GrantTier::Tier2Grantable,
        (ExternalHostPolicy::StrictGrantRequired, _) => GrantTier::Tier2Grantable,
    }
}
