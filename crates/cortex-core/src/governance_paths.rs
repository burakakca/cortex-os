//! Single Source of Truth (SSOT) facade for protected governance directories, harness configs,
//! lockfiles, and secret `.env*` paths across lifecycle hooks, `ci-check`, and `orchestrate`.
//!
//! All segment-level classification delegates directly to [`crate::grants::tiers`] (`ADR-0010`).

#![forbid(unsafe_code)]

use crate::grants::tiers::{
    TIER1_ANY_DEPTH_DIRS, classify_ws_rel_segments_with_policy,
};
use crate::grants::types::GrantTier;
use crate::path_policy_glob::RepoPathPolicy;

/// Policy-aware CI tamper classification (`ADR-0011` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiPathClassification {
    /// Unconditional `EXIT 78` (`POLICY_TAMPER_DETECTED`) block in `ci-check`.
    HardTamper,
    /// Custom `protected_paths_tier2a` match when `ci_block_custom_tier2a == false`:
    /// surfaced as a SARIF `level = "note"` audit entry (`CORTEX-CUSTOM-TIER2A-AUDIT`) without failing CI.
    CustomTier2aAudit,
    /// Normal workspace path (or explicitly relaxed non-`cortex-ci.yml` workflow).
    Allowed,
}

/// Protected governance, VCS, and agent harness directories enforced at ANY directory depth (`**/<dir>/**`).
pub const PROTECTED_ANY_DEPTH_DIRS: &[&str] = TIER1_ANY_DEPTH_DIRS;

/// Protected repository-root directories (`<dir>/**` at root segment `0`, narrowed per `ADR-0010`).
pub const PROTECTED_ROOT_DIRS: &[&str] = &[".cortex-pack", ".container-use"];

/// Protected governance/harness filenames (lowercase exact match) at any depth,
/// supplemented by `.env.*` prefix matching.
pub const PROTECTED_FILENAMES_LOWER: &[&str] = &[
    "agents.md",
    "claude.md",
    "gemini.md",
    "gemini-extension.json",
    ".mcp.json",
    "opencode.json",
    "opencode.jsonc",
    ".srt-settings.json",
    "scip-macos-seatbelt.sb",
    "cortex-scip-linux-sandbox.sh",
    "cortex-orchestrate-guard.sh",
    "cortex-toolchain-install.sh",
    "cortex-ci.yml",
    "toolchains.lock.json",
    "policy.lock.json",
    "ws_cap.token",
    "snapshot.key",
    "dek_keyring.json",
    "grants.key",
    "webauthn_creds.json",
    "com.cortex.serve.plist",
    "cortex-serve.socket",
    "cortex-serve.service",
    ".env",
];

/// Ephemeral `ci-check` / `orchestrate` scratch output directories excluded from tamper triggers.
pub const EPHEMERAL_CI_SCRATCH_DIRS: &[&str] = &[
    ".cortex-ci-tmp",
    ".cortex-ci-out",
    ".cortex-tier2-out",
];

/// Policy-aware segment-level predicate checking whether normalized relative path segments touch
/// any built-in or custom protected path (excluding explicitly relaxed default workflows).
pub fn is_protected_rel_segments_with_policy(segs: &[&str], policy: &RepoPathPolicy) -> bool {
    classify_ws_rel_segments_with_policy(segs, policy) != GrantTier::NormalWorkspace
}

/// Pure segment-level predicate checking whether normalized relative path segments touch
/// any protected governance directory, `.github/workflows/**`, traversal `..`, or protected file.
pub fn is_protected_rel_segments(segs: &[&str]) -> bool {
    is_protected_rel_segments_with_policy(segs, &RepoPathPolicy::empty())
}

fn split_normalized_rel_segments(rel_path: &str) -> (Vec<String>, bool) {
    let norm = rel_path.trim().replace('\\', "/");
    let trimmed = norm.trim_matches('/');
    if trimmed.is_empty() {
        return (Vec::new(), false);
    }
    let segs: Vec<String> = trimmed
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(ToOwned::to_owned)
        .collect();
    let has_traversal = segs.iter().any(|s| s == "..");
    (segs, has_traversal)
}

/// Return `true` iff `rel_path` resolves inside an ephemeral CI output directory
/// (`.cortex-ci-tmp/`, `.cortex-ci-out/`, `.cortex-tier2-out/`) with zero `..` traversal.
pub fn is_ephemeral_ci_scratch_path(rel_path: &str) -> bool {
    let (segs, has_traversal) = split_normalized_rel_segments(rel_path);
    if has_traversal || segs.is_empty() {
        return false;
    }
    EPHEMERAL_CI_SCRATCH_DIRS
        .iter()
        .any(|d| segs[0].eq_ignore_ascii_case(d))
}

/// Policy-aware `ci-check` tamper classifier (`ADR-0011` §3).
///
/// Unrelaxed default `.github/workflows/**` paths ALWAYS evaluate to [`CiPathClassification::HardTamper`]
/// even if also listed in `protected_paths_tier2a`. Custom `protected_paths_tier2a` paths evaluate to
/// [`CiPathClassification::HardTamper`] when `policy.ci_block_custom_tier2a()` is `true`, otherwise
/// [`CiPathClassification::CustomTier2aAudit`].
pub fn is_ci_protected_tamper_path_with_policy(
    rel_path: &str,
    policy: &RepoPathPolicy,
) -> CiPathClassification {
    let (segs, has_traversal) = split_normalized_rel_segments(rel_path);
    if has_traversal {
        return CiPathClassification::HardTamper;
    }
    if segs.is_empty() {
        return CiPathClassification::Allowed;
    }
    if EPHEMERAL_CI_SCRATCH_DIRS
        .iter()
        .any(|d| segs[0].eq_ignore_ascii_case(d))
    {
        return CiPathClassification::HardTamper;
    }
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    match classify_ws_rel_segments_with_policy(&refs, policy) {
        GrantTier::Tier1CortexInvariant
        | GrantTier::Tier0ManagedTemplate
        | GrantTier::Tier2SensitiveBreakGlass => CiPathClassification::HardTamper,
        GrantTier::Tier2Grantable => {
            let is_default_workflow = refs.len() >= 2
                && refs[0].eq_ignore_ascii_case(".github")
                && refs[1].eq_ignore_ascii_case("workflows");
            if (is_default_workflow && !policy.is_relaxed_default_workflow(&refs))
                || policy.ci_block_custom_tier2a()
            {
                CiPathClassification::HardTamper
            } else {
                CiPathClassification::CustomTier2aAudit
            }
        }
        GrantTier::NormalWorkspace => CiPathClassification::Allowed,
    }
}

/// Return `true` iff `rel_path` triggers `EXIT 78` (`POLICY_TAMPER_DETECTED`) in `ci-check`.
///
/// Committed entries under `.cortex-ci-tmp/`, `.cortex-ci-out/`, and `.cortex-tier2-out/` are
/// treated as `POLICY_TAMPER_DETECTED` (scratch exemption is restricted strictly to untracked
/// gitignored worktree probes via `is_ephemeral_ci_scratch_path`), and `docs/adr/*.md`
/// intentionally returns `false` (handled via `PROVISIONAL` quarantine).
pub fn is_ci_protected_tamper_path(rel_path: &str) -> bool {
    is_ci_protected_tamper_path_with_policy(rel_path, &RepoPathPolicy::empty())
        == CiPathClassification::HardTamper
}

/// Policy-aware `cortex orchestrate` subagent protection predicate (`ADR-0011` §3):
/// unconditionally blocks `.github/**` (never relaxed for subagents) plus ALL built-in and
/// custom Tier-1 / Tier-2A paths regardless of `ci_block_custom_tier2a`.
pub fn is_orchestrate_protected_path_with_policy(
    rel_path: &str,
    policy: &RepoPathPolicy,
) -> bool {
    let (segs, _) = split_normalized_rel_segments(rel_path);
    if !segs.is_empty() && segs[0].eq_ignore_ascii_case(".github") {
        return true;
    }
    is_ci_protected_tamper_path_with_policy(rel_path, policy) != CiPathClassification::Allowed
}

/// Return `true` iff `rel_path` is protected during `cortex orchestrate` subagent runs
/// (all `ci-check` tamper paths PLUS the entire `.github/**` tree).
pub fn is_orchestrate_protected_path(rel_path: &str) -> bool {
    is_orchestrate_protected_path_with_policy(rel_path, &RepoPathPolicy::empty())
}

/// Return `true` iff `rel_path` is an ADR Markdown path subject to unapproved PR frontmatter
/// `HUMAN_VERIFIED` -> `PROVISIONAL` quarantine (`_cortex/decisions/*.md` or `docs/adr/*.md`).
pub fn is_pr_frontmatter_quarantine_md_path(rel_path: &str) -> bool {
    let (segs, has_traversal) = split_normalized_rel_segments(rel_path);
    if has_traversal || segs.len() < 3 {
        return false;
    }
    let Some(leaf) = segs.last() else {
        return false;
    };
    if !crate::adr_dir_scan::is_markdown_adr_extension(std::path::Path::new(leaf)) {
        return false;
    }
    (segs[0].eq_ignore_ascii_case("_cortex") && segs[1].eq_ignore_ascii_case("decisions"))
        || (segs[0].eq_ignore_ascii_case("docs") && segs[1].eq_ignore_ascii_case("adr"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_five_harnesses_and_secret_paths_at_any_depth() {
        for blocked in [
            ".opencode/plugins/cortex-os.ts",
            "packages/app/.opencode/skills/cortex-workflow/SKILL.md",
            "opencode.json",
            "opencode.jsonc",
            "services/api/opencode.json",
            ".pi/mcp.json",
            ".pi/extensions/cortex-os.ts",
            "apps/cli/.pi/skills/cortex.md",
            ".agents/plugins/cortex-os/hooks.json",
            "packages/web/.agents/rules.md",
            ".claude/settings.json",
            ".cursor/mcp.json",
            ".gemini/settings.json",
            ".cortex/rules/no-raw-sql.yml",
            "subpkg/.cortex/rules/local.yml",
            "_genesis/constitution.yaml",
            "_genesis/maintainers.toml",
            "AGENTS.md",
            "packages/core/CLAUDE.md",
            "GEMINI.md",
            ".mcp.json",
            "toolchains.lock.json",
            ".srt-settings.json",
            ".env",
            ".env.production",
            "apps/billing/.env.production",
            ".github/workflows/ci.yml",
            ".github/workflows/cortex-ci.yml",
            "profiles/.srt-settings.json",
            "profiles/scip-macos-seatbelt.sb",
            "scripts/cortex-scip-linux-sandbox.sh",
            "scripts/cortex-orchestrate-guard.sh",
            "scripts/cortex-toolchain-install.sh",
            ".cortex-ci-tmp/../.agents/hooks.json",
            ".cortex-ci-tmp/bad.ts",
            ".cortex-ci-tmp/.agents/plugins/demo/hooks.json",
            "./.cortex-ci-out/report.json",
            ".cortex-tier2-out/CLAUDE.md",
        ] {
            assert!(
                is_ci_protected_tamper_path(blocked),
                "expected protected tamper path: {blocked}"
            );
        }
    }

    #[test]
    fn ignores_normal_source_files_and_identifies_ephemeral_scratch_separately() {
        for scratch in [
            ".cortex-ci-tmp/sarif.json",
            "./.cortex-ci-out/report.json",
            ".cortex-tier2-out/head.scip",
        ] {
            assert!(
                is_ephemeral_ci_scratch_path(scratch),
                "expected ephemeral scratch path: {scratch}"
            );
            assert!(
                is_ci_protected_tamper_path(scratch),
                "committed ephemeral scratch path must trigger tamper: {scratch}"
            );
        }
        for allowed in [
            "src/lib.rs",
            "crates/cortex-core/src/governance_paths.rs",
            "docs/adr/001-architecture.md",
            "profiles/models.py",
            "scripts/dev.sh",
            "scripts/build-linux-gnu-manylinux228.sh",
            "toolchains/cc/BUILD",
            "packages/scripts/build.ts",
            "packages/profiles/user_profile.rs",
        ] {
            assert!(
                !is_ci_protected_tamper_path(allowed),
                "expected allowed non-tamper path: {allowed}"
            );
            assert!(
                !is_ephemeral_ci_scratch_path(allowed),
                "expected non-scratch path: {allowed}"
            );
        }
    }

    #[test]
    fn identifies_pr_frontmatter_quarantine_markdown_paths() {
        assert!(is_pr_frontmatter_quarantine_md_path("_cortex/decisions/001-sql.md"));
        assert!(is_pr_frontmatter_quarantine_md_path("./docs/adr/004-cache.md"));
        assert!(is_pr_frontmatter_quarantine_md_path("Docs/ADR/005-APFS.MD"));
        assert!(is_pr_frontmatter_quarantine_md_path("_CORTEX/Decisions/006.Md"));
        assert!(!is_pr_frontmatter_quarantine_md_path("docs/adr/README.txt"));
        assert!(!is_pr_frontmatter_quarantine_md_path("README.md"));
        assert!(!is_pr_frontmatter_quarantine_md_path("docs/adr/../AGENTS.md"));
    }

    #[test]
    fn protects_policy_lock_nested_governance_and_case_insensitive_paths() {
        for blocked in [
            "policy.lock.json",
            "POLICY.LOCK.JSON",
            "packages/svc/policy.lock.json",
            "docs/_genesis/maintainers.toml",
            "packages/svc/_cortex/decisions/001.md",
            ".CORTEX/Rules/raw-sql.yml",
            ".CORTEX-CI-TMP/../.agents/hooks.json",
            "packages/app/.ENV.PRODUCTION",
        ] {
            assert!(
                is_ci_protected_tamper_path(blocked),
                "expected protected tamper path: {blocked}"
            );
        }
        assert!(!is_ci_protected_tamper_path(".env.example"));
        assert!(!is_ci_protected_tamper_path("packages/app/.env.sample"));
    }
}
