//! Single Source of Truth (SSOT) for protected governance directories, harness configs,
//! lockfiles, and secret `.env*` paths across lifecycle hooks, `ci-check`, and `orchestrate`.

#![forbid(unsafe_code)]

/// Protected governance, VCS, and agent harness directories enforced at ANY directory depth (`**/<dir>/**`).
pub const PROTECTED_ANY_DEPTH_DIRS: &[&str] = &[
    ".git",
    ".cortex",
    "_cortex",
    "_genesis",
    ".agents",
    ".agent",
    "_agents",
    "_agent",
    ".antigravity-plugin",
    ".gemini-plugin",
    ".claude-plugin",
    ".claude",
    ".cursor",
    ".opencode",
    ".pi",
    ".gemini",
];

/// Protected repository-root directories (`<dir>/**` at root segment `0`).
pub const PROTECTED_ROOT_DIRS: &[&str] = &[
    "profiles",
    "scripts",
    ".cortex-pack",
    "toolchains",
    ".container-use",
];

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
    "toolchains.lock.json",
    "policy.lock.json",
    ".env",
];

/// Ephemeral `ci-check` / `orchestrate` scratch output directories excluded from tamper triggers.
pub const EPHEMERAL_CI_SCRATCH_DIRS: &[&str] = &[
    ".cortex-ci-tmp",
    ".cortex-ci-out",
    ".cortex-tier2-out",
];

/// Pure segment-level predicate checking whether normalized relative path segments touch
/// any protected governance directory, `.github/workflows/**`, traversal `..`, or protected file.
pub fn is_protected_rel_segments(segs: &[&str]) -> bool {
    if segs.contains(&"..") {
        return true;
    }

    let clean: Vec<&str> = segs
        .iter()
        .copied()
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if clean.is_empty() {
        return false;
    }

    for seg in &clean {
        if PROTECTED_ANY_DEPTH_DIRS
            .iter()
            .any(|d| seg.eq_ignore_ascii_case(d))
        {
            return true;
        }
    }

    let first = clean[0];
    if PROTECTED_ROOT_DIRS
        .iter()
        .any(|d| first.eq_ignore_ascii_case(d))
    {
        return true;
    }

    if clean.len() >= 2
        && first.eq_ignore_ascii_case(".github")
        && clean[1].eq_ignore_ascii_case("workflows")
    {
        return true;
    }

    if let Some(leaf) = clean.last() {
        let leaf_low = leaf.to_ascii_lowercase();
        if PROTECTED_FILENAMES_LOWER.contains(&leaf_low.as_str())
            || (leaf_low.starts_with(".env.")
                && !crate::orchestrate_core::is_env_template_filename(&leaf_low))
        {
            return true;
        }
    }

    false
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

/// Return `true` iff `rel_path` triggers `EXIT 78` (`POLICY_TAMPER_DETECTED`) in `ci-check`.
///
/// Committed entries under `.cortex-ci-tmp/`, `.cortex-ci-out/`, and `.cortex-tier2-out/` are
/// treated as `POLICY_TAMPER_DETECTED` (scratch exemption is restricted strictly to untracked
/// gitignored worktree probes via `is_ephemeral_ci_scratch_path`), and `docs/adr/*.md`
/// intentionally returns `false` (handled via `PROVISIONAL` quarantine).
pub fn is_ci_protected_tamper_path(rel_path: &str) -> bool {
    let (segs, has_traversal) = split_normalized_rel_segments(rel_path);
    if has_traversal {
        return true;
    }
    if segs.is_empty() {
        return false;
    }
    if EPHEMERAL_CI_SCRATCH_DIRS
        .iter()
        .any(|d| segs[0].eq_ignore_ascii_case(d))
    {
        return true;
    }
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    is_protected_rel_segments(&refs)
}

/// Return `true` iff `rel_path` is protected during `cortex orchestrate` subagent runs
/// (all `ci-check` tamper paths PLUS the entire `.github/**` tree).
pub fn is_orchestrate_protected_path(rel_path: &str) -> bool {
    if is_ci_protected_tamper_path(rel_path) {
        return true;
    }
    let (segs, _) = split_normalized_rel_segments(rel_path);
    !segs.is_empty() && segs[0].eq_ignore_ascii_case(".github")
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
    if !leaf.to_ascii_lowercase().ends_with(".md") {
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
            "profiles/scip.sb",
            "scripts/guard.sh",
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
