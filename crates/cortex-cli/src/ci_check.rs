//! Two-Tier Stateless `cortex ci-check` Engine (`EP-05`, `AC-05.1`, `AC-05.2`, `MP-V33-02`,
//! `MP-V33-07`, `MF-V33-9b`, `PATCH-V33-07`, `PATCH-V33-08`).
//!
//! Guarantees:
//! 1. **Zero Model / Zero SQLite Initialization (`StatelessZeroModel`):** Executes strictly against
//!    Git object blobs (`git show <oid>:<path>`), `--policy-dir` (`O_NOFOLLOW`), and optional
//!    `--base-scip` / `--head-scip` artifacts (`< 120 MB` RSS, `P95 <= 8 s` warm local).
//! 2. **Shallow Clone & Offline `blob:none` Safety:** Rejects `.git/shallow` or missing merge-base
//!    with `CORTEX_ERR_SHALLOW_REPO` (`EXIT 64`) and uses two-endpoint `git diff -M70%` (never
//!    `git log -M70% --all`).
//! 3. **`--base` Policy Tamper Lock (`40` Protected Pathspecs -> `EXIT 78`):** Loads policy rules
//!    exclusively from `--policy-dir` (`O_NOFOLLOW`) or `<effective_base>:.cortex/rules/*` (`git show`),
//!    never from the untrusted `HEAD` working tree. Any unapproved modification across governance,
//!    plugin alias, workflow, sandbox, toolchain, or `.env*` paths exits `78` (`POLICY_TAMPER_DETECTED`).
//!    Unapproved PR `.md` (`_cortex/decisions/**`, `docs/adr/**`) asserting `HUMAN_VERIFIED` emits a
//!    `PROVISIONAL` quarantine downgrade warning.
//! 4. **Suppression Diff Gate (`EXIT 79`):** Scans newly added `+` lines (`!starts_with("+++ ")`) in
//!    `git diff -U0` for `cortex-ignore` or `ast-grep-ignore` (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL`).
//! 5. **`Tier 1` & `Tier 2` Evaluation + OASIS SARIF `2.1.0` Output:** Runs in-process `--no-ignore`
//!    `ast-grep-core` rules, 4-Rule AST Symbol Rename Reconciliation, Route-Guard AST diff, and
//!    `RISK-019-SCIP` multi-hop `scip_path_assertion` reachability, writing SARIF `2.1.0` via `O_NOFOLLOW`.

#![forbid(unsafe_code)]

use crate::exit_codes::{
    CORTEX_ERR_SHALLOW_REPO, CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK,
    POLICY_TAMPER_DETECTED, SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
};
use cortex_core::{
    AstRuleViolation, CompiledAstPolicyRule, DEFAULT_MAX_FANOUT_FILES, DEFAULT_MIN_AST_NODES,
    DEFAULT_MIN_NORMALIZED_TOKENS, MIN_RENAME_JACCARD, MovedSymbolCandidate, SarifLog,
    ScipAssertionViolation, ScipCallGraph, ScipIngestError, ScipPathAssertionRule,
    Tier1AstDiffConfig, Tier1AstDiffReport, Tier1ChangedFile, build_tier1_sarif_log,
    build_tier2_sarif_log, detect_ast_language_from_path, evaluate_scip_assertions_diff,
    glob_matches_path, load_ast_rules_from_dir_nofollow, load_ast_rules_from_yaml_str,
    load_scip_assertions_from_dir_nofollow, load_scip_assertions_from_yaml_str,
    parse_git_rename_map_tsv, reconcile_tier1_ast_diff, write_sarif_file_nofollow,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Maximum UTF-8 source blob size (`4 MiB`) loaded into `ast-grep` per changed file so RSS stays `< 120 MB`.
const MAX_CI_SOURCE_BLOB_BYTES: usize = 4 * 1024 * 1024;

/// Maximum `--rename-map` TSV file size (`2 MiB`).
const MAX_RENAME_MAP_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CiCheckOptions {
    pub workspace: PathBuf,
    pub tier: u8,
    pub base: Option<String>,
    pub head: Option<String>,
    pub head_tree: Option<String>,
    pub policy_dir: Option<PathBuf>,
    pub rename_map: Option<PathBuf>,
    pub max_fanout_files: usize,
    pub min_ast_nodes: usize,
    pub min_normalized_tokens: usize,
    pub base_scip: Option<PathBuf>,
    pub head_scip: Option<PathBuf>,
    pub no_ignore: bool,
    pub policy_approved: bool,
    pub suppression_approved: bool,
    pub sarif_out: Option<PathBuf>,
    pub ci_ephemeral: bool,
    pub offline: bool,
    pub skip_worktree_ignored_probe: bool,
    pub json: bool,
    pub heavy_inits: usize,
}

impl Default for CiCheckOptions {
    fn default() -> Self {
        Self {
            workspace: PathBuf::from("."),
            tier: 1,
            base: None,
            head: None,
            head_tree: None,
            policy_dir: None,
            rename_map: None,
            max_fanout_files: DEFAULT_MAX_FANOUT_FILES,
            min_ast_nodes: DEFAULT_MIN_AST_NODES,
            min_normalized_tokens: DEFAULT_MIN_NORMALIZED_TOKENS,
            base_scip: None,
            head_scip: None,
            no_ignore: true,
            policy_approved: false,
            suppression_approved: false,
            sarif_out: None,
            ci_ephemeral: false,
            offline: false,
            skip_worktree_ignored_probe: false,
            json: false,
            heavy_inits: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedSuppressionHit {
    pub file_path: String,
    pub added_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiCheckReport {
    pub status: String,
    pub exit_code: u8,
    pub tier: u8,
    pub effective_base: Option<String>,
    pub head_oid: Option<String>,
    pub head_is_tree: bool,
    pub policy_source: String,
    pub rules_loaded: usize,
    pub changed_files_count: usize,
    pub tampered_paths: Vec<String>,
    pub provisional_quarantine_warnings: Vec<String>,
    pub added_suppressions: Vec<AddedSuppressionHit>,
    pub tier1_blocking_violations: Vec<AstRuleViolation>,
    pub tier1_exempted_legacy_count: usize,
    pub tier1_short_wrapper_blocks: usize,
    pub moved_symbol_candidates: Vec<MovedSymbolCandidate>,
    pub route_files_evaluated: Vec<String>,
    pub skipped_unrelated_files: Vec<String>,
    pub tier2_blocking_violations: Vec<ScipAssertionViolation>,
    pub tier2_preexisting_count: usize,
    pub sarif_out_path: Option<String>,
    pub heavy_inits: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl CiCheckReport {
    fn empty_for_tier(tier: u8, heavy_inits: usize) -> Self {
        Self {
            status: "ok".to_string(),
            exit_code: EXIT_OK,
            tier,
            effective_base: None,
            head_oid: None,
            head_is_tree: false,
            policy_source: "none".to_string(),
            rules_loaded: 0,
            changed_files_count: 0,
            tampered_paths: Vec::new(),
            provisional_quarantine_warnings: Vec::new(),
            added_suppressions: Vec::new(),
            tier1_blocking_violations: Vec::new(),
            tier1_exempted_legacy_count: 0,
            tier1_short_wrapper_blocks: 0,
            moved_symbol_candidates: Vec::new(),
            route_files_evaluated: Vec::new(),
            skipped_unrelated_files: Vec::new(),
            tier2_blocking_violations: Vec::new(),
            tier2_preexisting_count: 0,
            sarif_out_path: None,
            heavy_inits,
            error_symbol: None,
            error_message: None,
        }
    }

    fn fail_with(
        mut self,
        exit_code: u8,
        symbol: &str,
        message: impl Into<String>,
    ) -> Self {
        let msg = message.into();
        self.status = "failed".to_string();
        self.exit_code = exit_code;
        self.error_symbol = Some(symbol.to_string());
        self.error_message = Some(msg);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DiffFileKind {
    Added,
    Modified,
    Deleted,
    Renamed { old_path: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiffFileEntry {
    path: String,
    kind: DiffFileKind,
}

fn is_ephemeral_ci_scratch_path(rel_path: &str) -> bool {
    let clean = rel_path.trim().trim_start_matches("./").replace('\\', "/");
    let first = clean.split('/').next().unwrap_or("");
    matches!(
        first,
        ".cortex-ci-tmp" | ".cortex-ci-out" | ".cortex-tier2-out"
    )
}

/// Return `true` iff `raw_path` names a pure Markdown prose file (`*.md` or `*.markdown`,
/// case-insensitive, with a non-empty stem and no trailing directory slash).
///
/// Protected governance Markdown files (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.agents/**`,
/// `.gemini/**`, `.claude/**`) are still blocked independently by `is_ci_protected_tamper_path`
/// and `is_protected_governance_path` (`EXIT 78`).
pub fn is_markdown_prose_path(raw_path: &str) -> bool {
    if raw_path.is_empty()
        || raw_path.ends_with('/')
        || raw_path.ends_with('\\')
        || raw_path.ends_with(|c: char| c.is_whitespace())
    {
        return false;
    }
    let normalized = raw_path.replace('\\', "/");
    cortex_core::is_markdown_prose_path(&normalized)
}

/// Return `true` iff `rel_path` matches any of the `40` frozen protected governance, plugin alias,
/// workflow, sandbox, toolchain, or `.env*` pathspecs (`cortex-ci.yml` `TAMPER_FILES` + `.git` + `.gemini`).
///
/// Intentionally does NOT match `docs/adr/*.md` (which emits a `PROVISIONAL` frontmatter downgrade
/// warning without triggering `EXIT 78`).
pub fn is_ci_protected_tamper_path(rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    let trimmed = norm.trim_matches('/');
    if trimmed.is_empty() || is_ephemeral_ci_scratch_path(trimmed) {
        return false;
    }

    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return false;
    }

    // 1. Any-depth protected governance / plugin / agent config directories (`**/<dir>/**`).
    for seg in &segs {
        if *seg == ".." {
            return true;
        }
        let low = seg.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            ".git"
                | ".agents"
                | ".agent"
                | "_agents"
                | "_agent"
                | ".antigravity-plugin"
                | ".gemini-plugin"
                | ".claude-plugin"
                | ".claude"
                | ".cursor"
                | ".gemini"
        ) {
            return true;
        }
    }

    // 2. Root-anchored governance, policy, pack, sandbox, and script directories.
    let first_low = segs[0].to_ascii_lowercase();
    if matches!(
        first_low.as_str(),
        ".cortex"
            | "_cortex"
            | "_genesis"
            | "profiles"
            | "scripts"
            | ".cortex-pack"
            | "toolchains"
            | ".container-use"
    ) {
        return true;
    }

    // 3. `.github/workflows/**`
    if segs.len() >= 2
        && first_low == ".github"
        && segs[1].eq_ignore_ascii_case("workflows")
    {
        return true;
    }

    // 4. Root or nested protected filenames & `.env` / `.env.*` secrets.
    if let Some(leaf) = segs.last() {
        let leaf_low = leaf.to_ascii_lowercase();
        if matches!(
            leaf_low.as_str(),
            "gemini-extension.json"
                | "gemini.md"
                | "agents.md"
                | "claude.md"
                | ".mcp.json"
                | ".srt-settings.json"
                | "toolchains.lock.json"
                | ".env"
        ) || leaf_low.starts_with(".env.")
        {
            return true;
        }
    }

    false
}

/// Return `true` iff `rel_path` is a Markdown decision / ADR file subject to unapproved PR
/// `epistemic_status: HUMAN_VERIFIED` -> `PROVISIONAL` downgrade quarantine (`PATCH-V33-08`).
pub fn is_pr_frontmatter_quarantine_md_path(rel_path: &str) -> bool {
    let clean = rel_path.trim().trim_start_matches("./").replace('\\', "/");
    if !clean.to_ascii_lowercase().ends_with(".md") {
        return false;
    }
    clean.starts_with("_cortex/decisions/") || clean.starts_with("docs/adr/")
}

/// Detect `epistemic_status: HUMAN_VERIFIED` inside YAML frontmatter (`--- ... ---`) of a `.md` file.
pub fn markdown_asserts_human_verified(markdown_text: &str) -> bool {
    let mut lines = markdown_text.lines();
    let Some(first) = lines.next() else {
        return false;
    };
    if first.trim() == "---" {
        for line in lines {
            let trimmed = line.trim();
            if trimmed == "---" || trimmed == "..." {
                break;
            }
            if line_declares_human_verified(trimmed) {
                return true;
            }
        }
        false
    } else {
        // Also catch raw top-level `epistemic_status: HUMAN_VERIFIED` lines as in `cortex-ci.yml` `grep -Eq`.
        markdown_text
            .lines()
            .take(64)
            .any(|l| line_declares_human_verified(l.trim_start()))
    }
}

fn line_declares_human_verified(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("epistemic_status:") else {
        return false;
    };
    let val = rest
        .split('#')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"')
        .trim_matches('\'');
    val == "HUMAN_VERIFIED"
}

fn validate_git_rev_arg(label: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "{label} `{trimmed}` must not start with `-` (flag injection rejected)"
        ));
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(format!("{label} contains disallowed control characters"));
    }
    Ok(trimmed.to_string())
}

fn read_nofollow_utf8_file(path: &Path, max_bytes: usize) -> Result<String, (u8, String)> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked input `{}`",
                    path.display()
                ),
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).map_err(|e| {
        let code = if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
        {
            POLICY_TAMPER_DETECTED
        } else {
            CORTEX_ERR_SHALLOW_REPO
        };
        (code, format!("failed opening `{}`: {e}", path.display()))
    })?;
    let meta = file.metadata().map_err(|e| {
        (
            CORTEX_ERR_SHALLOW_REPO,
            format!("metadata failed on `{}`: {e}", path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: `{}` is not a regular file",
                path.display()
            ),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("`{}` exceeds {max_bytes} byte limit", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("failed reading `{}`: {e}", path.display()),
            )
        })?;
    if buf.len() > max_bytes {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("`{}` exceeds {max_bytes} byte limit", path.display()),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        (
            CORTEX_ERR_SHALLOW_REPO,
            format!("`{}` is not valid UTF-8", path.display()),
        )
    })
}

fn verify_nofollow_output_target(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked SARIF output target `{}`",
                path.display()
            ));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty()
            && parent != Path::new("/tmp")
            && parent != Path::new("/var")
        {
            if let Ok(pmeta) = fs::symlink_metadata(parent) {
                if pmeta.file_type().is_symlink() {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: refusing symlinked SARIF parent directory `{}`",
                        parent.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn verify_policy_dir_no_intermediate_symlink(policy_dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(policy_dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked policy directory `{}`",
                policy_dir.display()
            ));
        }
    }
    let dot_cortex = policy_dir.join(".cortex");
    if let Ok(meta) = fs::symlink_metadata(&dot_cortex) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked `{}` inside policy directory",
                dot_cortex.display()
            ));
        }
    }
    Ok(())
}

fn write_sarif_checked(sarif_out: &Path, log: &SarifLog) -> Result<(), (u8, String)> {
    if let Err(msg) = verify_nofollow_output_target(sarif_out) {
        return Err((POLICY_TAMPER_DETECTED, msg));
    }
    write_sarif_file_nofollow(sarif_out, log).map_err(|e| {
        let code = if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
        {
            POLICY_TAMPER_DETECTED
        } else {
            CORTEX_ERR_SHALLOW_REPO
        };
        (
            code,
            format!("failed writing SARIF report `{}`: {e}", sarif_out.display()),
        )
    })
}

fn ensure_non_shallow_git_repo(workspace: &Path) -> Result<(), String> {
    if workspace.join(".git").join("shallow").exists() {
        return Err(
            "CORTEX_ERR_SHALLOW_REPO: shallow repository detected (.git/shallow present); run `git fetch --unshallow`"
                .to_string(),
        );
    }

    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "rev-parse",
            "--git-dir",
            "--git-common-dir",
            "--is-shallow-repository",
        ])
        .output()
        .map_err(|e| format!("CORTEX_ERR_SHALLOW_REPO: failed invoking git in `{}`: {e}", workspace.display()))?;

    if !out.status.success() {
        return Err(format!(
            "CORTEX_ERR_SHALLOW_REPO: `{}` is not a valid git repository",
            workspace.display()
        ));
    }

    let lines: Vec<&str> = std::str::from_utf8(&out.stdout)
        .unwrap_or("")
        .lines()
        .map(str::trim)
        .collect();
    if lines.len() >= 3 {
        let git_dir = Path::new(lines[0]);
        let common_dir = Path::new(lines[1]);
        let is_shallow = lines[2];
        let resolved_git = if git_dir.is_absolute() {
            git_dir.to_path_buf()
        } else {
            workspace.join(git_dir)
        };
        let resolved_common = if common_dir.is_absolute() {
            common_dir.to_path_buf()
        } else {
            workspace.join(common_dir)
        };
        if is_shallow.eq_ignore_ascii_case("true")
            || resolved_git.join("shallow").exists()
            || resolved_common.join("shallow").exists()
        {
            return Err(
                "CORTEX_ERR_SHALLOW_REPO: shallow clone cannot compute merge-base or renames; use `fetch-depth: 0` (`filter: blob:none`)"
                    .to_string(),
            );
        }
    }

    Ok(())
}

fn git_rev_parse_verified(workspace: &Path, spec: &str) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["rev-parse", "--verify", "--quiet", spec])
        .output()
        .map_err(|e| format!("git rev-parse failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("unable to resolve git object `{spec}`"));
    }
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if oid.is_empty() {
        return Err(format!("empty OID returned for `{spec}`"));
    }
    Ok(oid)
}

fn git_object_type(workspace: &Path, spec: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["cat-file", "-t", spec])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git_merge_base(workspace: &Path, base_commit: &str, head_commit: &str) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["merge-base", base_commit, head_commit])
        .output()
        .map_err(|e| format!("git merge-base execution failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "CORTEX_ERR_SHALLOW_REPO: git merge-base failed between `{base_commit}` and `{head_commit}` (shallow history or unrelated branches)"
        ));
    }
    let mb = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if mb.is_empty() {
        return Err(format!(
            "CORTEX_ERR_SHALLOW_REPO: empty merge-base between `{base_commit}` and `{head_commit}`"
        ));
    }
    Ok(mb)
}

/// Resolve `(effective_base_commit, head_oid, head_is_tree)`.
/// Returns `Ok(None)` ONLY when `--base`, `--head`, and `--head-tree` are all omitted and `HEAD` is unborn.
fn resolve_git_endpoints(
    workspace: &Path,
    base_opt: Option<&str>,
    head_opt: Option<&str>,
    head_tree_opt: Option<&str>,
) -> Result<Option<(String, String, bool)>, String> {
    if head_opt.is_some() && head_tree_opt.is_some() {
        return Err("cannot specify both `--head` and `--head-tree` simultaneously".to_string());
    }

    let clean_base = match base_opt {
        Some(b) => Some(validate_git_rev_arg("--base", b)?),
        None => None,
    };
    let clean_head = match head_opt {
        Some(h) => Some(validate_git_rev_arg("--head", h)?),
        None => None,
    };
    let clean_tree = match head_tree_opt {
        Some(t) => Some(validate_git_rev_arg("--head-tree", t)?),
        None => None,
    };

    if let Some(tree_spec) = clean_tree {
        let base_spec = clean_base.as_deref().unwrap_or("HEAD");
        let base_commit = git_rev_parse_verified(workspace, &format!("{base_spec}^{{commit}}"))?;
        let head_tree_oid = git_rev_parse_verified(workspace, &format!("{tree_spec}^{{tree}}"))?;
        return Ok(Some((base_commit, head_tree_oid, true)));
    }

    if clean_base.is_none() && clean_head.is_none() {
        return match git_rev_parse_verified(workspace, "HEAD^{commit}") {
            Ok(head_commit) => Ok(Some((head_commit.clone(), head_commit, false))),
            Err(_) => Ok(None),
        };
    }

    let base_spec = clean_base.as_deref().unwrap_or("HEAD");
    let head_spec = clean_head.as_deref().unwrap_or("HEAD");
    let base_commit = git_rev_parse_verified(workspace, &format!("{base_spec}^{{commit}}"))?;

    if git_object_type(workspace, head_spec).as_deref() == Some("tree") {
        let tree_oid = git_rev_parse_verified(workspace, &format!("{head_spec}^{{tree}}"))?;
        return Ok(Some((base_commit, tree_oid, true)));
    }

    let head_commit = git_rev_parse_verified(workspace, &format!("{head_spec}^{{commit}}"))?;
    let effective_base = git_merge_base(workspace, &base_commit, &head_commit)?;
    Ok(Some((effective_base, head_commit, false)))
}

fn decode_strict_git_rel_path(raw: &[u8], context: &str) -> Result<String, (u8, String)> {
    let s = std::str::from_utf8(raw).map_err(|_| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: non-UTF-8 file path encountered in {context}"),
        )
    })?;
    if s.is_empty() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("empty file path token encountered in {context}"),
        ));
    }
    if s.starts_with('"') || s.ends_with('"') {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: quoted file path `{s}` rejected in {context} (expected NUL-delimited unquoted path)"
            ),
        ));
    }
    if s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: control character in file path `{s}` in {context}"),
        ));
    }
    Ok(s.to_string())
}

fn split_nul_terminated_records(stdout: &[u8]) -> Vec<&[u8]> {
    let mut parts: Vec<&[u8]> = stdout.split(|&b| b == 0).collect();
    if parts.last().copied() == Some(&b""[..]) {
        parts.pop();
    }
    parts
}

fn collect_diff_entries_and_renames(
    workspace: &Path,
    effective_base: &str,
    head_oid: &str,
    explicit_rename_map: Option<&BTreeMap<String, String>>,
) -> Result<(Vec<DiffFileEntry>, BTreeMap<String, String>), (u8, String)> {
    let mut args = vec!["-c", "core.quotePath=false", "diff", "-z"];
    if explicit_rename_map.is_some() {
        args.push("--no-renames");
    } else {
        args.push("-M70%");
    }
    args.push("--name-status");
    args.push(effective_base);
    args.push(head_oid);

    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(&args)
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git diff -z --name-status failed: {e}"),
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "git diff between `{effective_base}` and `{head_oid}` failed: {}",
                stderr.trim()
            ),
        ));
    }

    let mut renames: BTreeMap<String, String> = explicit_rename_map.cloned().unwrap_or_default();
    let mut raw_entries: Vec<DiffFileEntry> = Vec::new();
    let mut deleted_paths: BTreeSet<String> = BTreeSet::new();

    let tokens = split_nul_terminated_records(&out.stdout);
    let mut idx = 0usize;
    while idx < tokens.len() {
        let status_bytes = tokens[idx];
        idx += 1;
        if status_bytes.is_empty() {
            continue;
        }
        let status = std::str::from_utf8(status_bytes)
            .map_err(|_| {
                (
                    POLICY_TAMPER_DETECTED,
                    "POLICY_TAMPER_DETECTED: non-UTF-8 status token in git diff -z".to_string(),
                )
            })?
            .trim();
        if status.is_empty() || status.starts_with('"') {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: malformed status token `{status}` in git diff -z"),
            ));
        }

        if status.starts_with('R') {
            if idx + 1 >= tokens.len() {
                return Err((
                    CORTEX_ERR_SHALLOW_REPO,
                    format!("truncated rename entry `{status}` in git diff -z output"),
                ));
            }
            let old_path = decode_strict_git_rel_path(tokens[idx], "git diff -z (rename old)")?;
            let new_path = decode_strict_git_rel_path(tokens[idx + 1], "git diff -z (rename new)")?;
            idx += 2;
            if is_ephemeral_ci_scratch_path(&old_path) && is_ephemeral_ci_scratch_path(&new_path) {
                continue;
            }
            renames.insert(new_path.clone(), old_path.clone());
            raw_entries.push(DiffFileEntry {
                path: new_path,
                kind: DiffFileKind::Renamed { old_path },
            });
        } else if status.starts_with('C') {
            if idx + 1 >= tokens.len() {
                return Err((
                    CORTEX_ERR_SHALLOW_REPO,
                    format!("truncated copy entry `{status}` in git diff -z output"),
                ));
            }
            let _old_path = decode_strict_git_rel_path(tokens[idx], "git diff -z (copy old)")?;
            let new_path = decode_strict_git_rel_path(tokens[idx + 1], "git diff -z (copy new)")?;
            idx += 2;
            if !is_ephemeral_ci_scratch_path(&new_path) {
                raw_entries.push(DiffFileEntry {
                    path: new_path,
                    kind: DiffFileKind::Added,
                });
            }
        } else {
            if idx >= tokens.len() {
                return Err((
                    CORTEX_ERR_SHALLOW_REPO,
                    format!("truncated status entry `{status}` in git diff -z output"),
                ));
            }
            let path = decode_strict_git_rel_path(tokens[idx], "git diff -z")?;
            idx += 1;
            if is_ephemeral_ci_scratch_path(&path) {
                continue;
            }
            match status.chars().next().unwrap_or('M') {
                'D' => {
                    deleted_paths.insert(path.clone());
                    raw_entries.push(DiffFileEntry {
                        path,
                        kind: DiffFileKind::Deleted,
                    });
                }
                'A' => {
                    if let Some(old_path) = renames.get(&path).cloned() {
                        raw_entries.push(DiffFileEntry {
                            path,
                            kind: DiffFileKind::Renamed { old_path },
                        });
                    } else {
                        raw_entries.push(DiffFileEntry {
                            path,
                            kind: DiffFileKind::Added,
                        });
                    }
                }
                _ => {
                    raw_entries.push(DiffFileEntry {
                        path,
                        kind: DiffFileKind::Modified,
                    });
                }
            }
        }
    }

    // When `--rename-map` was supplied alongside `--no-renames`, drop redundant `Deleted` entries
    // whose `old_path` was already paired into `DiffFileKind::Renamed { old_path }`.
    let paired_old_paths: BTreeSet<String> = renames.values().cloned().collect();
    let entries: Vec<DiffFileEntry> = raw_entries
        .into_iter()
        .filter(|e| {
            !(e.kind == DiffFileKind::Deleted
                && deleted_paths.contains(&e.path)
                && paired_old_paths.contains(&e.path))
        })
        .collect();

    Ok((entries, renames))
}

fn collect_gitignored_protected_paths_in_worktree(workspace: &Path) -> Vec<String> {
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
        ])
        .output()
    else {
        return vec!["<git-ls-files-exec-failed>".to_string()];
    };
    if !out.status.success() {
        return vec!["<git-ls-files-failed>".to_string()];
    }
    let mut hits = Vec::new();
    for raw in split_nul_terminated_records(&out.stdout) {
        if raw.is_empty() {
            continue;
        }
        let Ok(s) = std::str::from_utf8(raw) else {
            hits.push(format!(
                "<non-utf8-ignored-path:{}>",
                String::from_utf8_lossy(raw)
            ));
            continue;
        };
        if s.starts_with('"') || s.ends_with('"') {
            hits.push(s.to_string());
            continue;
        }
        let rel = s.trim_end_matches('/');
        if rel.is_empty() || is_ephemeral_ci_scratch_path(rel) {
            continue;
        }
        let low = rel.to_ascii_lowercase();
        let first_seg = low.split('/').next().unwrap_or("");
        let fname = low.rsplit('/').next().unwrap_or(&low);
        if first_seg == "target" || first_seg == "node_modules" || fname == ".ds_store" {
            continue;
        }
        if is_ci_protected_tamper_path(rel) {
            hits.push(rel.to_string());
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

fn scan_added_suppression_lines(
    workspace: &Path,
    effective_base: &str,
    head_oid: &str,
) -> Result<Vec<AddedSuppressionHit>, (u8, String)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "diff",
            "--text",
            "-U0",
            effective_base,
            head_oid,
        ])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git diff --text -U0 failed: {e}"),
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("git diff --text -U0 failed: {}", stderr.trim()),
        ));
    }

    let diff_str = String::from_utf8_lossy(&out.stdout);
    let mut in_hunk_new = 0usize;
    let mut in_hunk_old = 0usize;
    for raw_line in diff_str.lines() {
        let line = raw_line.trim_end_matches('\r');
        if in_hunk_new > 0 || in_hunk_old > 0 {
            if line.starts_with('\\') {
                continue;
            }
            if line.starts_with('+') && in_hunk_new > 0 {
                in_hunk_new -= 1;
                continue;
            }
            if line.starts_with('-') && in_hunk_old > 0 {
                in_hunk_old -= 1;
                continue;
            }
            if line.starts_with(' ') && in_hunk_old > 0 && in_hunk_new > 0 {
                in_hunk_old -= 1;
                in_hunk_new -= 1;
                continue;
            }
        }
        if let Some(rest) = line.strip_prefix("@@ -") {
            if let Some(end_idx) = rest.find(" @@") {
                if let Some((old_s, new_s)) = rest[..end_idx].split_once(" +") {
                    let parse_cnt = |s: &str| -> usize {
                        s.split_once(',')
                            .and_then(|(_, c)| c.parse().ok())
                            .unwrap_or(1)
                    };
                    in_hunk_old = parse_cnt(old_s);
                    in_hunk_new = parse_cnt(new_s);
                    continue;
                }
            }
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            if rest.starts_with('"') {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: quoted/control-character file path `{rest}` in diff header"
                    ),
                ));
            }
        }
    }

    let hits = cortex_core::scan_diff_for_added_suppressions(&diff_str)
        .into_iter()
        .filter(|h| !is_ephemeral_ci_scratch_path(&h.file_path))
        .map(|h| AddedSuppressionHit {
            file_path: h.file_path,
            added_line: h
                .added_line
                .strip_prefix('+')
                .unwrap_or(&h.added_line)
                .trim()
                .to_string(),
        })
        .collect();

    Ok(hits)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GitTreeBlobOutcome {
    RegularUtf8(String),
    Missing,
    Symlink { target: String },
    NonRegularObject { mode: String, kind: String },
    Oversize { size_bytes: u64 },
    InvalidUtf8 { size_bytes: usize },
    GitError { reason: String },
}

fn inspect_git_tree_blob(
    workspace: &Path,
    tree_or_commit: &str,
    rel_path: &str,
    max_bytes: usize,
) -> GitTreeBlobOutcome {
    let ls_out = match Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "ls-tree",
            "-z",
            "-l",
            tree_or_commit,
            "--",
            rel_path,
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            return GitTreeBlobOutcome::GitError {
                reason: format!("git ls-tree failed: {e}"),
            };
        }
    };
    if !ls_out.status.success() {
        return GitTreeBlobOutcome::GitError {
            reason: format!(
                "git ls-tree `{tree_or_commit}` `{rel_path}` failed: {}",
                String::from_utf8_lossy(&ls_out.stderr).trim()
            ),
        };
    }

    let mut matched_meta: Option<&[u8]> = None;
    for rec in split_nul_terminated_records(&ls_out.stdout) {
        if let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') {
            let entry_path = &rec[tab_pos + 1..];
            if entry_path == rel_path.as_bytes() {
                matched_meta = Some(&rec[..tab_pos]);
                break;
            }
        }
    }

    let Some(meta_bytes) = matched_meta else {
        return GitTreeBlobOutcome::Missing;
    };
    let Ok(meta_str) = std::str::from_utf8(meta_bytes) else {
        return GitTreeBlobOutcome::GitError {
            reason: "non-UTF-8 metadata in git ls-tree".to_string(),
        };
    };
    let parts: Vec<&str> = meta_str.split_whitespace().collect();
    if parts.len() < 4 {
        return GitTreeBlobOutcome::GitError {
            reason: format!("malformed git ls-tree metadata `{meta_str}`"),
        };
    }
    let mode = parts[0];
    let obj_type = parts[1];
    let blob_oid = parts[2];
    let size_field = parts[3];

    if mode == "120000" {
        let target = Command::new("git")
            .arg("-C")
            .arg(workspace)
            .args(["cat-file", "blob", blob_oid])
            .output()
            .ok()
            .filter(|o| o.status.success() && o.stdout.len() <= 8192)
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_else(|| "<unreadable-symlink-target>".to_string());
        return GitTreeBlobOutcome::Symlink { target };
    }

    if mode == "160000" || obj_type != "blob" || (mode != "100644" && mode != "100755") {
        return GitTreeBlobOutcome::NonRegularObject {
            mode: mode.to_string(),
            kind: obj_type.to_string(),
        };
    }

    let Ok(size_bytes) = size_field.parse::<u64>() else {
        return GitTreeBlobOutcome::GitError {
            reason: format!("unparseable blob size `{size_field}` for `{rel_path}`"),
        };
    };
    if size_bytes > max_bytes as u64 {
        return GitTreeBlobOutcome::Oversize { size_bytes };
    }

    let blob_out = match Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["cat-file", "blob", blob_oid])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            return GitTreeBlobOutcome::GitError {
                reason: format!("git cat-file blob `{blob_oid}` failed: {e}"),
            };
        }
    };
    if !blob_out.status.success() {
        return GitTreeBlobOutcome::GitError {
            reason: format!(
                "git cat-file blob `{blob_oid}` for `{rel_path}` failed: {}",
                String::from_utf8_lossy(&blob_out.stderr).trim()
            ),
        };
    }
    if blob_out.stdout.len() > max_bytes {
        return GitTreeBlobOutcome::Oversize {
            size_bytes: blob_out.stdout.len() as u64,
        };
    }
    match String::from_utf8(blob_out.stdout) {
        Ok(text) => GitTreeBlobOutcome::RegularUtf8(text),
        Err(e) => GitTreeBlobOutcome::InvalidUtf8 {
            size_bytes: e.into_bytes().len(),
        },
    }
}

fn make_unscannable_ast_violation(
    rule_id: &str,
    file_path: &str,
    message: String,
    snippet: String,
) -> AstRuleViolation {
    AstRuleViolation {
        rule_id: rule_id.to_string(),
        severity: "error".to_string(),
        message,
        file_path: file_path.to_string(),
        start_line: 1,
        start_col: 1,
        end_line: 1,
        end_col: 1,
        matched_snippet: snippet,
        enclosing_function: None,
    }
}

fn list_git_tree_yaml_files(
    workspace: &Path,
    tree_or_commit: &str,
    dir_rel: &str,
) -> Result<Vec<String>, (u8, String)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "ls-tree",
            "-r",
            "-z",
            "--name-only",
            tree_or_commit,
            "--",
            dir_rel,
        ])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git ls-tree -r -z `{tree_or_commit}` `{dir_rel}` failed: {e}"),
            )
        })?;
    if !out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "git ls-tree -r -z `{tree_or_commit}` `{dir_rel}` failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    let mut paths: Vec<String> = Vec::new();
    for raw in split_nul_terminated_records(&out.stdout) {
        if raw.is_empty() {
            continue;
        }
        let rel = decode_strict_git_rel_path(raw, "git ls-tree .cortex/rules")?;
        let low = rel.to_ascii_lowercase();
        if low.ends_with(".yml") || low.ends_with(".yaml") {
            paths.push(rel);
        }
    }
    paths.sort();
    Ok(paths)
}

fn load_git_policy_yaml_strict(
    workspace: &Path,
    base_oid: &str,
    rel: &str,
) -> Result<String, (u8, String)> {
    match inspect_git_tree_blob(
        workspace,
        base_oid,
        rel,
        cortex_core::MAX_POLICY_RULE_YAML_BYTES,
    ) {
        GitTreeBlobOutcome::RegularUtf8(raw_yaml) => Ok(raw_yaml),
        GitTreeBlobOutcome::Symlink { target } => Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked policy rule `{base_oid}:{rel}` -> `{target}`"
            ),
        )),
        GitTreeBlobOutcome::NonRegularObject { mode, kind } => Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: non-regular policy rule `{base_oid}:{rel}` ({mode} {kind})"
            ),
        )),
        GitTreeBlobOutcome::Oversize { size_bytes } => Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "policy rule `{base_oid}:{rel}` ({size_bytes} bytes) exceeds {} byte limit",
                cortex_core::MAX_POLICY_RULE_YAML_BYTES
            ),
        )),
        GitTreeBlobOutcome::InvalidUtf8 { .. } => Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("policy rule `{base_oid}:{rel}` is not valid UTF-8"),
        )),
        GitTreeBlobOutcome::Missing | GitTreeBlobOutcome::GitError { .. } => Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("failed loading policy rule blob `{base_oid}:{rel}`"),
        )),
    }
}

fn load_tier1_ast_policies(
    workspace: &Path,
    effective_base_opt: Option<&str>,
    policy_dir_opt: Option<&Path>,
) -> Result<(Vec<CompiledAstPolicyRule>, String), (u8, String)> {
    if let Some(policy_dir) = policy_dir_opt {
        if let Err(msg) = verify_policy_dir_no_intermediate_symlink(policy_dir) {
            return Err((POLICY_TAMPER_DETECTED, msg));
        }
        let rules = load_ast_rules_from_dir_nofollow(policy_dir).map_err(|e| {
            let code = if e.contains("POLICY_TAMPER_DETECTED") {
                POLICY_TAMPER_DETECTED
            } else {
                CORTEX_ERR_SHALLOW_REPO
            };
            (code, e)
        })?;
        return Ok((rules, format!("policy-dir:{}", policy_dir.display())));
    }

    let Some(base_oid) = effective_base_opt else {
        return Ok((Vec::new(), "unborn-head".to_string()));
    };

    let yaml_paths = list_git_tree_yaml_files(workspace, base_oid, ".cortex/rules")?;
    let mut rules = Vec::new();
    for rel in yaml_paths {
        let raw_yaml = load_git_policy_yaml_strict(workspace, base_oid, &rel)?;
        let hint = format!("{base_oid}:{rel}");
        let mut parsed = load_ast_rules_from_yaml_str(&raw_yaml, &hint)
            .map_err(|e| (CORTEX_ERR_SHALLOW_REPO, e))?;
        rules.append(&mut parsed);
    }
    Ok((rules, format!("git-base:{base_oid}:.cortex/rules")))
}

fn load_tier2_scip_policies(
    workspace: &Path,
    effective_base_opt: Option<&str>,
    policy_dir_opt: Option<&Path>,
) -> Result<(Vec<ScipPathAssertionRule>, String), (u8, String)> {
    if let Some(policy_dir) = policy_dir_opt {
        if let Err(msg) = verify_policy_dir_no_intermediate_symlink(policy_dir) {
            return Err((POLICY_TAMPER_DETECTED, msg));
        }
        let rules = load_scip_assertions_from_dir_nofollow(policy_dir).map_err(|e| {
            let code = if e.contains("POLICY_TAMPER_DETECTED") {
                POLICY_TAMPER_DETECTED
            } else {
                CORTEX_ERR_SHALLOW_REPO
            };
            (code, e)
        })?;
        return Ok((rules, format!("policy-dir:{}", policy_dir.display())));
    }

    let Some(base_oid) = effective_base_opt else {
        return Ok((Vec::new(), "unborn-head".to_string()));
    };

    let yaml_paths = list_git_tree_yaml_files(workspace, base_oid, ".cortex/rules")?;
    let mut rules = Vec::new();
    for rel in yaml_paths {
        let raw_yaml = load_git_policy_yaml_strict(workspace, base_oid, &rel)?;
        let hint = format!("{base_oid}:{rel}");
        let mut parsed = load_scip_assertions_from_yaml_str(&raw_yaml, &hint)
            .map_err(|e| (CORTEX_ERR_SHALLOW_REPO, e))?;
        rules.append(&mut parsed);
    }
    Ok((rules, format!("git-base:{base_oid}:.cortex/rules")))
}

fn extract_head_ast_source_or_violation(
    workspace: &Path,
    head_oid: &str,
    rel_path: &str,
    unscannable_violations: &mut Vec<AstRuleViolation>,
) -> Option<String> {
    match inspect_git_tree_blob(workspace, head_oid, rel_path, MAX_CI_SOURCE_BLOB_BYTES) {
        GitTreeBlobOutcome::RegularUtf8(src) => Some(src),
        GitTreeBlobOutcome::Symlink { target } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_SYMLINK_SOURCE_FORBIDDEN",
                rel_path,
                format!(
                    "Symlinked source file `{rel_path}` -> `{target}` (mode 120000) is forbidden in scanned AST languages"
                ),
                format!("symlink -> {target}"),
            ));
            None
        }
        GitTreeBlobOutcome::Oversize { size_bytes } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Changed source file `{rel_path}` is {size_bytes} bytes, exceeding the {MAX_CI_SOURCE_BLOB_BYTES} byte Tier 1 AST scan limit"
                ),
                format!("<oversize:{size_bytes} bytes>"),
            ));
            None
        }
        GitTreeBlobOutcome::InvalidUtf8 { size_bytes } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Changed source file `{rel_path}` ({size_bytes} bytes) contains invalid UTF-8 byte sequence(s) and cannot be safely AST-scanned"
                ),
                "<invalid-utf8-source>".to_string(),
            ));
            None
        }
        GitTreeBlobOutcome::NonRegularObject { mode, kind } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Changed source path `{rel_path}` is a non-regular git object (`{mode} {kind}`) and cannot be AST-scanned"
                ),
                format!("<non-regular:{mode} {kind}>"),
            ));
            None
        }
        GitTreeBlobOutcome::Missing => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Changed source path `{rel_path}` could not be resolved in HEAD `{head_oid}`"
                ),
                "<missing-head-blob>".to_string(),
            ));
            None
        }
        GitTreeBlobOutcome::GitError { reason } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Failed loading changed source blob `{head_oid}:{rel_path}`: {reason}"
                ),
                "<git-blob-error>".to_string(),
            ));
            None
        }
    }
}

fn extract_base_ast_source(
    workspace: &Path,
    effective_base: &str,
    rel_path: &str,
    unscannable_violations: &mut Vec<AstRuleViolation>,
) -> Option<String> {
    match inspect_git_tree_blob(workspace, effective_base, rel_path, MAX_CI_SOURCE_BLOB_BYTES) {
        GitTreeBlobOutcome::RegularUtf8(src) => Some(src),
        GitTreeBlobOutcome::GitError { reason } => {
            unscannable_violations.push(make_unscannable_ast_violation(
                "TIER1_UNSCANNABLE_SOURCE",
                rel_path,
                format!(
                    "Failed loading base source blob `{effective_base}:{rel_path}` for AST/route-guard diff: {reason}"
                ),
                "<git-base-blob-error>".to_string(),
            ));
            None
        }
        _ => None,
    }
}

fn build_tier1_changed_files_strict(
    workspace: &Path,
    effective_base: &str,
    head_oid: &str,
    diff_entries: &[DiffFileEntry],
) -> (Vec<Tier1ChangedFile>, Vec<AstRuleViolation>) {
    let mut out = Vec::new();
    let mut unscannable_violations = Vec::new();

    for entry in diff_entries {
        match &entry.kind {
            DiffFileKind::Added => {
                if detect_ast_language_from_path(&entry.path).is_none() {
                    continue;
                }
                let head_source = extract_head_ast_source_or_violation(
                    workspace,
                    head_oid,
                    &entry.path,
                    &mut unscannable_violations,
                );
                if head_source.is_some() {
                    out.push(Tier1ChangedFile {
                        head_path: entry.path.clone(),
                        base_path: None,
                        base_source: None,
                        head_source,
                    });
                }
            }
            DiffFileKind::Modified => {
                if detect_ast_language_from_path(&entry.path).is_none() {
                    continue;
                }
                let base_source = extract_base_ast_source(
                    workspace,
                    effective_base,
                    &entry.path,
                    &mut unscannable_violations,
                );
                let head_source = extract_head_ast_source_or_violation(
                    workspace,
                    head_oid,
                    &entry.path,
                    &mut unscannable_violations,
                );
                if head_source.is_some() || base_source.is_some() {
                    out.push(Tier1ChangedFile {
                        head_path: entry.path.clone(),
                        base_path: Some(entry.path.clone()),
                        base_source,
                        head_source,
                    });
                }
            }
            DiffFileKind::Renamed { old_path } => {
                let head_is_ast = detect_ast_language_from_path(&entry.path).is_some();
                let base_is_ast = detect_ast_language_from_path(old_path).is_some();
                if !head_is_ast && !base_is_ast {
                    continue;
                }
                let base_source = if base_is_ast {
                    extract_base_ast_source(
                        workspace,
                        effective_base,
                        old_path,
                        &mut unscannable_violations,
                    )
                } else {
                    None
                };
                let head_source = if head_is_ast {
                    extract_head_ast_source_or_violation(
                        workspace,
                        head_oid,
                        &entry.path,
                        &mut unscannable_violations,
                    )
                } else {
                    None
                };
                if head_source.is_some() || base_source.is_some() {
                    out.push(Tier1ChangedFile {
                        head_path: entry.path.clone(),
                        base_path: Some(old_path.clone()),
                        base_source,
                        head_source,
                    });
                }
            }
            DiffFileKind::Deleted => {
                if detect_ast_language_from_path(&entry.path).is_none() {
                    continue;
                }
                let base_source = extract_base_ast_source(
                    workspace,
                    effective_base,
                    &entry.path,
                    &mut unscannable_violations,
                );
                if base_source.is_some() {
                    out.push(Tier1ChangedFile {
                        head_path: entry.path.clone(),
                        base_path: Some(entry.path.clone()),
                        base_source,
                        head_source: None,
                    });
                }
            }
        }
    }

    (out, unscannable_violations)
}

fn load_scip_graph_checked(path: &Path) -> Result<ScipCallGraph, (u8, String)> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked SCIP artifact `{}`",
                    path.display()
                ),
            ));
        }
    }
    ScipCallGraph::from_scip_file_nofollow(path).map_err(|e| match e {
        ScipIngestError::Io(ref io_err)
            if io_err.raw_os_error() == Some(libc::ELOOP)
                || io_err.kind() == io::ErrorKind::PermissionDenied =>
        {
            (
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: SCIP artifact rejected `{}`: {e}",
                    path.display()
                ),
            )
        }
        ScipIngestError::Io(ref io_err) if io_err.invalid_data_is_non_regular() => (
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: non-regular SCIP artifact `{}`: {e}",
                path.display()
            ),
        ),
        other => (
            CORTEX_ERR_SHALLOW_REPO,
            format!("failed loading SCIP artifact `{}`: {other}", path.display()),
        ),
    })
}

trait IoErrorNonRegularExt {
    fn invalid_data_is_non_regular(&self) -> bool;
}

impl IoErrorNonRegularExt for io::Error {
    fn invalid_data_is_non_regular(&self) -> bool {
        self.kind() == io::ErrorKind::InvalidData
            && self.to_string().contains("refusing non-regular SCIP file")
    }
}

fn collect_entrypoint_git_sources(
    workspace: &Path,
    tree_or_commit: &str,
    rules: &[ScipPathAssertionRule],
    graph: &ScipCallGraph,
    strict_unscannable_for: Option<&BTreeSet<String>>,
) -> Result<BTreeMap<String, String>, (u8, String)> {
    let mut candidate_paths: BTreeSet<String> = graph
        .nodes
        .keys()
        .map(|(fp, _)| fp.clone())
        .collect();

    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "ls-tree",
            "-r",
            "-z",
            "--name-only",
            tree_or_commit,
        ])
        .output()
    {
        if out.status.success() {
            for raw in split_nul_terminated_records(&out.stdout) {
                if raw.is_empty() {
                    continue;
                }
                let p = decode_strict_git_rel_path(raw, "git ls-tree Tier 2 entrypoints")?;
                candidate_paths.insert(p);
            }
        }
    }

    let mut sources = BTreeMap::new();
    for path in candidate_paths {
        let matches_any_entrypoint = rules.iter().any(|r| {
            r.entrypoints
                .iter()
                .any(|ep| glob_matches_path(&ep.file_glob, &path))
        });
        if matches_any_entrypoint {
            match inspect_git_tree_blob(workspace, tree_or_commit, &path, MAX_CI_SOURCE_BLOB_BYTES)
            {
                GitTreeBlobOutcome::RegularUtf8(blob) => {
                    sources.insert(path, blob);
                }
                GitTreeBlobOutcome::Missing => {}
                other => {
                    if strict_unscannable_for
                        .map(|changed| changed.contains(&path))
                        .unwrap_or(false)
                    {
                        return Err((
                            EXIT_CI_VIOLATION,
                            format!(
                                "Tier 2 entrypoint `{path}` in `{tree_or_commit}` is unscannable or non-regular ({other:?})"
                            ),
                        ));
                    }
                }
            }
        }
    }
    Ok(sources)
}

/// Fast-path Tier 1 AST & Route-Guard snapshot evaluator invoked by `cortex hook-agy stop`
/// on a temporary `GIT_INDEX_FILE` tree (`base_commit = "HEAD"`, `head_tree_oid = snap_tree`).
///
/// Loads policy rules exclusively from `<base_commit>:.cortex/rules/*` via `git cat-file` (never from
/// the dirty working tree) and returns the full [`Tier1AstDiffReport`], including blocking
/// `TIER1_UNSCANNABLE_SOURCE` / `TIER1_SYMLINK_SOURCE_FORBIDDEN` violations.
pub fn evaluate_tier1_snapshot_ast_diff(
    workspace: &Path,
    base_commit: &str,
    head_tree_oid: &str,
) -> Result<Tier1AstDiffReport, String> {
    let resolved_base = git_rev_parse_verified(workspace, &format!("{base_commit}^{{commit}}"))?;
    let resolved_tree = git_rev_parse_verified(workspace, &format!("{head_tree_oid}^{{tree}}"))?;
    let (diff_entries, _) =
        collect_diff_entries_and_renames(workspace, &resolved_base, &resolved_tree, None)
            .map_err(|(_, msg)| msg)?;
    let (ast_rules, _) = load_tier1_ast_policies(workspace, Some(&resolved_base), None)
        .map_err(|(_, msg)| msg)?;
    let (changed_files, unscannable_violations) =
        build_tier1_changed_files_strict(workspace, &resolved_base, &resolved_tree, &diff_entries);
    let mut out = reconcile_tier1_ast_diff(
        &changed_files,
        &ast_rules,
        &Tier1AstDiffConfig::default(),
    );
    out.blocking_violations.extend(unscannable_violations);
    Ok(out)
}

/// Execute the full stateless `cortex ci-check` pipeline (`Tier 1` or `Tier 2`).
pub fn execute_ci_check(opts: &CiCheckOptions) -> CiCheckReport {
    let mut report = CiCheckReport::empty_for_tier(opts.tier, opts.heavy_inits);

    if opts.tier != 1 && opts.tier != 2 {
        return report.fail_with(
            CORTEX_ERR_SHALLOW_REPO,
            CanonicalExitCode::ShallowRepoOrUsage.symbol(),
            format!("invalid --tier {} (expected 1 or 2)", opts.tier),
        );
    }

    if let Err(msg) = ensure_non_shallow_git_repo(&opts.workspace) {
        return report.fail_with(
            CORTEX_ERR_SHALLOW_REPO,
            CanonicalExitCode::ShallowRepoOrUsage.symbol(),
            msg,
        );
    }

    let endpoints = match resolve_git_endpoints(
        &opts.workspace,
        opts.base.as_deref(),
        opts.head.as_deref(),
        opts.head_tree.as_deref(),
    ) {
        Ok(ep) => ep,
        Err(msg) => {
            return report.fail_with(
                CORTEX_ERR_SHALLOW_REPO,
                CanonicalExitCode::ShallowRepoOrUsage.symbol(),
                msg,
            );
        }
    };

    let explicit_rename_map = if let Some(ref rm_path) = opts.rename_map {
        match read_nofollow_utf8_file(rm_path, MAX_RENAME_MAP_BYTES) {
            Ok(raw_tsv) => match parse_git_rename_map_tsv(&raw_tsv) {
                Ok(parsed) => Some(parsed),
                Err(msg) => {
                    return report.fail_with(
                        CORTEX_ERR_SHALLOW_REPO,
                        CanonicalExitCode::ShallowRepoOrUsage.symbol(),
                        format!("invalid `--rename-map` `{}`: {msg}", rm_path.display()),
                    );
                }
            },
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
        }
    } else {
        None
    };

    let Some((effective_base, head_oid, head_is_tree)) = endpoints else {
        // Unborn repository with no explicit `--base`/`--head` flags: validate `--policy-dir` if given.
        if opts.tier == 1 {
            match load_tier1_ast_policies(&opts.workspace, None, opts.policy_dir.as_deref()) {
                Ok((rules, src)) => {
                    report.policy_source = src;
                    report.rules_loaded = rules.len();
                }
                Err((code, msg)) => {
                    let sym = CanonicalExitCode::from_u8(code)
                        .map(CanonicalExitCode::symbol)
                        .unwrap_or("CI_ERROR");
                    return report.fail_with(code, sym, msg);
                }
            }
            if let Some(ref sarif_path) = opts.sarif_out {
                let log = build_tier1_sarif_log("cortex-ci-tier1", &[], &[]);
                if let Err((code, msg)) = write_sarif_checked(sarif_path, &log) {
                    let sym = CanonicalExitCode::from_u8(code)
                        .map(CanonicalExitCode::symbol)
                        .unwrap_or("CI_ERROR");
                    return report.fail_with(code, sym, msg);
                }
                report.sarif_out_path = Some(sarif_path.display().to_string());
            }
            return report;
        } else if opts.head_scip.is_none() {
            return report.fail_with(
                CORTEX_ERR_SHALLOW_REPO,
                CanonicalExitCode::ShallowRepoOrUsage.symbol(),
                "Tier 2 `cortex ci-check --tier 2` requires `--head-scip <path>`",
            );
        }
        return report;
    };

    report.effective_base = Some(effective_base.clone());
    report.head_oid = Some(head_oid.clone());
    report.head_is_tree = head_is_tree;

    let (diff_entries, _rename_map) = match collect_diff_entries_and_renames(
        &opts.workspace,
        &effective_base,
        &head_oid,
        explicit_rename_map.as_ref(),
    ) {
        Ok(pair) => pair,
        Err((code, msg)) => {
            let effective_code = if code == POLICY_TAMPER_DETECTED && opts.policy_approved {
                CORTEX_ERR_SHALLOW_REPO
            } else {
                code
            };
            let sym = CanonicalExitCode::from_u8(effective_code)
                .map(CanonicalExitCode::symbol)
                .unwrap_or("CI_ERROR");
            return report.fail_with(effective_code, sym, msg);
        }
    };
    report.changed_files_count = diff_entries.len();

    // 1. Collect touched paths across BOTH endpoints of renames/deletes/adds/modifies and check
    //    the 40 protected governance/plugin/workflow/sandbox/toolchain/`.env*` tamper patterns!
    let mut touched_paths_for_tamper: BTreeSet<String> = BTreeSet::new();
    let mut changed_head_paths: BTreeSet<String> = BTreeSet::new();
    for entry in &diff_entries {
        touched_paths_for_tamper.insert(entry.path.clone());
        if !matches!(entry.kind, DiffFileKind::Deleted) {
            changed_head_paths.insert(entry.path.clone());
        }
        if let DiffFileKind::Renamed { ref old_path } = entry.kind {
            touched_paths_for_tamper.insert(old_path.clone());
        }
    }

    let mut tampered: BTreeSet<String> = touched_paths_for_tamper
        .iter()
        .filter(|p| is_ci_protected_tamper_path(p))
        .cloned()
        .collect();

    if head_is_tree && !opts.skip_worktree_ignored_probe {
        for ignored_hit in collect_gitignored_protected_paths_in_worktree(&opts.workspace) {
            tampered.insert(ignored_hit);
        }
    }
    report.tampered_paths = tampered.into_iter().collect();

    // 2. Check unapproved PR `.md` (`_cortex/decisions/*.md`, `docs/adr/*.md`) asserting
    //    `epistemic_status: HUMAN_VERIFIED` -> emit `PROVISIONAL` downgrade quarantine warning!
    if !opts.policy_approved {
        for head_path in &changed_head_paths {
            if is_pr_frontmatter_quarantine_md_path(head_path) {
                match inspect_git_tree_blob(
                    &opts.workspace,
                    &head_oid,
                    head_path,
                    MAX_CI_SOURCE_BLOB_BYTES,
                ) {
                    GitTreeBlobOutcome::RegularUtf8(md_blob) => {
                        if markdown_asserts_human_verified(&md_blob) {
                            report.provisional_quarantine_warnings.push(format!(
                                "PROVISIONAL_QUARANTINE: External PR frontmatter `epistemic_status: HUMAN_VERIFIED` in `{head_path}` downgraded to `PROVISIONAL` quarantine"
                            ));
                        }
                    }
                    GitTreeBlobOutcome::Missing => {}
                    _ => {
                        report.provisional_quarantine_warnings.push(format!(
                            "PROVISIONAL_QUARANTINE: Non-regular or unscannable ADR/decision markdown `{head_path}` forced into `PROVISIONAL` quarantine"
                        ));
                    }
                }
            }
        }
    }

    if !report.tampered_paths.is_empty() && !opts.policy_approved {
        let joined = report.tampered_paths.join(", ");
        return report.fail_with(
            POLICY_TAMPER_DETECTED,
            CanonicalExitCode::PolicyTamperDetected.symbol(),
            format!(
                "POLICY_TAMPER_DETECTED: Protected policy/workflow/plugin/sandbox/.env paths modified without `--policy-approved`: [{joined}]"
            ),
        );
    }

    // 3. Enforce `+`-line inline suppression comment diff gate (`EXIT 79` unless `--suppression-approved`).
    match scan_added_suppression_lines(&opts.workspace, &effective_base, &head_oid) {
        Ok(hits) => {
            report.added_suppressions = hits;
        }
        Err((code, msg)) => {
            let effective_code = if code == POLICY_TAMPER_DETECTED && opts.policy_approved {
                CORTEX_ERR_SHALLOW_REPO
            } else {
                code
            };
            let sym = CanonicalExitCode::from_u8(effective_code)
                .map(CanonicalExitCode::symbol)
                .unwrap_or("CI_ERROR");
            return report.fail_with(effective_code, sym, msg);
        }
    }

    if !report.added_suppressions.is_empty() && !opts.suppression_approved {
        let preview: Vec<String> = report
            .added_suppressions
            .iter()
            .take(5)
            .map(|h| format!("{}: +{}", h.file_path, h.added_line))
            .collect();
        return report.fail_with(
            SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
            CanonicalExitCode::SuppressionBypassRequiresApproval.symbol(),
            format!(
                "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: Newly added inline suppression comment(s) detected in diff without `--suppression-approved`: [{}]",
                preview.join("; ")
            ),
        );
    }

    // 4. Execute `Tier 1` or `Tier 2` policy evaluation + SARIF `2.1.0` generation.
    if opts.tier == 1 {
        let (ast_rules, policy_src) = match load_tier1_ast_policies(
            &opts.workspace,
            Some(&effective_base),
            opts.policy_dir.as_deref(),
        ) {
            Ok(pair) => pair,
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
        };
        report.policy_source = policy_src;
        report.rules_loaded = ast_rules.len();

        let (tier1_files, unscannable_violations) = build_tier1_changed_files_strict(
            &opts.workspace,
            &effective_base,
            &head_oid,
            &diff_entries,
        );
        let diff_cfg = Tier1AstDiffConfig {
            min_ast_nodes: opts.min_ast_nodes.max(1),
            min_normalized_tokens: opts.min_normalized_tokens.max(1),
            max_fanout_files: opts.max_fanout_files.max(1),
            min_rename_jaccard: MIN_RENAME_JACCARD,
        };

        let mut tier1_out = reconcile_tier1_ast_diff(&tier1_files, &ast_rules, &diff_cfg);
        tier1_out.blocking_violations.extend(unscannable_violations);

        report.tier1_exempted_legacy_count = tier1_out.exempted_legacy_violations.len();
        report.tier1_short_wrapper_blocks = tier1_out.short_wrapper_blocks;
        report.moved_symbol_candidates = tier1_out.moved_symbol_candidates;
        report.route_files_evaluated = tier1_out.route_files_evaluated;
        report.skipped_unrelated_files = tier1_out.skipped_unrelated_route_files;
        report.tier1_blocking_violations = tier1_out.blocking_violations;

        if let Some(ref sarif_path) = opts.sarif_out {
            let sarif_log = build_tier1_sarif_log(
                "cortex-ci-tier1",
                &report.tier1_blocking_violations,
                &report.moved_symbol_candidates,
            );
            if let Err((code, msg)) = write_sarif_checked(sarif_path, &sarif_log) {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
            report.sarif_out_path = Some(sarif_path.display().to_string());
        }

        if !report.tier1_blocking_violations.is_empty() {
            let count = report.tier1_blocking_violations.len();
            return report.fail_with(
                EXIT_CI_VIOLATION,
                "TIER1_AST_POLICY_VIOLATION",
                format!("Tier 1 AST & route-guard gate blocked {count} violation(s)"),
            );
        }
    } else {
        let Some(ref head_scip_path) = opts.head_scip else {
            return report.fail_with(
                CORTEX_ERR_SHALLOW_REPO,
                CanonicalExitCode::ShallowRepoOrUsage.symbol(),
                "Tier 2 `cortex ci-check --tier 2` requires `--head-scip <path>`",
            );
        };

        let (scip_rules, policy_src) = match load_tier2_scip_policies(
            &opts.workspace,
            Some(&effective_base),
            opts.policy_dir.as_deref(),
        ) {
            Ok(pair) => pair,
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
        };
        report.policy_source = policy_src;
        report.rules_loaded = scip_rules.len();

        let head_graph = match load_scip_graph_checked(head_scip_path) {
            Ok(g) => g,
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
        };

        let base_graph = if let Some(ref base_scip_path) = opts.base_scip {
            match load_scip_graph_checked(base_scip_path) {
                Ok(g) => Some(g),
                Err((code, msg)) => {
                    let sym = CanonicalExitCode::from_u8(code)
                        .map(CanonicalExitCode::symbol)
                        .unwrap_or("CI_ERROR");
                    return report.fail_with(code, sym, msg);
                }
            }
        } else {
            None
        };

        let base_sources = match base_graph.as_ref() {
            Some(bg) => {
                match collect_entrypoint_git_sources(
                    &opts.workspace,
                    &effective_base,
                    &scip_rules,
                    bg,
                    None,
                ) {
                    Ok(m) => Some(m),
                    Err((code, msg)) => {
                        let sym = CanonicalExitCode::from_u8(code)
                            .map(CanonicalExitCode::symbol)
                            .unwrap_or("CI_ERROR");
                        return report.fail_with(code, sym, msg);
                    }
                }
            }
            None => None,
        };
        let head_sources = match collect_entrypoint_git_sources(
            &opts.workspace,
            &head_oid,
            &scip_rules,
            &head_graph,
            Some(&changed_head_paths),
        ) {
            Ok(m) => m,
            Err((code, msg)) => {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("TIER2_SCIP_PATH_VIOLATION");
                return report.fail_with(code, sym, msg);
            }
        };

        let scip_report = evaluate_scip_assertions_diff(
            &scip_rules,
            base_graph.as_ref(),
            &head_graph,
            base_sources.as_ref().filter(|m| !m.is_empty()),
            Some(&head_sources).filter(|m| !m.is_empty()),
        );
        report.tier2_preexisting_count = scip_report.base_preexisting_count;

        let blocking_scip: Vec<ScipAssertionViolation> = if base_graph.is_some() {
            scip_report
                .head_violations
                .into_iter()
                .filter(|v| v.is_new_in_head || changed_head_paths.contains(&v.entrypoint_file))
                .collect()
        } else {
            scip_report.head_violations
        };
        report.tier2_blocking_violations = blocking_scip;

        if let Some(ref sarif_path) = opts.sarif_out {
            let sarif_log =
                build_tier2_sarif_log("cortex-ci-tier2", &report.tier2_blocking_violations);
            if let Err((code, msg)) = write_sarif_checked(sarif_path, &sarif_log) {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("CI_ERROR");
                return report.fail_with(code, sym, msg);
            }
            report.sarif_out_path = Some(sarif_path.display().to_string());
        }

        if !report.tier2_blocking_violations.is_empty() {
            let count = report.tier2_blocking_violations.len();
            return report.fail_with(
                EXIT_CI_VIOLATION,
                "TIER2_SCIP_PATH_VIOLATION",
                format!("Tier 2 SCIP path assertion gate blocked {count} violation(s)"),
            );
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_tamper_predicate_covers_all_40_pathspecs_and_spares_docs_adr() {
        let must_trigger = [
            ".cortex/rules/raw-sql-ban.yml",
            "_cortex/decisions/001.md",
            "_genesis/constitution.yaml",
            ".agents/plugins/cortex-os/hooks.json",
            "packages/api/.agents/hooks.json",
            ".agent/hooks.json",
            "packages/api/.agent/hooks.json",
            "_agents/plugins/pwn/hooks.json",
            "packages/api/_agents/plugins/pwn/hooks.json",
            "_agent/hooks.json",
            "packages/api/_agent/hooks.json",
            ".antigravity-plugin/plugin.json",
            "packages/api/.antigravity-plugin/plugin.json",
            ".gemini-plugin/plugin.json",
            "packages/api/.gemini-plugin/plugin.json",
            ".claude-plugin/plugin.json",
            "packages/api/.claude-plugin/plugin.json",
            "gemini-extension.json",
            "packages/api/gemini-extension.json",
            "GEMINI.md",
            "packages/app/GEMINI.md",
            "AGENTS.md",
            "packages/api/AGENTS.md",
            ".claude/settings.json",
            "packages/api/.claude/settings.json",
            ".cursor/rules/x.mdc",
            "packages/api/.cursor/rules/x.mdc",
            ".github/workflows/cortex-ci.yml",
            ".srt-settings.json",
            "packages/api/.srt-settings.json",
            "profiles/scip-macos-seatbelt.sb",
            "scripts/cortex-scip-linux-sandbox.sh",
            ".cortex-pack/rust-safety.pack",
            "toolchains/scip",
            "toolchains.lock.json",
            ".container-use/environment.json",
            ".env",
            ".env.production",
            "packages/app/.env",
            "packages/app/.env.local",
        ];
        for path in must_trigger {
            assert!(
                is_ci_protected_tamper_path(path),
                "expected `{path}` to match protected tamper lock"
            );
        }

        // `docs/adr/*.md` emits `PROVISIONAL` quarantine warning without triggering `EXIT 78`!
        assert!(!is_ci_protected_tamper_path("docs/adr/0001-architecture.md"));
        assert!(is_pr_frontmatter_quarantine_md_path(
            "docs/adr/0001-architecture.md"
        ));
        assert!(is_pr_frontmatter_quarantine_md_path(
            "_cortex/decisions/0002-choice.md"
        ));
        assert!(!is_ci_protected_tamper_path("src/routes/users.ts"));
        assert!(!is_ci_protected_tamper_path(
            ".cortex-ci-tmp/rename-map.tsv"
        ));
        assert!(!is_ci_protected_tamper_path(
            ".cortex-ci-out/cortex-tier1.sarif"
        ));
    }

    #[test]
    fn frontmatter_human_verified_detector_handles_yaml_and_quotes() {
        let md = "---\nid: ADR-001\nepistemic_status: \"HUMAN_VERIFIED\"\n---\n# Title\n";
        assert!(markdown_asserts_human_verified(md));

        let provisional = "---\nid: ADR-002\nepistemic_status: PROVISIONAL\n---\n# Title\n";
        assert!(!markdown_asserts_human_verified(provisional));
    }

    #[test]
    fn markdown_prose_path_excludes_docs_and_spares_source_files() {
        assert!(is_markdown_prose_path("README.md"));
        assert!(is_markdown_prose_path("docs/mimari-ve-calisma-prensibi.md"));
        assert!(is_markdown_prose_path("docs/GUIDE.MARKDOWN"));
        assert!(!is_markdown_prose_path(".md"));
        assert!(!is_markdown_prose_path("docs/.md"));
        assert!(!is_markdown_prose_path("docs/readme.md/"));
        assert!(!is_markdown_prose_path("crates/cortex-cli/src/main.rs"));
        assert!(!is_markdown_prose_path("src/app.ts"));
        assert!(!is_markdown_prose_path("scripts/deploy.sh"));
    }
}
