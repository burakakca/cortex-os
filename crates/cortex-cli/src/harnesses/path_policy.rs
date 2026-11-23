//! Protected governance path, secret/external path, and suppression-exemption policy predicates.
//!
//! Acyclic layer above [`crate::harnesses::path_namei`]: separates write-protected workspace
//! governance paths (`.agents`, `.cortex`, `profiles`, `scripts`, `AGENTS.md`, etc.) from
//! secret/credential/external paths (`.env*` excl. templates, `~/.ssh`, `~/.aws`, `~/.gnupg`,
//! `~/.kube`, `~/.netrc`, `~/.npmrc`, `~/.docker`, `~<user>/`, and out-of-workspace paths).

#![forbid(unsafe_code)]

use crate::harnesses::path_namei::{
    check_rel_with_ancestors, extract_abs_workspace_rel, normalize_lexical_abs,
    normalize_lexical_rel, normalized_home_roots, rejects_raw_ancestor_symlinks_before_dotdot,
    resolve_kernel_abs_preserving_tail, strip_path_prefix,
};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const PROTECTED_ANYWHERE_DIRS: &[&str] = &[
    ".git", ".cortex", "_cortex", "_genesis", ".agents", ".agent", "_agents", "_agent",
    ".antigravity-plugin", ".gemini-plugin", ".claude-plugin", ".claude", ".cursor",
    ".opencode", ".pi", ".gemini", ".cortex-pack", ".container-use",
];
pub(crate) const PROTECTED_ROOT_DIRS: &[&str] = &["profiles", "scripts", "toolchains"];

/// Precomputed workspace & home canonical roots to avoid redundant `canonicalize` syscalls per token.
#[derive(Debug, Clone)]
pub(crate) struct PathContext<'a> {
    pub(crate) ws_root: &'a Path,
    pub(crate) ws_lex: String,
    pub(crate) ws_canon_path: Option<PathBuf>,
    pub(crate) ws_canon: Option<String>,
    pub(crate) home_dir: Option<&'a Path>,
    pub(crate) home_roots: Vec<String>,
}

impl<'a> PathContext<'a> {
    pub(crate) fn new(ws_root: &'a Path, home_dir: Option<&'a Path>) -> Self {
        let ws_lex = normalize_lexical_abs(&ws_root.to_string_lossy().replace('\\', "/"));
        let ws_canon_path = fs::canonicalize(ws_root).ok();
        let ws_canon = ws_canon_path
            .as_ref()
            .map(|c| normalize_lexical_abs(&c.to_string_lossy().replace('\\', "/")));
        let home_roots = home_dir.map(normalized_home_roots).unwrap_or_default();
        Self { ws_root, ws_lex, ws_canon_path, ws_canon, home_dir, home_roots }
    }

    pub(crate) fn ws_resolved(&self) -> String {
        if let Some(ref wc) = self.ws_canon {
            return wc.clone();
        }
        let ws_abs = if self.ws_root.is_absolute() {
            self.ws_lex.clone()
        } else if let Ok(cwd) = std::env::current_dir() {
            normalize_lexical_abs(&cwd.join(self.ws_root).to_string_lossy().replace('\\', "/"))
        } else {
            self.ws_lex.clone()
        };
        resolve_kernel_abs_preserving_tail(&ws_abs).unwrap_or(ws_abs)
    }
}

#[inline]
pub(crate) fn is_env_template_filename(leaf_lower: &str) -> bool {
    cortex_core::is_env_template_filename(leaf_lower)
}

pub(crate) fn is_secret_segments(segs: &[&str]) -> bool {
    segs.iter().any(|s| {
        matches!(s.to_ascii_lowercase().as_str(), ".ssh" | ".aws" | ".gnupg" | ".kube" | ".docker")
    }) || segs.windows(2).any(|w| {
        w[0].eq_ignore_ascii_case(".git") && w[1].eq_ignore_ascii_case("cortex")
    }) || segs.last().is_some_and(|last| {
        let low = last.to_ascii_lowercase();
        matches!(
            low.as_str(),
            ".env" | ".netrc" | ".npmrc" | "ws_cap.token" | "snapshot.key"
                | "dek_keyring.json" | "webauthn_creds.json" | ".git-credentials" | ".pypirc"
        ) || (low.starts_with(".env.") && !is_env_template_filename(&low))
    })
}

pub(crate) fn is_protected_segments(segs: &[&str]) -> bool {
    is_secret_segments(segs)
        || segs.iter().any(|seg| PROTECTED_ANYWHERE_DIRS.iter().any(|p| seg.eq_ignore_ascii_case(p)))
        || segs.first().is_some_and(|first| PROTECTED_ROOT_DIRS.iter().any(|p| first.eq_ignore_ascii_case(p)))
        || segs.windows(2).any(|w| w[0].eq_ignore_ascii_case(".github") && w[1].eq_ignore_ascii_case("workflows"))
        || segs.last().is_some_and(|last| {
            matches!(
                last.to_ascii_lowercase().as_str(),
                "gemini.md" | "agents.md" | "claude.md" | ".mcp.json" | "opencode.json"
                    | "opencode.jsonc" | "gemini-extension.json" | ".srt-settings.json"
                    | "toolchains.lock.json" | "policy.lock.json"
            )
        })
}

fn is_protected_home_rel_segments(segs: &[String]) -> bool {
    let Some(first) = segs.first() else { return true };
    let low = first.to_ascii_lowercase();
    matches!(
        low.as_str(),
        ".gemini" | ".cortex" | ".pi" | ".ssh" | ".aws" | ".gnupg" | ".kube"
            | ".netrc" | ".npmrc" | ".docker" | ".env" | ".git-credentials" | ".pypirc"
    ) || (low.starts_with(".env.") && !is_env_template_filename(&low))
        || (low == ".config"
            && segs.get(1).is_some_and(|s| {
                s.eq_ignore_ascii_case("opencode")
                    || s.eq_ignore_ascii_case("gh")
                    || s.eq_ignore_ascii_case("gcloud")
            }))
        || (low == "library" && segs.get(1).is_some_and(|s| s.eq_ignore_ascii_case("keychains")))
}

pub(crate) fn is_other_user_tilde_path(norm: &str) -> bool {
    let Some(after) = norm.strip_prefix('~') else { return false };
    if after.is_empty() || after.starts_with('/') {
        return false;
    }
    let user = after.split('/').next().unwrap_or("");
    !user.is_empty() && user.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn check_canon_abs_against_workspace<F: Fn(&[&str]) -> bool>(abs_canon: &str, ws_canon: &str, seg_pred: &F) -> bool {
    if abs_canon == ws_canon {
        return false;
    }
    let Some(segs) = strip_path_prefix(abs_canon, ws_canon).and_then(normalize_lexical_rel) else {
        return true;
    };
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    seg_pred(&refs)
}

fn evaluate_path_policy<F: Fn(&[&str]) -> bool>(raw_target: &str, ctx: &PathContext<'_>, seg_pred: &F) -> bool {
    let norm = raw_target.trim().replace('\\', "/");
    if norm.is_empty() {
        return false;
    }
    if is_other_user_tilde_path(&norm) {
        return true;
    }
    if norm == "~" || norm.starts_with("~/") {
        let after = norm.strip_prefix("~/").unwrap_or("");
        let Some(segs) = (!after.is_empty()).then(|| normalize_lexical_rel(after)).flatten() else {
            return true;
        };
        if is_protected_home_rel_segments(&segs) {
            return true;
        }
        let Some(home) = ctx.home_dir else { return true };
        let expanded = format!("{}/{after}", normalize_lexical_abs(&home.to_string_lossy().replace('\\', "/")));
        return evaluate_path_policy(&expanded, ctx, seg_pred);
    }

    if norm.starts_with('/') {
        let abs_lex = normalize_lexical_abs(&norm);
        let Some(abs_canon) = resolve_kernel_abs_preserving_tail(&norm) else { return true };
        for cand in [&abs_lex, &abs_canon] {
            for hr in &ctx.home_roots {
                if cand == hr { return true; }
                if let Some(rest) = strip_path_prefix(cand, hr)
                    && normalize_lexical_rel(rest).is_none_or(|s| is_protected_home_rel_segments(&s))
                {
                    return true;
                }
            }
        }
        if let Some(wc) = ctx.ws_canon.as_deref() && check_canon_abs_against_workspace(&abs_canon, wc, seg_pred) {
            return true;
        }
        let Some((base_ws, rel_str)) = extract_abs_workspace_rel(
            &norm, &abs_lex, Some(&abs_canon), ctx.ws_root, &ctx.ws_lex, ctx.ws_canon_path.as_deref(), ctx.ws_canon.as_deref(),
        ) else {
            return true;
        };
        let Some(segs) = normalize_lexical_rel(&rel_str) else { return true };
        return check_rel_with_ancestors(base_ws, ctx.ws_canon_path.as_deref(), segs, 0, seg_pred);
    }

    if rejects_raw_ancestor_symlinks_before_dotdot(ctx.ws_root, ctx.ws_canon_path.as_deref(), &norm) {
        return true;
    }
    if let Some(wc) = ctx.ws_canon.as_deref() {
        let joined = format!("{wc}/{}", norm.trim_start_matches('/'));
        let Some(ac) = resolve_kernel_abs_preserving_tail(&joined) else { return true };
        if check_canon_abs_against_workspace(&ac, wc, seg_pred) {
            return true;
        }
    }
    let Some(segs) = normalize_lexical_rel(&norm) else { return true };
    check_rel_with_ancestors(ctx.ws_root, ctx.ws_canon_path.as_deref(), segs, 0, seg_pred)
}

pub(crate) fn is_protected_governance_path_ctx(raw_target: &str, ctx: &PathContext<'_>) -> bool {
    evaluate_path_policy(raw_target, ctx, &is_protected_segments)
}

/// Detect protected governance, 5-harness config/plugin, `.env*` (excl. templates),
/// `~/.gemini/**`, `~/.cortex/**`, `~/.config/opencode/**`, `~/.pi/**`, `~/.ssh/**`, `~/.aws/**`,
/// `~/.gnupg/**`, `~/.kube/**`, `~/.netrc`, `~/.npmrc`, `~/.docker/**`, `~<user>/`,
/// symlink+`..` traversal, and out-of-workspace targets.
pub fn is_protected_governance_path(
    raw_target: &str,
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
) -> bool {
    is_protected_governance_path_ctx(raw_target, &PathContext::new(workspace_root, home_dir_opt))
}

/// Return `true` iff `raw_target` is a secret/credential path or resolves outside `workspace_root`.
pub(crate) fn is_secret_or_external_path_ctx(raw_target: &str, ctx: &PathContext<'_>) -> bool {
    evaluate_path_policy(raw_target, ctx, &is_secret_segments)
}

#[allow(dead_code)]
pub(crate) fn is_secret_or_external_path(
    raw_target: &str,
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
) -> bool {
    is_secret_or_external_path_ctx(raw_target, &PathContext::new(workspace_root, home_dir_opt))
}

fn has_safe_non_code_extension(rel_path: &str) -> bool {
    let p = Path::new(rel_path);
    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else { return false };
    if fname.is_empty() || (fname.starts_with('.') && fname.matches('.').count() == 1) {
        return false;
    }
    let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else { return false };
    !stem.is_empty()
        && stem != "."
        && matches!(
            p.extension().and_then(|e| e.to_str()),
            Some(ext) if ext.eq_ignore_ascii_case("json") || ext.eq_ignore_ascii_case("txt")
                || ext.eq_ignore_ascii_case("rst") || ext.eq_ignore_ascii_case("toml")
        )
}

pub(crate) fn is_suppression_exempt_non_code_path_ctx(raw_target: &str, ctx: &PathContext<'_>) -> bool {
    if raw_target.is_empty() || matches!(raw_target, "<unknown>" | "/dev/null")
        || raw_target.contains('"') || raw_target.ends_with(['/', '\\'])
        || raw_target.ends_with(char::is_whitespace) || raw_target.chars().any(char::is_control)
    {
        return false;
    }
    let norm = raw_target.replace('\\', "/");
    if norm == "~" || norm.starts_with("~/") || is_other_user_tilde_path(&norm) || norm.contains("..") {
        return false;
    }
    let ws_res = ctx.ws_resolved();
    let resolved_abs = if norm.starts_with('/') {
        let Some(r) = resolve_kernel_abs_preserving_tail(&norm) else { return false };
        r
    } else {
        let rel = if !ctx.ws_root.join(&norm).exists() {
            norm.strip_prefix("b/").or_else(|| norm.strip_prefix("a/")).unwrap_or(&norm)
        } else {
            norm.as_str()
        };
        if rel.is_empty() || rejects_raw_ancestor_symlinks_before_dotdot(ctx.ws_root, ctx.ws_canon_path.as_deref(), rel) {
            return false;
        }
        let joined = format!("{}/{}", ws_res.trim_end_matches('/'), rel.trim_start_matches('/'));
        let Some(r) = resolve_kernel_abs_preserving_tail(&joined) else { return false };
        r
    };
    let Some(rel) = strip_path_prefix(&resolved_abs, &ws_res).or_else(|| strip_path_prefix(&resolved_abs, &ctx.ws_lex)) else {
        return false;
    };
    if rel.is_empty() || rel.contains("..") {
        return false;
    }
    if cortex_core::is_markdown_prose_path(rel) || has_safe_non_code_extension(rel) {
        return true;
    }
    let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    segs.len() >= 2 && matches!(segs[0], "target" | "dist")
}

/// Return `true` iff `raw_target` resolves (after symlink resolution inside `ws_root`) to a
/// non-code prose/data file (`.md`, `.markdown`, `.json`, `.txt`, `.rst`, `.toml`) or a clean
/// workspace-relative build output (`target/...`, `dist/...`).
pub fn is_suppression_exempt_non_code_path(raw_target: &str, ws_root: &Path) -> bool {
    is_suppression_exempt_non_code_path_ctx(raw_target, &PathContext::new(ws_root, None))
}