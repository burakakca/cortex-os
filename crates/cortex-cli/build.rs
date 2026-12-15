//! Layer 1 Build-Time Provenance Script for `cortex-cli`.
//!
//! Emits:
//! - `CORTEX_GIT_SHA`: 10-char short commit SHA (`git rev-parse --short=10 HEAD`, fallback `"nogit"`).
//! - `CORTEX_GIT_DESCRIBE`: `git describe --tags --match v[0-9]* --always --dirty` (fallback `CARGO_PKG_VERSION`).
//! - `CORTEX_BUILD_VERSION`:
//!   - Exact clean release tag (`v<CARGO_PKG_VERSION>` == `HEAD` and clean): `"<CARGO_PKG_VERSION>"`
//!   - Commits ahead of tag, untagged commit, or dirty tree: `"<CARGO_PKG_VERSION>+<metadata>"`
//!
//! Incremental Build Hygiene:
//! Emits `cargo:rerun-if-changed` strictly on `.git/HEAD`, `.git/index`, `.git/packed-refs`, the
//! active symbolic `ref:` target, and `.git/refs/tags` (supporting both standard `.git/` directories
//! and linked Git worktree `.git` gitdir files) so Rust source edits never trigger spurious
//! workspace rebuilds while staging, commits, and `git tag` operations immediately refresh provenance.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

fn main() {
    let pkg_version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let repo_root = manifest_dir.join("..").join("..");

    emit_git_rerun_directives(&repo_root);

    let git_sha = run_git(&repo_root, &["rev-parse", "--short=10", "HEAD"])
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_else(|| "nogit".to_string());

    let git_describe = if git_sha == "nogit" {
        pkg_version.clone()
    } else {
        run_git(
            &repo_root,
            &["describe", "--tags", "--match", "v[0-9]*", "--always", "--dirty"],
        )
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| pkg_version.clone())
    };

    let build_version = compute_build_version(&pkg_version, &git_sha, &git_describe);

    println!("cargo:rustc-env=CORTEX_GIT_SHA={git_sha}");
    println!("cargo:rustc-env=CORTEX_GIT_DESCRIBE={git_describe}");
    println!("cargo:rustc-env=CORTEX_BUILD_VERSION={build_version}");
}

fn emit_git_rerun_directives(repo_root: &Path) {
    let dot_git = repo_root.join(".git");
    let Ok(meta) = fs::symlink_metadata(&dot_git) else {
        return;
    };

    let (git_dir, common_dir) = if meta.is_dir() {
        (dot_git.clone(), dot_git)
    } else if meta.is_file() {
        println!("cargo:rerun-if-changed={}", dot_git.display());
        let Some(resolved_git_dir) = parse_gitdir_file(&dot_git, repo_root) else {
            return;
        };
        let resolved_common = resolve_commondir(&resolved_git_dir)
            .unwrap_or_else(|| resolved_git_dir.clone());
        (resolved_git_dir, resolved_common)
    } else {
        return;
    };

    let head_path = git_dir.join("HEAD");
    if head_path.exists() {
        println!("cargo:rerun-if-changed={}", head_path.display());
        if let Ok(head_raw) = fs::read_to_string(&head_path)
            && let Some(rest) = head_raw.trim().strip_prefix("ref:")
        {
            let rel_ref = rest.trim();
            if is_safe_rel_path(rel_ref) {
                let ref_in_common = common_dir.join(rel_ref);
                if ref_in_common.exists() {
                    println!("cargo:rerun-if-changed={}", ref_in_common.display());
                }
            }
        }
    }

    let index_path = git_dir.join("index");
    if index_path.exists() {
        println!("cargo:rerun-if-changed={}", index_path.display());
    }

    let packed_refs = common_dir.join("packed-refs");
    if packed_refs.exists() {
        println!("cargo:rerun-if-changed={}", packed_refs.display());
    }

    let tags_dir = common_dir.join("refs").join("tags");
    if tags_dir.is_dir() {
        println!("cargo:rerun-if-changed={}", tags_dir.display());
    }
}

fn parse_gitdir_file(dot_git_file: &Path, repo_root: &Path) -> Option<PathBuf> {
    let content = fs::read_to_string(dot_git_file).ok()?;
    let raw_target = content.lines().next()?.trim().strip_prefix("gitdir:")?.trim();
    if raw_target.is_empty() {
        return None;
    }
    let p = PathBuf::from(raw_target);
    if p.is_absolute() {
        Some(p)
    } else {
        Some(repo_root.join(p))
    }
}

fn resolve_commondir(git_dir: &Path) -> Option<PathBuf> {
    let commondir_file = git_dir.join("commondir");
    if commondir_file.is_file() {
        println!("cargo:rerun-if-changed={}", commondir_file.display());
        let rel = fs::read_to_string(&commondir_file).ok()?;
        let trimmed = rel.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            return Some(if p.is_absolute() { p } else { git_dir.join(p) });
        }
    }
    None
}

fn is_safe_rel_path(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && !p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::Normal(_)))
}

fn run_git(repo_root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    Some(s.trim().to_string())
}

fn compute_build_version(pkg_version: &str, git_sha: &str, git_describe: &str) -> String {
    if git_sha == "nogit" {
        return pkg_version.to_string();
    }

    let expected_tag = format!("v{pkg_version}");
    if git_describe == expected_tag || git_describe == pkg_version {
        return pkg_version.to_string();
    }

    let (base_desc, is_dirty) = match git_describe.strip_suffix("-dirty") {
        Some(b) => (b, true),
        None => (git_describe, false),
    };

    let short_sha = &git_sha[..git_sha.len().min(7)];
    let meta_core = if base_desc == expected_tag || base_desc == pkg_version {
        format!("g{short_sha}")
    } else if !base_desc.is_empty() && base_desc.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("g{base_desc}")
    } else {
        sanitize_semver_metadata(base_desc)
    };

    if is_dirty {
        format!("{pkg_version}+{meta_core}.dirty")
    } else {
        format!("{pkg_version}+{meta_core}")
    }
}

fn sanitize_semver_metadata(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '.' {
            out.push(ch);
        } else {
            out.push('.');
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "dev".to_string()
    } else {
        trimmed.to_string()
    }
}
