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

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        emit_macos_embedded_info_plist(&pkg_version, &build_version);
    }
}

/// Generate and link a minimal Mach-O `__TEXT,__info_plist` section into the `cortex` binary on
/// macOS targets so TCC receives a stable bundle identifier (`com.cortex.serve`) and clear
/// folder-usage explanations rather than a bare path-only executable prompt. Note that ad-hoc
/// signatures still pin `CDHash` per build; binding the embedded plist stabilizes TCC tracking
/// across restarts of the same binary and prepares the binary for Developer ID certificate signing.
fn emit_macos_embedded_info_plist(pkg_version: &str, build_version: &str) {
    let Some(out_dir) = std::env::var_os("OUT_DIR").map(PathBuf::from) else {
        panic!("OUT_DIR must be set by Cargo when building macOS Info.plist");
    };
    let plist_path = out_dir.join("cortex-macos-Info.plist");
    let plist_path_str = plist_path
        .to_str()
        .expect("OUT_DIR path must be valid UTF-8 for macOS __info_plist linking");
    assert!(
        !plist_path_str.chars().any(char::is_control),
        "OUT_DIR path must not contain control characters"
    );

    let plist_xml = render_macos_info_plist(pkg_version, build_version);
    let needs_write = fs::read_to_string(&plist_path)
        .map(|existing| existing != plist_xml)
        .unwrap_or(true);
    if needs_write {
        fs::write(&plist_path, plist_xml.as_bytes())
            .expect("failed writing generated macOS Info.plist into OUT_DIR");
    }

    // Track the generated file so Cargo regenerates it if `OUT_DIR` is ever pruned.
    println!("cargo:rerun-if-changed={plist_path_str}");

    // Use `-Xlinker` rather than `-Wl,` so paths containing commas are forwarded verbatim as a
    // single linker argument token, and pass `-adhoc_codesign` so both arm64 and x86_64 macOS
    // binaries emit consistent ad-hoc Mach-O signatures. Scoped strictly to `--bin cortex`.
    println!("cargo:rustc-link-arg-bin=cortex=-Xlinker");
    println!("cargo:rustc-link-arg-bin=cortex=-sectcreate");
    println!("cargo:rustc-link-arg-bin=cortex=-Xlinker");
    println!("cargo:rustc-link-arg-bin=cortex=__TEXT");
    println!("cargo:rustc-link-arg-bin=cortex=-Xlinker");
    println!("cargo:rustc-link-arg-bin=cortex=__info_plist");
    println!("cargo:rustc-link-arg-bin=cortex=-Xlinker");
    println!("cargo:rustc-link-arg-bin=cortex={plist_path_str}");
    println!("cargo:rustc-link-arg-bin=cortex=-Xlinker");
    println!("cargo:rustc-link-arg-bin=cortex=-adhoc_codesign");
}

/// Extract a strict Apple `CFBundleVersion` / `CFBundleShortVersionString` numeric tuple
/// (`MAJOR.MINOR.PATCH`, 1-3 non-negative dot-separated integers, <= 18 chars) from `pkg_version`.
fn apple_numeric_bundle_version(pkg_version: &str) -> String {
    let core = pkg_version
        .split(['-', '+'])
        .next()
        .unwrap_or("0.0.0")
        .trim();
    let valid = !core.is_empty()
        && core.len() <= 18
        && core.split('.').count() <= 3
        && core
            .split('.')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()));
    if valid {
        core.to_string()
    } else {
        "0.0.0".to_string()
    }
}

fn render_macos_info_plist(pkg_version: &str, build_version: &str) -> String {
    let numeric_ver = xml_escape(&apple_numeric_bundle_version(pkg_version));
    let full_ver = xml_escape(build_version);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>CORTEX-OS</string>
    <key>CFBundleExecutable</key>
    <string>cortex</string>
    <key>CFBundleIdentifier</key>
    <string>com.cortex.serve</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>CORTEX-OS</string>
    <key>CFBundleShortVersionString</key>
    <string>{numeric_ver}</string>
    <key>CFBundleVersion</key>
    <string>{numeric_ver}</string>
    <key>CortexBuildVersion</key>
    <string>{full_ver}</string>
    <key>NSDocumentsFolderUsageDescription</key>
    <string>CORTEX-OS reads repository governance files (constitution, ADRs, policy lockfiles, and SCIP indexes) in your Documents folder to enforce workspace guardrails.</string>
    <key>NSDesktopFolderUsageDescription</key>
    <string>CORTEX-OS reads repository governance files (constitution, ADRs, policy lockfiles, and SCIP indexes) on your Desktop to enforce workspace guardrails.</string>
    <key>NSDownloadsFolderUsageDescription</key>
    <string>CORTEX-OS reads repository governance files (constitution, ADRs, policy lockfiles, and SCIP indexes) in your Downloads folder to enforce workspace guardrails.</string>
</dict>
</plist>
"#
    )
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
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
