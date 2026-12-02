//! Strictly offline path-filtered Git blob fallback for 3-way merge base recovery (`ADR-0018` §4).
//!
//! Guarantees zero network I/O and bounded `O(20)` cost via `GIT_NO_LAZY_FETCH=1`,
//! `GIT_TERMINAL_PROMPT=0`, `--no-lazy-fetch`, tree-only `ls-tree -z`, and `cat-file --batch-check`
//! + `cat-file --batch` on verified regular-file `<oid>` objects (`<= 8 MiB`).

#![forbid(unsafe_code)]

use crate::ipc::constant_time_eq;
use crate::upgrade::manifest::{is_strict_lowercase_sha256, validate_manifest_rel_path};
use cortex_core::sha256_hex;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_BASE_BLOB_BYTES: u64 = 8 * 1024 * 1024;
const MAX_GIT_HISTORY_COMMITS: usize = 20;

const STRIPPED_GIT_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_EXTERNAL_DIFF",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
];

fn resolve_absolute_git_binary() -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        if !dir.is_absolute() {
            continue;
        }
        let cand = dir.join("git");
        if let Ok(meta) = fs::metadata(&cand)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return Some(cand);
        }
    }
    None
}

fn base_offline_git_command(git_bin: &Path, workspace_root: &Path) -> Command {
    let mut cmd = Command::new(git_bin);
    cmd.current_dir(workspace_root);
    for var in STRIPPED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        .env("SSH_ASKPASS", "")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null());
    cmd
}

fn offline_git_command(git_bin: &Path, workspace_root: &Path) -> Command {
    let mut cmd = base_offline_git_command(git_bin, workspace_root);
    cmd.args([
        "-c",
        "log.showSignature=false",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "protocol.allow=never",
    ]);
    cmd
}

fn git_supports_no_lazy_fetch(git_bin: &Path, workspace_root: &Path) -> bool {
    base_offline_git_command(git_bin, workspace_root)
        .args(["--no-lazy-fetch", "--version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn repo_has_promisor_or_partial_clone(git_bin: &Path, workspace_root: &Path) -> bool {
    let partial = offline_git_command(git_bin, workspace_root)
        .args(["config", "--get", "extensions.partialClone"])
        .output()
        .ok()
        .is_some_and(|o| o.status.success() && !o.stdout.is_empty());
    if partial {
        return true;
    }
    offline_git_command(git_bin, workspace_root)
        .args(["config", "--get-regexp", r"^remote\..*\.promisor$"])
        .output()
        .ok()
        .is_some_and(|o| o.status.success() && !o.stdout.is_empty())
}

/// Strictly offline path-filtered Git blob fallback (`ADR-0018` §4):
/// - Always resolves an absolute `git` binary from `PATH` (skipping relative `.` entries), strips
///   unsafe `GIT_*` override env vars, sets `GIT_NO_LAZY_FETCH=1` + `GIT_TERMINAL_PROMPT=0` +
///   `GIT_LITERAL_PATHSPECS=1` + `GIT_OPTIONAL_LOCKS=0`, and disables `log.showSignature`,
///   `core.fsmonitor`, and `protocol.allow` (`--no-lazy-fetch` when supported; skips partial/
///   promisor repos cleanly on older Git).
/// - Path-filtered `git log --no-show-signature -n 20 --format=%H -- <rel_path>`.
/// - Tree-only single-path `git ls-tree -z <commit> -- <rel_path>` (NO `-l`), accepting strictly
///   modes `100644`/`100755` (rejecting symlinks `120000` and gitlinks `160000`).
/// - Checks object type & size via `git cat-file --batch-check=%(objecttype) %(objectsize)` on
///   `<oid>` (`<= 8 MiB`), reads blob via `git cat-file --batch` on `<oid>`, and accepts ONLY if
///   `constant_time_eq(sha256_hex(blob), expected_hash)`.
pub fn resolve_git_history_base_offline(
    workspace_root: &Path,
    rel_path: &str,
    expected_hash: &str,
) -> Option<String> {
    if !is_strict_lowercase_sha256(expected_hash) || validate_manifest_rel_path(rel_path).is_err() {
        return None;
    }
    let git_bin = resolve_absolute_git_binary()?;
    let has_no_lazy_flag = git_supports_no_lazy_fetch(&git_bin, workspace_root);
    if !has_no_lazy_flag && repo_has_promisor_or_partial_clone(&git_bin, workspace_root) {
        return None;
    }

    let mut log_cmd = offline_git_command(&git_bin, workspace_root);
    if has_no_lazy_flag {
        log_cmd.arg("--no-lazy-fetch");
    }
    let log_out = log_cmd
        .args([
            "log",
            "--no-show-signature",
            "-n",
            &MAX_GIT_HISTORY_COMMITS.to_string(),
            "--format=%H",
            "--",
            rel_path,
        ])
        .output()
        .ok()?;
    if !log_out.status.success() {
        return None;
    }

    let mut seen_oids = HashSet::new();
    let mut candidate_oids = Vec::new();
    for line in String::from_utf8_lossy(&log_out.stdout).lines() {
        let commit = line.trim();
        if commit.len() < 7 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let mut ls_cmd = offline_git_command(&git_bin, workspace_root);
        if has_no_lazy_flag {
            ls_cmd.arg("--no-lazy-fetch");
        }
        let Ok(ls_out) = ls_cmd
            .args(["ls-tree", "-z", commit, "--", rel_path])
            .output()
        else {
            continue;
        };
        if !ls_out.status.success() || ls_out.stdout.is_empty() {
            continue;
        }
        for rec in ls_out.stdout.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let Some(tab_pos) = rec.iter().position(|b| *b == b'\t') else {
                continue;
            };
            let meta_str = std::str::from_utf8(&rec[..tab_pos]).ok()?;
            let mut parts = meta_str.split_whitespace();
            let (Some(mode), Some(kind), Some(oid)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            // Strictly regular file modes only (reject 120000 symlinks and 160000 gitlinks).
            if (mode == "100644" || mode == "100755")
                && kind == "blob"
                && oid.bytes().all(|b| b.is_ascii_hexdigit())
                && seen_oids.insert(oid.to_string())
            {
                candidate_oids.push(oid.to_string());
            }
        }
    }

    for oid in candidate_oids {
        if let Some(text) = read_verified_git_blob_oid(
            &git_bin,
            workspace_root,
            &oid,
            expected_hash,
            has_no_lazy_flag,
        ) {
            return Some(text);
        }
    }
    None
}

fn read_verified_git_blob_oid(
    git_bin: &Path,
    workspace_root: &Path,
    oid: &str,
    expected_hash: &str,
    has_no_lazy_flag: bool,
) -> Option<String> {
    // 1. Check object type and size offline via `--batch-check` (unfetched promisor -> `missing`).
    let mut check_cmd = offline_git_command(git_bin, workspace_root);
    if has_no_lazy_flag {
        check_cmd.arg("--no-lazy-fetch");
    }
    check_cmd
        .args(["cat-file", "--batch-check=%(objecttype) %(objectsize)"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = check_cmd.spawn().ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{oid}");
    }
    let check_out = child.wait_with_output().ok()?;
    if !check_out.status.success() {
        return None;
    }
    let header = String::from_utf8_lossy(&check_out.stdout);
    let first_line = header.lines().next().unwrap_or("").trim();
    let mut hparts = first_line.split_whitespace();
    let (Some("blob"), Some(size_str), None) = (hparts.next(), hparts.next(), hparts.next()) else {
        return None;
    };
    let size = size_str.parse::<u64>().ok()?;
    if size > MAX_BASE_BLOB_BYTES {
        return None;
    }

    // 2. Read exact `<oid>` blob bytes offline via `cat-file --batch`.
    let mut read_cmd = offline_git_command(git_bin, workspace_root);
    if has_no_lazy_flag {
        read_cmd.arg("--no-lazy-fetch");
    }
    read_cmd
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut rchild = read_cmd.spawn().ok()?;
    if let Some(mut stdin) = rchild.stdin.take() {
        let _ = writeln!(stdin, "{oid}");
    }
    let read_out = rchild.wait_with_output().ok()?;
    if !read_out.status.success() {
        return None;
    }
    let nl_pos = read_out.stdout.iter().position(|b| *b == b'\n')?;
    let hdr_line = std::str::from_utf8(&read_out.stdout[..nl_pos]).ok()?;
    let mut rparts = hdr_line.split_whitespace();
    let (Some(_), Some("blob"), Some(rsize_str)) = (rparts.next(), rparts.next(), rparts.next())
    else {
        return None;
    };
    let rsize = rsize_str.parse::<usize>().ok()?;
    let start = nl_pos + 1;
    let end = start.checked_add(rsize)?;
    if end > read_out.stdout.len() || rsize as u64 > MAX_BASE_BLOB_BYTES {
        return None;
    }
    let blob = &read_out.stdout[start..end];
    if constant_time_eq(sha256_hex(blob).as_bytes(), expected_hash.as_bytes())
        && let Ok(text) = std::str::from_utf8(blob)
    {
        return Some(text.to_string());
    }
    None
}
