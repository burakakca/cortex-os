//! Two-endpoint Git revision resolution, shallow-clone rejection, and NUL-delimited
//! `git diff -z --name-status` decoding for `cortex ci-check` and `Stop` snapshot gates.

#![forbid(unsafe_code)]

use super::git_batch::{DiffFileEntry, DiffFileKind};
use crate::exit_codes::{CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

pub(crate) fn split_nul_terminated_records(stdout: &[u8]) -> Vec<&[u8]> {
    let mut parts: Vec<&[u8]> = stdout.split(|&b| b == 0).collect();
    if parts.last().copied() == Some(&b""[..]) {
        parts.pop();
    }
    parts
}

pub(crate) fn decode_strict_git_rel_path(raw: &[u8], context: &str) -> Result<String, (u8, String)> {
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

pub(crate) fn ensure_non_shallow_git_repo(workspace: &Path) -> Result<(), String> {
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

pub(crate) fn git_rev_parse_verified(workspace: &Path, spec: &str) -> Result<String, String> {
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

pub(crate) fn resolve_git_endpoints(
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

pub(crate) type DiffEntriesWithRenames = (Vec<DiffFileEntry>, BTreeMap<String, String>);

pub(crate) fn collect_diff_entries_and_renames(
    workspace: &Path,
    effective_base: &str,
    head_oid: &str,
    explicit_rename_map: Option<&BTreeMap<String, String>>,
) -> Result<DiffEntriesWithRenames, (u8, String)> {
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
            raw_entries.push(DiffFileEntry {
                path: new_path,
                kind: DiffFileKind::Added,
            });
        } else {
            if idx >= tokens.len() {
                return Err((
                    CORTEX_ERR_SHALLOW_REPO,
                    format!("truncated status entry `{status}` in git diff -z output"),
                ));
            }
            let path = decode_strict_git_rel_path(tokens[idx], "git diff -z")?;
            idx += 1;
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
