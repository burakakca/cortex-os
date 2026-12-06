//! Persistent `git ls-tree -r -z -l` + `git cat-file --batch` object pipeline (`RISK-S05`)
//! and two-endpoint Git revision / rename diff resolution for `cortex ci-check`.

#![forbid(unsafe_code)]

use crate::exit_codes::{CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED};
use cortex_core::ast_synthesis::{MAX_POLICY_DIR_DEPTH, MAX_RULES_FILES_CAP};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DiffFileKind {
    Added,
    Modified,
    Deleted,
    Renamed { old_path: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiffFileEntry {
    pub(crate) path: String,
    pub(crate) kind: DiffFileKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitTreeEntryMeta {
    pub mode: String,
    pub kind: String,
    pub oid: String,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitTreeBlobOutcome {
    RegularUtf8(String),
    Missing,
    Symlink { target: String },
    NonRegularObject { mode: String, kind: String },
    Oversize { size_bytes: u64 },
    InvalidUtf8 { size_bytes: usize },
    GitError { reason: String },
}

struct BatchCatFilePipe {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Drop for BatchCatFilePipe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Reusable Git tree + blob batch reader (`RISK-S05`) that indexes each commit/tree revision once
/// via `git ls-tree -r -z -l <rev>` and streams all rule and source blobs over a single persistent
/// `git cat-file --batch` pipe (`2` subprocesses total instead of `2 * N`).
pub struct GitBatchBlobReader {
    workspace: PathBuf,
    tree_indices: BTreeMap<String, BTreeMap<String, GitTreeEntryMeta>>,
    batch_pipe: Option<BatchCatFilePipe>,
    ls_tree_calls: usize,
    cat_file_spawns: usize,
}

impl GitBatchBlobReader {
    pub fn new(workspace: &Path) -> Self {
        Self {
            workspace: workspace.to_path_buf(),
            tree_indices: BTreeMap::new(),
            batch_pipe: None,
            ls_tree_calls: 0,
            cat_file_spawns: 0,
        }
    }

    pub fn ls_tree_subprocess_count(&self) -> usize {
        self.ls_tree_calls
    }

    pub fn cat_file_subprocess_count(&self) -> usize {
        self.cat_file_spawns
    }

    pub fn ensure_tree_index(&mut self, tree_or_commit: &str) -> Result<(), (u8, String)> {
        self.ensure_scoped_tree_index(tree_or_commit, &[])
    }

    /// Cache `git ls-tree -r -z -l` for `tree_or_commit`, optionally scoped to `pathspecs`.
    pub fn ensure_scoped_tree_index(
        &mut self,
        tree_or_commit: &str,
        pathspecs: &[&str],
    ) -> Result<(), (u8, String)> {
        if self.tree_indices.contains_key(tree_or_commit) {
            return Ok(());
        }
        self.ls_tree_calls += 1;
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(&self.workspace)
            .args(["-c", "core.quotePath=false", "ls-tree", "-r", "-z", "-l", tree_or_commit]);
        if !pathspecs.is_empty() {
            cmd.arg("--").args(pathspecs);
        }
        let ls_out = cmd.output().map_err(|e| {
            (CORTEX_ERR_SHALLOW_REPO, format!("git ls-tree -r -z -l `{tree_or_commit}` failed: {e}"))
        })?;
        if !ls_out.status.success() {
            return Err((
                CORTEX_ERR_SHALLOW_REPO,
                format!(
                    "git ls-tree -r -z -l `{tree_or_commit}` failed: {}",
                    String::from_utf8_lossy(&ls_out.stderr).trim()
                ),
            ));
        }

        let mut index = BTreeMap::new();
        for rec in split_nul_terminated_records(&ls_out.stdout) {
            if rec.is_empty() {
                continue;
            }
            let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                return Err((
                    CORTEX_ERR_SHALLOW_REPO,
                    format!("malformed git ls-tree record in `{tree_or_commit}`"),
                ));
            };
            let meta_bytes = &rec[..tab_pos];
            let path_bytes = &rec[tab_pos + 1..];
            let rel_path = decode_strict_git_rel_path(path_bytes, "git ls-tree -r -z")?;
            let meta_str = std::str::from_utf8(meta_bytes).map_err(|_| {
                (
                    CORTEX_ERR_SHALLOW_REPO,
                    "non-UTF-8 metadata in git ls-tree".to_string(),
                )
            })?;
            let parts: Vec<&str> = meta_str.split_whitespace().collect();
            if parts.len() < 4 {
                return Err((
                    CORTEX_ERR_SHALLOW_REPO,
                    format!("malformed git ls-tree metadata `{meta_str}`"),
                ));
            }
            let size_bytes = if parts[3] == "-" {
                None
            } else {
                Some(parts[3].parse::<u64>().map_err(|_| {
                    (
                        CORTEX_ERR_SHALLOW_REPO,
                        format!("unparseable blob size `{}` for `{rel_path}`", parts[3]),
                    )
                })?)
            };
            index.insert(
                rel_path,
                GitTreeEntryMeta {
                    mode: parts[0].to_string(),
                    kind: parts[1].to_string(),
                    oid: parts[2].to_string(),
                    size_bytes,
                },
            );
        }

        self.tree_indices.insert(tree_or_commit.to_string(), index);
        Ok(())
    }

    pub fn list_yaml_files(
        &mut self,
        tree_or_commit: &str,
        dir_rel: &str,
    ) -> Result<Vec<String>, (u8, String)> {
        self.ensure_tree_index(tree_or_commit)?;
        let clean_dir = dir_rel.trim_matches('/');
        let prefix = format!("{clean_dir}/");
        let Some(index) = self.tree_indices.get(tree_or_commit) else {
            return Ok(Vec::new());
        };

        // Reject symlinked ancestor directories (e.g. `.cortex` or `.cortex/rules`).
        let mut anc = String::new();
        for seg in clean_dir.split('/').filter(|s| !s.is_empty()) {
            if !anc.is_empty() {
                anc.push('/');
            }
            anc.push_str(seg);
            if index.get(&anc).is_some_and(|meta| meta.mode == "120000") {
                return Err((POLICY_TAMPER_DETECTED, format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked policy directory `{tree_or_commit}:{anc}`"
                )));
            }
        }

        let mut paths = Vec::new();
        for (path, meta) in index {
            let Some(tail) = path.strip_prefix(&prefix) else {
                continue;
            };
            if meta.mode == "120000" {
                return Err((POLICY_TAMPER_DETECTED, format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked policy entry `{tree_or_commit}:{path}`"
                )));
            }
            if tail.bytes().filter(|&b| b == b'/').count() > MAX_POLICY_DIR_DEPTH {
                return Err((POLICY_TAMPER_DETECTED, format!(
                    "POLICY_TAMPER_DETECTED: policy directory recursion depth exceeds max {MAX_POLICY_DIR_DEPTH} at `{tree_or_commit}:{path}`"
                )));
            }
            let low = tail.to_ascii_lowercase();
            if low.ends_with(".yml") || low.ends_with(".yaml") {
                if paths.len() >= MAX_RULES_FILES_CAP {
                    return Err((POLICY_TAMPER_DETECTED, format!(
                        "POLICY_TAMPER_DETECTED: policy rule file count exceeds {MAX_RULES_FILES_CAP} cap at `{tree_or_commit}:{path}`"
                    )));
                }
                paths.push(path.clone());
            }
        }
        Ok(paths)
    }

    pub fn list_all_tree_paths(
        &mut self,
        tree_or_commit: &str,
    ) -> Result<Vec<String>, (u8, String)> {
        self.ensure_tree_index(tree_or_commit)?;
        Ok(self
            .tree_indices
            .get(tree_or_commit)
            .map(|idx| idx.keys().cloned().collect())
            .unwrap_or_default())
    }

    fn read_blob_via_batch(
        &mut self,
        blob_oid: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GitTreeBlobOutcome> {
        if self.batch_pipe.is_none() {
            let mut child = Command::new("git")
                .arg("-C")
                .arg(&self.workspace)
                .args(["cat-file", "--batch"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| GitTreeBlobOutcome::GitError {
                    reason: format!("failed spawning git cat-file --batch: {e}"),
                })?;
            let stdin = child.stdin.take().ok_or_else(|| GitTreeBlobOutcome::GitError {
                reason: "missing stdin pipe on git cat-file --batch".to_string(),
            })?;
            let stdout = child.stdout.take().ok_or_else(|| GitTreeBlobOutcome::GitError {
                reason: "missing stdout pipe on git cat-file --batch".to_string(),
            })?;
            self.cat_file_spawns += 1;
            self.batch_pipe = Some(BatchCatFilePipe {
                child,
                stdin,
                stdout: BufReader::new(stdout),
            });
        }

        let pipe = self.batch_pipe.as_mut().expect("batch pipe initialized");
        if let Err(e) = writeln!(pipe.stdin, "{blob_oid}").and_then(|()| pipe.stdin.flush()) {
            self.batch_pipe = None;
            return Err(GitTreeBlobOutcome::GitError {
                reason: format!("failed writing to git cat-file --batch stdin: {e}"),
            });
        }

        let mut header = String::new();
        if let Err(e) = pipe.stdout.read_line(&mut header) {
            self.batch_pipe = None;
            return Err(GitTreeBlobOutcome::GitError {
                reason: format!("failed reading git cat-file --batch header: {e}"),
            });
        }
        let trimmed = header.trim();
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 2 && parts[1] == "missing" {
            return Err(GitTreeBlobOutcome::Missing);
        }
        if parts.len() < 3 {
            self.batch_pipe = None;
            return Err(GitTreeBlobOutcome::GitError {
                reason: format!("malformed git cat-file --batch header `{trimmed}`"),
            });
        }
        let Ok(size_bytes) = parts[2].parse::<u64>() else {
            self.batch_pipe = None;
            return Err(GitTreeBlobOutcome::GitError {
                reason: format!("unparseable size in git cat-file --batch header `{trimmed}`"),
            });
        };

        if size_bytes > max_bytes as u64 {
            if size_bytes <= 32 * 1024 * 1024 {
                let _ = io::copy(&mut (&mut pipe.stdout).take(size_bytes + 1), &mut io::sink());
            } else {
                self.batch_pipe = None;
            }
            return Err(GitTreeBlobOutcome::Oversize { size_bytes });
        }

        let mut buf = vec![0u8; size_bytes as usize];
        if let Err(e) = pipe.stdout.read_exact(&mut buf) {
            self.batch_pipe = None;
            return Err(GitTreeBlobOutcome::GitError {
                reason: format!("failed reading blob payload `{blob_oid}`: {e}"),
            });
        }
        let mut lf = [0u8; 1];
        if let Err(e) = pipe.stdout.read_exact(&mut lf) {
            self.batch_pipe = None;
            return Err(GitTreeBlobOutcome::GitError {
                reason: format!("failed reading trailing newline for `{blob_oid}`: {e}"),
            });
        }
        Ok(buf)
    }

    pub fn inspect_blob(
        &mut self,
        tree_or_commit: &str,
        rel_path: &str,
        max_bytes: usize,
    ) -> GitTreeBlobOutcome {
        if let Err((_, reason)) = self.ensure_tree_index(tree_or_commit) {
            return GitTreeBlobOutcome::GitError { reason };
        }
        let entry_opt = self
            .tree_indices
            .get(tree_or_commit)
            .and_then(|idx| idx.get(rel_path))
            .cloned();

        let Some(meta) = entry_opt else {
            let dir_prefix = format!("{}/", rel_path.trim_end_matches('/'));
            let is_dir = self
                .tree_indices
                .get(tree_or_commit)
                .is_some_and(|idx| idx.keys().any(|k| k.starts_with(&dir_prefix)));
            if is_dir {
                return GitTreeBlobOutcome::NonRegularObject {
                    mode: "040000".to_string(),
                    kind: "tree".to_string(),
                };
            }
            return GitTreeBlobOutcome::Missing;
        };

        if meta.mode == "120000" {
            let target = self
                .read_blob_via_batch(&meta.oid, 8192)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).to_string())
                .unwrap_or_else(|| "<unreadable-symlink-target>".to_string());
            return GitTreeBlobOutcome::Symlink { target };
        }

        if meta.mode == "160000"
            || meta.kind != "blob"
            || (meta.mode != "100644" && meta.mode != "100755")
        {
            return GitTreeBlobOutcome::NonRegularObject {
                mode: meta.mode,
                kind: meta.kind,
            };
        }

        let Some(size_bytes) = meta.size_bytes else {
            return GitTreeBlobOutcome::GitError {
                reason: format!("missing blob size for `{rel_path}`"),
            };
        };
        if size_bytes > max_bytes as u64 {
            return GitTreeBlobOutcome::Oversize { size_bytes };
        }

        match self.read_blob_via_batch(&meta.oid, max_bytes) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(text) => GitTreeBlobOutcome::RegularUtf8(text),
                Err(e) => GitTreeBlobOutcome::InvalidUtf8 {
                    size_bytes: e.into_bytes().len(),
                },
            },
            Err(outcome) => outcome,
        }
    }
}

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
