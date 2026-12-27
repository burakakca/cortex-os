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

const MAX_SCOPED_LS_TREE_PATHSPECS: usize = 256;

enum TreeIndexCoverage {
    Full,
    Scoped(BTreeSet<String>),
}

struct CachedTreeIndex {
    coverage: TreeIndexCoverage,
    entries: BTreeMap<String, GitTreeEntryMeta>,
}

fn spec_covered_by(covered: &BTreeSet<String>, spec: &str) -> bool {
    covered
        .iter()
        .any(|s| spec == s || (spec.len() > s.len() && spec.starts_with(s.as_str()) && spec.as_bytes()[s.len()] == b'/'))
}

/// Reusable Git tree + blob batch reader (`RISK-S05`) that indexes each commit/tree revision via
/// `git ls-tree -r -z -l <rev>` (full or additive literal-pathspec scoped) and streams all rule
/// and source blobs over a single persistent `git cat-file --batch` pipe.
pub struct GitBatchBlobReader {
    workspace: PathBuf,
    scoped_mode: bool,
    tree_indices: BTreeMap<String, CachedTreeIndex>,
    batch_pipe: Option<BatchCatFilePipe>,
    ls_tree_calls: usize,
    cat_file_spawns: usize,
}

impl GitBatchBlobReader {
    pub fn new(workspace: &Path) -> Self {
        Self {
            workspace: workspace.to_path_buf(),
            scoped_mode: false,
            tree_indices: BTreeMap::new(),
            batch_pipe: None,
            ls_tree_calls: 0,
            cat_file_spawns: 0,
        }
    }

    pub fn new_scoped(workspace: &Path) -> Self {
        Self {
            workspace: workspace.to_path_buf(),
            scoped_mode: true,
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

    /// Cache `git ls-tree -r -z -l` for `tree_or_commit`, optionally scoped to literal `pathspecs`.
    /// Merges additive scoped queries into the cached tree map and upgrades cleanly to `Full`.
    pub fn ensure_scoped_tree_index(
        &mut self,
        tree_or_commit: &str,
        pathspecs: &[&str],
    ) -> Result<(), (u8, String)> {
        let want_full = pathspecs.is_empty() || pathspecs.len() > MAX_SCOPED_LS_TREE_PATHSPECS;
        let requested_specs: Vec<String> = if want_full {
            Vec::new()
        } else {
            let mut uniq = BTreeSet::new();
            for p in pathspecs {
                let norm = p.trim_matches('/');
                if !norm.is_empty() {
                    uniq.insert(norm.to_string());
                }
            }
            uniq.into_iter().collect()
        };
        let missing_specs: Vec<String> = match self.tree_indices.get(tree_or_commit) {
            Some(cached) => match &cached.coverage {
                TreeIndexCoverage::Full => return Ok(()),
                TreeIndexCoverage::Scoped(have) if !want_full => {
                    let missing: Vec<String> = requested_specs
                        .iter()
                        .filter(|s| !spec_covered_by(have, s))
                        .cloned()
                        .collect();
                    if missing.is_empty() {
                        return Ok(());
                    }
                    missing
                }
                TreeIndexCoverage::Scoped(_) => Vec::new(),
            },
            None => requested_specs,
        };
        self.ls_tree_calls += 1;
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(&self.workspace)
            .args(["--literal-pathspecs", "-c", "core.quotePath=false", "ls-tree", "-r", "-z", "-l", tree_or_commit]);
        if !want_full && !missing_specs.is_empty() {
            cmd.arg("--").args(&missing_specs);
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

        let entry = self
            .tree_indices
            .entry(tree_or_commit.to_string())
            .or_insert_with(|| CachedTreeIndex {
                coverage: if want_full {
                    TreeIndexCoverage::Full
                } else {
                    TreeIndexCoverage::Scoped(BTreeSet::new())
                },
                entries: BTreeMap::new(),
            });
        if want_full {
            entry.coverage = TreeIndexCoverage::Full;
            entry.entries = index;
        } else {
            entry.entries.extend(index);
            if let TreeIndexCoverage::Scoped(ref mut covered) = entry.coverage {
                covered.extend(missing_specs);
            }
        }
        Ok(())
    }

    fn ensure_index_for_paths(
        &mut self,
        tree_or_commit: &str,
        pathspecs: &[&str],
    ) -> Result<(), (u8, String)> {
        if self.scoped_mode {
            self.ensure_scoped_tree_index(tree_or_commit, pathspecs)
        } else {
            self.ensure_tree_index(tree_or_commit)
        }
    }

    pub(crate) fn lookup_entry(
        &mut self,
        tree_or_commit: &str,
        rel_path: &str,
    ) -> Result<Option<GitTreeEntryMeta>, (u8, String)> {
        self.ensure_index_for_paths(tree_or_commit, &[rel_path])?;
        Ok(self
            .tree_indices
            .get(tree_or_commit)
            .and_then(|c| c.entries.get(rel_path))
            .cloned())
    }

    pub(crate) fn list_markdown_files_in_dir(
        &mut self,
        tree_or_commit: &str,
        dir_rel: &str,
    ) -> Result<Vec<String>, (u8, String)> {
        let clean_dir = dir_rel.trim_matches('/');
        if clean_dir.is_empty() {
            return Ok(Vec::new());
        }
        let mut scope_specs = Vec::new();
        let mut anc_spec = String::new();
        for seg in clean_dir.split('/').filter(|s| !s.is_empty()) {
            if !anc_spec.is_empty() {
                anc_spec.push('/');
            }
            anc_spec.push_str(seg);
            scope_specs.push(anc_spec.clone());
        }
        if anc_spec.is_empty() {
            return Ok(Vec::new());
        }
        let scope_refs: Vec<&str> = scope_specs.iter().map(String::as_str).collect();
        self.ensure_index_for_paths(tree_or_commit, &scope_refs)?;
        let prefix = format!("{anc_spec}/");
        let Some(cached) = self.tree_indices.get(tree_or_commit) else {
            return Ok(Vec::new());
        };
        let index = &cached.entries;

        // Reject symlinked or non-directory ancestor segments (e.g. `docs` or `docs/adr`).
        for anc in &scope_specs {
            if let Some(meta) = index.get(anc) {
                if meta.mode == "120000" {
                    return Err((
                        POLICY_TAMPER_DETECTED,
                        format!(
                            "POLICY_TAMPER_DETECTED: refusing symlinked markdown directory `{tree_or_commit}:{anc}`"
                        ),
                    ));
                }
                if meta.mode != "040000" {
                    return Err((
                        POLICY_TAMPER_DETECTED,
                        format!(
                            "POLICY_TAMPER_DETECTED: refusing non-directory markdown ancestor `{tree_or_commit}:{anc}` (mode `{}`)",
                            meta.mode
                        ),
                    ));
                }
            }
        }

        let mut out = Vec::new();
        for (path, meta) in index {
            let Some(tail) = path.strip_prefix(&prefix) else {
                continue;
            };
            if meta.mode == "120000" {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: refusing symlinked markdown entry `{tree_or_commit}:{path}`"
                    ),
                ));
            }
            if meta.mode != "100644" && meta.mode != "100755" && meta.mode != "040000" {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: refusing non-regular markdown entry `{tree_or_commit}:{path}` (mode `{}`)",
                        meta.mode
                    ),
                ));
            }
            if tail.bytes().filter(|&b| b == b'/').count() > MAX_POLICY_DIR_DEPTH {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: markdown directory recursion depth exceeds max {MAX_POLICY_DIR_DEPTH} at `{tree_or_commit}:{path}`"
                    ),
                ));
            }
            if meta.mode != "040000" && tail.to_ascii_lowercase().ends_with(".md") {
                if out.len() >= MAX_RULES_FILES_CAP {
                    return Err((
                        POLICY_TAMPER_DETECTED,
                        format!(
                            "POLICY_TAMPER_DETECTED: markdown file count exceeds {MAX_RULES_FILES_CAP} cap at `{tree_or_commit}:{path}`"
                        ),
                    ));
                }
                out.push(path.clone());
            }
        }
        Ok(out)
    }

    pub(crate) fn find_case_variants_in_tree(
        &mut self,
        tree_or_commit: &str,
        dir_rel: &str,
        canonical_rel: &str,
    ) -> Result<Vec<String>, (u8, String)> {
        // Reuse cached `Full` tree index without spawning an extra `git ls-tree -z` subprocess.
        let already_full = matches!(
            self.tree_indices.get(tree_or_commit),
            Some(c) if matches!(c.coverage, TreeIndexCoverage::Full)
        );
        if !already_full {
            // List root-level tree entries (non-recursive) so uppercase/mixed-case sibling
            // directories such as `_CORTEX/` are discovered without a full recursive `ls-tree -r`.
            let root_out = Command::new("git")
                .arg("-C")
                .arg(&self.workspace)
                .args([
                    "--literal-pathspecs",
                    "-c",
                    "core.quotePath=false",
                    "ls-tree",
                    "-z",
                    tree_or_commit,
                ])
                .output()
                .map_err(|e| {
                    (
                        CORTEX_ERR_SHALLOW_REPO,
                        format!("git ls-tree -z `{tree_or_commit}` failed: {e}"),
                    )
                })?;
            let mut matching_dirs: Vec<String> = vec![dir_rel.to_string()];
            if root_out.status.success() {
                for rec in split_nul_terminated_records(&root_out.stdout) {
                    if let Some(tab) = rec.iter().position(|&b| b == b'\t')
                        && let Ok(name) = std::str::from_utf8(&rec[tab + 1..])
                        && name.eq_ignore_ascii_case(dir_rel)
                        && !matching_dirs.iter().any(|d| d == name)
                    {
                        matching_dirs.push(name.to_string());
                    }
                }
            }
            let dir_refs: Vec<&str> = matching_dirs.iter().map(String::as_str).collect();
            self.ensure_index_for_paths(tree_or_commit, &dir_refs)?;
        }
        let mut out = Vec::new();
        if let Some(cache) = self.tree_indices.get(tree_or_commit) {
            for path in cache.entries.keys() {
                if path.eq_ignore_ascii_case(canonical_rel) && path != canonical_rel {
                    out.push(path.clone());
                }
            }
        }
        out.sort();
        Ok(out)
    }

    pub fn list_yaml_files(
        &mut self,
        tree_or_commit: &str,
        dir_rel: &str,
    ) -> Result<Vec<String>, (u8, String)> {
        let clean_dir = dir_rel.trim_matches('/');
        let mut scope_specs = Vec::new();
        let mut anc_spec = String::new();
        for seg in clean_dir.split('/').filter(|s| !s.is_empty()) {
            if !anc_spec.is_empty() {
                anc_spec.push('/');
            }
            anc_spec.push_str(seg);
            scope_specs.push(anc_spec.clone());
        }
        let scope_refs: Vec<&str> = scope_specs.iter().map(String::as_str).collect();
        self.ensure_index_for_paths(tree_or_commit, &scope_refs)?;
        let prefix = format!("{clean_dir}/");
        let Some(cached) = self.tree_indices.get(tree_or_commit) else {
            return Ok(Vec::new());
        };
        let index = &cached.entries;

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
            .map(|c| c.entries.keys().cloned().collect())
            .unwrap_or_default())
    }

    pub(crate) fn read_blob_via_batch(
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
        if let Err((_, reason)) = self.ensure_index_for_paths(tree_or_commit, &[rel_path]) {
            return GitTreeBlobOutcome::GitError { reason };
        }
        let entry_opt = self
            .tree_indices
            .get(tree_or_commit)
            .and_then(|c| c.entries.get(rel_path))
            .cloned();

        let Some(meta) = entry_opt else {
            let dir_prefix = format!("{}/", rel_path.trim_end_matches('/'));
            let is_dir = self
                .tree_indices
                .get(tree_or_commit)
                .is_some_and(|c| c.entries.keys().any(|k| k.starts_with(&dir_prefix)));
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

pub(crate) use super::git_diff::{
    collect_diff_entries_and_renames, decode_strict_git_rel_path, ensure_non_shallow_git_repo,
    resolve_git_endpoints, split_nul_terminated_records,
};
