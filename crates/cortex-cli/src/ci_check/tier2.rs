//! `Tier 2` SCIP Multi-Hop Path Assertion Loader, Bounded `.scip` / `.json` Artifact Loader
//! (`MAX_SCIP_INDEX_BYTES` `RISK-S11` Guard), and Batch Entrypoint Source Extractor (`AC-05.2`).

#![forbid(unsafe_code)]

use super::MAX_CI_SOURCE_BLOB_BYTES;
use super::git_batch::{GitBatchBlobReader, GitTreeBlobOutcome};
use super::protected::verify_policy_dir_no_intermediate_symlink;
use super::tier1::load_git_policy_yaml_strict;
use crate::exit_codes::{CORTEX_ERR_SHALLOW_REPO, EXIT_CI_VIOLATION, POLICY_TAMPER_DETECTED};
use cortex_core::{
    MAX_SCIP_INDEX_BYTES, ScipCallGraph, ScipParsedIndex, ScipPathAssertionRule,
    decode_scip_index_protobuf, glob_matches_path, load_scip_assertions_from_dir_nofollow,
    load_scip_assertions_from_yaml_str, parse_scip_json_index,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub(crate) fn load_tier2_scip_policies(
    batch: &mut GitBatchBlobReader,
    effective_base_opt: Option<&str>,
    policy_dir_opt: Option<&Path>,
) -> Result<(Vec<ScipPathAssertionRule>, String), (u8, String)> {
    if let Some(policy_dir) = policy_dir_opt {
        if let Err(msg) = verify_policy_dir_no_intermediate_symlink(policy_dir) {
            let code = if msg.contains("POLICY_TAMPER_DETECTED") {
                POLICY_TAMPER_DETECTED
            } else {
                CORTEX_ERR_SHALLOW_REPO
            };
            return Err((code, msg));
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

    let yaml_paths = batch.list_yaml_files(base_oid, ".cortex/rules")?;
    let mut rules = Vec::new();
    for rel in yaml_paths {
        let raw_yaml = load_git_policy_yaml_strict(batch, base_oid, &rel)?;
        let hint = format!("{base_oid}:{rel}");
        let mut parsed = load_scip_assertions_from_yaml_str(&raw_yaml, &hint)
            .map_err(|e| (CORTEX_ERR_SHALLOW_REPO, e))?;
        rules.append(&mut parsed);
    }
    Ok((rules, format!("git-base:{base_oid}:.cortex/rules")))
}

/// Parse a `.scip` binary or `.json` SCIP artifact via `O_NOFOLLOW | O_NONBLOCK`, enforcing a strict
/// `max_bytes` ceiling (`MAX_SCIP_INDEX_BYTES = 256 MiB`) via both `fstat` and bounded `take()`
/// before reading bytes into memory (`RISK-S11`).
fn load_scip_parsed_checked_with_limit(
    path: &Path,
    max_bytes: usize,
) -> Result<ScipParsedIndex, (u8, String)> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked SCIP artifact `{}`",
                path.display()
            ),
        ));
    }

    if path.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
        ext.eq_ignore_ascii_case("sqlite")
            || ext.eq_ignore_ascii_case("sqlite3")
            || ext.eq_ignore_ascii_case("db")
    }) {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "unsupported SCIP artifact `{}`: `cortex ci-check --tier 2` runs strictly StatelessZeroDb (ADR-0006) and accepts only `.scip` (protobuf) or `.json` artifacts, not SQLite databases",
                path.display()
            ),
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).map_err(|io_err| {
        if io_err.raw_os_error() == Some(libc::ELOOP)
            || io_err.kind() == io::ErrorKind::PermissionDenied
        {
            (
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: SCIP artifact rejected `{}`: {io_err}",
                    path.display()
                ),
            )
        } else {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("failed loading SCIP artifact `{}`: {io_err}", path.display()),
            )
        }
    })?;

    let meta = file.metadata().map_err(|e| {
        (
            CORTEX_ERR_SHALLOW_REPO,
            format!("failed loading SCIP artifact `{}`: {e}", path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: non-regular SCIP artifact `{}`: refusing non-regular SCIP file",
                path.display()
            ),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "failed loading SCIP artifact `{}`: SCIP index ({} bytes) exceeds {} byte limit",
                path.display(),
                meta.len(),
                max_bytes
            ),
        ));
    }

    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes) + 1);
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("failed loading SCIP artifact `{}`: {e}", path.display()),
            )
        })?;
    if buf.len() > max_bytes {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "failed loading SCIP artifact `{}`: SCIP index ({} bytes) exceeds {} byte limit",
                path.display(),
                buf.len(),
                max_bytes
            ),
        ));
    }

    if buf.starts_with(b"SQLite format 3\0") {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "unsupported SCIP artifact `{}`: `cortex ci-check --tier 2` runs strictly StatelessZeroDb (ADR-0006) and accepts only `.scip` (protobuf) or `.json` artifacts, not SQLite databases",
                path.display()
            ),
        ));
    }

    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || buf
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|b| b == b'{');

    let parsed = if is_json {
        let s = std::str::from_utf8(&buf).map_err(|_| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!(
                    "failed loading SCIP artifact `{}`: non-UTF8 JSON SCIP file",
                    path.display()
                ),
            )
        })?;
        parse_scip_json_index(s).map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("failed loading SCIP artifact `{}`: {e}", path.display()),
            )
        })?
    } else {
        decode_scip_index_protobuf(&buf).map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("failed loading SCIP artifact `{}`: {e}", path.display()),
            )
        })?
    };

    Ok(parsed)
}

/// Load a `.scip` binary or `.json` SCIP artifact via `O_NOFOLLOW | O_NONBLOCK`, enforcing a strict
/// `max_bytes` ceiling (`MAX_SCIP_INDEX_BYTES = 256 MiB`) via both `fstat` and bounded `take()`
/// before reading bytes into memory (`RISK-S11`).
pub fn load_scip_graph_checked_with_limit(
    path: &Path,
    max_bytes: usize,
) -> Result<ScipCallGraph, (u8, String)> {
    Ok(ScipCallGraph::from_parsed_index(
        &load_scip_parsed_checked_with_limit(path, max_bytes)?,
    ))
}

pub(crate) fn load_scip_graph_checked(path: &Path) -> Result<ScipCallGraph, (u8, String)> {
    load_scip_graph_checked_with_limit(path, MAX_SCIP_INDEX_BYTES)
}

pub(crate) fn load_scip_graphs_merged_checked(
    primary: &Path,
    shards: &[PathBuf],
) -> Result<ScipCallGraph, (u8, String)> {
    let mut graph = load_scip_graph_checked(primary)?;
    for shard in shards {
        let parsed = load_scip_parsed_checked_with_limit(shard, MAX_SCIP_INDEX_BYTES)?;
        graph.merge_parsed_index(&parsed);
    }
    Ok(graph)
}

pub(crate) fn collect_entrypoint_git_sources(
    batch: &mut GitBatchBlobReader,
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

    if let Ok(tree_paths) = batch.list_all_tree_paths(tree_or_commit) {
        for p in tree_paths {
            candidate_paths.insert(p);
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
            match batch.inspect_blob(tree_or_commit, &path, MAX_CI_SOURCE_BLOB_BYTES) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier2_rejects_sqlite_extensions_and_sqlite_magic_header_with_exit_64() {
        let dir = std::env::temp_dir().join(format!(
            "cx-tier2-sqlite-reject-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        for name in ["base.sqlite", "HEAD.SQLITE3", "code.db"] {
            let p = dir.join(name);
            fs::write(&p, b"SQLite format 3\0dummy").unwrap();
            let (code, msg) = load_scip_graph_checked(&p)
                .expect_err(&format!("{name} must be rejected by Tier 2 StatelessZeroDb"));
            assert_eq!(code, CORTEX_ERR_SHALLOW_REPO, "name={name}, msg={msg}");
            assert!(msg.contains("StatelessZeroDb"), "msg={msg}");
            assert!(msg.contains(".scip"), "msg={msg}");
        }

        // Misnamed SQLite file with `.scip` extension also fails cleanly with EXIT 64.
        let misnamed = dir.join("renamed.scip");
        fs::write(&misnamed, b"SQLite format 3\0dummy").unwrap();
        let (code, msg) = load_scip_graph_checked(&misnamed)
            .expect_err("SQLite magic header must be rejected even with .scip extension");
        assert_eq!(code, CORTEX_ERR_SHALLOW_REPO, "msg={msg}");
        assert!(msg.contains("StatelessZeroDb"), "msg={msg}");

        let _ = fs::remove_dir_all(&dir);
    }
}
