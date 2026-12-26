//! Full `AC-04.2` SCIP Broker Pipeline (LRU Prune -> Shadow Staging -> OS Sandbox -> Ingestion).

#![forbid(unsafe_code)]

use super::assets::verify_scip_regular_file_within_root;
use super::coordinator::{FlightResolution, WorkspaceScipCoordinator, resolve_git_head_sha};
use super::dirs::{CanonicalScipDirs, compute_workspace_lockfile_digest};
use super::exec::{SandboxExecParams, execute_platform_sandboxed_scip_with_shutdown};
use super::process::{enforce_ci_ephemeral_gate, recommended_node_options};
use super::worktree::sync_dir_nofollow;
use crate::exit_codes::EXIT_OK;
use crate::ipc::{RunScipRequest, RunScipResponse};
use cortex_core::db::SqlitePool;
use cortex_core::{
    check_lockfiles_changed, ensure_workspace_scip_cache_dirs, prune_scip_cache_with_limits,
    record_cached_lockfiles_digest, scan_directory_bytes, scip_prune, validate_scip_relative_path,
};
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

pub struct ScipPipelineContext<'a> {
    pub code_pool: &'a SqlitePool,
    pub namespace: &'a str,
    pub sensitivity: cortex_core::Sensitivity,
    pub workspace_root: &'a Path,
    pub home_dir: &'a Path,
    pub cortex_home: &'a Path,
    pub seatbelt_profile_path: &'a Path,
    pub linux_sandbox_script_path: &'a Path,
    pub cache_watermarks: (u64, u64),
    pub coordinator: &'a WorkspaceScipCoordinator<RunScipResponse>,
    pub now_iso: &'a str,
    pub ci_env_is_true: bool,
    pub timeout: Duration,
    pub shutdown_flag: Option<Arc<AtomicBool>>,
}

/// Execute the full `AC-04.2` SCIP broker pipeline.
pub fn run_full_scip_pipeline(
    ctx: &ScipPipelineContext<'_>,
    req: &RunScipRequest,
) -> Result<RunScipResponse, String> {
    let canon_workspace = fs::canonicalize(ctx.workspace_root).map_err(|e| {
        format!(
            "failed canonicalizing workspace {}: {e}",
            ctx.workspace_root.display()
        )
    })?;

    let (mut resp, resolution) = ctx.coordinator.execute_or_coalesce_with_shutdown(
        &canon_workspace,
        req.force,
        ctx.shutdown_flag.as_deref(),
        |r| r.exit_code == EXIT_OK,
        || execute_scip_leader(ctx, &canon_workspace, req),
    )?;

    match resolution {
        FlightResolution::ExecutedLeader => {}
        FlightResolution::DeduplicatedSingleflight => {
            resp.deduplicated_singleflight = true;
            resp.debounced_cached = false;
        }
        FlightResolution::DebouncedCached => {
            resp.debounced_cached = true;
            resp.deduplicated_singleflight = false;
        }
    }
    Ok(resp)
}

fn execute_scip_leader(
    ctx: &ScipPipelineContext<'_>,
    canon_workspace: &Path,
    req: &RunScipRequest,
) -> Result<RunScipResponse, String> {
    if let Err((code, msg)) =
        enforce_ci_ephemeral_gate(req.ci_ephemeral, req.offline, ctx.ci_env_is_true)
    {
        return Ok(RunScipResponse {
            status: "sandbox_unavailable".to_string(),
            exit_code: code.code(),
            timed_out: false,
            deduplicated_singleflight: false,
            debounced_cached: false,
            ingested_symbols: 0,
            ingested_relations: 0,
            evicted_cache_entries: 0,
            cache_bytes_after: 0,
            node_options: recommended_node_options().to_string(),
            worktree_dir: String::new(),
            target_dir: String::new(),
            message: msg,
        });
    }

    let cache_root = ctx.cortex_home.join("scip-cache");
    let cache_paths = ensure_workspace_scip_cache_dirs(&cache_root, canon_workspace)
        .map_err(|e| format!("failed preparing SCIP cache dirs: {e}"))?;

    let (high_wm, target_wm) = ctx.cache_watermarks;
    let prune_report =
        prune_scip_cache_with_limits(&cache_root, high_wm, target_wm, Some(&cache_paths.ws_hash))
            .map_err(|e| format!("SCIP LRU cache prune failed: {e}"))?;

    let commit_sha = resolve_git_head_sha(canon_workspace);

    if let Some(rel_scip) = req
        .scip_relative_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_scip_relative_path(rel_scip)
            .map_err(|e| format!("PermissionDenied: invalid scip_relative_path '{rel_scip}': {e}"))?;
        let full_scip_path = canon_workspace.join(rel_scip);
        let verified_scip_path =
            verify_scip_regular_file_within_root(&full_scip_path, canon_workspace)
                .map_err(|e| format!("PermissionDenied: {e}"))?;
        let summary = ingest_scip_into_code_pool(ctx, &verified_scip_path, &commit_sha, false)
            .map_err(|e| format!("SCIP ingestion failed: {e}"))?;
        let cache_bytes_after =
            scan_directory_bytes(&cache_root).unwrap_or(prune_report.final_bytes);

        return Ok(RunScipResponse {
            status: "ok".to_string(),
            exit_code: EXIT_OK,
            timed_out: false,
            deduplicated_singleflight: false,
            debounced_cached: false,
            ingested_symbols: summary.symbols_upserted,
            ingested_relations: summary.relationships_upserted,
            evicted_cache_entries: prune_report.evicted_ws_hashes.len(),
            cache_bytes_after,
            node_options: recommended_node_options().to_string(),
            worktree_dir: canon_workspace.to_string_lossy().into_owned(),
            target_dir: cache_paths.target_dir.to_string_lossy().into_owned(),
            message: format!(
                "ingested {} document(s), {} symbol(s), {} relation(s) from {}",
                summary.documents_ingested,
                summary.symbols_upserted,
                summary.relationships_upserted,
                rel_scip
            ),
        });
    }

    let dirs = CanonicalScipDirs::prepare(canon_workspace, ctx.cortex_home, ctx.home_dir)
        .map_err(|e| format!("failed canonicalizing SCIP directories: {e}"))?;

    let (lock_changed, lock_digest) =
        check_lockfiles_changed(canon_workspace, &cache_paths.ws_cache_dir)
            .unwrap_or_else(|_| (true, compute_workspace_lockfile_digest(canon_workspace)));

    let mut copied_files = 0usize;
    sync_dir_nofollow(
        canon_workspace,
        &dirs.canon_worktree,
        &dirs.canon_worktree,
        true,
        lock_changed,
        &mut copied_files,
    )
    .map_err(|e| format!("shadow worktree staging failed: {e}"))?;
    let _ = record_cached_lockfiles_digest(&cache_paths.ws_cache_dir, &lock_digest);

    let outcome = execute_platform_sandboxed_scip_with_shutdown(
        &SandboxExecParams {
            dirs: dirs.clone(),
            seatbelt_profile_path: ctx.seatbelt_profile_path.to_path_buf(),
            linux_sandbox_script_path: ctx.linux_sandbox_script_path.to_path_buf(),
            custom_cmd: req.custom_cmd.clone(),
            offline: req.offline,
            ci_ephemeral: req.ci_ephemeral,
            ci_env_is_true: ctx.ci_env_is_true,
            timeout: ctx.timeout,
        },
        ctx.shutdown_flag.as_deref(),
    );

    if outcome.exit_code != EXIT_OK {
        dirs.cleanup_ephemeral_tmp();
        let cache_bytes_after =
            scan_directory_bytes(&cache_root).unwrap_or(prune_report.final_bytes);
        let msg = if outcome.stderr.trim().is_empty() {
            outcome.stdout.trim().to_string()
        } else {
            outcome.stderr.trim().to_string()
        };
        return Ok(RunScipResponse {
            status: if outcome.timed_out {
                "timed_out"
            } else {
                "sandbox_failed"
            }
            .to_string(),
            exit_code: outcome.exit_code,
            timed_out: outcome.timed_out,
            deduplicated_singleflight: false,
            debounced_cached: false,
            ingested_symbols: 0,
            ingested_relations: 0,
            evicted_cache_entries: prune_report.evicted_ws_hashes.len(),
            cache_bytes_after,
            node_options: outcome.node_options,
            worktree_dir: dirs.canon_worktree.to_string_lossy().into_owned(),
            target_dir: dirs.canon_target.to_string_lossy().into_owned(),
            message: msg,
        });
    }

    let mut ingested_symbols = 0usize;
    let mut ingested_relations = 0usize;
    match fs::symlink_metadata(&outcome.scip_output_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            dirs.cleanup_ephemeral_tmp();
            let cache_bytes_after =
                scan_directory_bytes(&cache_root).unwrap_or(prune_report.final_bytes);
            if let Some(failed) = missing_scip_output_failure(
                req.custom_cmd.as_deref(),
                prune_report.evicted_ws_hashes.len(),
                cache_bytes_after,
                &outcome.node_options,
                &dirs.canon_worktree,
                &dirs.canon_target,
            ) {
                return Ok(failed);
            }
        }
        Err(e) => {
            dirs.cleanup_ephemeral_tmp();
            return Err(format!("SCIP output metadata error: {e}"));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                dirs.cleanup_ephemeral_tmp();
                return Err(
                    "PermissionDenied: refusing symlink or non-regular sandboxed SCIP output"
                        .to_string(),
                );
            }
            let verified_out = match verify_scip_regular_file_within_root(
                &outcome.scip_output_path,
                &dirs.canon_tmp,
            ) {
                Ok(p) => p,
                Err(e) => {
                    dirs.cleanup_ephemeral_tmp();
                    return Err(format!("PermissionDenied: {e}"));
                }
            };
            let prune_absent_files = req.custom_cmd.is_none();
            let ingest_res =
                ingest_scip_into_code_pool(ctx, &verified_out, &commit_sha, prune_absent_files);
            dirs.cleanup_ephemeral_tmp();
            let summary = ingest_res.map_err(|e| format!("SCIP output ingestion rejected: {e}"))?;
            ingested_symbols = summary.symbols_upserted;
            ingested_relations = summary.relationships_upserted;
        }
    }

    let cache_bytes_after = scan_directory_bytes(&cache_root).unwrap_or(prune_report.final_bytes);
    Ok(RunScipResponse {
        status: "ok".to_string(),
        exit_code: EXIT_OK,
        timed_out: false,
        deduplicated_singleflight: false,
        debounced_cached: false,
        ingested_symbols,
        ingested_relations,
        evicted_cache_entries: prune_report.evicted_ws_hashes.len(),
        cache_bytes_after,
        node_options: outcome.node_options,
        worktree_dir: dirs.canon_worktree.to_string_lossy().into_owned(),
        target_dir: dirs.canon_target.to_string_lossy().into_owned(),
        message: format!(
            "SCIP sandbox completed (staged_files={copied_files}, symbols={ingested_symbols}, relations={ingested_relations})"
        ),
    })
}

fn ingest_scip_into_code_pool(
    ctx: &ScipPipelineContext<'_>,
    scip_path: &Path,
    commit_sha: &str,
    prune_absent_files: bool,
) -> Result<cortex_core::ScipIngestSummary, cortex_core::ScipIngestError> {
    let conn = ctx.code_pool.acquire()?;
    scip_prune::ingest_scip_file_nofollow_for_namespace_with_prune(
        &conn,
        ctx.namespace,
        ctx.sensitivity,
        scip_path,
        commit_sha,
        ctx.now_iso,
        prune_absent_files,
    )
}

/// Fail closed when a default (non-custom) SCIP indexer exits `0` without writing `index.scip`.
/// Explicit non-empty `custom_cmd` probes (such as Seatbelt verification probes) return `None`
/// so they continue completing with `status: "ok"` and `ingested_symbols: 0`.
pub(crate) fn missing_scip_output_failure(
    custom_cmd: Option<&str>,
    evicted_cache_entries: usize,
    cache_bytes_after: u64,
    node_options: &str,
    worktree_dir: &Path,
    target_dir: &Path,
) -> Option<RunScipResponse> {
    if custom_cmd.map(str::trim).is_some_and(|s| !s.is_empty()) {
        return None;
    }
    Some(RunScipResponse {
        status: "sandbox_failed".to_string(),
        exit_code: 1,
        timed_out: false,
        deduplicated_singleflight: false,
        debounced_cached: false,
        ingested_symbols: 0,
        ingested_relations: 0,
        evicted_cache_entries,
        cache_bytes_after,
        node_options: node_options.to_string(),
        worktree_dir: worktree_dir.to_string_lossy().into_owned(),
        target_dir: target_dir.to_string_lossy().into_owned(),
        message: "SCIP indexer exited 0 without producing index.scip".to_string(),
    })
}
