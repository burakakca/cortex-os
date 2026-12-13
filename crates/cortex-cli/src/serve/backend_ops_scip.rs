//! SCIP sandbox execution and graceful daemon shutdown methods split from `backend_ops.rs`.

#![forbid(unsafe_code)]

use super::backend_ops::run_blocking_safe;
use super::{monotonic_iso8601_utc, CortexCoreBackend};
use crate::cli::parse_scip_sensitivity_arg;
use crate::ipc::{RunScipRequest, RunScipResponse};
use crate::scip_runner::{
    materialize_trusted_sandbox_assets, run_full_scip_pipeline, ScipPipelineContext,
    DEFAULT_SCIP_TIMEOUT, MAX_SCIP_TIMEOUT_SECS, MIN_SCIP_TIMEOUT_SECS,
};
use cortex_core::{
    resolve_effective_scip_sensitivity, EventsStore, Sensitivity, DEFAULT_EVENTS_RETENTION_DAYS,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

impl CortexCoreBackend {
    pub(crate) fn exec_run_scip(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &RunScipRequest,
    ) -> Result<RunScipResponse, String> {
        self.exec_run_scip_with_shutdown(
            workspace_root,
            authorized_namespace,
            origin_trace_id,
            req,
            None,
        )
    }

    pub(crate) fn exec_run_scip_with_shutdown(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &RunScipRequest,
        shutdown_flag: Option<Arc<AtomicBool>>,
    ) -> Result<RunScipResponse, String> {
        let is_subagent = origin_trace_id.is_some_and(|s| !s.trim().is_empty());
        if is_subagent && req.custom_cmd.is_some() {
            return Err(
                "PermissionDenied: custom SCIP commands are forbidden in subagent sessions"
                    .to_string(),
            );
        }
        let requested_sensitivity = req
            .sensitivity
            .as_deref()
            .map(parse_scip_sensitivity_arg)
            .transpose()
            .map_err(|e| format!("INVALID_REQUEST: {e}"))?;
        if is_subagent && requested_sensitivity.is_some_and(|s| s != Sensitivity::LocalOnly) {
            return Err(
                "PermissionDenied: non-local_only --sensitivity is forbidden in subagent sessions"
                    .to_string(),
            );
        }
        let max_secs = if is_subagent {
            DEFAULT_SCIP_TIMEOUT.as_secs()
        } else {
            MAX_SCIP_TIMEOUT_SECS
        };
        let clamped_secs = req
            .timeout_secs
            .unwrap_or(DEFAULT_SCIP_TIMEOUT.as_secs())
            .clamp(MIN_SCIP_TIMEOUT_SECS, max_secs);
        run_blocking_safe(|| {
            let repo_ceiling = self.resolve_verified_repo_scip_ceiling(workspace_root, None)?;
            let effective_sensitivity =
                resolve_effective_scip_sensitivity(requested_sensitivity, repo_ceiling)
                    .map_err(|msg| format!("PermissionDenied: {msg}"))?;
            let home_dir = self
                .home_dir_override
                .clone()
                .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from))
                .ok_or_else(|| "daemon HOME directory is unavailable for SCIP sandbox".to_string())?;
            let cortex_home = self.resolve_effective_cortex_home();
            let (seatbelt_profile, linux_script) = materialize_trusted_sandbox_assets(&cortex_home)
                .map_err(|e| format!("POLICY_TAMPER_DETECTED: trusted sandbox asset error: {e}"))?;
            let now_iso = self.now_iso_override.clone().unwrap_or_else(monotonic_iso8601_utc);
            let ci_env_is_true =
                std::env::var("CI").is_ok_and(|v| v.trim().eq_ignore_ascii_case("true"));
            let ctx = ScipPipelineContext {
                engine: &self.engine,
                namespace: authorized_namespace,
                sensitivity: effective_sensitivity,
                workspace_root,
                home_dir: &home_dir,
                cortex_home: &cortex_home,
                seatbelt_profile_path: &seatbelt_profile,
                linux_sandbox_script_path: &linux_script,
                cache_watermarks: self.scip_cache_watermarks,
                coordinator: &self.scip_coordinator,
                now_iso: &now_iso,
                ci_env_is_true,
                timeout: Duration::from_secs(clamped_secs),
                shutdown_flag,
            };
            run_full_scip_pipeline(&ctx, req)
        })
    }

    pub(crate) fn exec_graceful_shutdown(&self) -> Result<(), String> {
        self.ingest_worker
            .drain_and_shutdown(super::ingest_worker::INGEST_DRAIN_TIMEOUT);
        let _ = self.sync_external_sqlite_wal();
        let _ = self.engine.compact();
        let _ = self.engine.persist_snapshot();

        let cortex_home = self.resolve_effective_cortex_home();
        let queue_path = cortex_home.join("queue").join("events.jsonl");
        if fs::symlink_metadata(&queue_path).is_ok() {
            let events_db = cortex_home.join("events.sqlite");
            if let Ok(store) = EventsStore::open(&events_db) {
                let _ = store.ingest_jsonl_queue(&queue_path);
                let _ = store.gc_older_than_days(DEFAULT_EVENTS_RETENTION_DAYS);
            }
        }
        Ok(())
    }
}
