//! SCIP sandbox execution and graceful daemon shutdown methods split from `backend_ops.rs`.

#![forbid(unsafe_code)]

use super::backend_ops::run_blocking_safe;
use super::{monotonic_iso8601_utc, CortexCoreBackend};
use crate::cli::parse_scip_sensitivity_arg;
use crate::exit_codes::EXIT_OK;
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn post_scip_warmup_egress_modes(
    resp: &RunScipResponse,
    effective_sensitivity: Sensitivity,
    local_endpoint_verified: bool,
    strictly_local_env: bool,
) -> &'static [&'static str] {
    if resp.exit_code != EXIT_OK
        || resp.debounced_cached
        || resp.deduplicated_singleflight
        || resp.ingested_symbols == 0
    {
        return &[];
    }
    if effective_sensitivity == Sensitivity::LocalOnly {
        &["strictly_local"]
    } else if local_endpoint_verified || strictly_local_env {
        &["cloud_llm", "strictly_local"]
    } else {
        &["cloud_llm"]
    }
}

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
            let res = run_full_scip_pipeline(&ctx, req);
            if let Ok(ref resp) = res
                && let Some(code_pool) = self.engine.code_pool()
            {
                let strictly_local_env = std::env::var("CORTEX_EGRESS_MODE")
                    .is_ok_and(|v| v.trim() == "strictly_local");
                for &egress in post_scip_warmup_egress_modes(
                    resp,
                    effective_sensitivity,
                    self.local_endpoint_verified.load(Ordering::Acquire),
                    strictly_local_env,
                ) {
                    code_pool.spawn_path_stats_warmup(authorized_namespace, egress);
                }
            }
            res
        })
    }

    pub(crate) fn exec_on_listener_ready(&self, local_endpoint_verified: bool) {
        self.local_endpoint_verified
            .store(local_endpoint_verified, Ordering::Release);
        let Some(code_pool) = self.engine.code_pool() else {
            return;
        };
        let priority_ns = std::env::current_dir()
            .ok()
            .map(|cwd| crate::commands::common::compute_workspace_namespace_readonly(&cwd));
        let strictly_local_env =
            std::env::var("CORTEX_EGRESS_MODE").is_ok_and(|v| v.trim() == "strictly_local");
        let egress_modes: &[&'static str] = if local_endpoint_verified || strictly_local_env {
            &["cloud_llm", "strictly_local"]
        } else {
            &["cloud_llm"]
        };
        code_pool.spawn_startup_path_stats_prewarm(priority_ns, egress_modes, 4);
    }

    pub(crate) fn exec_graceful_shutdown(&self) -> Result<(), String> {
        if let Some(cp) = self.engine.code_pool() {
            cp.cancel_and_drain_warmups(Duration::from_millis(250));
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::db::code_search::upsert_scip_meta_for_namespace;
    use cortex_core::{CortexEngine, DeterministicEmbedder, ScipSymbol};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    #[test]
    fn listener_ready_prewarms_indexed_namespaces_and_graceful_shutdown_drains_cleanly() {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "cx_backend_prewarm_{}_{uniq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let db_path = dir.join("cortex.sqlite");
        let code_db_path = dir.join("cortex_code.sqlite");
        let engine = Arc::new(
            CortexEngine::open_with_embedder(
                &db_path,
                Some(&code_db_path),
                None,
                None,
                2,
                Arc::new(DeterministicEmbedder::default()),
            )
            .expect("open engine"),
        );
        let ns = "ws:daemon-prewarm-test";
        {
            let cp = engine.code_pool().expect("code pool");
            let conn = cp.acquire().expect("seed conn");
            for f in 0..30usize {
                let fp = format!("src/mod_{f:02}/svc.rs");
                for d in 0..8usize {
                    let dn = format!("handle_service_req_{f}_{d}");
                    cortex_core::db::upsert_scip_symbol_for_namespace(
                        &conn,
                        ns,
                        Sensitivity::Shareable,
                        &ScipSymbol {
                            file_path: fp.clone(),
                            symbol: format!("rust-analyzer cargo app 1.0 mod_{f:02}/{dn}()."),
                            kind: "Function".to_string(),
                            display_name: dn,
                            doc_summary: None,
                        },
                    )
                    .expect("seed sym");
                }
            }
            upsert_scip_meta_for_namespace(&conn, ns, "0.4.0", "sha1", "2026-12-14T10:00:00Z")
                .expect("seed meta");
        }

        let backend = CortexCoreBackend::new(Arc::clone(&engine)).with_cortex_home(&dir);
        backend.exec_on_listener_ready(true);
        assert!(backend.local_endpoint_verified.load(Ordering::Acquire));

        // Wait briefly and verify a tight budgeted search succeeds immediately without timing out.
        let cp = engine.code_pool().expect("code pool");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let conn = cp.acquire().expect("conn");
            let (hits, timed_out) = cortex_core::db::code_search::search_code_symbols_for_paths_pooled_budgeted(
                &conn,
                ns,
                "cloud_llm",
                "handle_service_req_0_0",
                &[],
                4,
                Some(Instant::now() + Duration::from_millis(40)),
            )
            .expect("budgeted search");
            if !timed_out && hits.iter().any(|h| h.display_name == "handle_service_req_0_0") {
                break;
            }
            assert!(Instant::now() < deadline, "prewarmed lookup did not succeed");
            std::thread::sleep(Duration::from_millis(10));
        }

        backend
            .exec_graceful_shutdown()
            .expect("graceful shutdown must drain warmups cleanly");
        drop(backend);
        drop(engine);
        fs::remove_dir_all(&dir).expect("clean temp dir removal");
    }

    #[test]
    fn post_scip_warmup_egress_selection_enforces_sensitivity_and_skip_gates() {
        let base_ok = RunScipResponse {
            status: "ok".to_string(),
            exit_code: EXIT_OK,
            deduplicated_singleflight: false,
            debounced_cached: false,
            timed_out: false,
            ingested_symbols: 42,
            ingested_relations: 5,
            evicted_cache_entries: 0,
            cache_bytes_after: 1024,
            node_options: String::new(),
            worktree_dir: String::new(),
            target_dir: String::new(),
            message: String::new(),
        };
        assert_eq!(
            post_scip_warmup_egress_modes(&base_ok, Sensitivity::LocalOnly, false, false),
            &["strictly_local"]
        );
        assert_eq!(
            post_scip_warmup_egress_modes(&base_ok, Sensitivity::LocalOnly, true, true),
            &["strictly_local"]
        );
        assert_eq!(
            post_scip_warmup_egress_modes(&base_ok, Sensitivity::Shareable, false, false),
            &["cloud_llm"]
        );
        assert_eq!(
            post_scip_warmup_egress_modes(&base_ok, Sensitivity::Shareable, true, false),
            &["cloud_llm", "strictly_local"]
        );
        assert_eq!(
            post_scip_warmup_egress_modes(&base_ok, Sensitivity::Public, false, true),
            &["cloud_llm", "strictly_local"]
        );

        let mut skipped = base_ok.clone();
        skipped.debounced_cached = true;
        assert!(post_scip_warmup_egress_modes(&skipped, Sensitivity::Shareable, true, true).is_empty());

        let mut dedup = base_ok.clone();
        dedup.deduplicated_singleflight = true;
        assert!(post_scip_warmup_egress_modes(&dedup, Sensitivity::Shareable, true, true).is_empty());

        let mut empty = base_ok.clone();
        empty.ingested_symbols = 0;
        assert!(post_scip_warmup_egress_modes(&empty, Sensitivity::Shareable, true, true).is_empty());

        let mut failed = base_ok;
        failed.exit_code = 1;
        assert!(post_scip_warmup_egress_modes(&failed, Sensitivity::Shareable, true, true).is_empty());
    }
}
