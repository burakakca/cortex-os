//! SCIP sandbox execution and graceful daemon shutdown methods split from `backend_ops.rs`.

#![forbid(unsafe_code)]

use super::backend_ops::run_blocking_safe;
use super::ingest_worker::ForegroundActivityTracker;
use super::{monotonic_iso8601_utc, BackendRecallParams, CortexCoreBackend};
use crate::cli::parse_scip_sensitivity_arg;
use crate::exit_codes::EXIT_OK;
use crate::ipc::{RunScipRequest, RunScipResponse};
use crate::scip_runner::{
    materialize_trusted_sandbox_assets, run_full_scip_pipeline, ScipPipelineContext,
    DEFAULT_SCIP_TIMEOUT, MAX_SCIP_TIMEOUT_SECS, MIN_SCIP_TIMEOUT_SECS,
};
use cortex_core::{
    merge_personal_profile_into_constitution, resolve_effective_scip_sensitivity,
    resolve_unambiguous_scip_paths_for_pool, verify_policy_lock_nofollow, Constitution,
    CortexEngine, EventsStore, PathGlobScopeMode, PersonalProfile, Sensitivity,
    SqliteDeadlineGuard, DEFAULT_EVENTS_RETENTION_DAYS,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const STARTUP_WARMUP_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
const STARTUP_WARMUP_FG_YIELD: Duration = Duration::from_millis(150);

/// Shutdown-aware background warmup worker that primes the neural E5 embedder and workspace
/// cognitive passage caches (`QueryLruCache::cognitive_embeds`) once the UDS listener is bound.
pub(crate) struct StartupNeuralWarmup {
    stop: Arc<AtomicBool>,
    done: Arc<(Mutex<bool>, Condvar)>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Default for StartupNeuralWarmup {
    fn default() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            done: Arc::new((Mutex::new(true), Condvar::new())),
            handle: Mutex::new(None),
        }
    }
}

struct WarmupDoneGuard {
    done: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for WarmupDoneGuard {
    fn drop(&mut self) {
        let mut flag = self.done.0.lock().unwrap_or_else(|e| e.into_inner());
        *flag = true;
        self.done.1.notify_all();
    }
}

impl StartupNeuralWarmup {
    pub(crate) fn spawn_if_neural(
        &self,
        engine: Arc<CortexEngine>,
        foreground: Arc<ForegroundActivityTracker>,
        cortex_home: PathBuf,
        workspace_root_opt: Option<PathBuf>,
    ) {
        if !engine.embedder().is_neural_e5() || self.stop.load(Ordering::Acquire) {
            return;
        }
        let mut handle_guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
        if handle_guard.is_some() || self.stop.load(Ordering::Acquire) {
            return;
        }
        {
            let mut done = self.done.0.lock().unwrap_or_else(|e| e.into_inner());
            if self.stop.load(Ordering::Acquire) {
                return;
            }
            *done = false;
        }
        let stop = Arc::clone(&self.stop);
        let done = Arc::clone(&self.done);
        let spawn_res = crate::runtime_init::spawn_cortex_worker("cortex-neural-warmup", move || {
            let _done_guard = WarmupDoneGuard { done };
            run_startup_neural_warmup(
                &engine,
                &foreground,
                &stop,
                &cortex_home,
                workspace_root_opt.as_deref(),
            );
        });
        match spawn_res {
            Ok(handle) => {
                *handle_guard = Some(handle);
            }
            Err(_) => {
                let mut flag = self.done.0.lock().unwrap_or_else(|e| e.into_inner());
                *flag = true;
                self.done.1.notify_all();
            }
        }
    }

    pub(crate) fn cancel_and_drain(
        &self,
        timeout: Duration,
        foreground: &ForegroundActivityTracker,
    ) {
        self.stop.store(true, Ordering::Release);
        foreground.notify_all();
        // Acquire `handle` after setting `stop = true` to serialize against any concurrent
        // `spawn_if_neural` so no new worker thread can be spawned after drain begins.
        let handle_opt = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take();
        let deadline = Instant::now() + timeout;
        let finished = {
            let mut flag = self.done.0.lock().unwrap_or_else(|e| e.into_inner());
            while !*flag {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (next_flag, wait_res) = self
                    .done
                    .1
                    .wait_timeout(flag, deadline.saturating_duration_since(now))
                    .unwrap_or_else(|e| e.into_inner());
                flag = next_flag;
                if wait_res.timed_out() {
                    break;
                }
            }
            *flag
        };
        if finished && let Some(handle) = handle_opt {
            let _ = handle.join();
        }
    }
}

impl Drop for StartupNeuralWarmup {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let finished = *self.done.0.lock().unwrap_or_else(|e| e.into_inner());
        if finished
            && let Some(handle) = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take()
        {
            let _ = handle.join();
        }
    }
}

fn run_startup_neural_warmup(
    engine: &CortexEngine,
    foreground: &ForegroundActivityTracker,
    stop: &AtomicBool,
    cortex_home: &Path,
    workspace_root_opt: Option<&Path>,
) {
    if stop.load(Ordering::Acquire) {
        return;
    }
    foreground.wait_while_busy(STARTUP_WARMUP_FG_YIELD, Some(stop));
    if stop.load(Ordering::Acquire) {
        return;
    }
    let embedder = engine.embedder();
    let _ = embedder.embed_query("warmup");

    let Some(ws_root) = workspace_root_opt else {
        return;
    };
    if stop.load(Ordering::Acquire) || verify_policy_lock_nofollow(ws_root).is_err() {
        return;
    }
    let Ok((repo_constitution, true)) = Constitution::load_from_workspace(ws_root) else {
        return;
    };
    let effective_constitution = match PersonalProfile::load_for_cortex_home_nofollow(cortex_home) {
        Ok(Some(ref prof)) => merge_personal_profile_into_constitution(&repo_constitution, prof),
        Ok(None) => repo_constitution,
        Err(_) => return,
    };
    let ns = crate::commands::common::compute_workspace_namespace_readonly(ws_root);
    engine
        .cache()
        .prewarm_cognitive_passages(&ns, &effective_constitution, embedder.as_ref(), || {
            foreground.wait_while_busy(STARTUP_WARMUP_FG_YIELD, Some(stop));
            !stop.load(Ordering::Acquire)
        });
}

/// Bound the prose-path augmentation sub-budget so optional filename resolution cannot starve
/// post-embed SCIP symbol search while preserving explicit zero-budget timeout semantics.
pub(super) fn compute_augment_prose_budget(effective_code_budget: Duration) -> Duration {
    if effective_code_budget.is_zero() {
        return Duration::ZERO;
    }
    let cap = if cfg!(debug_assertions) {
        Duration::from_millis(60)
    } else {
        Duration::from_millis(10)
    };
    (effective_code_budget / 4).min(cap)
}

/// Reconcile pre-recall SCIP prose-path augmentation timing and timeout attribution onto a
/// [`super::BackendRecallOutput`] without distorting `scip_executed_calls` or latency metrics
/// when retrieval skipped SCIP (cache hit, chatter abstention, or confident chatter with matched
/// ADRs) or misattributing budget exhaustion from slow augmentation to `pre_stamp_timeout`.
pub(super) fn reconcile_scip_aug_recall_metrics(
    out: &mut super::BackendRecallOutput,
    scip_aug_us: u64,
    scip_aug_cause: Option<cortex_core::CodeDbTimeoutCause>,
    effective_code_budget: Duration,
    remaining_code_budget: Duration,
) {
    let scip_ran_or_timed_out = out.code_db_stats_complete.is_some() || out.code_db_timed_out;
    if !out.cache_hit && !out.chatter_abstained && scip_ran_or_timed_out {
        out.code_db_latency_us = out.code_db_latency_us.saturating_add(scip_aug_us);
    }
    out.scip_aug_us = scip_aug_us;
    out.scip_aug_timed_out = scip_aug_cause.is_some();
    if remaining_code_budget.is_zero()
        && !out.cache_hit
        && !out.chatter_abstained
        && scip_ran_or_timed_out
    {
        if let Some(cause) = scip_aug_cause {
            out.code_db_timed_out = true;
            out.code_db_timeout_cause = Some(cause.as_str().to_string());
            if out.code_db_latency_us < scip_aug_us {
                out.code_db_latency_us = scip_aug_us;
            }
        } else if !effective_code_budget.is_zero()
            && scip_aug_us > 0
            && out.code_db_timed_out
            && out.code_db_timeout_cause.as_deref() == Some("pre_stamp_timeout")
        {
            out.scip_aug_timed_out = true;
            out.code_db_timeout_cause = Some("augment_timeout".to_string());
        }
    }
}

/// Supplement prose-fallback `BoostOnly` active paths with unambiguous file-leaf mentions
/// (`serve.rs`, `revoked.rs`, `rpc_admin/mod.rs`) resolved strictly against egress-authorized
/// `scip_symbols` rows, returning `(elapsed_micros, timeout_cause)` (`(0, None)` on fast-path skip).
pub(super) fn augment_prose_paths_from_scip(
    code_pool_opt: Option<&cortex_core::SqlitePool>,
    ws_canon: &Path,
    params: &mut BackendRecallParams,
    suppress_code_db: bool,
    code_db_budget: Option<Duration>,
) -> (u64, Option<cortex_core::CodeDbTimeoutCause>) {
    use crate::commands::prose_paths::{
        MAX_PROSE_ACTIVE_PATHS, merge_verified_scip_prose_paths, query_may_contain_scip_path_token,
    };
    use cortex_core::{
        CodeDbTimeoutCause, is_sqlite_busy_or_locked, is_sqlite_interrupted,
        is_sqlite_interrupted_or_busy,
    };
    let Some(code_pool) = code_pool_opt else {
        return (0, None);
    };
    if suppress_code_db
        || params.path_scope_mode != PathGlobScopeMode::BoostOnly
        || params.active_paths.len() >= MAX_PROSE_ACTIVE_PATHS
        || !query_may_contain_scip_path_token(&params.query)
    {
        return (0, None);
    }
    if code_db_budget.is_some_and(|b| b.is_zero()) {
        return (0, Some(CodeDbTimeoutCause::AugmentTimeout));
    }
    let started = Instant::now();
    let deadline = code_db_budget.and_then(|b| Instant::now().checked_add(b));
    let scip_lookup = {
        let code_conn = match code_db_budget {
            Some(b) => match code_pool.acquire_timeout(b) {
                Ok(Some(conn)) => conn,
                Ok(None) => {
                    return (
                        started.elapsed().as_micros() as u64,
                        Some(CodeDbTimeoutCause::AcquireBusy),
                    );
                }
                Err(err) => {
                    let cause = is_sqlite_interrupted_or_busy(&err)
                        .then_some(CodeDbTimeoutCause::AcquireBusy);
                    return (started.elapsed().as_micros() as u64, cause);
                }
            },
            None => match code_pool.acquire() {
                Ok(conn) => conn,
                Err(err) => {
                    let cause = is_sqlite_interrupted_or_busy(&err)
                        .then_some(CodeDbTimeoutCause::AcquireBusy);
                    return (started.elapsed().as_micros() as u64, cause);
                }
            },
        };
        let _deadline_guard = SqliteDeadlineGuard::install(&code_conn, deadline);
        resolve_unambiguous_scip_paths_for_pool(
            &code_conn,
            &params.namespace,
            params.egress_mode,
            &params.query,
            MAX_PROSE_ACTIVE_PATHS,
        )
    };
    let elapsed_us = started.elapsed().as_micros() as u64;
    let cause = match scip_lookup {
        Ok(scip_paths) => {
            merge_verified_scip_prose_paths(ws_canon, &mut params.active_paths, scip_paths);
            None
        }
        Err(err) if is_sqlite_interrupted(&err) => Some(CodeDbTimeoutCause::AugmentTimeout),
        Err(err) if is_sqlite_busy_or_locked(&err) => Some(CodeDbTimeoutCause::AugmentBusy),
        Err(_) => None,
    };
    (elapsed_us, cause)
}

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
            let code_pool = self.engine.code_pool().ok_or_else(|| {
                "cortex_code.sqlite pool is not configured on CortexEngine".to_string()
            })?;
            let ctx = ScipPipelineContext {
                code_pool,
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

    /// Trigger a non-blocking singleflight `PathStatsLruCache` warmup for an authenticated
    /// workspace when its cache entry is cold, failing closed for non-`strictly_local` egress
    /// unless the verified repository SCIP ceiling explicitly permits cloud-visible SCIP.
    pub(crate) fn maybe_prewarm_workspace_path_stats(
        &self,
        namespace: &str,
        egress_mode: &'static str,
        verified_suppress_code_db: Option<bool>,
    ) {
        let Some(code_pool) = self.engine.code_pool() else {
            return;
        };
        let allow_warm = egress_mode == "strictly_local" || verified_suppress_code_db == Some(false);
        if allow_warm {
            code_pool.spawn_path_stats_warmup_if_cold(namespace, egress_mode);
        }
    }

    pub(crate) fn exec_on_listener_ready(&self, local_endpoint_verified: bool) {
        self.local_endpoint_verified
            .store(local_endpoint_verified, Ordering::Release);
        let cwd_opt = std::env::current_dir().ok();
        let priority_ns = cwd_opt
            .as_deref()
            .map(crate::commands::common::compute_workspace_namespace_readonly);
        if let Some(code_pool) = self.engine.code_pool() {
            let strictly_local_env =
                std::env::var("CORTEX_EGRESS_MODE").is_ok_and(|v| v.trim() == "strictly_local");
            let egress_modes: &[&'static str] = if local_endpoint_verified || strictly_local_env {
                &["cloud_llm", "strictly_local"]
            } else {
                &["cloud_llm"]
            };
            code_pool.spawn_startup_path_stats_prewarm(priority_ns, egress_modes, 8);
        }
        self.startup_warmup.spawn_if_neural(
            Arc::clone(&self.engine),
            Arc::clone(&self.foreground_activity),
            self.resolve_effective_cortex_home(),
            cwd_opt,
        );
    }

    pub(crate) fn exec_graceful_shutdown(&self) -> Result<(), String> {
        self.startup_warmup
            .cancel_and_drain(STARTUP_WARMUP_DRAIN_TIMEOUT, &self.foreground_activity);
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

    #[test]
    fn reconcile_scip_aug_metrics_avoids_chatter_pollution_and_misattributed_pre_stamp_timeout() {
        // 1. Confident chatter with matched ADR (`chatter_abstained == false`, SCIP skipped):
        //    must NOT fold `scip_aug_us` into `code_db_latency_us` or mark a SCIP timeout.
        let mut chatter_with_adr = super::super::BackendRecallOutput {
            cache_hit: false,
            chatter_abstained: false,
            code_db_latency_us: 0,
            code_db_timed_out: false,
            code_db_stats_complete: None,
            ..Default::default()
        };
        reconcile_scip_aug_recall_metrics(
            &mut chatter_with_adr,
            2_500,
            Some(cortex_core::CodeDbTimeoutCause::AugmentTimeout),
            Duration::from_millis(2),
            Duration::ZERO,
        );
        assert_eq!(chatter_with_adr.code_db_latency_us, 0);
        assert!(!chatter_with_adr.code_db_timed_out);
        assert_eq!(chatter_with_adr.scip_aug_us, 2_500);
        assert!(chatter_with_adr.scip_aug_timed_out);

        // 2. Slow successful `augment_prose_paths_from_scip` that exhausts the whole budget
        //    re-attributes `"pre_stamp_timeout"` to `"augment_timeout"`.
        let mut slow_aug = super::super::BackendRecallOutput {
            cache_hit: false,
            chatter_abstained: false,
            code_db_latency_us: 0,
            code_db_timed_out: true,
            code_db_timeout_cause: Some("pre_stamp_timeout".to_string()),
            code_db_stats_complete: None,
            ..Default::default()
        };
        reconcile_scip_aug_recall_metrics(
            &mut slow_aug,
            50_000,
            None,
            Duration::from_millis(40),
            Duration::ZERO,
        );
        assert_eq!(slow_aug.code_db_latency_us, 50_000);
        assert!(slow_aug.code_db_timed_out);
        assert!(slow_aug.scip_aug_timed_out);
        assert_eq!(
            slow_aug.code_db_timeout_cause.as_deref(),
            Some("augment_timeout")
        );

        // 3. Explicit zero budget with `Some(AugmentTimeout)` preserves `"augment_timeout"`
        //    instead of falling back to `"pre_stamp_timeout"`.
        let mut zero_budget = super::super::BackendRecallOutput {
            cache_hit: false,
            chatter_abstained: false,
            code_db_latency_us: 0,
            code_db_timed_out: true,
            code_db_timeout_cause: Some("pre_stamp_timeout".to_string()),
            code_db_stats_complete: None,
            ..Default::default()
        };
        reconcile_scip_aug_recall_metrics(
            &mut zero_budget,
            0,
            Some(cortex_core::CodeDbTimeoutCause::AugmentTimeout),
            Duration::ZERO,
            Duration::ZERO,
        );
        assert!(zero_budget.code_db_timed_out);
        assert!(zero_budget.scip_aug_timed_out);
        assert_eq!(
            zero_budget.code_db_timeout_cause.as_deref(),
            Some("augment_timeout")
        );

        // 4. Normal SCIP execution adds `scip_aug_us` into `code_db_latency_us`.
        let mut normal = super::super::BackendRecallOutput {
            cache_hit: false,
            chatter_abstained: false,
            code_db_latency_us: 4_000,
            code_db_timed_out: false,
            code_db_stats_complete: Some(true),
            ..Default::default()
        };
        reconcile_scip_aug_recall_metrics(
            &mut normal,
            1_200,
            None,
            Duration::from_millis(40),
            Duration::from_millis(38),
        );
        assert_eq!(normal.code_db_latency_us, 5_200);
        assert!(!normal.code_db_timed_out);
    }
}
