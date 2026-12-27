//! `cortex serve` UDS daemon types, monotonic UTC timestamps, WAL catch-up backend,
//! bounded `SessionDedupCache` (`<= 512`), and lifecycle re-exports (§5.2 & §5.3, `AC-01.4`).

#![forbid(unsafe_code)]

pub(crate) mod adr_health_ops;
mod backend_ops;
mod backend_ops_policy;
mod backend_ops_scip;
mod bootstrap_recall;
pub(crate) mod git_head_cache;
mod ingest_queue;
pub(crate) mod ingest_worker;
pub mod lifecycle;
pub(crate) mod recall_grants;
pub mod rpc_admin;
pub mod rpc_handlers;
pub mod session_dedup;
pub(crate) mod steelman_ops;

pub use lifecycle::{
    acquire_daemon_listener, acquire_daemon_listener_guarded, serve_with_listener,
    validate_hello_frame,
};
pub use session_dedup::{
    ActiveNodeClauseMeta, SessionDedupCache, derive_session_nonce_hex, MAX_SESSION_DEDUP_ENTRIES,
};

use crate::ipc::{
    compute_binary_build_hash, AdrHealthRequest, AdrHealthResponse, IngestTranscriptRequest,
    IngestTranscriptResponse, RunScipRequest, RunScipResponse, SocraticRequest, SocraticResponse,
    SteelmanRequest, SteelmanResponse, TeachRuleRequest, TeachRuleResponse, PROTOCOL_VERSION,
};
use crate::scip_runner::{WorkspaceScipCoordinator, DEFAULT_DEBOUNCE_WINDOW};
use crate::xml_envelope::RecallEnvelopeData;
use cortex_core::{CortexEngine, SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static LAST_EPOCH_NANOS: AtomicU64 = AtomicU64::new(0);

/// Generate a strictly monotonic UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`).
pub fn monotonic_iso8601_utc() -> String {
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1_794_748_800_000_000_000);

    let mut prev = LAST_EPOCH_NANOS.load(Ordering::Relaxed);
    let chosen = loop {
        let next = now_nanos.max(prev.saturating_add(1));
        match LAST_EPOCH_NANOS.compare_exchange_weak(
            prev,
            next,
            Ordering::SeqCst,
            Ordering::Relaxed,
        ) {
            Ok(_) => break next,
            Err(actual) => prev = actual,
        }
    };

    format_epoch_nanos_utc(chosen)
}

/// Ensure the returned ISO-8601 timestamp is strictly greater than `floor_iso` lexicographically.
pub fn monotonic_iso8601_after(floor_iso: &str) -> String {
    let cand = monotonic_iso8601_utc();
    if cand.as_str() > floor_iso {
        return cand;
    }
    if let Some(prefix) = floor_iso.strip_suffix('Z') {
        format!("{prefix}1Z")
    } else {
        format!("{floor_iso}.000000001Z")
    }
}

fn format_epoch_nanos_utc(epoch_nanos: u64) -> String {
    let total_secs = (epoch_nanos / 1_000_000_000) as i64;
    let nanos = (epoch_nanos % 1_000_000_000) as u32;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
}

/// Extract strict `User`-only textual utterances from an Antigravity `.jsonl` transcript delta.
///
/// Unified with [`crate::harnesses::agy_transcript::extract_transcript_utterances`] (`UG-03`):
/// accepts only explicit `User` turns and drops `Assistant`, `Tool`, `System`, `Model`,
/// unknown/missing roles, and unparseable raw lines.
pub fn extract_utterances_from_jsonl_delta(delta_text: &str) -> Vec<String> {
    crate::harnesses::agy_transcript::extract_transcript_utterances(delta_text)
}

#[derive(Debug, Clone)]
pub struct BackendRecallParams {
    pub query: String,
    pub namespace: String,
    pub egress_mode: &'static str,
    pub token_budget: usize,
    pub code_db_budget: Duration,
    pub active_paths: Vec<String>,
    pub path_scope_mode: cortex_core::PathGlobScopeMode,
    pub workspace_head_sha: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct BackendRecallOutput {
    pub envelope: RecallEnvelopeData,
    pub code_db_latency_us: u64,
    pub scip_aug_us: u64,
    pub scip_aug_timed_out: bool,
    pub code_db_timed_out: bool,
    pub code_db_timeout_cause: Option<String>,
    pub code_db_stats_complete: Option<bool>,
    pub code_db_path_stats_state: Option<String>,
    pub cache_hit: bool,
    pub chatter_abstained: bool,
    pub node_wal_seqs: HashMap<String, u64>,
    pub node_clause_meta: HashMap<String, ActiveNodeClauseMeta>,
}

pub trait RecallBackend: Send + Sync + 'static {
    fn recall(&self, params: &BackendRecallParams) -> Result<BackendRecallOutput, String>;
    fn active_node_count(&self, namespace: &str) -> Result<usize, String>;

    fn steelman_challenge(
        &self,
        _workspace_root: &Path,
        _authorized_namespace: &str,
        _egress_mode: &'static str,
        _req: &SteelmanRequest,
    ) -> Result<SteelmanResponse, String> {
        Err("steelman_challenge not implemented on this backend".to_string())
    }

    fn teach_rule(
        &self,
        _workspace_root: &Path,
        _authorized_namespace: &str,
        _egress_mode: &'static str,
        _origin_trace_id: Option<&str>,
        _req: &TeachRuleRequest,
    ) -> Result<TeachRuleResponse, String> {
        Err("teach_rule not implemented on this backend".to_string())
    }

    fn socratic_explain(
        &self,
        _workspace_root: &Path,
        _authorized_namespace: &str,
        _egress_mode: &'static str,
        _req: &SocraticRequest,
    ) -> Result<SocraticResponse, String> {
        Err("socratic_explain not implemented on this backend".to_string())
    }

    fn ingest_transcript(
        &self,
        _workspace_root: &Path,
        _authorized_namespace: &str,
        _origin_trace_id: Option<&str>,
        _req: &IngestTranscriptRequest,
    ) -> Result<IngestTranscriptResponse, String> {
        Err("ingest_transcript not implemented on this backend".to_string())
    }

    fn run_scip(
        &self,
        _workspace_root: &Path,
        _authorized_namespace: &str,
        _origin_trace_id: Option<&str>,
        _req: &RunScipRequest,
    ) -> Result<RunScipResponse, String> {
        Err("run_scip not implemented on this backend".to_string())
    }

    fn adr_health(
        &self,
        _workspace_root: &Path,
        _bound_namespace: &str,
        _egress_mode: &'static str,
        _req: &AdrHealthRequest,
    ) -> Result<AdrHealthResponse, String> {
        Err("adr_health not implemented on this backend".to_string())
    }

    fn as_cortex_backend(&self) -> Option<&CortexCoreBackend> {
        None
    }

    fn on_listener_ready(&self, _local_endpoint_verified: bool) {}

    fn on_graceful_shutdown(&self) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileStatFingerprint {
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub ctime_secs: i64,
    pub ctime_nanos: i64,
    pub len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspacePolicyFingerprint {
    pub workspace_dir: FileStatFingerprint,
    pub genesis_dir: Option<FileStatFingerprint>,
    pub cortex_dir: Option<FileStatFingerprint>,
    pub cortex_home_dir: Option<FileStatFingerprint>,
    pub policy_lock: Option<FileStatFingerprint>,
    pub constitution: Option<FileStatFingerprint>,
    pub maintainers: Option<FileStatFingerprint>,
    pub personal_profile: Option<FileStatFingerprint>,
    pub rules_dir: Option<FileStatFingerprint>,
    pub rules_entries: Vec<(String, FileStatFingerprint)>,
    pub packs_dir: Option<FileStatFingerprint>,
    pub packs_entries: Vec<(String, FileStatFingerprint)>,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedWorkspacePolicyBundle {
    pub fingerprint: WorkspacePolicyFingerprint,
    pub policy_lock: Option<cortex_core::PolicyLockfile>,
    pub effective_constitution: cortex_core::Constitution,
    pub(crate) constitution_on_disk: bool,
    pub(crate) repo_constitution_blake3: Option<String>,
    pub packs: Option<Arc<Vec<cortex_core::CortexPack>>>,
}

pub(crate) struct VerifiedWorkspaceBundle {
    pub effective_constitution: cortex_core::Constitution,
    pub policy_lock: Option<cortex_core::PolicyLockfile>,
    pub packs: Arc<Vec<cortex_core::CortexPack>>,
    pub constitution_on_disk: bool,
    pub repo_constitution_blake3: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdrDirsStatFingerprint {
    pub workspace_dir: FileStatFingerprint,
    pub docs_dir: Option<FileStatFingerprint>,
    pub docs_adr_dir: Option<FileStatFingerprint>,
    pub docs_adr_entries: Vec<(String, FileStatFingerprint)>,
    pub decisions_parent_dir: Option<FileStatFingerprint>,
    pub decisions_dir: Option<FileStatFingerprint>,
    pub decisions_entries: Vec<(String, FileStatFingerprint)>,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedWorkspaceAdrUids {
    pub fingerprint: AdrDirsStatFingerprint,
    pub occupied_upper_uids: Arc<std::collections::HashSet<String>>,
}

pub(crate) const MAX_POLICY_CACHE_WORKSPACES: usize = 64;

pub struct CortexCoreBackend {
    pub(crate) engine: Arc<CortexEngine>,
    pub(crate) synced_wal_seq: Mutex<u64>,
    pub(crate) synced_wal_atomic: AtomicU64,
    pub(crate) policy_cache: Mutex<HashMap<(PathBuf, PathBuf), CachedWorkspacePolicyBundle>>,
    pub(crate) adr_uid_cache: Mutex<HashMap<PathBuf, CachedWorkspaceAdrUids>>,
    pub(crate) git_files_cache: Mutex<HashMap<PathBuf, steelman_ops::CachedGitTrackedFiles>>,
    pub(crate) git_head_cache: Mutex<HashMap<PathBuf, git_head_cache::CachedGitHead>>,
    pub(crate) synced_constitution_digests: Mutex<HashMap<String, String>>,
    pub(crate) now_iso_override: Option<String>,
    pub(crate) home_dir_override: Option<PathBuf>,
    pub(crate) cortex_home_override: Option<PathBuf>,
    pub(crate) scip_cache_watermarks: (u64, u64),
    pub(crate) scip_coordinator: Arc<WorkspaceScipCoordinator<RunScipResponse>>,
    pub(crate) foreground_activity: Arc<ingest_worker::ForegroundActivityTracker>,
    pub(crate) ingest_worker: ingest_worker::TranscriptIngestWorker,
    pub(crate) startup_warmup: backend_ops_scip::StartupNeuralWarmup,
    pub(crate) embedder_mode: crate::neural_embed::EmbedderSelectionMode,
    pub(crate) local_endpoint_verified: AtomicBool,
}

impl CortexCoreBackend {
    pub fn new(engine: Arc<CortexEngine>) -> Self {
        let initial_wal = engine.rcu().load_snapshot().last_wal_seq;
        let foreground_activity = Arc::new(ingest_worker::ForegroundActivityTracker::default());
        let ingest_worker = ingest_worker::TranscriptIngestWorker::with_foreground_tracker(
            Arc::clone(&engine),
            Arc::clone(&foreground_activity),
        );
        Self {
            engine,
            synced_wal_seq: Mutex::new(initial_wal),
            synced_wal_atomic: AtomicU64::new(initial_wal),
            policy_cache: Mutex::new(HashMap::new()),
            adr_uid_cache: Mutex::new(HashMap::new()),
            git_files_cache: Mutex::new(HashMap::new()),
            git_head_cache: Mutex::new(HashMap::new()),
            synced_constitution_digests: Mutex::new(HashMap::new()),
            now_iso_override: None,
            home_dir_override: None,
            cortex_home_override: None,
            scip_cache_watermarks: (SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES),
            scip_coordinator: Arc::new(WorkspaceScipCoordinator::new(DEFAULT_DEBOUNCE_WINDOW)),
            foreground_activity,
            ingest_worker,
            startup_warmup: backend_ops_scip::StartupNeuralWarmup::default(),
            embedder_mode: crate::neural_embed::EmbedderSelectionMode::Auto,
            local_endpoint_verified: AtomicBool::new(false),
        }
    }

    pub fn with_now_iso(engine: Arc<CortexEngine>, now_iso: impl Into<String>) -> Self {
        let mut backend = Self::new(engine);
        backend.now_iso_override = Some(now_iso.into());
        backend
    }

    pub fn with_home_dir(mut self, home_dir: impl Into<PathBuf>) -> Self {
        self.home_dir_override = Some(home_dir.into());
        self
    }

    pub fn with_cortex_home(mut self, cortex_home: impl Into<PathBuf>) -> Self {
        self.cortex_home_override = Some(cortex_home.into());
        self
    }

    pub fn with_scip_cache_watermarks(mut self, high_bytes: u64, target_bytes: u64) -> Self {
        self.scip_cache_watermarks = (high_bytes, target_bytes);
        self
    }

    pub fn with_scip_debounce(mut self, debounce_window: Duration) -> Self {
        self.scip_coordinator = Arc::new(WorkspaceScipCoordinator::new(debounce_window));
        self
    }

    pub fn with_embedder_mode(
        mut self,
        mode: crate::neural_embed::EmbedderSelectionMode,
    ) -> Self {
        self.embedder_mode = mode;
        self
    }

    #[inline]
    pub const fn embedder_mode(&self) -> crate::neural_embed::EmbedderSelectionMode {
        self.embedder_mode
    }

    #[inline]
    pub fn engine(&self) -> &Arc<CortexEngine> {
        &self.engine
    }

    /// Return the immutable `model_id` of the active workspace embedder powering this daemon.
    #[inline]
    pub fn active_model_id(&self) -> &str {
        self.engine.embedder().model_id()
    }

    /// Open a persistent daemon `CortexEngine` wired through the triple-target `neural_embed`
    /// resolver honoring `CORTEX_EMBEDDER=auto|neural|deterministic` (failing closed on invalid
    /// env values or any SHA-256 tamper).
    pub fn open_daemon_engine(
        cortex_home: &Path,
        db_path: &Path,
        code_db_path: Option<&Path>,
        snapshot_path: Option<&Path>,
        snapshot_key_path: Option<&Path>,
        pool_size: usize,
    ) -> Result<CortexEngine, String> {
        let mode = crate::neural_embed::resolve_embedder_selection_mode(None)?;
        let mut emb_opts = crate::neural_embed::EmbedderResolveOptions::for_cortex_home(
            cortex_home.to_path_buf(),
            mode,
        );
        emb_opts.db_parent_dir = db_path.parent().map(Path::to_path_buf);
        let embedder = crate::neural_embed::resolve_workspace_embedder(&emb_opts)?;
        CortexEngine::open_with_embedder(
            db_path,
            code_db_path,
            snapshot_path,
            snapshot_key_path,
            pool_size,
            embedder,
        )
        .map_err(|e| format!("failed opening daemon CortexEngine at {}: {e}", db_path.display()))
    }

    pub fn sync_external_sqlite_wal(&self) -> Result<(), String> {
        let committed_head = {
            let conn = self
                .engine
                .cortex_pool()
                .acquire()
                .map_err(|e| format!("sqlite pool acquire failed: {e}"))?;
            let meta = cortex_core::db::read_cortex_meta(&conn)
                .map_err(|e| format!("read_cortex_meta failed: {e}"))?;
            meta.next_wal_seq.saturating_sub(1)
        };

        // Lock-free fast path when WAL head has not advanced past already-synced snapshot.
        let fast_synced = self
            .synced_wal_atomic
            .load(Ordering::Acquire)
            .max(self.engine.rcu().load_snapshot().last_wal_seq);
        if committed_head <= fast_synced {
            return Ok(());
        }

        // Singleflight WAL replay under mutex WITHOUT holding a SQLite connection across
        // waiting callers or embedding computation (`DF-02a`).
        let mut guard = self.synced_wal_seq.lock().unwrap_or_else(|e| e.into_inner());
        let prev_wal = (*guard).max(self.engine.rcu().load_snapshot().last_wal_seq);
        if committed_head <= prev_wal {
            *guard = prev_wal;
            self.synced_wal_atomic.store(prev_wal, Ordering::Release);
            return Ok(());
        }

        let (delta_nodes, delta_edges, delta_amendments, delta_epistemic_metas) = {
            let conn = self
                .engine
                .cortex_pool()
                .acquire()
                .map_err(|e| format!("sqlite pool acquire failed: {e}"))?;
            let nodes = cortex_core::db::list_nodes_since_wal_seq(&conn, prev_wal)
                .map_err(|e| format!("list_nodes_since_wal_seq failed: {e}"))?;
            let edges = cortex_core::db::list_edges_since_wal_seq(&conn, prev_wal)
                .map_err(|e| format!("list_edges_since_wal_seq failed: {e}"))?;
            let prev_wal_i64 = prev_wal.min(i64::MAX as u64) as i64;
            let amendments =
                cortex_core::db::adr_epistemic_ops::list_adr_amendments_since_wal_seq(
                    &conn,
                    prev_wal_i64,
                )
                .map_err(|e| format!("list_adr_amendments_since_wal_seq failed: {e}"))?;
            let epistemic_metas =
                cortex_core::db::adr_epistemic_ops::list_adr_epistemic_meta_since_wal_seq(
                    &conn,
                    prev_wal_i64,
                )
                .map_err(|e| format!("list_adr_epistemic_meta_since_wal_seq failed: {e}"))?;
            (nodes, edges, amendments, epistemic_metas)
        };

        // Pre-compute embeddings with zero SQLite pool connections held.
        let mut prepared_nodes = Vec::with_capacity(delta_nodes.len());
        for rec in delta_nodes {
            let indexed = cortex_core::rcu::IndexedNode::from_record(&rec);
            let vec_opt = if indexed.is_live_recallable() {
                Some(cortex_core::embed_node_passage(
                    self.engine.embedder().as_ref(),
                    indexed.node_type,
                    &indexed.title,
                    &indexed.body,
                ))
            } else {
                None
            };
            prepared_nodes.push((rec, indexed, vec_opt));
        }

        let conn = self
            .engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("sqlite pool acquire failed: {e}"))?;
        let has_mutations = !prepared_nodes.is_empty()
            || !delta_edges.is_empty()
            || !delta_amendments.is_empty()
            || !delta_epistemic_metas.is_empty();
        for (rec, indexed, vec_opt) in prepared_nodes {
            if let Some(vec) = vec_opt {
                self.engine
                    .rcu()
                    .upsert_node(Some(&conn), indexed, vec, &rec.updated_at)
                    .map_err(|e| format!("rcu upsert_node failed: {e}"))?;
            } else {
                self.engine
                    .rcu()
                    .mark_deprecated_in_namespace(
                        Some(&conn),
                        &rec.namespace,
                        &rec.uid,
                        rec.rowid_id,
                        rec.wal_seq.max(0) as u64,
                        &rec.updated_at,
                    )
                    .map_err(|e| format!("rcu mark_deprecated_in_namespace failed: {e}"))?;
            }
        }
        let edge_clamped = self.engine.rcu().apply_edge_mutations(&delta_edges);
        for amend_rec in delta_amendments {
            self.engine.rcu().apply_amendment_mutation(&amend_rec);
        }
        for meta_rec in delta_epistemic_metas {
            self.engine.rcu().apply_epistemic_meta_mutation(&meta_rec);
        }
        let wal_clamped = self.engine.rcu().advance_wal_seq_checked(committed_head);
        if has_mutations && (edge_clamped || wal_clamped) {
            self.engine.cache().clear_recall_responses();
        }
        if self.engine.rcu().load_snapshot().delta.active_count()
            >= (cortex_core::DELTA_OVERLAY_CAPACITY * 3) / 4
        {
            let _ = self
                .engine
                .rcu()
                .compact(Some(&conn))
                .map_err(|e| format!("rcu compact failed: {e}"))?;
        }
        let final_wal = committed_head.max(self.engine.rcu().load_snapshot().last_wal_seq);
        *guard = final_wal;
        self.synced_wal_atomic.store(final_wal, Ordering::Release);
        Ok(())
    }

    fn sync_workspace_constitution_with_digest(
        &self,
        authorized_namespace: &str,
        repo_constitution: &cortex_core::Constitution,
        from_disk: bool,
        digest_override: Option<&str>,
    ) -> Result<(), String> {
        if !from_disk {
            return Ok(());
        }
        let digest = match digest_override {
            Some(d) => d.to_string(),
            None => repo_constitution.canonical_blake3(),
        };
        let mut guard = self
            .synced_constitution_digests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.get(authorized_namespace).map(String::as_str) == Some(digest.as_str()) {
            return Ok(());
        }

        self.sync_external_sqlite_wal()?;
        let now_iso = self
            .now_iso_override
            .clone()
            .unwrap_or_else(monotonic_iso8601_utc);
        cortex_core::sync_constitution_axioms_into_store(
            self.engine.cortex_pool(),
            self.engine.rcu(),
            self.engine.embedder().as_ref(),
            authorized_namespace,
            repo_constitution,
            &now_iso,
        )
        .map_err(|e| format!("constitution axiom sync failed: {e}"))?;

        if guard.len() >= MAX_POLICY_CACHE_WORKSPACES
            && !guard.contains_key(authorized_namespace)
        {
            guard.clear();
        }
        guard.insert(authorized_namespace.to_string(), digest);
        Ok(())
    }

    /// Hot-sync verified `_genesis/constitution.yaml` axioms into SQLite + `RcuIndex` when
    /// `from_disk` is true and the workspace constitution digest changed (`DF-314-16`).
    #[allow(dead_code)]
    pub(crate) fn sync_workspace_constitution_if_needed(
        &self,
        authorized_namespace: &str,
        repo_constitution: &cortex_core::Constitution,
        from_disk: bool,
    ) -> Result<(), String> {
        self.sync_workspace_constitution_with_digest(
            authorized_namespace,
            repo_constitution,
            from_disk,
            None,
        )
    }

    pub(crate) fn sync_verified_bundle_constitution(
        &self,
        authorized_namespace: &str,
        bundle: &VerifiedWorkspaceBundle,
    ) -> Result<(), String> {
        self.sync_workspace_constitution_with_digest(
            authorized_namespace,
            &bundle.effective_constitution,
            bundle.constitution_on_disk,
            bundle.repo_constitution_blake3.as_deref(),
        )
    }

    /// Verify `policy.lock.json`, hot-sync `_genesis/constitution.yaml` if present on disk,
    /// and compute the effective Tier-1 repository SCIP sensitivity ceiling (`ADR-0013`, `DF-314-16`).
    pub(crate) fn resolve_verified_repo_scip_ceiling_and_sync_constitution(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        egress_mode_opt: Option<&str>,
    ) -> Result<cortex_core::Sensitivity, String> {
        let bundle =
            self.load_verified_workspace_bundle_full(workspace_root, egress_mode_opt, false)?;
        self.sync_verified_bundle_constitution(authorized_namespace, &bundle)?;
        Ok(cortex_core::effective_repo_scip_ceiling(
            Some(&bundle.effective_constitution),
            bundle.policy_lock.as_ref(),
        ))
    }

    /// Verify `policy.lock.json` and hot-sync `_genesis/constitution.yaml` into `authorized_namespace`
    /// (failing closed if `policy.lock.json` verification fails, and no-oping when absent on disk).
    pub(crate) fn sync_verified_workspace_constitution(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
    ) -> Result<(), String> {
        let bundle = self.load_verified_workspace_bundle_full(workspace_root, None, false)?;
        self.sync_verified_bundle_constitution(authorized_namespace, &bundle)
    }

    /// Best-effort verified startup sync for the daemon's initial working directory (`DF-314-16`).
    /// Never syncs if `policy.lock.json` verification fails or `_genesis/constitution.yaml` is absent.
    pub(crate) fn maybe_sync_startup_workspace(&self, workspace_root: &Path) {
        let ns = crate::commands::common::compute_workspace_namespace_readonly(workspace_root);
        let _ = self.sync_verified_workspace_constitution(workspace_root, &ns);
    }
}

pub type GitTokenResolver =
    dyn Fn(&Path) -> io::Result<(PathBuf, PathBuf)> + Send + Sync + 'static;

#[derive(Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub launchd_socket_name: Option<String>,
    pub systemd_notify: bool,
    pub local_endpoint_verified: bool,
    pub expected_version: String,
    pub expected_build_hash: String,
    pub code_db_sub_budget: Duration,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket_path: crate::ipc::resolve_default_socket_path(),
            launchd_socket_name: None,
            systemd_notify: false,
            local_endpoint_verified: false,
            expected_version: PROTOCOL_VERSION.to_string(),
            expected_build_hash: compute_binary_build_hash().to_string(),
            // Hard abort ceiling for per-query SCIP SQLite work (armed after query embedding).
            // Gives cold PathStatsLruCache skip-scans headroom while warm queries stay well below
            // the 15 ms P95 latency SLO.
            code_db_sub_budget: Duration::from_millis(40),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    pub canonical_workspace_root: PathBuf,
    pub bound_namespace: String,
    pub effective_egress_mode: &'static str,
    pub origin_trace_id: Option<String>,
    pub peer_pid: Option<u32>,
    pub peer_privilege_verified: bool,
    pub peer_tier: crate::ipc::peer_process::PeerAncestryTier,
}

impl AuthenticatedSession {
    #[inline]
    pub fn is_subagent(&self) -> bool {
        self.origin_trace_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
    }

    /// Tier-A human-only authority and privileged daemon control gate (`ADR-20261222-29EB87`).
    #[inline]
    pub fn allows_tier_a_human_admin(&self) -> bool {
        self.peer_privilege_verified
            && matches!(
                self.peer_tier,
                crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent
            )
            && !self.is_subagent()
    }

    /// Tier-C `PROVISIONAL`-only workspace-bound agent input gate (`ADR-20261222-29EB87`).
    #[inline]
    pub fn allows_tier_c_provisional_input(&self) -> bool {
        !self.is_subagent()
            && matches!(
                self.peer_tier,
                crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent
                    | crate::ipc::peer_process::PeerAncestryTier::CleanEnvOrphan { .. }
            )
    }
}

pub struct DaemonState {
    pub config: DaemonConfig,
    pub backend: Arc<dyn RecallBackend>,
    pub git_resolver: Arc<GitTokenResolver>,
    pub started_at: Instant,
    pub shutdown_flag: Arc<AtomicBool>,
    pub session_dedup: SessionDedupCache,
    /// Caps concurrent heavy compute/neural RPCs strictly below `max_tokio_blocking_threads`
    /// so lightweight `HELLO`, `Status`, `RequestAccess`, and `Shutdown` frames never starve.
    pub heavy_rpc_semaphore: Arc<tokio::sync::Semaphore>,
}

impl DaemonState {
    pub fn new(
        config: DaemonConfig,
        backend: Arc<dyn RecallBackend>,
        git_resolver: Arc<GitTokenResolver>,
    ) -> Self {
        Self {
            config,
            backend,
            git_resolver,
            started_at: Instant::now(),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            session_dedup: SessionDedupCache::new(),
            heavy_rpc_semaphore: Arc::new(tokio::sync::Semaphore::new(12)),
        }
    }

    pub fn with_cortex_engine(config: DaemonConfig, engine: Arc<CortexEngine>) -> Self {
        Self::new(
            config,
            Arc::new(CortexCoreBackend::new(engine)),
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ug03_serve_extract_utterances_unifies_strict_user_only_jsonl_filtering() {
        let delta = [
            r#"{"role":"user","content":"Always parameterize SQL queries."}"#,
            r#"{"type":"USER_INPUT","content":"Never bypass O_NOFOLLOW checks."}"#,
            r#"{"role":"human","text":"Require explicit timeouts on IPC calls."}"#,
            r#"{"role":"assistant","content":"Sure, I will parameterize SQL queries."}"#,
            r#"{"role":"model","content":"Model completion text must drop."}"#,
            r#"{"role":"tool","content":"cargo test output must drop."}"#,
            r#"{"role":"system","content":"System instructions must drop."}"#,
            r#"{"source":"SYSTEM","role":"user","content":"System-sourced text must drop."}"#,
            r#"{"content":"Unattributed line without role must drop."}"#,
            r#"raw unparseable line must never be forwarded to ugate"#,
            r#"{"role":"user","content":"unterminated"#,
        ]
        .join("\n");

        let from_serve = extract_utterances_from_jsonl_delta(&delta);
        let from_agy = crate::harnesses::agy_transcript::extract_transcript_utterances(&delta);
        assert_eq!(from_serve, from_agy);
        assert_eq!(
            from_serve,
            vec![
                "Always parameterize SQL queries.",
                "Never bypass O_NOFOLLOW checks.",
                "Require explicit timeouts on IPC calls.",
            ]
        );
    }

    #[test]
    fn df314_16_startup_steelman_and_socratic_hot_sync_constitution_and_respect_policy_lock() {
        use cortex_core::policy_ratchet::{
            PolicyControls, PolicyTemplateKind, compute_policy_lock, write_policy_lock_nofollow,
        };
        use cortex_core::Constitution;
        use std::fs;

        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-serve-df314-16-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let ch = base.join("ch");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let startup_ns = crate::commands::common::compute_workspace_namespace_readonly(&ws_canon);

        let mut c = Constitution::default_profile();
        c.write_to_workspace_nofollow(&ws_canon).unwrap();

        let engine = Arc::new(CortexEngine::open_in_memory().expect("open in-memory engine"));
        let backend = CortexCoreBackend::new(engine).with_cortex_home(&ch);

        // 1. Startup sync seeds all 3 axioms from `_genesis/constitution.yaml` into computed workspace ns.
        backend.maybe_sync_startup_workspace(&ws_canon);
        assert_eq!(backend.active_node_count(&startup_ns).unwrap(), 3);

        // 2. Remove `AX-002` on disk -> `exec_steelman` hot-syncs immediately (active_count=2).
        c.axioms.retain(|a| a.id != "AX-002");
        c.write_to_workspace_nofollow(&ws_canon).unwrap();
        let _ = backend
            .exec_steelman(
                &ws_canon,
                &startup_ns,
                "cloud_llm",
                &SteelmanRequest {
                    decision_summary: "Switch payment retries to async queue".to_string(),
                    reversibility: "one_way_door".to_string(),
                    namespace: None,
                    changed_files: Vec::new(),
                    draft_adr_path: None,
                },
            )
            .expect("steelman hot-sync");
        assert_eq!(backend.active_node_count(&startup_ns).unwrap(), 2);

        // 3. Remove `AX-003` on disk -> `exec_socratic` hot-syncs immediately (active_count=1).
        c.axioms.retain(|a| a.id != "AX-003");
        c.write_to_workspace_nofollow(&ws_canon).unwrap();
        let _ = backend
            .exec_socratic(
                &ws_canon,
                &startup_ns,
                "strictly_local",
                &SocraticRequest {
                    concept: "Rust protocol design".to_string(),
                    scip_symbol_opt: None,
                    namespace: None,
                },
            )
            .expect("socratic hot-sync");
        assert_eq!(backend.active_node_count(&startup_ns).unwrap(), 1);

        // 4. Tampered `policy.lock.json` blocks startup sync on a fresh backend (0 axioms synced).
        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let lock = compute_policy_lock(&ws_canon, &controls, &["org:test".into()]).unwrap();
        write_policy_lock_nofollow(&ws_canon, &lock).unwrap();
        c.axioms[0].statement = "Tampered unsealed statement.".to_string();
        c.write_to_workspace_nofollow(&ws_canon).unwrap();

        let fresh_engine = Arc::new(CortexEngine::open_in_memory().expect("open fresh engine"));
        let fresh_backend = CortexCoreBackend::new(fresh_engine).with_cortex_home(&ch);
        fresh_backend.maybe_sync_startup_workspace(&ws_canon);
        assert_eq!(fresh_backend.active_node_count(&startup_ns).unwrap(), 0);

        let _ = fs::remove_dir_all(&base);
    }
}
