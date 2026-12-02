//! `cortex serve` UDS daemon types, monotonic UTC timestamps, WAL catch-up backend,
//! bounded `SessionDedupCache` (`<= 512`), and lifecycle re-exports (§5.2 & §5.3, `AC-01.4`).

#![forbid(unsafe_code)]

mod backend_ops;
mod backend_ops_scip;
pub mod lifecycle;
pub mod rpc_admin;
pub mod rpc_handlers;
pub mod session_dedup;

pub use lifecycle::{acquire_daemon_listener, serve_with_listener, validate_hello_frame};
pub use session_dedup::{derive_session_nonce_hex, SessionDedupCache, MAX_SESSION_DEDUP_ENTRIES};

use crate::ipc::{
    compute_binary_build_hash, IngestTranscriptRequest, IngestTranscriptResponse, RunScipRequest,
    RunScipResponse, SocraticRequest, SocraticResponse, SteelmanRequest, SteelmanResponse,
    TeachRuleRequest, TeachRuleResponse, PROTOCOL_VERSION,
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
}

#[derive(Debug, Clone, Default)]
pub struct BackendRecallOutput {
    pub envelope: RecallEnvelopeData,
    pub code_db_latency_us: u64,
    pub node_wal_seqs: HashMap<String, u64>,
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

    fn as_cortex_backend(&self) -> Option<&CortexCoreBackend> {
        None
    }

    fn on_graceful_shutdown(&self) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileStatFingerprint {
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
    pub packs: Arc<Vec<cortex_core::CortexPack>>,
}

pub(crate) const MAX_POLICY_CACHE_WORKSPACES: usize = 64;

pub struct CortexCoreBackend {
    pub(crate) engine: Arc<CortexEngine>,
    pub(crate) synced_wal_seq: Mutex<u64>,
    pub(crate) synced_wal_atomic: AtomicU64,
    pub(crate) policy_cache: Mutex<HashMap<(PathBuf, PathBuf), CachedWorkspacePolicyBundle>>,
    pub(crate) now_iso_override: Option<String>,
    pub(crate) home_dir_override: Option<PathBuf>,
    pub(crate) cortex_home_override: Option<PathBuf>,
    pub(crate) scip_cache_watermarks: (u64, u64),
    pub(crate) scip_coordinator: Arc<WorkspaceScipCoordinator<RunScipResponse>>,
    pub(crate) embedder_mode: crate::neural_embed::EmbedderSelectionMode,
}

impl CortexCoreBackend {
    pub fn new(engine: Arc<CortexEngine>) -> Self {
        let initial_wal = engine.rcu().load_snapshot().last_wal_seq;
        Self {
            engine,
            synced_wal_seq: Mutex::new(initial_wal),
            synced_wal_atomic: AtomicU64::new(initial_wal),
            policy_cache: Mutex::new(HashMap::new()),
            now_iso_override: None,
            home_dir_override: None,
            cortex_home_override: None,
            scip_cache_watermarks: (SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES),
            scip_coordinator: Arc::new(WorkspaceScipCoordinator::new(DEFAULT_DEBOUNCE_WINDOW)),
            embedder_mode: crate::neural_embed::EmbedderSelectionMode::Auto,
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

        let (delta_nodes, delta_edges) = {
            let conn = self
                .engine
                .cortex_pool()
                .acquire()
                .map_err(|e| format!("sqlite pool acquire failed: {e}"))?;
            let nodes = cortex_core::db::list_nodes_since_wal_seq(&conn, prev_wal)
                .map_err(|e| format!("list_nodes_since_wal_seq failed: {e}"))?;
            let edges = cortex_core::db::list_edges_since_wal_seq(&conn, prev_wal)
                .map_err(|e| format!("list_edges_since_wal_seq failed: {e}"))?;
            (nodes, edges)
        };

        // Pre-compute embeddings with zero SQLite pool connections held.
        let mut prepared_nodes = Vec::with_capacity(delta_nodes.len());
        for rec in delta_nodes {
            let indexed = cortex_core::rcu::IndexedNode::from_record(&rec);
            let vec_opt = if indexed.is_live_recallable() {
                Some(
                    self.engine
                        .embedder()
                        .embed_passage(&indexed.title, &indexed.body),
                )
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
        for edge_rec in delta_edges {
            self.engine.rcu().apply_edge_mutation(&edge_rec);
        }
        self.engine.rcu().advance_wal_seq(committed_head);
        if self.engine.rcu().load_snapshot().delta.active_count()
            >= (cortex_core::DELTA_OVERLAY_CAPACITY * 3) / 4
        {
            let _ = self
                .engine
                .rcu()
                .compact(Some(&conn))
                .map_err(|e| format!("rcu compact failed: {e}"))?;
        }
        *guard = committed_head;
        self.synced_wal_atomic
            .store(committed_head, Ordering::Release);
        Ok(())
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
            code_db_sub_budget: Duration::from_millis(15),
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
}

impl AuthenticatedSession {
    #[inline]
    pub fn is_subagent(&self) -> bool {
        self.origin_trace_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
    }
}

pub struct DaemonState {
    pub config: DaemonConfig,
    pub backend: Arc<dyn RecallBackend>,
    pub git_resolver: Arc<GitTokenResolver>,
    pub started_at: Instant,
    pub shutdown_flag: Arc<AtomicBool>,
    pub session_dedup: SessionDedupCache,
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
}
