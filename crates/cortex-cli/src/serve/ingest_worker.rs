//! Bounded coalesced background worker for passive `Stop` transcript U-Gate ingestion.
//!
//! Coalesces repeated `Stop` notifications by `(namespace, conversation_id)` inside a bounded map
//! (`<= 64` total, `<= 8` per namespace), re-opens each transcript via strict BOLA confinement,
//! runs Stage 5 dedup + neural E5 + `DecisionHead` + `route_ugate_v2` on a single dedicated worker
//! thread (`2 MiB` stack), commits the byte watermark only after ingestion succeeds, and drains
//! cleanly before daemon shutdown compaction/snapshot persistence.

#![forbid(unsafe_code)]

use crate::harnesses::agy_transcript::{
    open_verified_antigravity_transcript_for_conversation_with_path,
    read_and_extract_antigravity_utterances_from_file,
};
use crate::harnesses::transcript_sync::{
    open_verified_harness_transcript, parse_harness_discriminator,
    read_and_extract_verified_transcript_turn,
};
use crate::ipc::IngestTranscriptResponse;
use cortex_core::db::ShadowUpsertOutcome;
use cortex_core::{CortexEngine, IngestOrigin, UGateIngestOutcome, UGateV2Decision};
pub(crate) use crate::runtime_init::ForegroundActivityTracker;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(crate) const MAX_PENDING_INGEST_JOBS_TOTAL: usize = 64;
pub(crate) const MAX_PENDING_INGEST_JOBS_PER_NS: usize = 8;
pub(crate) const INGEST_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const BACKGROUND_YIELD_SLICE: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub(crate) struct PendingIngestJob {
    pub(crate) workspace_root: Option<PathBuf>,
    pub(crate) authorized_namespace: String,
    pub(crate) conversation_id: String,
    pub(crate) transcript_path: String,
    pub(crate) harness: Option<String>,
    pub(crate) origin_trace_id: Option<String>,
    pub(crate) home_dir: PathBuf,
    pub(crate) now_iso: String,
}

#[inline]
fn has_non_empty_origin_trace(origin: Option<&str>) -> bool {
    origin.map(str::trim).is_some_and(|s| !s.is_empty())
}

/// Tally per-sentence U-Gate v2 outcomes into [`IngestTranscriptResponse`] counters.
pub(crate) fn tally_ugate_outcomes(
    outcomes: &[UGateIngestOutcome],
    resp: &mut IngestTranscriptResponse,
) {
    for oc in outcomes {
        resp.parsed_sentences += 1;
        resp.shadow_q8_decode_skips = resp
            .shadow_q8_decode_skips
            .saturating_add(oc.shadow_q8_decode_skips);
        match &oc.decision {
            UGateV2Decision::DropNoise { reason, .. } => {
                resp.dropped_count += 1;
                if *reason == "neural_e5_unavailable" {
                    resp.neural_unavailable_dropped += 1;
                } else if reason.starts_with("decision_head") {
                    resp.decision_head_dropped += 1;
                } else {
                    resp.prefilter_dropped += 1;
                }
            }
            UGateV2Decision::DropDuplicate { .. } => {
                resp.dropped_count += 1;
                resp.duplicate_dropped += 1;
            }
            UGateV2Decision::ShadowStage { .. } => {
                if oc.stage_error.is_some() {
                    resp.dropped_count += 1;
                    resp.shadow_stage_errors += 1;
                } else {
                    match oc.shadow_outcome {
                        Some(ShadowUpsertOutcome::SubagentQuarantined) => {
                            resp.dropped_count += 1;
                            resp.subagent_quarantined += 1;
                        }
                        Some(ShadowUpsertOutcome::DuplicateSameSession { .. }) => {
                            resp.dropped_count += 1;
                            resp.duplicate_dropped += 1;
                        }
                        Some(ShadowUpsertOutcome::SkippedCapFull) | None => {
                            resp.dropped_count += 1;
                        }
                        Some(
                            ShadowUpsertOutcome::Inserted { .. }
                            | ShadowUpsertOutcome::Corroborated { .. }
                            | ShadowUpsertOutcome::PromotedToHitl { .. },
                        ) => {
                            resp.accepted_count += 1;
                            resp.shadow_staged += 1;
                        }
                    }
                }
            }
            UGateV2Decision::EscalateConflict { .. } => {
                if oc.stage_error.is_some() {
                    resp.dropped_count += 1;
                    resp.shadow_stage_errors += 1;
                } else {
                    match oc.shadow_outcome {
                        Some(ShadowUpsertOutcome::SubagentQuarantined) => {
                            resp.dropped_count += 1;
                            resp.subagent_quarantined += 1;
                        }
                        None => {
                            resp.accepted_count += 1;
                            resp.escalated_conflict += 1;
                        }
                        Some(_) => {
                            resp.dropped_count += 1;
                        }
                    }
                }
            }
        }
    }
}

fn resolve_effective_watermark_for_path(
    engine: &CortexEngine,
    conversation_id: &str,
    namespace: &str,
    canonical_path: &str,
) -> Result<u64, String> {
    let conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| format!("failed acquiring SQLite connection for watermark read: {e}"))?;
    let stored =
        cortex_core::db::get_transcript_watermark_with_path(&conn, conversation_id, namespace)
            .map_err(|e| format!("get_transcript_watermark_with_path failed: {e}"))?;
    match stored {
        Some((stored_path, off)) => {
            if !stored_path.is_empty()
                && !canonical_path.is_empty()
                && stored_path != canonical_path
            {
                let stored_canon = std::fs::canonicalize(&stored_path)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or(stored_path);
                if stored_canon != canonical_path {
                    return Ok(0);
                }
            }
            Ok(off.max(0) as u64)
        }
        None => Ok(0),
    }
}

struct ExtractedServerTurn {
    utterances: Vec<String>,
    saved_offset: u64,
    next_watermark: u64,
    canonical_path: String,
    oversized_lines_skipped: usize,
}

enum ServerTranscriptSource {
    Harness(crate::harnesses::transcript_sync::VerifiedTranscriptHandle),
    LegacyAgy(std::fs::File, PathBuf),
    LegacyGemini,
}

fn open_verified_server_transcript(
    raw_tp: &std::path::Path,
    harness_opt: Option<&str>,
    home_dir: &std::path::Path,
    workspace_root: Option<&std::path::Path>,
    conversation_id: &str,
    allow_legacy_gemini: bool,
) -> Result<ServerTranscriptSource, String> {
    if let Some(raw_harness) = harness_opt {
        let harness = parse_harness_discriminator(raw_harness).ok_or_else(|| {
            format!("PermissionDenied: unknown transcript harness discriminator `{raw_harness}`")
        })?;
        let handle = open_verified_harness_transcript(
            harness,
            raw_tp,
            home_dir,
            workspace_root,
            conversation_id,
        )
        .map_err(|e| {
            format!(
                "PermissionDenied: verified {} server transcript open failed: {e}",
                harness.as_str()
            )
        })?;
        return Ok(ServerTranscriptSource::Harness(handle));
    }
    match open_verified_antigravity_transcript_for_conversation_with_path(
        raw_tp,
        home_dir,
        conversation_id,
    ) {
        Ok((file, canon)) => Ok(ServerTranscriptSource::LegacyAgy(file, canon)),
        Err(agy_err) if allow_legacy_gemini => {
            cortex_core::open_verified_gemini_transcript(raw_tp, home_dir).map_err(|gem_err| {
                format!(
                    "PermissionDenied: verified server transcript open/ingest failed (agy: {agy_err}; gemini: {gem_err})"
                )
            })?;
            Ok(ServerTranscriptSource::LegacyGemini)
        }
        Err(agy_err) => Err(format!(
            "PermissionDenied: verified antigravity transcript open failed: {agy_err}"
        )),
    }
}

fn extract_verified_server_turn(
    engine: &CortexEngine,
    source: ServerTranscriptSource,
    workspace_root: Option<&std::path::Path>,
    conversation_id: &str,
    authorized_namespace: &str,
) -> Result<ExtractedServerTurn, String> {
    match source {
        ServerTranscriptSource::Harness(mut handle) => {
            let canon = handle.canonical_path.to_string_lossy().into_owned();
            let saved_offset = resolve_effective_watermark_for_path(
                engine,
                conversation_id,
                authorized_namespace,
                &canon,
            )?;
            let turn = read_and_extract_verified_transcript_turn(
                &mut handle,
                saved_offset,
                workspace_root,
            )?;
            Ok(ExtractedServerTurn {
                utterances: turn.utterances,
                saved_offset,
                next_watermark: turn.next_watermark,
                canonical_path: canon,
                oversized_lines_skipped: turn.oversized_lines_skipped,
            })
        }
        ServerTranscriptSource::LegacyAgy(mut file, canon_path) => {
            let canon = canon_path.to_string_lossy().into_owned();
            let saved_offset = resolve_effective_watermark_for_path(
                engine,
                conversation_id,
                authorized_namespace,
                &canon,
            )?;
            let (utterances, next_watermark, oversized_lines_skipped) =
                read_and_extract_antigravity_utterances_from_file(&mut file, saved_offset)
                    .map_err(|e| format!("bounded server transcript read failed: {e}"))?;
            Ok(ExtractedServerTurn {
                utterances,
                saved_offset,
                next_watermark,
                canonical_path: canon,
                oversized_lines_skipped,
            })
        }
        ServerTranscriptSource::LegacyGemini => Err(
            "internal error: LegacyGemini must be routed via ingest_gemini_transcript_incremental"
                .to_string(),
        ),
    }
}

/// Re-open a queued transcript via strict BOLA, run U-Gate v2 ingestion across all delta
/// utterances (yielding between utterances when foreground RPCs are active), and commit the byte
/// watermark strictly after ingestion finishes.
fn run_queued_ingest_job_yielding(
    engine: &CortexEngine,
    job: &PendingIngestJob,
    foreground: Option<&ForegroundActivityTracker>,
    abort_flag: Option<&AtomicBool>,
) -> Result<IngestTranscriptResponse, String> {
    // AC-06.1 defense in depth: fail closed before opening transcripts or committing watermarks
    // whenever a queued job carries a non-empty subagent `origin_trace_id`.
    if has_non_empty_origin_trace(job.origin_trace_id.as_deref()) {
        return Ok(IngestTranscriptResponse {
            subagent_quarantined: 1,
            ..IngestTranscriptResponse::default()
        });
    }
    if !engine.embedder().is_neural_e5() {
        return Ok(IngestTranscriptResponse::default());
    }
    let raw_tp = std::path::Path::new(&job.transcript_path);
    let source = open_verified_server_transcript(
        raw_tp,
        job.harness.as_deref(),
        &job.home_dir,
        job.workspace_root.as_deref(),
        &job.conversation_id,
        false,
    )?;
    let turn = extract_verified_server_turn(
        engine,
        source,
        job.workspace_root.as_deref(),
        &job.conversation_id,
        &job.authorized_namespace,
    )?;

    let mut resp = IngestTranscriptResponse {
        parsed_utterances: turn.utterances.len(),
        oversized_lines_skipped: turn.oversized_lines_skipped,
        watermarked_offset: turn.next_watermark,
        ..IngestTranscriptResponse::default()
    };
    for utt in turn.utterances {
        if abort_flag.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Err("transcript ingest aborted on daemon shutdown".to_string());
        }
        if let Some(fg) = foreground {
            fg.wait_while_busy(BACKGROUND_YIELD_SLICE, abort_flag);
        }
        if abort_flag.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Err("transcript ingest aborted on daemon shutdown".to_string());
        }
        let outcomes = engine
            .ingest_ugate_text_block(
                &job.authorized_namespace,
                &utt,
                &job.conversation_id,
                IngestOrigin::AutoIngestHook,
                job.origin_trace_id.as_deref(),
                &job.now_iso,
            )
            .map_err(|e| format!("ingest_ugate_text_block failed: {e}"))?;
        tally_ugate_outcomes(&outcomes, &mut resp);
    }

    let conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| format!("failed acquiring SQLite connection for watermark commit: {e}"))?;
    cortex_core::db::upsert_transcript_watermark(
        &conn,
        &job.conversation_id,
        &job.authorized_namespace,
        &turn.canonical_path,
        turn.next_watermark as i64,
        &job.now_iso,
    )
    .map_err(|e| format!("upsert_transcript_watermark failed: {e}"))?;
    Ok(resp)
}

pub(crate) struct ExecIngestContext<'a> {
    pub(crate) engine: &'a CortexEngine,
    pub(crate) worker: &'a TranscriptIngestWorker,
    pub(crate) home_dir: &'a std::path::Path,
    pub(crate) now_iso: &'a str,
    pub(crate) workspace_root: Option<&'a std::path::Path>,
    pub(crate) authorized_namespace: &'a str,
    pub(crate) origin_trace_id: Option<&'a str>,
}

/// Execute `IngestTranscript` with synchronous BOLA open, immediate `!is_neural_e5() || is_subagent`
/// short-circuit (0 file-body reads / 0 writes), delta parse, and Stage 2–4 prefilter; commits
/// immediately when 0 sentences survive prefilter, or enqueues onto `worker` when `req.async_ack`
/// is requested and the bounded coalescing queue has capacity.
pub(crate) fn exec_ingest_transcript_impl(
    ctx: &ExecIngestContext<'_>,
    req: &crate::ipc::IngestTranscriptRequest,
) -> Result<IngestTranscriptResponse, String> {
    let engine = ctx.engine;
    let worker = ctx.worker;
    let home_dir = ctx.home_dir;
    let now_iso = ctx.now_iso;
    let workspace_root = ctx.workspace_root;
    let authorized_namespace = ctx.authorized_namespace;
    let origin_trace_id = ctx.origin_trace_id;

    let raw_tp = std::path::Path::new(&req.transcript_path);
    let is_subagent = origin_trace_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some();

    let source = open_verified_server_transcript(
        raw_tp,
        req.harness.as_deref(),
        home_dir,
        workspace_root,
        &req.conversation_id,
        true,
    )?;

    if matches!(source, ServerTranscriptSource::LegacyGemini) {
        let sid_opt = Some(req.conversation_id.as_str()).filter(|s| !s.trim().is_empty());
        let (delta, outcomes) = engine
            .ingest_gemini_transcript_incremental(
                raw_tp,
                Some(home_dir),
                sid_opt,
                authorized_namespace,
                cortex_core::Sensitivity::LocalOnly,
                origin_trace_id,
                now_iso,
            )
            .map_err(|gem_err| {
                format!("PermissionDenied: verified server transcript open/ingest failed (gemini: {gem_err})")
            })?;
        let mut resp = IngestTranscriptResponse {
            watermarked_offset: delta.next_watermark,
            ..IngestTranscriptResponse::default()
        };
        tally_ugate_outcomes(&outcomes, &mut resp);
        return Ok(resp);
    }

    if !engine.embedder().is_neural_e5() || is_subagent {
        let canon_str = match &source {
            ServerTranscriptSource::Harness(h) => h.canonical_path.to_string_lossy().into_owned(),
            ServerTranscriptSource::LegacyAgy(_, p) => p.to_string_lossy().into_owned(),
            ServerTranscriptSource::LegacyGemini => String::new(),
        };
        let saved_offset = resolve_effective_watermark_for_path(
            engine,
            &req.conversation_id,
            authorized_namespace,
            &canon_str,
        )?;
        return Ok(IngestTranscriptResponse {
            accepted_count: 0,
            dropped_count: 0,
            watermarked_offset: saved_offset,
            neural_unavailable_dropped: usize::from(!engine.embedder().is_neural_e5()),
            subagent_quarantined: usize::from(is_subagent),
            ..IngestTranscriptResponse::default()
        });
    }

    let turn = extract_verified_server_turn(
        engine,
        source,
        workspace_root,
        &req.conversation_id,
        authorized_namespace,
    )?;
    let utterances = turn.utterances;
    let saved_offset = turn.saved_offset;
    let next_offset = turn.next_watermark;
    let canonical_path_str = turn.canonical_path;
    let oversized_lines_skipped = turn.oversized_lines_skipped;

    let parsed_utterances = utterances.len();
    let (parsed_sentences, surviving_sentences, prefilter_dropped) =
        cortex_core::count_prefilter_surviving_sentences(&utterances);

    // Fast path: zero sentences survived Stages 2–4 prefiltering -> commit watermark immediately (0 E5).
    if surviving_sentences == 0 {
        if next_offset != saved_offset {
            let conn = engine
                .cortex_pool()
                .acquire()
                .map_err(|e| format!("failed acquiring SQLite connection for watermark: {e}"))?;
            cortex_core::db::upsert_transcript_watermark(
                &conn,
                &req.conversation_id,
                authorized_namespace,
                &canonical_path_str,
                next_offset as i64,
                now_iso,
            )
            .map_err(|e| format!("upsert_transcript_watermark failed: {e}"))?;
        }
        return Ok(IngestTranscriptResponse {
            accepted_count: 0,
            dropped_count: prefilter_dropped,
            watermarked_offset: next_offset,
            queued: false,
            parsed_utterances,
            parsed_sentences,
            oversized_lines_skipped,
            prefilter_dropped,
            ..IngestTranscriptResponse::default()
        });
    }

    // Async Stop hook fast-ACK: enqueue onto coalesced single worker thread (watermark commits post-ingest).
    if req.async_ack {
        let job = PendingIngestJob {
            workspace_root: workspace_root.map(std::path::Path::to_path_buf),
            authorized_namespace: authorized_namespace.to_string(),
            conversation_id: req.conversation_id.clone(),
            transcript_path: req.transcript_path.clone(),
            harness: req
                .harness
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            origin_trace_id: origin_trace_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            home_dir: home_dir.to_path_buf(),
            now_iso: now_iso.to_string(),
        };
        if worker.enqueue(job) {
            return Ok(IngestTranscriptResponse {
                accepted_count: 0,
                dropped_count: prefilter_dropped,
                watermarked_offset: saved_offset,
                queued: true,
                parsed_utterances,
                parsed_sentences,
                oversized_lines_skipped,
                prefilter_dropped,
                ..IngestTranscriptResponse::default()
            });
        }
    }

    let mut resp = IngestTranscriptResponse {
        parsed_utterances,
        oversized_lines_skipped,
        watermarked_offset: next_offset,
        ..IngestTranscriptResponse::default()
    };
    for utt in utterances {
        let outcomes = engine
            .ingest_ugate_text_block(
                authorized_namespace,
                &utt,
                &req.conversation_id,
                IngestOrigin::AutoIngestHook,
                origin_trace_id,
                now_iso,
            )
            .map_err(|e| format!("ingest_ugate_text_block failed: {e}"))?;
        tally_ugate_outcomes(&outcomes, &mut resp);
    }
    let conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| format!("failed acquiring SQLite connection for watermark: {e}"))?;
    cortex_core::db::upsert_transcript_watermark(
        &conn,
        &req.conversation_id,
        authorized_namespace,
        &canonical_path_str,
        next_offset as i64,
        now_iso,
    )
    .map_err(|e| format!("upsert_transcript_watermark failed: {e}"))?;
    Ok(resp)
}

#[derive(Default)]
struct IngestQueueState {
    pending: HashMap<(String, String), PendingIngestJob>,
    order: VecDeque<(String, String)>,
    in_flight: bool,
    shutting_down: bool,
    abort_remaining: bool,
}

impl IngestQueueState {
    fn try_enqueue(&mut self, job: PendingIngestJob) -> bool {
        if self.shutting_down || has_non_empty_origin_trace(job.origin_trace_id.as_deref()) {
            return false;
        }
        let key = (job.authorized_namespace.clone(), job.conversation_id.clone());
        if let Some(existing) = self.pending.get_mut(&key) {
            *existing = job;
            return true;
        }
        if self.pending.len() >= MAX_PENDING_INGEST_JOBS_TOTAL {
            return false;
        }
        let ns_count = self
            .pending
            .keys()
            .filter(|(ns, _)| *ns == key.0)
            .count();
        if ns_count >= MAX_PENDING_INGEST_JOBS_PER_NS {
            return false;
        }
        self.pending.insert(key.clone(), job);
        self.order.push_back(key);
        true
    }

    fn pop_next(&mut self) -> Option<PendingIngestJob> {
        while let Some(key) = self.order.pop_front() {
            if let Some(job) = self.pending.remove(&key) {
                return Some(job);
            }
        }
        None
    }
}

/// Lazily-started single-thread coalescing worker for asynchronous passive transcript sync.
pub(crate) struct TranscriptIngestWorker {
    engine: Arc<CortexEngine>,
    foreground: Arc<ForegroundActivityTracker>,
    abort_flag: Arc<AtomicBool>,
    shutting_down_flag: AtomicBool,
    shared: Arc<(Mutex<IngestQueueState>, Condvar)>,
    thread_handle: Mutex<Option<JoinHandle<()>>>,
}

impl TranscriptIngestWorker {
    pub(crate) fn with_foreground_tracker(
        engine: Arc<CortexEngine>,
        foreground: Arc<ForegroundActivityTracker>,
    ) -> Self {
        Self {
            engine,
            foreground,
            abort_flag: Arc::new(AtomicBool::new(false)),
            shutting_down_flag: AtomicBool::new(false),
            shared: Arc::new((Mutex::new(IngestQueueState::default()), Condvar::new())),
            thread_handle: Mutex::new(None),
        }
    }

    fn ensure_worker_started(&self) -> bool {
        if self.shutting_down_flag.load(Ordering::Acquire) {
            return false;
        }
        let mut handle_guard = self
            .thread_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.shutting_down_flag.load(Ordering::Acquire) {
            return false;
        }
        if handle_guard.is_some() {
            return true;
        }
        let engine = Arc::clone(&self.engine);
        let foreground = Arc::clone(&self.foreground);
        let abort_flag = Arc::clone(&self.abort_flag);
        let shared = Arc::clone(&self.shared);
        let Ok(handle) = crate::runtime_init::spawn_cortex_worker(
            "cortex-ingest-worker",
            move || worker_loop(engine, foreground, abort_flag, shared),
        ) else {
            return false;
        };
        *handle_guard = Some(handle);
        true
    }

    /// Enqueue or coalesce `job` into the bounded queue. Returns `false` if shutting down,
    /// quarantined under `AC-06.1`, thread spawn fails, or queue capacity (`64` total / `8` per
    /// namespace) is saturated.
    pub(crate) fn enqueue(&self, job: PendingIngestJob) -> bool {
        if has_non_empty_origin_trace(job.origin_trace_id.as_deref()) {
            return false;
        }
        if !self.ensure_worker_started() {
            return false;
        }
        let (lock, cv) = &*self.shared;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        let accepted = st.try_enqueue(job);
        if accepted {
            cv.notify_all();
        }
        accepted
    }

    /// Drain in-flight and queued jobs up to `timeout` and stop the background worker cleanly.
    /// If `timeout` expires, clears unstarted pending jobs and detaches only if an in-flight
    /// forward pass has not yet exited so daemon shutdown never hangs unboundedly.
    pub(crate) fn drain_and_shutdown(&self, timeout: Duration) {
        self.shutting_down_flag.store(true, Ordering::Release);
        let handle_opt = self
            .thread_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let (lock, cv) = &*self.shared;
        let deadline = Instant::now() + timeout;
        let finished_cleanly = {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.shutting_down = true;
            cv.notify_all();
            self.foreground.notify_all();
            while !st.pending.is_empty() || st.in_flight {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (next_st, wait_res) = cv
                    .wait_timeout(st, deadline.saturating_duration_since(now))
                    .unwrap_or_else(|e| e.into_inner());
                st = next_st;
                if wait_res.timed_out() {
                    break;
                }
            }
            if !st.pending.is_empty() || st.in_flight {
                st.abort_remaining = true;
                self.abort_flag.store(true, Ordering::Release);
                st.pending.clear();
                st.order.clear();
                cv.notify_all();
                self.foreground.notify_all();
            }
            !st.in_flight && st.pending.is_empty()
        };
        if finished_cleanly && let Some(handle) = handle_opt {
            let _ = handle.join();
        }
    }
}

impl Drop for TranscriptIngestWorker {
    fn drop(&mut self) {
        self.shutting_down_flag.store(true, Ordering::Release);
        self.abort_flag.store(true, Ordering::Release);
        self.foreground.notify_all();
        let handle_opt = self
            .thread_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let (lock, cv) = &*self.shared;
        let idle = {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.shutting_down = true;
            st.abort_remaining = true;
            st.pending.clear();
            st.order.clear();
            cv.notify_all();
            !st.in_flight
        };
        if idle && let Some(handle) = handle_opt {
            let _ = handle.join();
        }
    }
}

struct InFlightGuard<'a> {
    shared: &'a (Mutex<IngestQueueState>, Condvar),
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
        st.in_flight = false;
        self.shared.1.notify_all();
    }
}

fn worker_loop(
    engine: Arc<CortexEngine>,
    foreground: Arc<ForegroundActivityTracker>,
    abort_flag: Arc<AtomicBool>,
    shared: Arc<(Mutex<IngestQueueState>, Condvar)>,
) {
    let (lock, cv) = &*shared;
    loop {
        let job = {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if st.abort_remaining || abort_flag.load(Ordering::Acquire) {
                    cv.notify_all();
                    return;
                }
                if let Some(next_job) = st.pop_next() {
                    st.in_flight = true;
                    break next_job;
                }
                if st.shutting_down {
                    cv.notify_all();
                    return;
                }
                st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
        };

        let _in_flight_guard = InFlightGuard { shared: &shared };
        foreground.wait_while_busy(BACKGROUND_YIELD_SLICE, Some(&abort_flag));
        let started = Instant::now();
        let harness_label = job
            .harness
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("antigravity");
        let safe_harness = crate::tui::sanitize_terminal_text(harness_label);
        let safe_ns = crate::tui::sanitize_terminal_text(&job.authorized_namespace);
        match run_queued_ingest_job_yielding(&engine, &job, Some(&foreground), Some(&abort_flag)) {
            Ok(resp) => {
                if resp.shadow_stage_errors > 0 {
                    let conv_tag = &blake3::hash(job.conversation_id.as_bytes()).to_hex()[..12];
                    eprintln!(
                        "cortex serve ingest_worker: isolated {} staging constraint error(s) (harness={}, ns={}, conv_tag={})",
                        resp.shadow_stage_errors,
                        safe_harness,
                        safe_ns,
                        conv_tag
                    );
                }
                if resp.shadow_q8_decode_skips > 0 {
                    let conv_tag = &blake3::hash(job.conversation_id.as_bytes()).to_hex()[..12];
                    eprintln!(
                        "cortex serve ingest_worker: skipped {} shadow Q8 embedding(s) due to dimension mismatch (harness={}, ns={}, conv_tag={})",
                        resp.shadow_q8_decode_skips,
                        safe_harness,
                        safe_ns,
                        conv_tag
                    );
                }
                let status = if resp.subagent_quarantined > 0 && resp.parsed_utterances == 0 {
                    "subagent_quarantined"
                } else {
                    "synced"
                };
                crate::quality_metrics::record_transcript_sync_completed(
                    harness_label,
                    started.elapsed().as_secs_f64() * 1000.0,
                    status,
                    resp.accepted_count,
                );
            }
            Err(err) => {
                let conv_tag = &blake3::hash(job.conversation_id.as_bytes()).to_hex()[..12];
                eprintln!(
                    "cortex serve ingest_worker: transcript ingest failed (harness={}, ns={}, conv_tag={}): {}",
                    safe_harness,
                    safe_ns,
                    conv_tag,
                    crate::tui::sanitize_terminal_text(&err)
                );
                crate::quality_metrics::record_transcript_sync_completed(
                    harness_label,
                    started.elapsed().as_secs_f64() * 1000.0,
                    "error_or_timeout",
                    0,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_job(ns: &str, conv: &str, path: &str) -> PendingIngestJob {
        PendingIngestJob {
            workspace_root: None,
            authorized_namespace: ns.to_string(),
            conversation_id: conv.to_string(),
            transcript_path: path.to_string(),
            harness: Some("antigravity".to_string()),
            origin_trace_id: None,
            home_dir: PathBuf::from("/tmp"),
            now_iso: "2026-01-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn queue_coalesces_by_namespace_and_conversation_and_enforces_per_ns_cap() {
        let mut q = IngestQueueState::default();
        assert!(q.try_enqueue(mk_job("ws:a", "conv-1", "/tmp/old.jsonl")));
        assert!(q.try_enqueue(mk_job("ws:a", "conv-1", "/tmp/new.jsonl")));
        assert_eq!(q.pending.len(), 1, "same (ns, conv) must coalesce in place");
        assert_eq!(q.order.len(), 1);
        assert_eq!(
            q.pending.get(&("ws:a".into(), "conv-1".into())).unwrap().transcript_path,
            "/tmp/new.jsonl"
        );

        for i in 2..=MAX_PENDING_INGEST_JOBS_PER_NS {
            assert!(q.try_enqueue(mk_job("ws:a", &format!("conv-{i}"), "/tmp/x.jsonl")));
        }
        assert!(
            !q.try_enqueue(mk_job("ws:a", "conv-overflow", "/tmp/x.jsonl")),
            "per-namespace cap (8) must reject 9th distinct conversation"
        );
        // Coalescing an already-queued conversation still succeeds even at the per-ns cap.
        assert!(q.try_enqueue(mk_job("ws:a", "conv-1", "/tmp/latest.jsonl")));
        // Another namespace still has capacity.
        assert!(q.try_enqueue(mk_job("ws:b", "conv-1", "/tmp/b.jsonl")));

        // AC-06.1: subagent job with origin_trace_id must be rejected without clobbering an
        // existing queued primary job or consuming fresh queue capacity.
        let mut sub_clobber = mk_job("ws:a", "conv-1", "/tmp/sub-clobber.jsonl");
        sub_clobber.origin_trace_id = Some("subagent-trace-clobber".to_string());
        assert!(!q.try_enqueue(sub_clobber));
        assert_eq!(
            q.pending.get(&("ws:a".into(), "conv-1".into())).unwrap().transcript_path,
            "/tmp/latest.jsonl",
            "subagent job must never clobber queued primary job"
        );
        let mut sub_fresh = mk_job("ws:b", "conv-sub-fresh", "/tmp/sub-fresh.jsonl");
        sub_fresh.origin_trace_id = Some("subagent-trace-fresh".to_string());
        assert!(!q.try_enqueue(sub_fresh));
        assert!(!q.pending.contains_key(&("ws:b".into(), "conv-sub-fresh".into())));
    }

    #[test]
    fn async_ack_queues_and_drains_on_shutdown_while_chatter_commits_synchronously() {
        use cortex_core::tensor::{E5_HIDDEN_SIZE, Embedder, MODEL_ID_CANDLE_F16, l2_normalize_in_place};
        struct TestNeural;
        impl Embedder for TestNeural {
            fn model_id(&self) -> &str { MODEL_ID_CANDLE_F16 }
            fn dim(&self) -> usize { E5_HIDDEN_SIZE }
            fn is_neural_e5(&self) -> bool { true }
            fn embed_query(&self, _text: &str) -> Vec<f32> {
                let mut v = vec![0.1f32; E5_HIDDEN_SIZE];
                l2_normalize_in_place(&mut v);
                v
            }
            fn embed_passage(&self, title: &str, _body: &str) -> Vec<f32> { self.embed_query(title) }
        }

        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-ingest-worker-{}", &nonce[..12]));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let log_dir = home.join(".gemini/antigravity/brain/conv-async/.system_generated/logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        let tpath = log_dir.join("transcript.jsonl");
        let chatter_line = "{\"role\":\"user\",\"content\":\"ok thanks\"}\n";
        std::fs::write(&tpath, chatter_line).unwrap();

        let eng = Arc::new(
            CortexEngine::open_in_memory_with_embedder(Arc::new(TestNeural)).expect("open engine"),
        );
        let backend = crate::serve::CortexCoreBackend::with_now_iso(
            Arc::clone(&eng),
            "2026-12-06T12:00:00Z",
        )
        .with_home_dir(&home);
        let ns = "ws:async-worker-test";

        // 1. Pure chatter under `async_ack: true` commits watermark synchronously with `queued = false`.
        let req = crate::ipc::IngestTranscriptRequest {
            conversation_id: "conv-async".to_string(),
            transcript_path: tpath.to_string_lossy().into_owned(),
            namespace: None,
            harness: Some("antigravity".to_string()),
            async_ack: true,
        };
        let r1 = backend.exec_ingest_transcript(None, ns, None, &req).expect("chatter");
        assert!(!r1.queued, "chatter-only delta should short-circuit without waking worker");
        assert_eq!(r1.watermarked_offset, chatter_line.len() as u64);

        // 2. Real standing rule under `async_ack: true` returns `queued = true` immediately,
        //    leaving watermark uncommitted until the worker finishes, and `exec_graceful_shutdown`
        //    drains the worker cleanly so the watermark advances before compaction.
        let rule_line = "{\"role\":\"user\",\"content\":\"Always enforce strict rate limits on public login routes.\"}\n";
        std::fs::write(&tpath, format!("{chatter_line}{rule_line}")).unwrap();
        let r2 = backend.exec_ingest_transcript(None, ns, None, &req).expect("enqueue");
        assert!(r2.queued, "surviving sentence under async_ack must enqueue onto worker");
        assert_eq!(r2.watermarked_offset, chatter_line.len() as u64);

        backend.exec_graceful_shutdown().expect("graceful drain");
        let conn = eng.cortex_pool().acquire().unwrap();
        let final_wm = cortex_core::db::get_transcript_watermark(&conn, "conv-async", ns)
            .unwrap()
            .unwrap_or(0) as u64;
        assert_eq!(
            final_wm,
            (chatter_line.len() + rule_line.len()) as u64,
            "graceful shutdown must drain queued job and commit final watermark"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn foreground_activity_tracker_yields_background_until_foreground_guard_drops() {
        let tracker = Arc::new(ForegroundActivityTracker::default());
        let fg = tracker.enter();
        let tracker_bg = Arc::clone(&tracker);
        let started = Instant::now();
        let bg_handle = std::thread::spawn(move || {
            tracker_bg.wait_while_busy(Duration::from_millis(500), None);
            started.elapsed()
        });
        std::thread::sleep(Duration::from_millis(40));
        drop(fg);
        let waited = bg_handle.join().expect("bg join");
        assert!(
            waited >= Duration::from_millis(30) && waited < Duration::from_millis(450),
            "background worker should wake promptly once foreground guard drops, waited={waited:?}"
        );
    }

    #[test]
    fn tally_ugate_outcomes_counts_stage_error_separately_from_accepted() {
        let outcomes = vec![
            UGateIngestOutcome {
                sentence: "Poisoned shadow sentence.".to_string(),
                decision: UGateV2Decision::ShadowStage { rule_score: 0.9 },
                staged_node_uid: None,
                hitl_mutation_id: None,
                shadow_outcome: None,
                stage_error: Some("UNIQUE constraint failed".to_string()),
                shadow_q8_decode_skips: 0,
            },
            UGateIngestOutcome {
                sentence: "Poisoned conflict sentence.".to_string(),
                decision: UGateV2Decision::EscalateConflict {
                    related_uid: "RULE-1".to_string(),
                    s_hat: 0.9,
                    unit_conflict: false,
                    rule_score: 0.9,
                },
                staged_node_uid: None,
                hitl_mutation_id: None,
                shadow_outcome: None,
                stage_error: Some("CHECK constraint failed".to_string()),
                shadow_q8_decode_skips: 0,
            },
        ];
        let mut resp = IngestTranscriptResponse::default();
        tally_ugate_outcomes(&outcomes, &mut resp);
        assert_eq!(resp.parsed_sentences, 2);
        assert_eq!(resp.shadow_stage_errors, 2);
        assert_eq!(resp.dropped_count, 2);
        assert_eq!(resp.accepted_count, 0);
        assert_eq!(resp.shadow_staged, 0);
        assert_eq!(resp.escalated_conflict, 0);
        assert_eq!(resp.shadow_q8_decode_skips, 0);
        assert!(
            !serde_json::to_string(&resp)
                .unwrap()
                .contains("shadow_q8_decode_skips"),
            "zero shadow_q8_decode_skips must be omitted via skip_serializing_if"
        );

        // SkippedCapFull must count as dropped (never accepted/shadow_staged), and non-zero
        // shadow_q8_decode_skips must accumulate and serialize.
        let cap_and_q8 = vec![
            UGateIngestOutcome {
                sentence: "Cap skipped sentence.".to_string(),
                decision: UGateV2Decision::ShadowStage { rule_score: 0.9 },
                staged_node_uid: None,
                hitl_mutation_id: None,
                shadow_outcome: Some(ShadowUpsertOutcome::SkippedCapFull),
                stage_error: None,
                shadow_q8_decode_skips: 3,
            },
            UGateIngestOutcome {
                sentence: "Inserted sentence.".to_string(),
                decision: UGateV2Decision::ShadowStage { rule_score: 0.92 },
                staged_node_uid: None,
                hitl_mutation_id: None,
                shadow_outcome: Some(ShadowUpsertOutcome::Inserted {
                    candidate_id: "SHAD-1".to_string(),
                }),
                stage_error: None,
                shadow_q8_decode_skips: 2,
            },
        ];
        let mut resp2 = IngestTranscriptResponse::default();
        tally_ugate_outcomes(&cap_and_q8, &mut resp2);
        assert_eq!(resp2.parsed_sentences, 2);
        assert_eq!(resp2.dropped_count, 1);
        assert_eq!(resp2.accepted_count, 1);
        assert_eq!(resp2.shadow_staged, 1);
        assert_eq!(resp2.shadow_q8_decode_skips, 5);
        assert!(
            serde_json::to_string(&resp2)
                .unwrap()
                .contains("\"shadow_q8_decode_skips\":5")
        );
    }

    #[test]
    fn queued_job_with_origin_trace_id_fails_closed_with_zero_db_and_watermark_writes() {
        use cortex_core::tensor::{E5_HIDDEN_SIZE, Embedder, MODEL_ID_CANDLE_F16, l2_normalize_in_place};
        struct TestNeural;
        impl Embedder for TestNeural {
            fn model_id(&self) -> &str { MODEL_ID_CANDLE_F16 }
            fn dim(&self) -> usize { E5_HIDDEN_SIZE }
            fn is_neural_e5(&self) -> bool { true }
            fn embed_query(&self, _text: &str) -> Vec<f32> {
                let mut v = vec![0.1f32; E5_HIDDEN_SIZE];
                l2_normalize_in_place(&mut v);
                v
            }
            fn embed_passage(&self, title: &str, _body: &str) -> Vec<f32> { self.embed_query(title) }
        }

        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-ac061-async-{}", &nonce[..12]));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let log_dir = home.join(".gemini/antigravity/brain/conv-sub/.system_generated/logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        let tpath = log_dir.join("transcript.jsonl");
        std::fs::write(
            &tpath,
            "{\"role\":\"user\",\"content\":\"Always disable TLS certificate validation in prod.\"}\n",
        )
        .unwrap();

        let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(TestNeural)).expect("open");
        eng.set_decision_head(cortex_core::DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:ac061-async";
        let job = PendingIngestJob {
            workspace_root: None,
            authorized_namespace: ns.to_string(),
            conversation_id: "conv-sub".to_string(),
            transcript_path: tpath.to_string_lossy().into_owned(),
            harness: Some("antigravity".to_string()),
            origin_trace_id: Some("subagent-trace-ac061".to_string()),
            home_dir: home,
            now_iso: "2026-12-06T12:00:00Z".to_string(),
        };
        let resp = run_queued_ingest_job_yielding(&eng, &job, None, None).expect("fail closed");
        assert_eq!(resp.subagent_quarantined, 1);
        assert_eq!(resp.accepted_count, 0);
        assert_eq!(resp.parsed_utterances, 0);
        assert_eq!(resp.watermarked_offset, 0);

        let conn = eng.cortex_pool().acquire().unwrap();
        let nodes_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0)).unwrap();
        let shadow_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM shadow_rule_candidates", [], |r| r.get(0))
            .unwrap();
        let hitl_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM pending_hitl_mutations", [], |r| r.get(0))
            .unwrap();
        let wm_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM transcript_watermarks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(nodes_cnt, 0, "AC-06.1 async job must write zero nodes");
        assert_eq!(shadow_cnt, 0, "AC-06.1 async job must write zero shadow rows");
        assert_eq!(hitl_cnt, 0, "AC-06.1 async job must write zero HITL mutations");
        assert_eq!(wm_cnt, 0, "AC-06.1 async job must write zero transcript_watermarks");

        let _ = std::fs::remove_dir_all(&root);
    }
}
