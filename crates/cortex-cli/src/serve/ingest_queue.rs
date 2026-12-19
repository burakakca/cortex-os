//! Bounded coalesced queue and single-thread background worker loop for passive `Stop`
//! transcript U-Gate ingestion (`<= 64` total, `<= 8` per namespace, `AC-06.1` subagent guard).

#![forbid(unsafe_code)]

use super::ingest_worker::{
    PendingIngestJob, has_non_empty_origin_trace, run_queued_ingest_job_yielding,
};
use crate::runtime_init::ForegroundActivityTracker;
use cortex_core::CortexEngine;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_PENDING_INGEST_JOBS_TOTAL: usize = 64;
pub(super) const MAX_PENDING_INGEST_JOBS_PER_NS: usize = 8;
pub(crate) const INGEST_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const BACKGROUND_YIELD_SLICE: Duration = Duration::from_millis(250);

#[derive(Default)]
pub(super) struct IngestQueueState {
    pub(super) pending: HashMap<(String, String), PendingIngestJob>,
    pub(super) order: VecDeque<(String, String)>,
    in_flight: bool,
    shutting_down: bool,
    abort_remaining: bool,
}

impl IngestQueueState {
    pub(super) fn try_enqueue(&mut self, job: PendingIngestJob) -> bool {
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
