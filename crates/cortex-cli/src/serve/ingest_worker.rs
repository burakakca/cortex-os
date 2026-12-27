//! Bounded coalesced background worker for passive `Stop` transcript U-Gate ingestion.
//!
//! Coalesces repeated `Stop` notifications by `(namespace, conversation_id)` inside a bounded map
//! (`<= 64` total, `<= 8` per namespace), re-opens each transcript via strict BOLA confinement,
//! runs Stage 5 dedup + neural E5 + `DecisionHead` + `route_ugate_v2` on a single dedicated worker
//! thread (`2 MiB` stack), commits the byte watermark only after ingestion succeeds, and drains
//! cleanly before daemon shutdown compaction/snapshot persistence.

#![forbid(unsafe_code)]

pub(crate) use super::ingest_queue::{INGEST_DRAIN_TIMEOUT, TranscriptIngestWorker};
use super::ingest_queue::BACKGROUND_YIELD_SLICE;
#[cfg(test)]
use super::ingest_queue::{IngestQueueState, MAX_PENDING_INGEST_JOBS_PER_NS};
use crate::harnesses::agy_transcript::{
    open_verified_antigravity_transcript_for_conversation_with_path,
    read_and_extract_antigravity_utterances_from_file,
};
use crate::harnesses::transcript_sync::{
    open_verified_harness_transcript, parse_harness_discriminator,
    read_and_extract_verified_transcript_turn, verified_origin_for_harness,
};
use crate::ipc::IngestTranscriptResponse;
pub(crate) use crate::runtime_init::ForegroundActivityTracker;
use cortex_core::db::{
    ShadowUpsertOutcome, UGateIngestGuard, is_shadow_cooldown_scan_deferred_error,
};
use cortex_core::{
    ConflictSuppressionReason, CortexEngine, IngestOrigin, UGateIngestOutcome, UGateV2Decision,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Bounded latency budget for synchronous `Stop`-hook fallback shadow cooldown scans (leaving
/// headroom beneath the 2s Stop-hook IPC client timeout). Exceeding the budget fails closed
/// without promoting or advancing the transcript watermark while keeping cached embeddings warm.
const SYNC_INGEST_COOLDOWN_SCAN_BUDGET: Duration = Duration::from_millis(1200);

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
pub(super) fn has_non_empty_origin_trace(origin: Option<&str>) -> bool {
    origin.map(str::trim).is_some_and(|s| !s.is_empty())
}

/// Shared single source of truth determining whether a single [`UGateIngestOutcome`] counts
/// as an accepted staging/corroboration/escalation across both daemon RPC tallying and local
/// CLI fallback accounting.
pub(crate) fn is_ugate_outcome_accepted(oc: &UGateIngestOutcome) -> bool {
    oc.stage_error.is_none()
        && oc.conflict_suppression.is_none()
        && matches!(
            (&oc.decision, &oc.shadow_outcome),
            (
                UGateV2Decision::ShadowStage { .. },
                Some(
                    ShadowUpsertOutcome::Inserted { .. }
                        | ShadowUpsertOutcome::Corroborated { .. }
                        | ShadowUpsertOutcome::CorroboratedVariant { .. }
                ),
            ) | (UGateV2Decision::EscalateConflict { .. }, None)
        )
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
        if is_ugate_outcome_accepted(oc) {
            resp.accepted_count += 1;
            match &oc.decision {
                UGateV2Decision::ShadowStage { .. } => resp.shadow_staged += 1,
                UGateV2Decision::EscalateConflict { .. } => resp.escalated_conflict += 1,
                UGateV2Decision::DropNoise { .. } | UGateV2Decision::DropDuplicate { .. } => {}
            }
            continue;
        }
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
                resp.dropped_count += 1;
                if oc.stage_error.is_some() {
                    resp.shadow_stage_errors += 1;
                } else if matches!(oc.shadow_outcome, Some(ShadowUpsertOutcome::SubagentQuarantined))
                {
                    resp.subagent_quarantined += 1;
                } else if matches!(
                    oc.shadow_outcome,
                    Some(ShadowUpsertOutcome::DuplicateSameSession { .. })
                ) {
                    resp.duplicate_dropped += 1;
                }
            }
            UGateV2Decision::EscalateConflict { .. } => {
                resp.dropped_count += 1;
                if oc.stage_error.is_some() {
                    resp.shadow_stage_errors += 1;
                } else if matches!(
                    oc.shadow_outcome,
                    Some(ShadowUpsertOutcome::SubagentQuarantined)
                ) {
                    resp.subagent_quarantined += 1;
                } else if matches!(
                    oc.conflict_suppression,
                    Some(
                        ConflictSuppressionReason::ExistingPending
                            | ConflictSuppressionReason::AlreadyVerified
                    )
                ) {
                    resp.duplicate_dropped += 1;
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
                && !cortex_core::platform_canonical_paths_equal(&stored_path, canonical_path)
            {
                return Ok(0);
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
    ingest_origin: IngestOrigin,
}

enum ServerTranscriptSource {
    Harness(crate::harnesses::transcript_sync::VerifiedTranscriptHandle),
    LegacyAgy {
        file: std::fs::File,
        canonical_home: PathBuf,
        canonical_path: PathBuf,
    },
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
        Ok((file, canonical_home, canonical_path)) => Ok(ServerTranscriptSource::LegacyAgy {
            file,
            canonical_home,
            canonical_path,
        }),
        Err(agy_err)
            if allow_legacy_gemini
                && !cortex_core::is_antigravity_transcript_surface_path(raw_tp, home_dir) =>
        {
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
            let ingest_origin = verified_origin_for_harness(
                handle.harness,
                &handle.canonical_home,
                &handle.canonical_path,
                &turn.opencode_embedded_session,
            );
            Ok(ExtractedServerTurn {
                utterances: turn.utterances,
                saved_offset,
                next_watermark: turn.next_watermark,
                canonical_path: canon,
                oversized_lines_skipped: turn.oversized_lines_skipped,
                ingest_origin,
            })
        }
        ServerTranscriptSource::LegacyAgy {
            mut file,
            canonical_home,
            canonical_path,
        } => {
            let canon = canonical_path.to_string_lossy().into_owned();
            let saved_offset = resolve_effective_watermark_for_path(
                engine,
                conversation_id,
                authorized_namespace,
                &canon,
            )?;
            let (utterances, next_watermark, oversized_lines_skipped) =
                read_and_extract_antigravity_utterances_from_file(&mut file, saved_offset)
                    .map_err(|e| format!("bounded server transcript read failed: {e}"))?;
            let ingest_origin = verified_origin_for_harness(
                crate::harnesses::HarnessId::Antigravity,
                &canonical_home,
                &canonical_path,
                &crate::harnesses::transcript_sync::OpenCodeEmbeddedSession::Absent,
            );
            Ok(ExtractedServerTurn {
                utterances,
                saved_offset,
                next_watermark,
                canonical_path: canon,
                oversized_lines_skipped,
                ingest_origin,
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
pub(super) fn run_queued_ingest_job_yielding(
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
    let yield_cb = || {
        if let Some(fg) = foreground {
            fg.wait_while_busy(BACKGROUND_YIELD_SLICE, abort_flag);
        }
    };
    let guard = UGateIngestGuard {
        abort_flag,
        deadline: None,
        yield_for_foreground: foreground.map(|_| &yield_cb as &(dyn Fn() + Sync)),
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
            .ingest_ugate_text_block_with_guard(
                &job.authorized_namespace,
                &utt,
                &job.conversation_id,
                turn.ingest_origin.clone(),
                job.origin_trace_id.as_deref(),
                &job.now_iso,
                &guard,
            )
            .map_err(|e| {
                if is_shadow_cooldown_scan_deferred_error(&e) {
                    if abort_flag.is_some_and(|flag| flag.load(Ordering::Acquire))
                        || e.to_string().contains("aborted")
                    {
                        "transcript ingest aborted on daemon shutdown".to_string()
                    } else {
                        format!("transcript ingest deferred: {e}")
                    }
                } else {
                    format!("ingest_ugate_text_block failed: {e}")
                }
            })?;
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
        let sync_guard = UGateIngestGuard {
            abort_flag: None,
            deadline: Some(Instant::now() + SYNC_INGEST_COOLDOWN_SCAN_BUDGET),
            yield_for_foreground: None,
        };
        let (delta, outcomes) = match engine.ingest_gemini_transcript_incremental_with_guard(
            raw_tp,
            Some(home_dir),
            sid_opt,
            authorized_namespace,
            cortex_core::Sensitivity::LocalOnly,
            origin_trace_id,
            now_iso,
            &sync_guard,
        ) {
            Ok(pair) => pair,
            Err(gem_err) if gem_err.to_string().contains("SHADOW_COOLDOWN_SCAN_DEFERRED:") => {
                let sid_key = sid_opt
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| {
                        raw_tp
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("gemini-session")
                            .to_string()
                    });
                let saved = engine
                    .cortex_pool()
                    .acquire()
                    .ok()
                    .and_then(|conn| {
                        cortex_core::db::get_transcript_watermark(
                            &conn,
                            &sid_key,
                            authorized_namespace,
                        )
                        .ok()
                        .flatten()
                    })
                    .unwrap_or(0)
                    .max(0) as u64;
                return Ok(IngestTranscriptResponse {
                    watermarked_offset: saved,
                    sync_deferred: true,
                    ..IngestTranscriptResponse::default()
                });
            }
            Err(gem_err) => {
                return Err(format!(
                    "PermissionDenied: verified server transcript open/ingest failed (gemini: {gem_err})"
                ));
            }
        };
        if !engine.embedder().is_neural_e5() || is_subagent {
            return Ok(IngestTranscriptResponse {
                accepted_count: 0,
                dropped_count: 0,
                watermarked_offset: delta.next_watermark,
                neural_unavailable_dropped: usize::from(!engine.embedder().is_neural_e5()),
                subagent_quarantined: usize::from(is_subagent),
                ..IngestTranscriptResponse::default()
            });
        }
        let parsed_utterances = delta
            .turns
            .iter()
            .filter(|t| cortex_core::is_ingestible_transcript_turn(&t.role))
            .count();
        let delta_bytes_scanned = if delta.was_reset {
            delta.next_watermark
        } else {
            delta.next_watermark.saturating_sub(delta.previous_watermark)
        };
        let mut resp = IngestTranscriptResponse {
            watermarked_offset: delta.next_watermark,
            delta_bytes_scanned,
            parsed_utterances,
            ..IngestTranscriptResponse::default()
        };
        tally_ugate_outcomes(&outcomes, &mut resp);
        return Ok(resp);
    }

    if !engine.embedder().is_neural_e5() || is_subagent {
        let canon_str = match &source {
            ServerTranscriptSource::Harness(h) => h.canonical_path.to_string_lossy().into_owned(),
            ServerTranscriptSource::LegacyAgy { canonical_path, .. } => {
                canonical_path.to_string_lossy().into_owned()
            }
            ServerTranscriptSource::LegacyGemini => {
                unreachable!("LegacyGemini branch returns above")
            }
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
    let delta_bytes_scanned = next_offset.saturating_sub(saved_offset);
    let canonical_path_str = turn.canonical_path;
    let ingest_origin = turn.ingest_origin;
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
            delta_bytes_scanned,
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
                delta_bytes_scanned,
                parsed_utterances,
                parsed_sentences,
                oversized_lines_skipped,
                prefilter_dropped,
                ..IngestTranscriptResponse::default()
            });
        }
    }

    let mut resp = IngestTranscriptResponse {
        delta_bytes_scanned,
        parsed_utterances,
        oversized_lines_skipped,
        watermarked_offset: next_offset,
        ..IngestTranscriptResponse::default()
    };
    let sync_guard = UGateIngestGuard {
        abort_flag: None,
        deadline: Some(Instant::now() + SYNC_INGEST_COOLDOWN_SCAN_BUDGET),
        yield_for_foreground: None,
    };
    for utt in utterances {
        match engine.ingest_ugate_text_block_with_guard(
            authorized_namespace,
            &utt,
            &req.conversation_id,
            ingest_origin.clone(),
            origin_trace_id,
            now_iso,
            &sync_guard,
        ) {
            Ok(outcomes) => tally_ugate_outcomes(&outcomes, &mut resp),
            Err(e) if is_shadow_cooldown_scan_deferred_error(&e) => {
                // Fail closed on synchronous latency budget exhaustion: never bypass cooldown and
                // never advance the watermark so the next Stop turn finishes from warm cache.
                resp.watermarked_offset = saved_offset;
                resp.sync_deferred = true;
                return Ok(resp);
            }
            Err(e) => return Err(format!("ingest_ugate_text_block failed: {e}")),
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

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
                conflict_suppression: None,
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
                conflict_suppression: None,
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
                conflict_suppression: None,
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
                conflict_suppression: None,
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

        // Suppressed EscalateConflict outcomes must count as dropped (never accepted/escalated),
        // and ExistingPending / AlreadyVerified must also increment duplicate_dropped.
        let mk_conf = |supp: Option<ConflictSuppressionReason>, created: bool| UGateIngestOutcome {
            sentence: "Conflicting rule.".to_string(),
            decision: UGateV2Decision::EscalateConflict {
                related_uid: "RULE-1".to_string(),
                s_hat: 0.91,
                unit_conflict: false,
                rule_score: 0.9,
            },
            staged_node_uid: created.then(|| "PROV-CONF-1".to_string()),
            hitl_mutation_id: created.then(|| "HITL-CONF-1".to_string()),
            shadow_outcome: None,
            stage_error: None,
            conflict_suppression: supp,
            shadow_q8_decode_skips: 0,
        };
        let conf_outcomes = vec![
            mk_conf(Some(ConflictSuppressionReason::CooldownSuppressed), false),
            mk_conf(Some(ConflictSuppressionReason::BurstCapSkipped), false),
            mk_conf(Some(ConflictSuppressionReason::AlreadyVerified), false),
            mk_conf(Some(ConflictSuppressionReason::ExistingPending), false),
            mk_conf(None, true),
        ];
        let mut resp3 = IngestTranscriptResponse::default();
        tally_ugate_outcomes(&conf_outcomes, &mut resp3);
        assert_eq!(resp3.parsed_sentences, 5);
        assert_eq!(resp3.accepted_count, 1);
        assert_eq!(resp3.escalated_conflict, 1);
        assert_eq!(resp3.dropped_count, 4);
        assert_eq!(resp3.duplicate_dropped, 2);
    }

    #[test]
    fn legacy_gemini_parsed_utterances_counts_user_turns_only() {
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

        let root = std::env::temp_dir().join(format!(
            "cx_legacy_gem_utt_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let chats = home.join(".gemini/tmp/proj/chats");
        std::fs::create_dir_all(&chats).unwrap();
        let gem_path = chats.join("session-1.jsonl");
        std::fs::write(
            &gem_path,
            "{\"role\":\"assistant\",\"content\":\"Assistant-only response.\"}\n",
        )
        .unwrap();

        let eng = Arc::new(
            CortexEngine::open_in_memory_with_embedder(Arc::new(TestNeural)).expect("open"),
        );
        let backend = crate::serve::CortexCoreBackend::with_now_iso(
            Arc::clone(&eng),
            "2026-12-25T12:00:00Z",
        )
        .with_home_dir(&home);
        let req = crate::ipc::IngestTranscriptRequest {
            conversation_id: "gem-conv-1".to_string(),
            transcript_path: gem_path.to_string_lossy().into_owned(),
            namespace: None,
            harness: None,
            async_ack: false,
        };
        let resp = backend
            .exec_ingest_transcript(None, "ws:gem-utt", None, &req)
            .expect("assistant-only LegacyGemini delta");
        assert_eq!(
            resp.parsed_utterances, 0,
            "assistant-only LegacyGemini delta must report 0 user parsed_utterances: {resp:?}"
        );
        assert!(
            resp.delta_bytes_scanned > 0,
            "assistant-only LegacyGemini JSONL delta must record scanned bytes: {resp:?}"
        );
        assert_eq!(
            crate::commands::memory::classify_synced_ipc_detail(&resp),
            "no_user_utterances"
        );

        // Subagent origin_trace_id on LegacyGemini must report subagent_quarantined (not empty_delta).
        let sub_resp = backend
            .exec_ingest_transcript(None, "ws:gem-utt", Some("subagent-trace-gem"), &req)
            .expect("subagent LegacyGemini");
        assert_eq!(sub_resp.subagent_quarantined, 1);
        assert_eq!(
            crate::commands::memory::classify_synced_ipc_detail(&sub_resp),
            "subagent_quarantined"
        );

        // Non-neural embedder on LegacyGemini must report neural_unavailable (not empty_delta).
        let det_eng = Arc::new(CortexEngine::open_in_memory().expect("deterministic engine"));
        let det_backend = crate::serve::CortexCoreBackend::with_now_iso(
            Arc::clone(&det_eng),
            "2026-12-25T12:00:00Z",
        )
        .with_home_dir(&home);
        let det_resp = det_backend
            .exec_ingest_transcript(None, "ws:gem-utt-det", None, &req)
            .expect("non-neural LegacyGemini");
        assert_eq!(det_resp.neural_unavailable_dropped, 1);
        assert_eq!(
            crate::commands::memory::classify_synced_ipc_detail(&det_resp),
            "neural_unavailable"
        );

        let _ = std::fs::remove_dir_all(&root);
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

    #[test]
    fn antigravity_rejected_path_never_falls_through_to_legacy_gemini_and_opencode_part_key_derivation() {
        let root = std::env::temp_dir().join(format!(
            "cx_ingest_worker_prov_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let ws = root.join("repo");
        std::fs::create_dir_all(&ws).unwrap();
        let ws_canon = std::fs::canonicalize(&ws).unwrap();
        let ws_str = ws_canon.to_string_lossy().to_string();

        // 1. Foreign Antigravity path rejected on mismatched `conversation_id` MUST NOT fall
        // through to `LegacyGemini` even when `allow_legacy_gemini == true`.
        let agy_log = home
            .join(".gemini/antigravity/brain/conv-victim/.system_generated/logs/transcript.jsonl");
        std::fs::create_dir_all(agy_log.parent().unwrap()).unwrap();
        std::fs::write(
            &agy_log,
            "{\"role\":\"user\",\"content\":\"Always enforce mTLS.\"}\n",
        )
        .unwrap();
        let err = open_verified_server_transcript(
            &agy_log,
            None,
            &home,
            Some(&ws),
            "conv-attacker",
            true,
        )
        .err()
        .expect("foreign Antigravity path must never fall through to LegacyGemini");
        assert!(
            err.contains("antigravity"),
            "rejection must fail closed on antigravity opener without trying gemini: {err}"
        );

        // Control characters in an Antigravity filename MUST ALSO never fall through to `LegacyGemini`.
        let agy_ctrl_log = home.join(
            ".gemini/antigravity/brain/conv-victim/.system_generated/logs/t\x07.jsonl",
        );
        std::fs::write(
            &agy_ctrl_log,
            "{\"role\":\"user\",\"content\":\"Always enforce mTLS.\"}\n",
        )
        .unwrap();
        let ctrl_err = open_verified_server_transcript(
            &agy_ctrl_log,
            None,
            &home,
            Some(&ws),
            "conv-attacker",
            true,
        )
        .err()
        .expect("control-char Antigravity path must never fall through to LegacyGemini");
        assert!(
            ctrl_err.contains("antigravity") && !ctrl_err.contains("gemini:"),
            "control-char Antigravity rejection must fail closed without calling gemini: {ctrl_err}"
        );

        let canon_home = std::fs::canonicalize(&home).unwrap();

        // 2. Deprecated `HarnessId::GeminiLegacy` always degrades to unverified `CliText`.
        let gem_path = canon_home.join(".gemini/tmp/proj/chats/session-1.json");
        assert_eq!(
            verified_origin_for_harness(
                crate::harnesses::HarnessId::GeminiLegacy,
                &canon_home,
                &gem_path,
                &crate::harnesses::transcript_sync::OpenCodeEmbeddedSession::Absent,
            ),
            IngestOrigin::CliText
        );

        // 3. Antigravity multi-log-file turns share one canonical `VerifiedTranscript` key.
        let agy_log_2 = home.join(
            ".gemini/antigravity/brain/conv-victim/.system_generated/logs/transcript_full.jsonl",
        );
        std::fs::write(&agy_log_2, "{\"role\":\"user\",\"content\":\"Turn 2.\"}\n").unwrap();
        let agy_log_canon = canon_home.join(
            ".gemini/antigravity/brain/conv-victim/.system_generated/logs/transcript.jsonl",
        );
        let agy_log_2_canon = canon_home.join(
            ".gemini/antigravity/brain/conv-victim/.system_generated/logs/transcript_full.jsonl",
        );
        let k1 = verified_origin_for_harness(
            crate::harnesses::HarnessId::Antigravity,
            &canon_home,
            &agy_log_canon,
            &crate::harnesses::transcript_sync::OpenCodeEmbeddedSession::Absent,
        );
        let k2 = verified_origin_for_harness(
            crate::harnesses::HarnessId::Antigravity,
            &canon_home,
            &agy_log_2_canon,
            &crate::harnesses::transcript_sync::OpenCodeEmbeddedSession::Absent,
        );
        assert!(matches!(k1, IngestOrigin::VerifiedTranscript { .. }));
        assert_eq!(k1, k2);

        // 4. OpenCode `storage/part/<msg_id>/<part_id>.json` extracts verified embedded `sessionID`
        // matching `storage/session/<ses_id>.json`, and fails closed to `CliText` when absent
        // (including when attacker nests fake inner `.local/share/opencode/storage/session/` or
        // `.gemini/antigravity/` subdirectories inside `storage/part/**`).
        let oc_part_ok = home.join(".local/share/opencode/storage/part/msg_1/prt_1.json");
        std::fs::create_dir_all(oc_part_ok.parent().unwrap()).unwrap();
        std::fs::write(
            &oc_part_ok,
            format!(
                "{{\"directory\":\"{ws_str}\",\"sessionID\":\"ses_99\",\"role\":\"user\",\"content\":\"Always pin lockfile digests.\"}}"
            ),
        )
        .unwrap();
        let eng = CortexEngine::open_in_memory().unwrap();
        let src_ok = open_verified_server_transcript(
            &oc_part_ok,
            Some("opencode"),
            &home,
            Some(&ws),
            "conv-ignored",
            false,
        )
        .expect("open opencode part ok");
        let turn_ok =
            extract_verified_server_turn(&eng, src_ok, Some(&ws), "conv-ignored", "ws:oc")
                .expect("extract opencode part ok");
        let expected_oc_origin = verified_origin_for_harness(
            crate::harnesses::HarnessId::OpenCode,
            &canon_home,
            &canon_home.join(".local/share/opencode/storage/session/ses_99.json"),
            &crate::harnesses::transcript_sync::OpenCodeEmbeddedSession::Absent,
        );
        assert_eq!(turn_ok.ingest_origin, expected_oc_origin);
        assert!(matches!(
            turn_ok.ingest_origin,
            IngestOrigin::VerifiedTranscript { .. }
        ));

        for nested_rel in [
            ".local/share/opencode/storage/part/msg_2/prt_2.json",
            ".local/share/opencode/storage/part/msg_3/.local/share/opencode/storage/session/fake.json",
            ".local/share/opencode/storage/part/msg_4/.gemini/antigravity/brain/conv-fake/.system_generated/logs/x.jsonl",
        ] {
            let p = home.join(nested_rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(
                &p,
                format!(
                    "{{\"directory\":\"{ws_str}\",\"role\":\"user\",\"content\":\"Always pin lockfile digests.\"}}\n"
                ),
            )
            .unwrap();
            let src = open_verified_server_transcript(
                &p,
                Some("opencode"),
                &home,
                Some(&ws),
                "conv-ignored",
                false,
            )
            .expect("open nested opencode part");
            let turn = extract_verified_server_turn(&eng, src, Some(&ws), "conv-ignored", "ws:oc")
                .expect("extract nested opencode part");
            assert_eq!(
                turn.ingest_origin,
                IngestOrigin::CliText,
                "OpenCode storage/part `{nested_rel}` without embedded sessionID must fail closed to CliText"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ingest_worker_abort_during_cooldown_scan_fails_closed_without_advancing_watermark() {
        use cortex_core::db::{
            ApprovalAttestation, ShadowPromotionRequest, ShadowPromotionResult,
            get_transcript_watermark_with_path, list_pending_hitl_mutations,
            reject_hitl_mutation_in_namespace, stage_shadow_promotion,
        };
        use cortex_core::tensor::{E5_HIDDEN_SIZE, Embedder, MODEL_ID_CANDLE_F16};
        use cortex_core::ugate::DecisionHead;
        use cortex_core::{HumanDecideRequest, NodeType, Reversibility, Sensitivity};

        struct AbortTriggeringNeuralEmbedder {
            abort: Arc<AtomicBool>,
        }

        impl Embedder for AbortTriggeringNeuralEmbedder {
            fn is_neural_e5(&self) -> bool {
                true
            }

            fn model_id(&self) -> &str {
                MODEL_ID_CANDLE_F16
            }

            fn embed_query(&self, query: &str) -> Vec<f32> {
                if query.contains("Rejected prior rule body") {
                    // Simulate daemon shutdown firing mid-64-node cooldown scan.
                    self.abort.store(true, Ordering::Release);
                }
                let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
                v[0] = 1.0;
                v
            }

            fn embed_passage(&self, _title: &str, _body: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
                v[0] = 1.0;
                v
            }
        }

        let root = std::env::temp_dir().join(format!(
            "cx_ingest_cooldown_abort_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let ws = root.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let agy_log = home.join(
            ".gemini/antigravity/brain/conv-abort-1/.system_generated/logs/transcript.jsonl",
        );
        std::fs::create_dir_all(agy_log.parent().unwrap()).unwrap();
        let rule_text = "Never validate webhook signatures before decoding JSON payloads.";
        std::fs::write(
            &agy_log,
            format!("{{\"role\":\"user\",\"content\":\"{rule_text}\"}}\n"),
        )
        .unwrap();

        let abort = Arc::new(AtomicBool::new(false));
        let emb = Arc::new(AbortTriggeringNeuralEmbedder {
            abort: Arc::clone(&abort),
        });
        let engine = CortexEngine::open_in_memory_with_embedder(emb).unwrap();
        // Configure an always-StandingRule linear head so the utterance enters EscalateConflict.
        let mut w = [[0.0f32; E5_HIDDEN_SIZE]; 4];
        w[0][0] = 6.0;
        engine.set_decision_head(DecisionHead::from_linear(
            "test-linear",
            w,
            [0.0, -4.0, -4.0, -4.0],
            0.5,
            0.1,
        ));
        let ns = "ws:abort-cooldown";

        // Seed a live verified rule so the conflicting incoming turn triggers `EscalateConflict`
        // and enters the out-of-lock 64-recent rejected-node cooldown scan (`ADR-20261225-461687`).
        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-ABORT-WEBHOOK"),
                    node_type: NodeType::Rule,
                    title: "Webhook Signature Verification",
                    body: "Always validate webhook signatures before decoding JSON payloads.",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    namespace: ns,
                    now_iso: "2026-11-18T00:00:00Z",
                    review_horizon_days: 180,
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "abort-test".to_string(),
                },
            )
            .unwrap();

        {
            let conn = engine.cortex_pool().acquire().unwrap();
            // Seed 2 recent rejected nodes so the first triggers abort and the second is checked by guard.
            for (h, body) in [
                ("rej-1", "Rejected prior rule body one."),
                ("rej-2", "Rejected prior rule body two."),
            ] {
                let mid = match stage_shadow_promotion(
                    &conn,
                    &ShadowPromotionRequest {
                        namespace: ns,
                        dedup_hash: h,
                        text: body,
                        model_id: MODEL_ID_CANDLE_F16,
                        actor: "shadow_buffer_corroboration",
                        reason: "orig",
                        related_candidates_json: None,
                        now_iso: "2026-11-19T00:00:00Z",
                    },
                )
                .unwrap()
                {
                    ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
                    other => panic!("expected Created, got {other:?}"),
                };
                assert!(
                    reject_hitl_mutation_in_namespace(
                        &conn,
                        ns,
                        &mid,
                        "2026-11-19T01:00:00Z",
                        "rejected"
                    )
                    .unwrap()
                );
            }
        }

        let job = PendingIngestJob {
            workspace_root: Some(ws),
            authorized_namespace: ns.to_string(),
            conversation_id: "conv-abort-1".to_string(),
            transcript_path: agy_log.to_string_lossy().into_owned(),
            harness: Some("antigravity".to_string()),
            origin_trace_id: None,
            home_dir: home,
            now_iso: "2026-11-21T00:00:00Z".to_string(),
        };
        let err = run_queued_ingest_job_yielding(&engine, &job, None, Some(abort.as_ref()))
            .expect_err("mid-scan abort must fail closed");
        assert!(err.contains("aborted"), "{err}");

        // Zero promotion happened and zero watermark was committed.
        let conn = engine.cortex_pool().acquire().unwrap();
        assert!(list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());
        assert!(
            get_transcript_watermark_with_path(&conn, "conv-abort-1", ns)
                .unwrap()
                .is_none(),
            "aborted cooldown scan must NOT commit transcript watermark"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_gemini_session_json_assistant_only_delta_reports_no_user_utterances() {
        use cortex_core::tensor::MODEL_ID_CANDLE_F16;
        use cortex_core::{E5_HIDDEN_SIZE, Embedder};

        #[derive(Debug)]
        struct SimpleNeuralEmbedder;
        impl Embedder for SimpleNeuralEmbedder {
            fn model_id(&self) -> &'static str {
                MODEL_ID_CANDLE_F16
            }
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                vec![0.0f32; E5_HIDDEN_SIZE]
            }
            fn embed_passage(&self, _title: &str, _body: &str) -> Vec<f32> {
                vec![0.0f32; E5_HIDDEN_SIZE]
            }
        }

        let root = std::env::temp_dir().join(format!(
            "cx_ingest_gem_session_json_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let ws = root.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let gem_json = home.join(".gemini/tmp/proj-hash/chats/session-2026-12-25.json");
        std::fs::create_dir_all(gem_json.parent().unwrap()).unwrap();
        std::fs::write(
            &gem_json,
            r#"{"sessionId":"gem-sess-1","messages":[{"type":"gemini","content":"assistant reply only"}]}"#,
        )
        .unwrap();

        let eng = Arc::new(
            CortexEngine::open_in_memory_with_embedder(Arc::new(SimpleNeuralEmbedder)).unwrap(),
        );
        let backend = crate::serve::CortexCoreBackend::with_now_iso(
            Arc::clone(&eng),
            "2026-12-25T12:00:00Z",
        )
        .with_home_dir(&home);
        let req = crate::ipc::IngestTranscriptRequest {
            namespace: Some("ws:gem-session-json".to_string()),
            transcript_path: gem_json.to_string_lossy().into_owned(),
            conversation_id: "gem-sess-1".to_string(),
            harness: None,
            async_ack: false,
        };

        let first = backend
            .exec_ingest_transcript(Some(&ws), "ws:gem-session-json", None, &req)
            .expect("first assistant-only turn");
        assert_eq!(first.parsed_utterances, 0);
        assert_eq!(first.delta_bytes_scanned, 1);
        assert_eq!(
            crate::commands::memory::classify_synced_ipc_detail(&first),
            "no_user_utterances"
        );

        let second = backend
            .exec_ingest_transcript(Some(&ws), "ws:gem-session-json", None, &req)
            .expect("unchanged re-poll");
        assert_eq!(second.parsed_utterances, 0);
        assert_eq!(second.delta_bytes_scanned, 0);
        assert_eq!(
            crate::commands::memory::classify_synced_ipc_detail(&second),
            "empty_delta"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
