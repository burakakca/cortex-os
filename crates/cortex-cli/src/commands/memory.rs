//! Memory ingestion (`ingest-hook`) and verified transcript watermark synchronization.

#![forbid(unsafe_code)]

use super::common::{
    open_local_cli_engine, resolve_home_dir_opt, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use crate::cli::IngestHookArgs;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::harnesses::agy_transcript::{
    open_verified_antigravity_transcript_for_conversation_with_path,
    read_and_extract_antigravity_utterances_from_file,
};
use crate::harnesses::transcript_sync::{
    open_verified_harness_transcript, read_and_extract_verified_transcript_turn,
    verified_origin_for_harness,
};
use crate::harnesses::HarnessId;
use crate::hook_gemini::open_verified_gemini_transcript;
use crate::ipc::{
    resolve_default_socket_path, ClientConnectOptions, HookConnectError, IngestTranscriptRequest,
    IpcClient,
};
use crate::runtime_init::build_current_thread_tokio_runtime;
use crate::serve::monotonic_iso8601_utc;
use cortex_core::ipc_auth::resolve_cortex_git_token_path;
use cortex_core::{IngestOrigin, Sensitivity};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

/// Classified passive/CLI transcript sync outcome (`DF-314-43`).
/// Distinguishes genuine offline daemon skips from `BUILD_HASH_MISMATCH`/auth/protocol/RPC/verify
/// errors so Layer 5 `Stop` telemetry never masks real failures as offline skips.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TranscriptSyncOutcome {
    Synced {
        accepted_count: usize,
        watermarked_offset: u64,
        detail: Option<&'static str>,
    },
    Queued,
    SkippedDaemonOffline,
    ErrorOrTimeout(String),
}

enum VerifiedClientOpen {
    SingleHarness(crate::harnesses::transcript_sync::VerifiedTranscriptHandle),
    LegacyAgy {
        file: std::fs::File,
        canonical_home: PathBuf,
        canonical_path: PathBuf,
    },
    LegacyGemini,
}

fn count_accepted_ugate_outcomes(outcomes: &[cortex_core::UGateIngestOutcome]) -> usize {
    outcomes
        .iter()
        .filter(|o| {
            o.stage_error.is_none()
                && o.conflict_suppression.is_none()
                && matches!(
                    (&o.decision, &o.shadow_outcome),
                    (
                        cortex_core::UGateV2Decision::ShadowStage { .. },
                        Some(
                            cortex_core::db::ShadowUpsertOutcome::Inserted { .. }
                                | cortex_core::db::ShadowUpsertOutcome::Corroborated { .. }
                                | cortex_core::db::ShadowUpsertOutcome::PromotedToHitl { .. }
                        ),
                    ) | (cortex_core::UGateV2Decision::EscalateConflict { .. }, None)
                )
        })
        .count()
}

fn resolve_local_watermark_for_path(
    engine: &cortex_core::CortexEngine,
    conversation_id: &str,
    ns: &str,
    canon_str: &str,
) -> Result<u64, String> {
    let conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| format!("acquire failed: {e}"))?;
    match cortex_core::db::get_transcript_watermark_with_path(&conn, conversation_id, ns)
        .map_err(|e| format!("watermark lookup failed: {e}"))?
    {
        Some((stored_path, off)) => {
            if !stored_path.is_empty()
                && !canon_str.is_empty()
                && !cortex_core::platform_canonical_paths_equal(&stored_path, canon_str)
            {
                Ok(0)
            } else {
                Ok(off.max(0) as u64)
            }
        }
        None => Ok(0),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_verified_transcript_turn_classified(
    workspace: &Path,
    home_dir: &Path,
    transcript_path: &Path,
    conversation_id: &str,
    harness: Option<HarnessId>,
    allow_local_db_fallback: bool,
    explicit_socket: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    origin_trace_id: Option<String>,
) -> TranscriptSyncOutcome {
    let verified_open = if let Some(h) = harness {
        match open_verified_harness_transcript(
            h,
            transcript_path,
            home_dir,
            Some(workspace),
            conversation_id,
        ) {
            Ok(handle) => VerifiedClientOpen::SingleHarness(handle),
            Err(e) => {
                return TranscriptSyncOutcome::ErrorOrTimeout(format!(
                    "PermissionDenied: {} transcript verification failed: {e}",
                    h.as_str()
                ));
            }
        }
    } else {
        match open_verified_antigravity_transcript_for_conversation_with_path(
            transcript_path,
            home_dir,
            conversation_id,
        ) {
            Ok((file, canonical_home, canonical_path)) => VerifiedClientOpen::LegacyAgy {
                file,
                canonical_home,
                canonical_path,
            },
            Err(agy_err)
                if cortex_core::is_antigravity_transcript_surface_path(
                    transcript_path,
                    home_dir,
                ) =>
            {
                return TranscriptSyncOutcome::ErrorOrTimeout(format!(
                    "PermissionDenied: antigravity transcript verification failed: {agy_err}"
                ));
            }
            Err(agy_err) => match open_verified_gemini_transcript(transcript_path, home_dir) {
                Ok(_f) => VerifiedClientOpen::LegacyGemini,
                Err(gem_err) => {
                    return TranscriptSyncOutcome::ErrorOrTimeout(format!(
                        "transcript verification failed (agy: {agy_err}; gemini: {gem_err})"
                    ));
                }
            },
        }
    };

    if explicit_db.is_none() {
        let sock = explicit_socket.unwrap_or_else(resolve_default_socket_path);
        let socket_missing = matches!(
            std::fs::symlink_metadata(&sock),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        );
        if socket_missing {
            if !allow_local_db_fallback {
                // ADR-0016 §1: Stop hooks skip passive sync silently when daemon is offline
                // (0 in-process SQLite/E5 opens during Stop).
                return TranscriptSyncOutcome::SkippedDaemonOffline;
            }
        } else if let Ok(rt) = build_current_thread_tokio_runtime() {
            let local_endpoint_verified = crate::ipc::verify_local_endpoint_from_config(workspace);
            let locked_strictly_local =
                match cortex_core::verify_policy_lock_canonical_fast(workspace) {
                    Ok(Some(lock)) => {
                        lock.effective_controls
                            .egress_mode
                            .trim()
                            .eq_ignore_ascii_case("strictly_local")
                            || lock.parent_controls_floor.as_ref().is_some_and(|f| {
                                f.egress_mode.trim().eq_ignore_ascii_case("strictly_local")
                            })
                    }
                    Ok(None) => false,
                Err(tamper_msg) => {
                    let msg = if tamper_msg.contains("POLICY_TAMPER_DETECTED") {
                        tamper_msg
                    } else {
                        format!("POLICY_TAMPER_DETECTED: {tamper_msg}")
                    };
                    return TranscriptSyncOutcome::ErrorOrTimeout(msg);
                }
            };
            let env_egress = std::env::var("CORTEX_EGRESS_MODE").ok();
            let effective_egress = if local_endpoint_verified
                && (locked_strictly_local
                    || env_egress
                        .as_deref()
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("strictly_local")))
            {
                "strictly_local"
            } else {
                crate::ipc::resolve_client_egress_mode(
                    env_egress.as_deref(),
                    local_endpoint_verified,
                )
            };
            let opts = ClientConnectOptions {
                socket_path: sock,
                workspace_dir: workspace.to_path_buf(),
                requested_egress_mode: Some(effective_egress.to_string()),
                local_endpoint_verified,
                origin_trace_id: origin_trace_id.clone(),
                timeout: Duration::from_secs(2),
            };
            let req = IngestTranscriptRequest {
                conversation_id: conversation_id.to_string(),
                transcript_path: transcript_path.to_string_lossy().into_owned(),
                namespace: None,
                harness: harness.map(|h| h.as_str().to_string()),
                async_ack: !allow_local_db_fallback,
            };
            let ipc_outcome = rt.block_on(async move {
                let mut client = IpcClient::connect_and_handshake_classified(
                    &opts,
                    resolve_cortex_git_token_path,
                )
                .await?;
                Ok::<_, HookConnectError>(client.ingest_transcript(req).await)
            });
            if let Some(classified) =
                classify_transcript_sync_ipc_outcome(ipc_outcome, allow_local_db_fallback)
            {
                return classified;
            }
        } else if !allow_local_db_fallback {
            return TranscriptSyncOutcome::ErrorOrTimeout(
                "failed to initialize tokio runtime for transcript sync".to_string(),
            );
        }
    } else if !allow_local_db_fallback {
        return TranscriptSyncOutcome::SkippedDaemonOffline;
    }

    match sync_verified_transcript_local_db(
        workspace,
        home_dir,
        transcript_path,
        conversation_id,
        verified_open,
        explicit_db,
        origin_trace_id,
    ) {
        Ok((accepted_count, watermarked_offset)) => TranscriptSyncOutcome::Synced {
            accepted_count,
            watermarked_offset,
            detail: None,
        },
        Err(err) => TranscriptSyncOutcome::ErrorOrTimeout(err),
    }
}

/// Classify a non-queued daemon `IngestTranscriptResponse` into a bounded diagnostic detail
/// explaining why synchronous completion occurred (e.g., empty delta, parser zero-utterances,
/// structural prefilter drop, subagent quarantine, or deterministic embedder).
pub(crate) fn classify_synced_ipc_detail(
    resp: &crate::ipc::IngestTranscriptResponse,
) -> &'static str {
    if resp.subagent_quarantined > 0 {
        "subagent_quarantined"
    } else if resp.neural_unavailable_dropped > 0 {
        "neural_unavailable"
    } else if resp.sync_deferred {
        "sync_deferred"
    } else if resp.accepted_count > 0
        || resp.decision_head_dropped > 0
        || resp.duplicate_dropped > 0
        || resp.shadow_stage_errors > 0
        || resp.dropped_count > resp.prefilter_dropped
    {
        "sync_ingested"
    } else if resp.parsed_utterances == 0 && resp.oversized_lines_skipped > 0 {
        "oversized_lines_skipped"
    } else if resp.parsed_utterances == 0 && resp.delta_bytes_scanned == 0 {
        "empty_delta"
    } else if resp.parsed_utterances == 0 {
        "no_user_utterances"
    } else if resp.parsed_sentences == 0 {
        "non_prose_stripped"
    } else if resp.prefilter_dropped >= resp.parsed_sentences {
        "prefilter_dropped"
    } else {
        "sync_ingested"
    }
}

fn classify_transcript_sync_ipc_outcome(
    ipc_outcome: Result<
        Result<crate::ipc::IngestTranscriptResponse, std::io::Error>,
        HookConnectError,
    >,
    allow_local_db_fallback: bool,
) -> Option<TranscriptSyncOutcome> {
    match ipc_outcome {
        Ok(Ok(resp)) if resp.queued => Some(TranscriptSyncOutcome::Queued),
        Ok(Ok(resp)) => {
            let detail = classify_synced_ipc_detail(&resp);
            Some(TranscriptSyncOutcome::Synced {
                accepted_count: resp.accepted_count,
                watermarked_offset: resp.watermarked_offset,
                detail: Some(detail),
            })
        }
        Ok(Err(rpc_err)) => Some(TranscriptSyncOutcome::ErrorOrTimeout(rpc_err.to_string())),
        Err(HookConnectError::AuthOrProtocol(auth_err)) => {
            Some(TranscriptSyncOutcome::ErrorOrTimeout(auth_err.to_string()))
        }
        Err(HookConnectError::DaemonOffline(_)) => {
            if allow_local_db_fallback {
                None
            } else {
                // ADR-0016 §1: Stop hooks skip passive sync silently when daemon is offline
                // (0 in-process SQLite/E5 opens during Stop).
                Some(TranscriptSyncOutcome::SkippedDaemonOffline)
            }
        }
    }
}

fn sync_verified_transcript_local_db(
    workspace: &Path,
    home_dir: &Path,
    transcript_path: &Path,
    conversation_id: &str,
    verified_open: VerifiedClientOpen,
    explicit_db: Option<PathBuf>,
    origin_trace_id: Option<String>,
) -> Result<(usize, u64), String> {

    let engine = open_local_cli_engine(explicit_db)?;
    let ns = resolve_workspace_namespace(workspace, None);
    let now_iso = monotonic_iso8601_utc();

    let is_subagent = origin_trace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some();

    match verified_open {
        VerifiedClientOpen::SingleHarness(mut handle) => {
            let canon_str = handle.canonical_path.to_string_lossy().into_owned();
            let saved_offset =
                resolve_local_watermark_for_path(&engine, conversation_id, &ns, &canon_str)?;
            if !engine.embedder().is_neural_e5() || is_subagent {
                return Ok((0, saved_offset));
            }
            let turn = read_and_extract_verified_transcript_turn(
                &mut handle,
                saved_offset,
                Some(workspace),
            )?;
            let ingest_origin = verified_origin_for_harness(
                handle.harness,
                &handle.canonical_home,
                &handle.canonical_path,
                &turn.opencode_embedded_session,
            );
            let mut accepted = 0usize;
            for utt in turn.utterances {
                let outcomes = engine
                    .ingest_ugate_text_block(
                        &ns,
                        &utt,
                        conversation_id,
                        ingest_origin.clone(),
                        origin_trace_id.as_deref(),
                        &now_iso,
                    )
                    .map_err(|e| format!("U-Gate ingest failed: {e}"))?;
                accepted += count_accepted_ugate_outcomes(&outcomes);
            }
            {
                let conn = engine
                    .cortex_pool()
                    .acquire()
                    .map_err(|e| format!("acquire failed: {e}"))?;
                cortex_core::db::upsert_transcript_watermark(
                    &conn,
                    conversation_id,
                    &ns,
                    &canon_str,
                    turn.next_watermark as i64,
                    &now_iso,
                )
                .map_err(|e| format!("watermark update failed: {e}"))?;
            }
            let _ = engine.persist_snapshot();
            Ok((accepted, turn.next_watermark))
        }
        VerifiedClientOpen::LegacyGemini => {
            let sid_opt = Some(conversation_id).filter(|s| !s.trim().is_empty());
            let (delta, outcomes) = engine
                .ingest_gemini_transcript_incremental(
                    transcript_path,
                    Some(home_dir),
                    sid_opt,
                    &ns,
                    Sensitivity::LocalOnly,
                    origin_trace_id.as_deref(),
                    &now_iso,
                )
                .map_err(|e| format!("Gemini transcript incremental ingest failed: {e}"))?;
            if !engine.embedder().is_neural_e5() || is_subagent {
                return Ok((0, delta.next_watermark));
            }
            let accepted = count_accepted_ugate_outcomes(&outcomes);
            let _ = engine.persist_snapshot();
            Ok((accepted, delta.next_watermark))
        }
        VerifiedClientOpen::LegacyAgy {
            mut file,
            canonical_home,
            canonical_path,
        } => {
            let canon_str = canonical_path.to_string_lossy().into_owned();
            let saved_offset =
                resolve_local_watermark_for_path(&engine, conversation_id, &ns, &canon_str)?;
            if !engine.embedder().is_neural_e5() || is_subagent {
                return Ok((0, saved_offset));
            }
            let (utterances, next_offset, _) =
                read_and_extract_antigravity_utterances_from_file(&mut file, saved_offset)
                    .map_err(|e| format!("bounded transcript read failed: {e}"))?;
            let ingest_origin = verified_origin_for_harness(
                HarnessId::Antigravity,
                &canonical_home,
                &canonical_path,
                &crate::harnesses::transcript_sync::OpenCodeEmbeddedSession::Absent,
            );

            let mut accepted = 0usize;
            for utt in utterances {
                let outcomes = engine
                    .ingest_ugate_text_block(
                        &ns,
                        &utt,
                        conversation_id,
                        ingest_origin.clone(),
                        origin_trace_id.as_deref(),
                        &now_iso,
                    )
                    .map_err(|e| format!("U-Gate ingest failed: {e}"))?;
                accepted += count_accepted_ugate_outcomes(&outcomes);
            }

            {
                let conn = engine
                    .cortex_pool()
                    .acquire()
                    .map_err(|e| format!("acquire failed: {e}"))?;
                cortex_core::db::upsert_transcript_watermark(
                    &conn,
                    conversation_id,
                    &ns,
                    &canon_str,
                    next_offset as i64,
                    &now_iso,
                )
                .map_err(|e| format!("watermark update failed: {e}"))?;
            }
            let _ = engine.persist_snapshot();
            Ok((accepted, next_offset))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn sync_verified_transcript_turn_for_harness(
    workspace: &Path,
    home_dir: &Path,
    transcript_path: &Path,
    conversation_id: &str,
    harness: Option<HarnessId>,
    allow_local_db_fallback: bool,
    explicit_socket: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    origin_trace_id: Option<String>,
) -> Result<(usize, u64), String> {
    match sync_verified_transcript_turn_classified(
        workspace,
        home_dir,
        transcript_path,
        conversation_id,
        harness,
        allow_local_db_fallback,
        explicit_socket,
        explicit_db,
        origin_trace_id,
    ) {
        TranscriptSyncOutcome::Synced {
            accepted_count,
            watermarked_offset,
            ..
        } => Ok((accepted_count, watermarked_offset)),
        TranscriptSyncOutcome::Queued | TranscriptSyncOutcome::SkippedDaemonOffline => Ok((0, 0)),
        TranscriptSyncOutcome::ErrorOrTimeout(err) => Err(err),
    }
}

pub fn sync_verified_transcript_turn(
    workspace: &Path,
    home_dir: &Path,
    transcript_path: &Path,
    conversation_id: &str,
    explicit_socket: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    origin_trace_id: Option<String>,
) -> Result<(usize, u64), String> {
    sync_verified_transcript_turn_for_harness(
        workspace,
        home_dir,
        transcript_path,
        conversation_id,
        None,
        true,
        explicit_socket,
        explicit_db,
        origin_trace_id,
    )
}

pub fn run_ingest_hook_cli(args: IngestHookArgs) -> ExitCode {
    if let Some(warning) =
        crate::orchestrate::deprecated_lang_flag_warning("ingest-hook", args.lang.as_deref())
    {
        eprintln!("{warning}");
    }
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let effective_origin_trace_id =
        crate::ipc::peer_process::inspect_current_process_tier_c_origin_trace()
            .or(args.origin_trace_id);

    if let Some(tp) = args.transcript.as_deref() {
        let Some(home) = resolve_home_dir_opt() else {
            eprintln!("HOME environment variable is required for verified transcript ingestion");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        let conv_id = args
            .conversation_id
            .as_deref()
            .unwrap_or("cli-ingest-session");
        return match sync_verified_transcript_turn(
            &ws,
            &home,
            tp,
            conv_id,
            args.socket,
            args.db,
            effective_origin_trace_id,
        ) {
            Ok((accepted, offset)) => {
                if args.json {
                    println!(
                        "{}",
                        json!({ "mode": "transcript", "accepted": accepted, "watermarked_offset": offset })
                    );
                } else {
                    println!("cortex ingest-hook: synced transcript (accepted={accepted}, offset={offset})");
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("cortex ingest-hook transcript error: {e}");
                ExitCode::from(
                    crate::commands::scip_eval::classify_runtime_artifact_exit_code(
                        &e,
                        CanonicalExitCode::PolicyTamperDetected,
                    ),
                )
            }
        };
    }

    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(
                crate::commands::scip_eval::classify_runtime_artifact_exit_code(
                    &e,
                    CanonicalExitCode::SandboxUnavailable,
                ),
            );
        }
    };
    if let Err(e) = engine.reload_constitution_from_workspace(&ws) {
        eprintln!(
            "{}: failed loading workspace constitution in {}: {e}",
            CanonicalExitCode::PolicyTamperDetected.symbol(),
            ws.display()
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let ns = resolve_workspace_namespace(&ws, None);
    let now_iso = monotonic_iso8601_utc();

    if let Some(md_path) = args.md.as_deref() {
        let target = if md_path.is_absolute() {
            md_path.to_path_buf()
        } else {
            ws.join(md_path)
        };
        let ch = super::common::try_resolve_cortex_home_dir().ok();
        return match engine.sync_markdown_file_with_home(&target, &ns, &now_iso, ch.as_deref()) {
            Ok(res) => {
                let _ = engine.persist_snapshot();
                if args.json {
                    println!(
                        "{}",
                        json!({
                            "mode": "markdown_readonly",
                            "uid": res.node.uid,
                            "epistemic_status": res.node.epistemic_status.as_str(),
                            "downgraded_from_unapproved_claim": res.downgraded_to_provisional
                        })
                    );
                } else {
                    println!(
                        "cortex ingest-hook: synced {} -> {} (downgraded={})",
                        target.display(),
                        res.node.epistemic_status.as_str(),
                        res.downgraded_to_provisional
                    );
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("cortex ingest-hook markdown sync failed: {e}");
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
        };
    }

    if let Some(text) = args.text.as_deref() {
        let session_id = args
            .conversation_id
            .as_deref()
            .unwrap_or("cli-ingest-text");
        return match engine.ingest_ugate_text_block(
            &ns,
            text,
            session_id,
            IngestOrigin::CliText,
            effective_origin_trace_id.as_deref(),
            &now_iso,
        ) {
            Ok(outcomes) => {
                let _ = engine.persist_snapshot();
                if args.json {
                    println!("{}", serde_json::to_string(&outcomes).unwrap_or_default());
                } else {
                    println!("cortex ingest-hook: processed {} proposition(s)", outcomes.len());
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("cortex ingest-hook text failed: {e}");
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
        };
    }

    eprintln!("cortex ingest-hook requires one of `--text`, `--md`, or `--transcript`");
    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
}

#[cfg(test)]
mod m14_tests {
    use super::*;
    use std::fs;

    #[test]
    fn m14_ingest_hook_fails_closed_on_corrupt_or_symlinked_constitution() {
        let base = std::env::temp_dir().join(format!("cx_memory_m14_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        let db_path = base.join("cortex.sqlite");

        // 1. Corrupt `_genesis/constitution.yaml` must fail closed (`EXIT 78`).
        fs::write(
            ws.join("_genesis/constitution.yaml"),
            "version: \"3.3\"\naxioms: \"invalid\"\n",
        )
        .unwrap();
        let corrupt_code = run_ingest_hook_cli(IngestHookArgs {
            workspace: Some(ws.clone()),
            db: Some(db_path.clone()),
            socket: None,
            text: Some("All services must enforce timeouts.".to_string()),
            lang: None,
            md: None,
            transcript: None,
            conversation_id: None,
            origin_trace_id: None,
            json: true,
        });
        assert_eq!(
            corrupt_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "corrupt constitution.yaml must fail closed EXIT 78 in ingest-hook"
        );

        // 2. Symlinked `_genesis/constitution.yaml` must fail closed (`EXIT 78`).
        let outside = base.join("outside.yaml");
        fs::write(&outside, "version: \"3.3\"\n").unwrap();
        fs::remove_file(ws.join("_genesis/constitution.yaml")).unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("_genesis/constitution.yaml")).unwrap();
        let sym_code = run_ingest_hook_cli(IngestHookArgs {
            workspace: Some(ws),
            db: Some(db_path),
            socket: None,
            text: Some("All services must enforce timeouts.".to_string()),
            lang: None,
            md: None,
            transcript: None,
            conversation_id: None,
            origin_trace_id: None,
            json: true,
        });
        assert_eq!(
            sym_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "symlinked constitution.yaml must fail closed EXIT 78 in ingest-hook"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ug11_ingest_hook_lang_flag_parses_optional_warns_when_set_and_avoids_tr_bias() {
        use crate::cli::{Cli, Commands};
        use clap::Parser;

        let omitted = Cli::try_parse_from([
            "cortex",
            "ingest-hook",
            "--text",
            "All services must enforce mTLS.",
        ])
        .expect("parse ingest-hook without --lang");
        match omitted.command {
            Some(Commands::IngestHook(a)) => assert_eq!(a.lang, None),
            other => panic!("expected IngestHook, got {other:?}"),
        }

        let explicit = Cli::try_parse_from([
            "cortex",
            "ingest-hook",
            "--text",
            "All services must enforce mTLS.",
            "--lang",
            "tr",
        ])
        .expect("parse ingest-hook with deprecated --lang");
        match explicit.command {
            Some(Commands::IngestHook(a)) => assert_eq!(a.lang.as_deref(), Some("tr")),
            other => panic!("expected IngestHook, got {other:?}"),
        }

        assert_eq!(
            crate::orchestrate::deprecated_lang_flag_warning("ingest-hook", None),
            None
        );
        let warn = crate::orchestrate::deprecated_lang_flag_warning("ingest-hook", Some("tr"))
            .expect("explicit --lang must produce deprecation warning");
        assert!(warn.contains("ingest-hook --lang tr"), "{warn}");
        assert!(warn.contains("deprecated"), "{warn}");
        assert!(warn.contains("v3.9.0"), "{warn}");
        assert!(warn.contains("v4.0.0"), "{warn}");

        // Functional check: both omitted `--lang` and explicit `--lang tr` succeed cleanly on
        // an English normative rule without forcing Turkish bias.
        let base = std::env::temp_dir().join(format!("cx_memory_ug11_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let db_omitted = base.join("omitted.sqlite");
        let db_explicit = base.join("explicit.sqlite");

        let code_omitted = run_ingest_hook_cli(IngestHookArgs {
            workspace: Some(ws.clone()),
            db: Some(db_omitted.clone()),
            socket: None,
            text: Some("All external HTTP handlers must enforce strict TLS 1.3.".to_string()),
            lang: None,
            md: None,
            transcript: None,
            conversation_id: None,
            origin_trace_id: None,
            json: true,
        });
        assert_eq!(code_omitted, ExitCode::from(EXIT_OK));

        let code_explicit = run_ingest_hook_cli(IngestHookArgs {
            workspace: Some(ws),
            db: Some(db_explicit.clone()),
            socket: None,
            text: Some("All external HTTP handlers must enforce strict TLS 1.3.".to_string()),
            lang: Some("tr".to_string()),
            md: None,
            transcript: None,
            conversation_id: None,
            origin_trace_id: None,
            json: true,
        });
        assert_eq!(code_explicit, ExitCode::from(EXIT_OK));

        let eng_omitted = open_local_cli_engine(Some(db_omitted)).unwrap();
        let eng_explicit = open_local_cli_engine(Some(db_explicit)).unwrap();
        let count_nodes = |eng: &cortex_core::CortexEngine| -> i64 {
            let conn = eng.cortex_pool().acquire().unwrap();
            conn.query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(
            count_nodes(&eng_omitted),
            count_nodes(&eng_explicit),
            "--lang tr must act as a no-op with identical ingestion outcome"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn adr0016_stop_hook_transcript_sync_skips_silently_when_daemon_offline_with_zero_db_opens() {
        let base = std::env::temp_dir().join(format!("cx_adr0016_offline_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let ws = base.join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ws_str = ws_canon.to_string_lossy().to_string();
        let claude_slug: String = ws_str
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let tpath = home.join(format!(".claude/projects/{claude_slug}/s1.jsonl"));
        fs::create_dir_all(tpath.parent().unwrap()).unwrap();
        fs::write(
            &tpath,
            format!("{{\"type\":\"user\",\"cwd\":\"{ws_str}\",\"message\":{{\"role\":\"user\",\"content\":\"Always enforce mTLS.\"}}}}\n"),
        )
        .unwrap();

        let missing_sock = base.join("no-such-daemon.sock");
        let classified_offline = sync_verified_transcript_turn_classified(
            &ws,
            &home,
            &tpath,
            "sess-offline-1",
            Some(HarnessId::Claude),
            false,
            Some(missing_sock.clone()),
            None,
            None,
        );
        assert_eq!(classified_offline, TranscriptSyncOutcome::SkippedDaemonOffline);

        let res = sync_verified_transcript_turn_for_harness(
            &ws,
            &home,
            &tpath,
            "sess-offline-1",
            Some(HarnessId::Claude),
            false,
            Some(missing_sock),
            None,
            None,
        )
        .expect("offline Stop hook must skip silently without error");
        assert_eq!(res, (0, 0));

        // Non-socket UDS tamper must classify as ErrorOrTimeout (NEVER SkippedDaemonOffline!).
        let fake_sock = base.join("fake-not-socket.sock");
        fs::write(&fake_sock, "tamper").unwrap();
        let auth_err = sync_verified_transcript_turn_classified(
            &ws,
            &home,
            &tpath,
            "sess-offline-1",
            Some(HarnessId::Claude),
            false,
            Some(fake_sock),
            None,
            None,
        );
        assert!(
            matches!(auth_err, TranscriptSyncOutcome::ErrorOrTimeout(_)),
            "non-socket UDS must classify as ErrorOrTimeout, got {auth_err:?}"
        );

        // Explicit `--db` with allow_local_db_fallback=false also skips cleanly,
        // and cross-harness mismatch fails closed even before touching UDS/DB.
        let wrong_harness = sync_verified_transcript_turn_for_harness(
            &ws,
            &home,
            &tpath,
            "sess-offline-1",
            Some(HarnessId::Pi),
            false,
            Some(base.join("no-such-daemon.sock")),
            None,
            None,
        )
        .expect_err("Pi harness must reject Claude transcript path before IPC");
        assert!(wrong_harness.contains("PermissionDenied"), "{wrong_harness}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df314_43_classify_transcript_sync_ipc_distinguishes_offline_vs_build_hash_mismatch() {
        let ok = classify_transcript_sync_ipc_outcome(
            Ok(Ok(crate::ipc::IngestTranscriptResponse {
                accepted_count: 3,
                dropped_count: 0,
                watermarked_offset: 512,
                ..crate::ipc::IngestTranscriptResponse::default()
            })),
            false,
        );
        assert_eq!(
            ok,
            Some(TranscriptSyncOutcome::Synced {
                accepted_count: 3,
                watermarked_offset: 512,
                detail: Some("sync_ingested"),
            })
        );

        let mk_resp = || crate::ipc::IngestTranscriptResponse::default();
        // Precedence and zero-work detail classifications.
        let mut both_quarantined_and_no_e5 = mk_resp();
        both_quarantined_and_no_e5.subagent_quarantined = 1;
        both_quarantined_and_no_e5.neural_unavailable_dropped = 1;
        assert_eq!(classify_synced_ipc_detail(&both_quarantined_and_no_e5), "subagent_quarantined");

        let mut no_e5 = mk_resp();
        no_e5.neural_unavailable_dropped = 1;
        assert_eq!(classify_synced_ipc_detail(&no_e5), "neural_unavailable");

        let mut deferred = mk_resp();
        deferred.sync_deferred = true;
        deferred.parsed_utterances = 1;
        assert_eq!(classify_synced_ipc_detail(&deferred), "sync_deferred");

        let mut oversized = mk_resp();
        oversized.oversized_lines_skipped = 2;
        oversized.delta_bytes_scanned = 4096;
        assert_eq!(classify_synced_ipc_detail(&oversized), "oversized_lines_skipped");

        assert_eq!(classify_synced_ipc_detail(&mk_resp()), "empty_delta");

        let mut schema_miss = mk_resp();
        schema_miss.delta_bytes_scanned = 1024;
        assert_eq!(classify_synced_ipc_detail(&schema_miss), "no_user_utterances");

        let mut code_only = mk_resp();
        code_only.parsed_utterances = 1;
        code_only.delta_bytes_scanned = 256;
        assert_eq!(classify_synced_ipc_detail(&code_only), "non_prose_stripped");

        let mut prefiltered = mk_resp();
        prefiltered.parsed_utterances = 1;
        prefiltered.parsed_sentences = 2;
        prefiltered.prefilter_dropped = 2;
        prefiltered.dropped_count = 2;
        prefiltered.delta_bytes_scanned = 128;
        assert_eq!(classify_synced_ipc_detail(&prefiltered), "prefilter_dropped");

        // Cooldown-suppressed / burst-capped turns (even with LegacyGemini zero delta_bytes_scanned)
        // must classify as "sync_ingested", never "empty_delta" or "prefilter_dropped".
        let mut suppressed_only = mk_resp();
        suppressed_only.parsed_sentences = 1;
        suppressed_only.dropped_count = 1;
        assert_eq!(classify_synced_ipc_detail(&suppressed_only), "sync_ingested");

        let mut mixed_prefilter_and_suppressed = mk_resp();
        mixed_prefilter_and_suppressed.parsed_utterances = 1;
        mixed_prefilter_and_suppressed.parsed_sentences = 2;
        mixed_prefilter_and_suppressed.prefilter_dropped = 1;
        mixed_prefilter_and_suppressed.dropped_count = 2;
        assert_eq!(
            classify_synced_ipc_detail(&mixed_prefilter_and_suppressed),
            "sync_ingested"
        );

        let mismatch = classify_transcript_sync_ipc_outcome(
            Err(HookConnectError::AuthOrProtocol(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "HELLO rejected (BUILD_HASH_MISMATCH): daemon binary differs",
            ))),
            false,
        );
        match mismatch {
            Some(TranscriptSyncOutcome::ErrorOrTimeout(msg)) => {
                assert!(msg.contains("BUILD_HASH_MISMATCH"), "msg={msg}");
            }
            other => panic!("BUILD_HASH_MISMATCH must classify as ErrorOrTimeout, got {other:?}"),
        }

        let rpc_timeout = classify_transcript_sync_ipc_outcome(
            Ok(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "RPC timed out",
            ))),
            false,
        );
        assert!(matches!(
            rpc_timeout,
            Some(TranscriptSyncOutcome::ErrorOrTimeout(_))
        ));

        let offline_stop = classify_transcript_sync_ipc_outcome(
            Err(HookConnectError::DaemonOffline(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "refused",
            ))),
            false,
        );
        assert_eq!(offline_stop, Some(TranscriptSyncOutcome::SkippedDaemonOffline));

        let offline_cli_fallback = classify_transcript_sync_ipc_outcome(
            Err(HookConnectError::DaemonOffline(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "missing",
            ))),
            true,
        );
        assert_eq!(offline_cli_fallback, None);
    }

    #[test]
    fn adr0003_transcript_sync_fails_closed_on_tampered_policy_lock() {
        let base = std::env::temp_dir().join(format!("cx_adr0003_mem_tamper_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let ws = base.join("ws");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("policy.lock.json"), "{ \"tampered\": true }\n").unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ws_str = ws_canon.to_string_lossy().to_string();
        let claude_slug: String = ws_str
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let tpath = home.join(format!(".claude/projects/{claude_slug}/s1.jsonl"));
        fs::create_dir_all(tpath.parent().unwrap()).unwrap();
        fs::write(
            &tpath,
            format!("{{\"type\":\"user\",\"cwd\":\"{ws_str}\",\"message\":{{\"role\":\"user\",\"content\":\"Always enforce mTLS.\"}}}}\n"),
        )
        .unwrap();
        let existing_sock = base.join("present.sock");
        fs::write(&existing_sock, "placeholder").unwrap();

        let outcome = sync_verified_transcript_turn_classified(
            &ws,
            &home,
            &tpath,
            "sess-tamper-1",
            Some(HarnessId::Claude),
            false,
            Some(existing_sock),
            None,
            None,
        );
        match outcome {
            TranscriptSyncOutcome::ErrorOrTimeout(msg) => {
                assert!(msg.contains("POLICY_TAMPER_DETECTED"), "expected tamper error, got: {msg}");
            }
            other => panic!("tampered policy.lock.json must fail closed, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn count_accepted_ugate_outcomes_excludes_skipped_cap_full_and_quarantined() {
        let mk = |shadow_outcome: Option<cortex_core::db::ShadowUpsertOutcome>| {
            cortex_core::UGateIngestOutcome {
                sentence: "Always verify TLS certificates.".to_string(),
                decision: cortex_core::UGateV2Decision::ShadowStage { rule_score: 0.9 },
                staged_node_uid: None,
                hitl_mutation_id: None,
                shadow_outcome,
                stage_error: None,
                conflict_suppression: None,
                shadow_q8_decode_skips: 0,
            }
        };
        let outcomes = vec![
            mk(None),
            mk(Some(cortex_core::db::ShadowUpsertOutcome::SkippedCapFull)),
            mk(Some(cortex_core::db::ShadowUpsertOutcome::SubagentQuarantined)),
            mk(Some(cortex_core::db::ShadowUpsertOutcome::DuplicateSameSession {
                candidate_id: "SHAD-DUP".to_string(),
                hit_count: 1,
                cosine: 1.0,
            })),
            mk(Some(cortex_core::db::ShadowUpsertOutcome::Inserted {
                candidate_id: "SHAD-OK".to_string(),
            })),
            cortex_core::UGateIngestOutcome {
                sentence: "Escalated conflict accepted.".to_string(),
                decision: cortex_core::UGateV2Decision::EscalateConflict {
                    related_uid: "RULE-1".to_string(),
                    s_hat: 0.9,
                    unit_conflict: false,
                    rule_score: 0.9,
                },
                staged_node_uid: Some("PROV-CONF-1".to_string()),
                hitl_mutation_id: Some("HITL-CONF-1".to_string()),
                shadow_outcome: None,
                stage_error: None,
                conflict_suppression: None,
                shadow_q8_decode_skips: 0,
            },
            cortex_core::UGateIngestOutcome {
                sentence: "Escalated conflict quarantined.".to_string(),
                decision: cortex_core::UGateV2Decision::EscalateConflict {
                    related_uid: "RULE-1".to_string(),
                    s_hat: 0.9,
                    unit_conflict: false,
                    rule_score: 0.9,
                },
                staged_node_uid: None,
                hitl_mutation_id: None,
                shadow_outcome: Some(cortex_core::db::ShadowUpsertOutcome::SubagentQuarantined),
                stage_error: None,
                conflict_suppression: None,
                shadow_q8_decode_skips: 0,
            },
            cortex_core::UGateIngestOutcome {
                sentence: "Cooldown suppressed.".to_string(),
                decision: cortex_core::UGateV2Decision::EscalateConflict {
                    related_uid: "RULE-1".to_string(),
                    s_hat: 0.9,
                    unit_conflict: false,
                    rule_score: 0.9,
                },
                staged_node_uid: None,
                hitl_mutation_id: None,
                shadow_outcome: None,
                stage_error: None,
                conflict_suppression: Some(cortex_core::ConflictSuppressionReason::CooldownSuppressed),
                shadow_q8_decode_skips: 0,
            },
            cortex_core::UGateIngestOutcome {
                sentence: "Burst cap skipped.".to_string(),
                decision: cortex_core::UGateV2Decision::EscalateConflict {
                    related_uid: "RULE-1".to_string(),
                    s_hat: 0.9,
                    unit_conflict: false,
                    rule_score: 0.9,
                },
                staged_node_uid: None,
                hitl_mutation_id: None,
                shadow_outcome: None,
                stage_error: None,
                conflict_suppression: Some(cortex_core::ConflictSuppressionReason::BurstCapSkipped),
                shadow_q8_decode_skips: 0,
            },
            cortex_core::UGateIngestOutcome {
                sentence: "Already verified.".to_string(),
                decision: cortex_core::UGateV2Decision::EscalateConflict {
                    related_uid: "RULE-1".to_string(),
                    s_hat: 0.9,
                    unit_conflict: false,
                    rule_score: 0.9,
                },
                staged_node_uid: None,
                hitl_mutation_id: None,
                shadow_outcome: None,
                stage_error: None,
                conflict_suppression: Some(cortex_core::ConflictSuppressionReason::AlreadyVerified),
                shadow_q8_decode_skips: 0,
            },
            cortex_core::UGateIngestOutcome {
                sentence: "Existing pending.".to_string(),
                decision: cortex_core::UGateV2Decision::EscalateConflict {
                    related_uid: "RULE-1".to_string(),
                    s_hat: 0.9,
                    unit_conflict: false,
                    rule_score: 0.9,
                },
                staged_node_uid: None,
                hitl_mutation_id: None,
                shadow_outcome: None,
                stage_error: None,
                conflict_suppression: Some(cortex_core::ConflictSuppressionReason::ExistingPending),
                shadow_q8_decode_skips: 0,
            },
        ];
        assert_eq!(count_accepted_ugate_outcomes(&outcomes), 2);
    }

    #[test]
    fn memory_rejects_foreign_antigravity_without_legacy_gemini_and_preserves_case_variant_watermark() {
        let root = std::env::temp_dir().join(format!(
            "cx_memory_prov_wm_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let ws = root.join("repo");
        fs::create_dir_all(&ws).unwrap();

        let agy_log = home
            .join(".gemini/antigravity/brain/conv-victim/.system_generated/logs/Transcript.jsonl");
        fs::create_dir_all(agy_log.parent().unwrap()).unwrap();
        fs::write(
            &agy_log,
            "{\"role\":\"user\",\"content\":\"Always validate TLS certs.\"}\n",
        )
        .unwrap();

        // 1. Omitted-harness foreign Antigravity path must fail closed on antigravity verifier
        // without falling through to LegacyGemini.
        let outcome = sync_verified_transcript_turn_classified(
            &ws,
            &home,
            &agy_log,
            "conv-attacker",
            None,
            false,
            Some(root.join("missing.sock")),
            None,
            None,
        );
        match outcome {
            TranscriptSyncOutcome::ErrorOrTimeout(msg) => {
                assert!(
                    msg.contains("antigravity") && !msg.contains("gemini:"),
                    "rejected Antigravity path must not fall through to LegacyGemini: {msg}"
                );
            }
            other => panic!("expected ErrorOrTimeout, got {other:?}"),
        }

        // 2. Watermark resolver preserves offset across `/private/var` <-> `/var` and
        // macOS/Windows case/NFC variants without calling `fs::canonicalize` or resetting to 0.
        let eng = cortex_core::CortexEngine::open_in_memory().unwrap();
        let ns = "ws:wm-case";
        let stored_path = "/private/var/tmp/home/.gemini/antigravity/brain/conv-1/.system_generated/logs/Transcript.jsonl";
        {
            let conn = eng.cortex_pool().acquire().unwrap();
            cortex_core::db::upsert_transcript_watermark(
                &conn,
                "conv-1",
                ns,
                stored_path,
                512,
                "2026-12-06T10:00:00Z",
            )
            .unwrap();
        }
        let queried_same_alias = "/var/tmp/home/.gemini/antigravity/brain/conv-1/.system_generated/logs/Transcript.jsonl";
        assert_eq!(
            resolve_local_watermark_for_path(&eng, "conv-1", ns, queried_same_alias).unwrap(),
            512
        );
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            let queried_lower = "/var/tmp/home/.gemini/antigravity/brain/conv-1/.system_generated/logs/transcript.jsonl";
            assert_eq!(
                resolve_local_watermark_for_path(&eng, "conv-1", ns, queried_lower).unwrap(),
                512,
                "case-insensitive filesystem must preserve watermark across casing variants"
            );
        }
        let different_file = "/var/tmp/home/.gemini/antigravity/brain/conv-1/.system_generated/logs/other.jsonl";
        assert_eq!(
            resolve_local_watermark_for_path(&eng, "conv-1", ns, different_file).unwrap(),
            0
        );

        let _ = fs::remove_dir_all(&root);
    }
}
