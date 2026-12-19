//! Incremental Gemini CLI transcript sync helper on [`crate::CortexEngine`].

#![forbid(unsafe_code)]

use super::{IngestOrigin, is_ingestible_transcript_turn};
use crate::db;
use crate::gemini_transcript::{
    GeminiTranscriptDelta, GeminiTranscriptFormat, commit_gemini_transcript_watermark,
    open_verified_gemini_transcript, open_verified_transcript_file_nofollow,
    peek_gemini_transcript_delta_with_watermark,
};
use crate::schema::Sensitivity;
use crate::{CortexEngine, UGateIngestOutcome};
use std::path::Path;

impl CortexEngine {
    /// Incrementally extract newly appended conversational turns from a Gemini CLI transcript
    /// (`session-*.json` or `.jsonl`), route every new `User` utterance through U-Gate v2
    /// (`IngestOrigin::AutoIngestHook`), and commit `transcript_watermarks` ONLY after routing succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_gemini_transcript_incremental(
        &self,
        transcript_path: &Path,
        home_dir_opt: Option<&Path>,
        session_id_override: Option<&str>,
        namespace: &str,
        _event_sensitivity: Sensitivity,
        origin_trace_id: Option<&str>,
        now_iso: &str,
    ) -> anyhow::Result<(GeminiTranscriptDelta, Vec<UGateIngestOutcome>)> {
        let is_subagent = origin_trace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some();
        if !self.embedder.is_neural_e5() || is_subagent {
            // Verify transcript path BOLA confinement first so forged/symlink paths still fail
            // closed, then short-circuit with zero file-body reads, zero parsing, and zero writes.
            let _verified = match home_dir_opt {
                Some(home) => open_verified_gemini_transcript(transcript_path, home),
                None => open_verified_transcript_file_nofollow(transcript_path),
            }
            .map_err(|e| anyhow::anyhow!("open Gemini transcript failed: {e}"))?;
            let sid = session_id_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| {
                    transcript_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("gemini-session")
                        .to_string()
                });
            let saved = {
                let conn = self.cortex_pool.acquire()?;
                db::get_transcript_watermark(&conn, &sid, namespace)?
                    .unwrap_or(0)
                    .max(0) as u64
            };
            let format = if transcript_path
                .extension()
                .and_then(|e| e.to_str())
                == Some("jsonl")
            {
                GeminiTranscriptFormat::JsonLines
            } else {
                GeminiTranscriptFormat::SessionJson
            };
            return Ok((
                GeminiTranscriptDelta {
                    session_id: sid,
                    format,
                    previous_watermark: saved,
                    next_watermark: saved,
                    was_reset: false,
                    turns: Vec::new(),
                    utterances: Vec::new(),
                },
                Vec::new(),
            ));
        }

        let delta = {
            let conn = self.cortex_pool.acquire()?;
            peek_gemini_transcript_delta_with_watermark(
                &conn,
                transcript_path,
                home_dir_opt,
                session_id_override,
                namespace,
            )
            .map_err(anyhow::Error::msg)?
        };

        let mut outcomes = Vec::new();
        for turn in &delta.turns {
            if !is_ingestible_transcript_turn(&turn.role) {
                continue;
            }
            let mut batch = self.ingest_ugate_text_block(
                namespace,
                &turn.content,
                &delta.session_id,
                IngestOrigin::AutoIngestHook,
                origin_trace_id,
                now_iso,
            )?;
            outcomes.append(&mut batch);
        }

        {
            let conn = self.cortex_pool.acquire()?;
            commit_gemini_transcript_watermark(&conn, transcript_path, &delta, namespace, now_iso)
                .map_err(anyhow::Error::msg)?;
        }

        Ok((delta, outcomes))
    }
}
