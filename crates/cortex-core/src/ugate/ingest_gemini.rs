//! Incremental Gemini CLI transcript sync helper on [`crate::CortexEngine`].

#![forbid(unsafe_code)]

use super::{IngestOrigin, is_ingestible_transcript_turn};
use crate::db::{self, UGateIngestGuard};
use crate::gemini_transcript::{
    GeminiTranscriptDelta, GeminiTranscriptFormat, commit_gemini_transcript_watermark,
    open_verified_gemini_transcript, open_verified_transcript_file_nofollow,
    peek_gemini_transcript_delta_with_watermark,
};
use crate::schema::Sensitivity;
use crate::{CortexEngine, UGateIngestOutcome};
use std::path::Path;

impl CortexEngine {
    /// Incrementally extract newly appended conversational turns from a legacy Gemini CLI transcript
    /// (`session-*.json` or `.jsonl`), route every new `User` utterance through U-Gate v2 under
    /// unverified insert-only provenance (`IngestOrigin::CliText`), and commit `transcript_watermarks`
    /// ONLY after routing succeeds.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_gemini_transcript_incremental(
        &self,
        transcript_path: &Path,
        home_dir_opt: Option<&Path>,
        session_id_override: Option<&str>,
        namespace: &str,
        event_sensitivity: Sensitivity,
        origin_trace_id: Option<&str>,
        now_iso: &str,
    ) -> anyhow::Result<(GeminiTranscriptDelta, Vec<UGateIngestOutcome>)> {
        self.ingest_gemini_transcript_incremental_with_guard(
            transcript_path,
            home_dir_opt,
            session_id_override,
            namespace,
            event_sensitivity,
            origin_trace_id,
            now_iso,
            &UGateIngestGuard::default(),
        )
    }

    /// Same as [`Self::ingest_gemini_transcript_incremental`], propagating a cooperative
    /// [`UGateIngestGuard`] into passive U-Gate ingestion so bounded synchronous `Stop`-hook
    /// latency budgets fail closed without advancing `transcript_watermarks`.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_gemini_transcript_incremental_with_guard(
        &self,
        transcript_path: &Path,
        home_dir_opt: Option<&Path>,
        session_id_override: Option<&str>,
        namespace: &str,
        _event_sensitivity: Sensitivity,
        origin_trace_id: Option<&str>,
        now_iso: &str,
        guard: &UGateIngestGuard<'_>,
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
            let mut batch = self.ingest_ugate_text_block_with_guard(
                namespace,
                &turn.content,
                &delta.session_id,
                IngestOrigin::CliText,
                origin_trace_id,
                now_iso,
                guard,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{list_pending_hitl_mutations, list_shadow_candidates};
    use crate::tensor::{E5_HIDDEN_SIZE, Embedder, MODEL_ID_CANDLE_F16};
    use crate::ugate::{DecisionHead, UNVERIFIED_CLI_TEXT_SESSION_ID};
    use std::sync::Arc;

    struct LegacyGeminiMockNeuralEmbedder;

    impl Embedder for LegacyGeminiMockNeuralEmbedder {
        fn is_neural_e5(&self) -> bool {
            true
        }

        fn model_id(&self) -> &str {
            MODEL_ID_CANDLE_F16
        }

        fn embed_query(&self, _query: &str) -> Vec<f32> {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            let val = 1.0f32 / (24.0f32).sqrt();
            for item in v.iter_mut().take(24) {
                *item = val;
            }
            v
        }

        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            self.embed_query(&format!("{title} {body}"))
        }
    }

    #[test]
    fn legacy_gemini_incremental_ingest_fails_closed_to_unverified_insert_only() {
        let root = std::env::temp_dir().join(format!(
            "cx_legacy_gem_insert_only_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let chats = home.join(".gemini/tmp/proj-a/chats");
        std::fs::create_dir_all(&chats).unwrap();
        let f1 = chats.join("session-1.json");
        let f2 = chats.join("session-2.json");
        let rule = "Always parameterize SQL queries across auth boundaries.";
        std::fs::write(
            &f1,
            format!("{{\"sessionId\":\"gem-s1\",\"messages\":[{{\"type\":\"user\",\"content\":\"{rule}\"}}]}}"),
        )
        .unwrap();
        std::fs::write(
            &f2,
            format!("{{\"sessionId\":\"gem-s2\",\"messages\":[{{\"type\":\"user\",\"content\":\"{rule}\"}}]}}"),
        )
        .unwrap();

        let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(LegacyGeminiMockNeuralEmbedder))
            .expect("open mock neural engine");
        eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:legacy-gem-unverified";

        let (_, out1) = eng
            .ingest_gemini_transcript_incremental(
                &f1,
                Some(&home),
                None,
                ns,
                Sensitivity::LocalOnly,
                None,
                "2026-12-06T10:00:00Z",
            )
            .expect("ingest legacy gemini 1");
        assert_eq!(out1.len(), 1);
        let (_, out2) = eng
            .ingest_gemini_transcript_incremental(
                &f2,
                Some(&home),
                None,
                ns,
                Sensitivity::LocalOnly,
                None,
                "2026-12-06T10:05:00Z",
            )
            .expect("ingest legacy gemini 2");
        assert_eq!(out2.len(), 1);
        assert!(out2[0].hitl_mutation_id.is_none());

        let conn = eng.cortex_pool().acquire().unwrap();
        let rows = list_shadow_candidates(&conn, ns, None, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].first_session_id, UNVERIFIED_CLI_TEXT_SESSION_ID);
        assert_eq!(rows[0].last_session_id, UNVERIFIED_CLI_TEXT_SESSION_ID);
        assert_eq!(rows[0].hit_count, 1, "two legacy gemini sessions must never corroborate");
        assert!(list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_gemini_with_guard_defers_without_advancing_watermark_on_expired_deadline() {
        use std::time::{Duration, Instant};

        let root = std::env::temp_dir().join(format!(
            "cx_legacy_gem_guard_defer_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let chats = home.join(".gemini/tmp/proj/chats");
        std::fs::create_dir_all(&chats).unwrap();
        let tpath = chats.join("session-guard.jsonl");
        std::fs::write(
            &tpath,
            "{\"role\":\"user\",\"content\":\"Always enforce mTLS on internal RPC routes.\"}\n",
        )
        .unwrap();

        let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(
            LegacyGeminiMockNeuralEmbedder,
        ))
        .unwrap();
        eng.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:gem-guard-defer";

        let err = eng
            .ingest_gemini_transcript_incremental_with_guard(
                &tpath,
                Some(&home),
                Some("gem-guard-1"),
                ns,
                Sensitivity::LocalOnly,
                None,
                "2026-12-25T10:00:00Z",
                &UGateIngestGuard {
                    abort_flag: None,
                    deadline: Some(Instant::now() - Duration::from_millis(1)),
                    yield_for_foreground: None,
                },
            )
            .expect_err("expired deadline must defer LegacyGemini ingest");
        assert!(
            err.to_string().contains("SHADOW_COOLDOWN_SCAN_DEFERRED:"),
            "{err}"
        );
        let conn = eng.cortex_pool().acquire().unwrap();
        assert_eq!(
            db::get_transcript_watermark(&conn, "gem-guard-1", ns).unwrap(),
            None,
            "deferred LegacyGemini ingest must NOT advance watermark"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
