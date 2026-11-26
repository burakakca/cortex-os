//! Exocortex, transcript-ingest, SCIP sandbox, and shutdown helper methods on [`CortexCoreBackend`].

#![forbid(unsafe_code)]

use super::{extract_utterances_from_jsonl_delta, monotonic_iso8601_utc, CortexCoreBackend};
use crate::ipc::{
    IngestTranscriptRequest, IngestTranscriptResponse, RunScipRequest, RunScipResponse,
    SocraticRequest, SocraticResponse, SteelmanRequest, SteelmanResponse, TeachRuleRequest,
    TeachRuleResponse,
};
use crate::scip_runner::{
    materialize_trusted_sandbox_assets, run_full_scip_pipeline, ScipPipelineContext,
    DEFAULT_SCIP_TIMEOUT,
};
use cortex_core::{
    check_egress_allowed, check_required_axioms, enrich_steelman_with_packs_scoped,
    execute_socratic_explain, execute_steelman_challenge, load_packs_from_dir_nofollow,
    merge_personal_profile_into_constitution, verify_policy_lock_nofollow, Constitution,
    EventsStore, IngestOrigin, PersonalProfile, Reversibility, Sensitivity, SocraticExplainRequest,
    SteelmanRequest as CoreSteelmanRequest, TeachRuleRequest as CoreTeachRuleRequest, UGateRoute,
    DEFAULT_EVENTS_RETENTION_DAYS,
};
use std::fs;
use std::path::{Path, PathBuf};

impl CortexCoreBackend {
    pub(crate) fn resolve_effective_cortex_home(&self) -> PathBuf {
        if let Some(ref ch) = self.cortex_home_override {
            return ch.clone();
        }
        if let Some(ch) = std::env::var_os("CORTEX_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(ch);
        }
        if let Some(ref home) = self.home_dir_override {
            return home.join(".cortex");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(".cortex");
        }
        PathBuf::from("/tmp/.cortex")
    }

    /// Load per-workspace `Constitution`, verify any active `policy.lock.json` (`egress_mode` +
    /// `required_axiom_ids`), and apply the strictly non-authoritative `$CORTEX_HOME/profile.yaml`
    /// ZPD overlay locally per request without mutating shared `ArcSwap<Constitution>` (`#100`, `ADR-0003`).
    fn load_effective_constitution_for_request(
        &self,
        workspace_root: &Path,
        egress_mode: &str,
    ) -> Result<Constitution, String> {
        let lock_opt = verify_policy_lock_nofollow(workspace_root)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
        let (repo_constitution, _) = Constitution::load_from_workspace(workspace_root)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}"))?;
        if let Some(ref lock) = lock_opt {
            check_egress_allowed(&lock.effective_controls, egress_mode)?;
            let axiom_violations = check_required_axioms(&lock.effective_controls, &repo_constitution);
            if !axiom_violations.is_empty() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: {}",
                    axiom_violations.join("; ")
                ));
            }
        }
        let cortex_home = self.resolve_effective_cortex_home();
        let personal_opt = PersonalProfile::load_for_cortex_home_nofollow(&cortex_home)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: invalid personal profile.yaml: {e}"))?;
        Ok(match personal_opt {
            Some(ref prof) => merge_personal_profile_into_constitution(&repo_constitution, prof),
            None => repo_constitution,
        })
    }

    pub(crate) fn exec_steelman(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        egress_mode: &'static str,
        req: &SteelmanRequest,
    ) -> Result<SteelmanResponse, String> {
        self.sync_external_sqlite_wal()?;
        let constitution =
            self.load_effective_constitution_for_request(workspace_root, egress_mode)?;
        let rev = req
            .reversibility
            .parse::<Reversibility>()
            .unwrap_or(Reversibility::OneWayDoor);
        let core_req = CoreSteelmanRequest {
            decision_summary: &req.decision_summary,
            reversibility: rev,
            namespace: authorized_namespace,
            egress_mode,
        };
        let packs = load_packs_from_dir_nofollow(&workspace_root.join(".cortex-pack"))
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;
        let mut out = execute_steelman_challenge(
            self.engine.cortex_pool(),
            self.engine.code_pool(),
            self.engine.rcu(),
            self.engine.embedder().as_ref(),
            self.engine.cache(),
            &constitution,
            &core_req,
        )
        .map_err(|e| format!("steelman_challenge failed: {e}"))?;
        enrich_steelman_with_packs_scoped(
            &mut out,
            &packs,
            self.engine.code_pool(),
            &constitution,
            &req.changed_files,
            authorized_namespace,
            egress_mode,
        )
        .map_err(|e| format!("steelman_challenge pack enrichment failed: {e}"))?;

        let mut blind_spots: Vec<String> = out
            .blind_spot_rubric
            .iter()
            .map(|b| format!("[{}: {}] {} (Anchor: {})", b.slot, b.category, b.challenge_question, b.anchored_evidence))
            .collect();
        blind_spots.extend(out.pack_blind_spots.iter().cloned());

        let mut guardian_domains: Vec<String> = out
            .guardian_alerts
            .iter()
            .map(|g| format!("{} ({})", g.domain, g.sensitivity))
            .collect();
        for pid in &out.active_pack_ids {
            guardian_domains.push(format!("cartridge:{pid}"));
        }

        Ok(SteelmanResponse {
            counter_thesis: out.counter_thesis,
            blind_spots,
            guardian_domains,
            relevant_axioms: out
                .cited_axioms
                .iter()
                .map(|a| format!("[{}] {} (weight={:.2})", a.id, a.statement, a.weight))
                .collect(),
            prior_failures: out
                .revoked_decisions
                .iter()
                .map(|r| format!("[{}] {}: {}", r.uid, r.title, r.body))
                .collect(),
            reversibility: out.reversibility.as_str().to_string(),
            requires_checklist_coverage: out.requires_explicit_rationale,
            dropped_pack_ids: out.dropped_pack_ids,
        })
    }

    pub(crate) fn exec_teach_rule(
        &self,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &TeachRuleRequest,
    ) -> Result<TeachRuleResponse, String> {
        let rev = req
            .reversibility
            .parse::<Reversibility>()
            .unwrap_or(Reversibility::TwoWayDoor);
        let now_iso = self.now_iso_override.clone().unwrap_or_else(monotonic_iso8601_utc);
        let core_req = CoreTeachRuleRequest {
            uid_opt: None,
            title: &req.title,
            body: &req.body,
            reversibility: rev,
            namespace: authorized_namespace,
            actor: "mcp_teach_rule",
            origin_trace_id,
            now_iso: &now_iso,
        };
        let res = self.engine.teach_rule(&core_req).map_err(|e| e.to_string())?;
        Ok(TeachRuleResponse {
            staged_uid: res.node.uid,
            mutation_id: res.mutation_id,
            epistemic_status: res.node.epistemic_status.as_str().to_string(),
            sensitivity: res.node.sensitivity.as_str().to_string(),
            requested_action: "PROMOTE_TEACH_RULE".to_string(),
            draft_rule_path: None,
        })
    }

    pub(crate) fn exec_socratic(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        egress_mode: &'static str,
        req: &SocraticRequest,
    ) -> Result<SocraticResponse, String> {
        self.sync_external_sqlite_wal()?;
        let constitution =
            self.load_effective_constitution_for_request(workspace_root, egress_mode)?;
        let core_req = SocraticExplainRequest {
            concept: &req.concept,
            scip_symbol_opt: req.scip_symbol_opt.as_deref(),
            namespace: authorized_namespace,
            egress_mode,
        };
        let out = execute_socratic_explain(self.engine.code_pool(), &constitution, &core_req)
            .map_err(|e| format!("socratic_explain failed: {e}"))?;
        let target_growth_domain = out
            .active_growth
            .first()
            .map(|g| format!("{} (target: {})", g.domain, g.target_level))
            .unwrap_or_else(|| "Systems & Protocol Design (ARCHITECT)".to_string());
        let code_anchors = out
            .code_symbols
            .iter()
            .map(|s| {
                if s.outgoing_relations.is_empty() {
                    format!("{} ({}) @ {}", s.display_name, s.symbol, s.file_path)
                } else {
                    format!("{} ({}) @ {} -> [{}]", s.display_name, s.symbol, s.file_path, s.outgoing_relations.join(", "))
                }
            })
            .collect();
        Ok(SocraticResponse {
            concept: out.concept,
            target_growth_domain,
            bridge_mastery_domains: out.mastery.iter().map(|m| format!("{} ({})", m.domain, m.level)).collect(),
            guiding_questions: out.guiding_questions,
            code_anchors,
            synthesis_prompt: out.analogy_bridge,
        })
    }

    pub(crate) fn exec_ingest_transcript(
        &self,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &IngestTranscriptRequest,
    ) -> Result<IngestTranscriptResponse, String> {
        let home_dir = self
            .home_dir_override
            .clone()
            .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from))
            .ok_or_else(|| "PermissionDenied: daemon HOME directory is unavailable for verified transcript open".to_string())?;
        let raw_tp = Path::new(&req.transcript_path);
        let now_iso = self.now_iso_override.clone().unwrap_or_else(monotonic_iso8601_utc);

        let mut file = match crate::hook_agy::open_verified_antigravity_transcript(raw_tp, &home_dir) {
            Ok(f) => f,
            Err(agy_err) => {
                let sid_opt = Some(req.conversation_id.as_str()).filter(|s| !s.trim().is_empty());
                let (delta, outcomes) = self
                    .engine
                    .ingest_gemini_transcript_incremental(
                        raw_tp,
                        Some(&home_dir),
                        sid_opt,
                        authorized_namespace,
                        Sensitivity::LocalOnly,
                        origin_trace_id,
                        &now_iso,
                    )
                    .map_err(|gem_err| {
                        format!("PermissionDenied: verified server transcript open/ingest failed (agy: {agy_err}; gemini: {gem_err})")
                    })?;
                let (mut accepted_count, mut dropped_count) = (0usize, 0usize);
                for oc in outcomes {
                    match oc.route {
                        UGateRoute::DropNoise | UGateRoute::DropTentative => dropped_count += 1,
                        _ => accepted_count += 1,
                    }
                }
                return Ok(IngestTranscriptResponse {
                    accepted_count,
                    dropped_count,
                    watermarked_offset: delta.next_watermark,
                });
            }
        };

        let saved_offset = {
            let conn = self
                .engine
                .cortex_pool()
                .acquire()
                .map_err(|e| format!("failed acquiring SQLite connection for watermark read: {e}"))?;
            cortex_core::db::get_transcript_watermark(&conn, &req.conversation_id, authorized_namespace)
                .map_err(|e| format!("get_transcript_watermark failed: {e}"))?
                .unwrap_or(0)
                .max(0) as u64
        };
        let (delta_text, next_offset) = crate::hook_agy::read_bounded_transcript_delta(&mut file, saved_offset)
            .map_err(|e| format!("bounded server transcript read failed: {e}"))?;
        let (mut accepted_count, mut dropped_count) = (0usize, 0usize);
        for utt in extract_utterances_from_jsonl_delta(&delta_text) {
            let outcomes = self
                .engine
                .ingest_ugate_text_block(
                    authorized_namespace,
                    &utt,
                    None,
                    IngestOrigin::AutoIngestHook,
                    Sensitivity::LocalOnly,
                    origin_trace_id,
                    &now_iso,
                )
                .map_err(|e| format!("ingest_ugate_text_block failed: {e}"))?;
            for oc in outcomes {
                match oc.route {
                    UGateRoute::DropNoise | UGateRoute::DropTentative => dropped_count += 1,
                    _ => accepted_count += 1,
                }
            }
        }
        let conn = self
            .engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("failed acquiring SQLite connection for watermark: {e}"))?;
        cortex_core::db::upsert_transcript_watermark(
            &conn,
            &req.conversation_id,
            authorized_namespace,
            &req.transcript_path,
            next_offset as i64,
            &now_iso,
        )
        .map_err(|e| format!("upsert_transcript_watermark failed: {e}"))?;
        Ok(IngestTranscriptResponse {
            accepted_count,
            dropped_count,
            watermarked_offset: next_offset,
        })
    }

    pub(crate) fn exec_run_scip(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &RunScipRequest,
    ) -> Result<RunScipResponse, String> {
        if origin_trace_id.is_some_and(|s| !s.trim().is_empty()) && req.custom_cmd.is_some() {
            return Err("PermissionDenied: custom SCIP commands are forbidden in subagent sessions".to_string());
        }
        let home_dir = self
            .home_dir_override
            .clone()
            .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from))
            .ok_or_else(|| "daemon HOME directory is unavailable for SCIP sandbox".to_string())?;
        let cortex_home = self.resolve_effective_cortex_home();
        let (seatbelt_profile, linux_script) =
            match (&self.seatbelt_profile_override, &self.linux_sandbox_script_override) {
                (Some(sb), Some(lx)) => (sb.clone(), lx.clone()),
                (sb_opt, lx_opt) => {
                    let (tsb, tlx) = materialize_trusted_sandbox_assets(&cortex_home)
                        .map_err(|e| format!("POLICY_TAMPER_DETECTED: trusted sandbox asset error: {e}"))?;
                    (sb_opt.clone().unwrap_or(tsb), lx_opt.clone().unwrap_or(tlx))
                }
            };
        let now_iso = self.now_iso_override.clone().unwrap_or_else(monotonic_iso8601_utc);
        let ci_env_is_true = std::env::var("CI").is_ok_and(|v| v.trim().eq_ignore_ascii_case("true"));
        let ctx = ScipPipelineContext {
            engine: &self.engine,
            namespace: authorized_namespace,
            sensitivity: Sensitivity::LocalOnly,
            workspace_root,
            home_dir: &home_dir,
            cortex_home: &cortex_home,
            seatbelt_profile_path: &seatbelt_profile,
            linux_sandbox_script_path: &linux_script,
            cache_watermarks: self.scip_cache_watermarks,
            coordinator: &self.scip_coordinator,
            now_iso: &now_iso,
            ci_env_is_true,
            timeout: DEFAULT_SCIP_TIMEOUT,
        };
        run_full_scip_pipeline(&ctx, req)
    }

    pub(crate) fn exec_graceful_shutdown(&self) -> Result<(), String> {
        let _ = self.sync_external_sqlite_wal();
        let _ = self.engine.compact();
        let now_iso = self.now_iso_override.clone().unwrap_or_else(monotonic_iso8601_utc);
        if let Ok(conn) = self.engine.cortex_pool().acquire() {
            let _ = self.engine.rcu().counters().flush_to_sqlite(&conn, &now_iso);
        }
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
