//! `cortex serve` UDS daemon loop, `HELLO` session gate, `recall_context` handler
//! (`P95 <= 50 ms`, `code_db <= 15 ms`), `cloud_llm` `local_only` privacy wall,
//! and `PROVISIONAL` quarantine enforcement (§5.2 & §5.3, `AC-01.4`).

use crate::ipc::{
    activate_launchd_listener, bind_unix_socket_0600, compute_binary_build_hash, constant_time_eq,
    notify_systemd_ready, read_ws_cap_token_file, resolve_authorized_namespace,
    resolve_client_egress_mode, try_activate_systemd_listen_fds, verify_stream_peer_uid,
    workspace_namespace_from_token_path, DaemonStatusResponse, FramedUdsConn, HelloAck, HelloFrame,
    IngestTranscriptRequest, IngestTranscriptResponse, IpcRequest, IpcResponse,
    RecallContextRequest, RecallContextResponse, RunScipRequest, RunScipResponse, SocraticRequest,
    SocraticResponse, SteelmanRequest, SteelmanResponse, TeachRuleRequest, TeachRuleResponse,
    PROTOCOL_VERSION, SCHEMA_VERSION,
};
use crate::runtime_init::active_quant_profile_id;
use crate::scip_runner::{
    DEFAULT_DEBOUNCE_WINDOW, DEFAULT_SCIP_TIMEOUT, ScipPipelineContext, WorkspaceScipCoordinator,
    materialize_trusted_sandbox_assets, run_full_scip_pipeline,
};
use crate::xml_envelope::{
    generate_csprng_nonce_128, render_cortex_context_xml, CodeSymbolItem, RecallEnvelopeData,
    RecallNodeItem, ReviewReminderItem, RevokedDecisionItem,
};
use cortex_core::{
    CortexEngine, IngestOrigin, RecallRequest, Reversibility, SCIP_CACHE_HIGH_WATERMARK_BYTES,
    SCIP_CACHE_TARGET_BYTES, Sensitivity, SocraticExplainRequest,
    SteelmanRequest as CoreSteelmanRequest, TeachRuleRequest as CoreTeachRuleRequest, UGateRoute,
    load_packs_from_dir_nofollow,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{UnixListener, UnixStream};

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
    // Advance past `floor_iso` deterministically while preserving valid ISO-8601 syntax.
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

    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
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

/// Extract textual utterances from an Antigravity `.jsonl` transcript delta.
pub fn extract_utterances_from_jsonl_delta(delta_text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in delta_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(obj) = val.as_object() {
                // Skip pure tool responses / system heartbeats if marked explicitly.
                if let Some(src) = obj.get("source").and_then(|v| v.as_str()) {
                    if src.eq_ignore_ascii_case("SYSTEM") {
                        continue;
                    }
                }
                for key in ["content", "text", "message", "userInput"] {
                    if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                        let clean = s.trim();
                        if !clean.is_empty() {
                            out.push(clean.to_string());
                            break;
                        }
                    }
                }
            }
        } else {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Parameters passed to the storage/retrieval backend during `recall_context`.
#[derive(Debug, Clone)]
pub struct BackendRecallParams {
    pub query: String,
    pub namespace: String,
    pub egress_mode: &'static str,
    pub token_budget: usize,
    pub code_db_budget: Duration,
}

#[derive(Debug, Clone, Default)]
pub struct BackendRecallOutput {
    pub envelope: RecallEnvelopeData,
    pub code_db_latency_us: u64,
}

/// Pluggable retrieval backend allowing both real `cortex_core` hybrid RRF + `code_db`
/// storage and deterministic fault-injection unit tests.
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
}

/// Production `RecallBackend` wired directly to `cortex_core::CortexEngine`
/// (`ArcSwap` RCU cosine + single-query `FTS5 JOIN` BM25 + `2-hop` graph + `RRF k=60`
/// + `<revoked_decisions>` + `cortex_code.sqlite` symbol context + `LRU-4096` + SCIP broker).
pub struct CortexCoreBackend {
    engine: Arc<CortexEngine>,
    synced_wal_seq: Mutex<u64>,
    now_iso_override: Option<String>,
    home_dir_override: Option<PathBuf>,
    cortex_home_override: Option<PathBuf>,
    seatbelt_profile_override: Option<PathBuf>,
    linux_sandbox_script_override: Option<PathBuf>,
    scip_cache_watermarks: (u64, u64),
    scip_coordinator: Arc<WorkspaceScipCoordinator<RunScipResponse>>,
}

impl CortexCoreBackend {
    pub fn new(engine: Arc<CortexEngine>) -> Self {
        let initial_wal = engine.rcu().load_snapshot().last_wal_seq;
        Self {
            engine,
            synced_wal_seq: Mutex::new(initial_wal),
            now_iso_override: None,
            home_dir_override: None,
            cortex_home_override: None,
            seatbelt_profile_override: None,
            linux_sandbox_script_override: None,
            scip_cache_watermarks: (SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES),
            scip_coordinator: Arc::new(WorkspaceScipCoordinator::new(DEFAULT_DEBOUNCE_WINDOW)),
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

    pub fn with_seatbelt_profile(mut self, profile_path: impl Into<PathBuf>) -> Self {
        self.seatbelt_profile_override = Some(profile_path.into());
        self
    }

    pub fn with_linux_sandbox_script(mut self, script_path: impl Into<PathBuf>) -> Self {
        self.linux_sandbox_script_override = Some(script_path.into());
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

    #[inline]
    pub fn engine(&self) -> &Arc<CortexEngine> {
        &self.engine
    }

    /// Incrementally catch up `RcuIndex` (`ArcSwap<ActiveSnapshot>`) whenever out-of-process CLI
    /// commands (`cortex approve`, `cortex decide`, `cortex synthesize-rule`) commit new SQLite
    /// `wal_seq` rows while `cortex serve` is running.
    pub fn sync_external_sqlite_wal(&self) -> Result<(), String> {
        let conn = self
            .engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("sqlite pool acquire failed: {e}"))?;
        let meta = cortex_core::db::read_cortex_meta(&conn)
            .map_err(|e| format!("read_cortex_meta failed: {e}"))?;
        let committed_head = (meta.next_wal_seq - 1).max(0) as u64;

        let mut guard = self
            .synced_wal_seq
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev_wal = (*guard).max(self.engine.rcu().load_snapshot().last_wal_seq);
        if committed_head <= prev_wal {
            *guard = prev_wal;
            return Ok(());
        }

        let delta_nodes = cortex_core::db::list_nodes_since_wal_seq(&conn, prev_wal)
            .map_err(|e| format!("list_nodes_since_wal_seq failed: {e}"))?;
        let delta_edges = cortex_core::db::list_edges_since_wal_seq(&conn, prev_wal)
            .map_err(|e| format!("list_edges_since_wal_seq failed: {e}"))?;

        let mut need_compact = false;
        for rec in delta_nodes {
            let indexed = cortex_core::rcu::IndexedNode::from_record(&rec);
            if indexed.is_live_recallable() {
                let vec = self
                    .engine
                    .embedder()
                    .embed_passage(&indexed.title, &indexed.body);
                self.engine
                    .rcu()
                    .upsert_node(Some(&conn), indexed, vec, &rec.updated_at)
                    .map_err(|e| format!("rcu upsert_node failed: {e}"))?;
                need_compact = true;
            } else {
                let was_live = self
                    .engine
                    .rcu()
                    .load_snapshot()
                    .find_live_node(&rec.uid)
                    .is_some();
                self.engine
                    .rcu()
                    .mark_deprecated(
                        Some(&conn),
                        &rec.uid,
                        rec.rowid_id,
                        rec.wal_seq.max(0) as u64,
                        &rec.updated_at,
                    )
                    .map_err(|e| format!("rcu mark_deprecated failed: {e}"))?;
                if was_live {
                    need_compact = true;
                }
            }
        }

        for edge_rec in delta_edges {
            self.engine.rcu().apply_edge_mutation(&edge_rec);
            need_compact = true;
        }

        if need_compact {
            let _ = self
                .engine
                .rcu()
                .compact(Some(&conn))
                .map_err(|e| format!("rcu compact failed: {e}"))?;
        }

        *guard = committed_head;
        Ok(())
    }
}

impl RecallBackend for CortexCoreBackend {
    fn recall(&self, params: &BackendRecallParams) -> Result<BackendRecallOutput, String> {
        self.sync_external_sqlite_wal()?;
        let core_req = RecallRequest {
            query: &params.query,
            namespace: &params.namespace,
            egress_mode: params.egress_mode,
            top_k: 12,
            token_budget: params.token_budget,
            now_iso_opt: self.now_iso_override.as_deref(),
        };

        let resp = self
            .engine
            .recall_context(&core_req)
            .map_err(|e| format!("cortex_core hybrid recall failed: {e}"))?;

        let revoked_decisions = resp
            .revoked_decisions
            .into_iter()
            .map(|r| RevokedDecisionItem {
                uid: r.uid,
                title: r.title,
                body: r.body,
                sensitivity: r.sensitivity.as_str().to_string(),
            })
            .collect();

        let mut review_reminders = Vec::new();
        let active_nodes = resp
            .active_hits
            .into_iter()
            .map(|h| {
                if h.review_due {
                    review_reminders.push(ReviewReminderItem {
                        uid: h.uid.clone(),
                        title: h.title.clone(),
                        review_horizon_days: h.review_horizon_days,
                    });
                }
                RecallNodeItem {
                    uid: h.uid,
                    node_type: h.node_type.as_str().to_string(),
                    title: h.title,
                    body: h.body,
                    epistemic_status: h.epistemic_status.as_str().to_string(),
                    reversibility: h.reversibility.as_str().to_string(),
                    sensitivity: h.sensitivity.as_str().to_string(),
                }
            })
            .collect();

        let code_symbols = resp
            .code_symbols
            .into_iter()
            .map(|sym| {
                let summary = match (sym.doc_summary, sym.outgoing_relations.is_empty()) {
                    (Some(doc), true) => Some(doc),
                    (Some(doc), false) => {
                        Some(format!("{doc} | relations: {}", sym.outgoing_relations.join(", ")))
                    }
                    (None, false) => Some(format!("relations: {}", sym.outgoing_relations.join(", "))),
                    (None, true) => None,
                };
                CodeSymbolItem {
                    file_path: sym.file_path,
                    symbol: sym.symbol,
                    kind: sym.kind,
                    display_name: sym.display_name,
                    doc_summary: summary,
                }
            })
            .collect();

        Ok(BackendRecallOutput {
            envelope: RecallEnvelopeData {
                revoked_decisions,
                active_nodes,
                code_symbols,
                review_reminders,
            },
            code_db_latency_us: resp.code_db_latency_micros,
        })
    }

    fn active_node_count(&self, namespace: &str) -> Result<usize, String> {
        self.sync_external_sqlite_wal()?;
        Ok(self.engine.active_node_count(namespace))
    }

    fn steelman_challenge(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        egress_mode: &'static str,
        req: &SteelmanRequest,
    ) -> Result<SteelmanResponse, String> {
        self.sync_external_sqlite_wal()?;
        let _ = self.engine.reload_constitution_from_workspace(workspace_root);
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

        let packs_dir = workspace_root.join(".cortex-pack");
        let packs = load_packs_from_dir_nofollow(&packs_dir)
            .map_err(|e| format!("POLICY_TAMPER_DETECTED: {e}"))?;

        let out = self
            .engine
            .steelman_challenge_with_packs(&core_req, &packs, &[])
            .map_err(|e| format!("steelman_challenge failed: {e}"))?;

        let mut blind_spots: Vec<String> = out
            .blind_spot_rubric
            .iter()
            .map(|b| {
                format!(
                    "[{}: {}] {} (Anchor: {})",
                    b.slot, b.category, b.challenge_question, b.anchored_evidence
                )
            })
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

        let relevant_axioms = out
            .cited_axioms
            .iter()
            .map(|a| format!("[{}] {} (weight={:.2})", a.id, a.statement, a.weight))
            .collect();
        let prior_failures = out
            .revoked_decisions
            .iter()
            .map(|r| format!("[{}] {}: {}", r.uid, r.title, r.body))
            .collect();

        Ok(SteelmanResponse {
            counter_thesis: out.counter_thesis,
            blind_spots,
            guardian_domains,
            relevant_axioms,
            prior_failures,
            reversibility: out.reversibility.as_str().to_string(),
            requires_checklist_coverage: out.requires_explicit_rationale,
        })
    }

    fn teach_rule(
        &self,
        _workspace_root: &Path,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &TeachRuleRequest,
    ) -> Result<TeachRuleResponse, String> {
        let rev = req
            .reversibility
            .parse::<Reversibility>()
            .unwrap_or(Reversibility::TwoWayDoor);
        let now_iso = self
            .now_iso_override
            .clone()
            .unwrap_or_else(monotonic_iso8601_utc);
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
        let res = self
            .engine
            .teach_rule(&core_req)
            .map_err(|e| e.to_string())?;

        // Natural-language rules taught via `cortex_teach_rule` stage strictly in `cortex.sqlite`
        // (`nodes` PROVISIONAL + `local_only`, `pending_hitl_mutations` PROMOTE_TEACH_RULE,
        // `outbox_queue` RULE_CANDIDATE). Never write non-AST metadata YAML into `.cortex/rules/`,
        // which belongs strictly to verified `ast-grep` AST rules (`cortex synthesize-rule`).
        Ok(TeachRuleResponse {
            staged_uid: res.node.uid,
            mutation_id: res.mutation_id,
            epistemic_status: res.node.epistemic_status.as_str().to_string(),
            sensitivity: res.node.sensitivity.as_str().to_string(),
            requested_action: "PROMOTE_TEACH_RULE".to_string(),
            draft_rule_path: None,
        })
    }

    fn socratic_explain(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        egress_mode: &'static str,
        req: &SocraticRequest,
    ) -> Result<SocraticResponse, String> {
        self.sync_external_sqlite_wal()?;
        let _ = self.engine.reload_constitution_from_workspace(workspace_root);
        let core_req = SocraticExplainRequest {
            concept: &req.concept,
            scip_symbol_opt: req.scip_symbol_opt.as_deref(),
            namespace: authorized_namespace,
            egress_mode,
        };
        let out = self
            .engine
            .socratic_explain(&core_req)
            .map_err(|e| format!("socratic_explain failed: {e}"))?;

        let target_growth_domain = out
            .active_growth
            .first()
            .map(|g| format!("{} (target: {})", g.domain, g.target_level))
            .unwrap_or_else(|| "Systems & Protocol Design (ARCHITECT)".to_string());
        let bridge_mastery_domains = out
            .mastery
            .iter()
            .map(|m| format!("{} ({})", m.domain, m.level))
            .collect();
        let code_anchors = out
            .code_symbols
            .iter()
            .map(|s| {
                if s.outgoing_relations.is_empty() {
                    format!("{} ({}) @ {}", s.display_name, s.symbol, s.file_path)
                } else {
                    format!(
                        "{} ({}) @ {} -> [{}]",
                        s.display_name,
                        s.symbol,
                        s.file_path,
                        s.outgoing_relations.join(", ")
                    )
                }
            })
            .collect();

        Ok(SocraticResponse {
            concept: out.concept,
            target_growth_domain,
            bridge_mastery_domains,
            guiding_questions: out.guiding_questions,
            code_anchors,
            synthesis_prompt: out.analogy_bridge,
        })
    }

    fn ingest_transcript(
        &self,
        _workspace_root: &Path,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &IngestTranscriptRequest,
    ) -> Result<IngestTranscriptResponse, String> {
        // `[SMITH-S2-02]` (`MF-V33-9a`): Never trust client-supplied `delta_text` or `new_byte_offset`.
        // Verify and open the Antigravity `.jsonl` transcript directly on the server (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat`),
        // read `transcript_watermarks`, advance at most `MAX_STOP_SYNC_BYTES` (`64 KiB`), and persist the new watermark.
        let home_dir = self
            .home_dir_override
            .clone()
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .ok_or_else(|| {
                "PermissionDenied: daemon HOME directory is unavailable for verified transcript open"
                    .to_string()
            })?;

        let raw_tp = Path::new(&req.transcript_path);
        let now_iso = self
            .now_iso_override
            .clone()
            .unwrap_or_else(monotonic_iso8601_utc);

        let mut file = match crate::hook_agy::open_verified_antigravity_transcript(raw_tp, &home_dir)
        {
            Ok(f) => f,
            Err(agy_err) => {
                // Delegate Gemini CLI `.json` (`session-*.json`) & `.jsonl` transcripts directly to
                // `cortex_core::CortexEngine::ingest_gemini_transcript_incremental` (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`).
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
                        format!(
                            "PermissionDenied: verified server transcript open/ingest failed (agy: {agy_err}; gemini: {gem_err})"
                        )
                    })?;
                let mut accepted_count = 0usize;
                let mut dropped_count = 0usize;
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
            cortex_core::db::get_transcript_watermark(
                &conn,
                &req.conversation_id,
                authorized_namespace,
            )
            .map_err(|e| format!("get_transcript_watermark failed: {e}"))?
            .unwrap_or(0)
            .max(0) as u64
        };

        let (delta_text, next_offset) =
            crate::hook_agy::read_bounded_transcript_delta(&mut file, saved_offset)
                .map_err(|e| format!("bounded server transcript read failed: {e}"))?;
        let utterances = extract_utterances_from_jsonl_delta(&delta_text);
        let mut accepted_count = 0usize;
        let mut dropped_count = 0usize;

        for utt in &utterances {
            let outcomes = self
                .engine
                .ingest_ugate_text_block(
                    authorized_namespace,
                    utt,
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

    fn run_scip(
        &self,
        workspace_root: &Path,
        _authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &RunScipRequest,
    ) -> Result<RunScipResponse, String> {
        if origin_trace_id.is_some_and(|s| !s.trim().is_empty()) && req.custom_cmd.is_some() {
            return Err(
                "PermissionDenied: custom SCIP commands are forbidden in subagent sessions"
                    .to_string(),
            );
        }

        let home_dir = self
            .home_dir_override
            .clone()
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .ok_or_else(|| "daemon HOME directory is unavailable for SCIP sandbox".to_string())?;

        let cortex_home = self
            .cortex_home_override
            .clone()
            .or_else(|| {
                std::env::var_os("CORTEX_HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| home_dir.join(".cortex"));

        let (seatbelt_profile, linux_script) = match (
            &self.seatbelt_profile_override,
            &self.linux_sandbox_script_override,
        ) {
            (Some(sb), Some(lx)) => (sb.clone(), lx.clone()),
            (sb_opt, lx_opt) => {
                let (trusted_sb, trusted_lx) = materialize_trusted_sandbox_assets(&cortex_home)
                    .map_err(|e| format!("POLICY_TAMPER_DETECTED: trusted sandbox asset error: {e}"))?;
                (
                    sb_opt.clone().unwrap_or(trusted_sb),
                    lx_opt.clone().unwrap_or(trusted_lx),
                )
            }
        };

        let now_iso = self
            .now_iso_override
            .clone()
            .unwrap_or_else(monotonic_iso8601_utc);
        let ci_env_is_true = std::env::var("CI")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        let ctx = ScipPipelineContext {
            engine: &self.engine,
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
}

/// Git token path resolver function type (`cortex_core::ipc_auth::resolve_cortex_git_token_path`).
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
        }
    }

    /// Construct a production `DaemonState` backed by `cortex_core::CortexEngine` and
    /// `cortex_core::ipc_auth::resolve_cortex_git_token_path`.
    pub fn with_cortex_engine(config: DaemonConfig, engine: Arc<CortexEngine>) -> Self {
        Self::new(
            config,
            Arc::new(CortexCoreBackend::new(engine)),
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        )
    }
}

/// Acquire the daemon `UnixListener` via:
/// 1. macOS `launchd` `launch_activate_socket` (`--launchd-socket <name>`)
/// 2. Linux `systemd --user` `LISTEN_FDS` (`FD 3`)
/// 3. Direct `0600` UDS bind at `config.socket_path`
pub fn acquire_daemon_listener(config: &DaemonConfig) -> io::Result<UnixListener> {
    if let Some(name) = config.launchd_socket_name.as_deref() {
        return activate_launchd_listener(name);
    }
    if let Some(inherited) = try_activate_systemd_listen_fds()? {
        return Ok(inherited);
    }
    bind_unix_socket_0600(&config.socket_path)
}

/// Validate a `HELLO` handshake frame against protocol invariants, `ws_cap.token`,
/// and fail-closed `egress_mode`.
pub fn validate_hello_frame(
    hello: &HelloFrame,
    state: &DaemonState,
) -> Result<AuthenticatedSession, (String, String)> {
    if hello.version != state.config.expected_version {
        return Err((
            "VERSION_MISMATCH".to_string(),
            format!(
                "HELLO version mismatch: client={}, daemon={}",
                hello.version, state.config.expected_version
            ),
        ));
    }

    if !constant_time_eq(
        hello.build_hash.as_bytes(),
        state.config.expected_build_hash.as_bytes(),
    ) {
        return Err((
            "BUILD_HASH_MISMATCH".to_string(),
            "HELLO build_hash does not match daemon binary digest".to_string(),
        ));
    }

    if hello.schema_version != SCHEMA_VERSION {
        return Err((
            "SCHEMA_VERSION_MISMATCH".to_string(),
            format!(
                "HELLO schema_version mismatch: client={}, daemon={}",
                hello.schema_version, SCHEMA_VERSION
            ),
        ));
    }

    let expected_model = active_quant_profile_id();
    if hello.model_id != expected_model {
        return Err((
            "MODEL_ID_MISMATCH".to_string(),
            format!(
                "HELLO model_id mismatch: client={}, daemon={}",
                hello.model_id, expected_model
            ),
        ));
    }

    let ws_root_input = Path::new(&hello.canonical_workspace_root);
    if !ws_root_input.is_absolute() {
        return Err((
            "WORKSPACE_NOT_CANONICAL".to_string(),
            "canonical_workspace_root must be an absolute path".to_string(),
        ));
    }

    let (resolved_repo_root, token_path) =
        (state.git_resolver)(ws_root_input).map_err(|e| ("GIT_TOKEN_RESOLVE_FAILED".to_string(), e.to_string()))?;

    let canon_input = fs::canonicalize(ws_root_input)
        .map_err(|e| ("WORKSPACE_CANONICALIZE_FAILED".to_string(), e.to_string()))?;
    if resolved_repo_root != canon_input || ws_root_input != resolved_repo_root {
        return Err((
            "WORKSPACE_ROOT_MISMATCH".to_string(),
            "canonical_workspace_root must equal the canonical Git repository root".to_string(),
        ));
    }

    let expected_token = read_ws_cap_token_file(&token_path)
        .map_err(|e| ("WS_CAP_TOKEN_UNREADABLE".to_string(), e.to_string()))?;
    if !constant_time_eq(
        hello.ws_cap_token.trim().as_bytes(),
        expected_token.as_bytes(),
    ) {
        return Err((
            "WS_CAP_TOKEN_INVALID".to_string(),
            "ws_cap.token authentication failed".to_string(),
        ));
    }

    let bound_namespace = workspace_namespace_from_token_path(&token_path)
        .map_err(|e| ("NAMESPACE_DERIVATION_FAILED".to_string(), e.to_string()))?;

    let effective_egress_mode = resolve_client_egress_mode(
        hello.egress_mode.as_deref(),
        state.config.local_endpoint_verified,
    );

    let origin_trace_id = hello
        .origin_trace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    Ok(AuthenticatedSession {
        canonical_workspace_root: resolved_repo_root,
        bound_namespace,
        effective_egress_mode,
        origin_trace_id,
    })
}

/// Defense-in-depth post-filter guaranteeing `PROVISIONAL` nodes never leave `recall_context`
/// and `local_only` records never leave when `effective_egress_mode != "strictly_local"`.
fn enforce_epistemic_and_egress_wall(
    mut envelope: RecallEnvelopeData,
    effective_egress_mode: &str,
) -> RecallEnvelopeData {
    let allow_local_only = effective_egress_mode == "strictly_local";
    envelope.active_nodes.retain(|n| {
        let verified = matches!(
            n.epistemic_status.as_str(),
            "HUMAN_VERIFIED" | "CONSTITUTIONAL"
        );
        let sens_ok = allow_local_only || n.sensitivity != "local_only";
        verified && sens_ok
    });
    if !allow_local_only {
        envelope
            .revoked_decisions
            .retain(|r| r.sensitivity != "local_only");
    }
    envelope
}

fn execute_recall_context(
    req: &RecallContextRequest,
    session: &AuthenticatedSession,
    state: &DaemonState,
) -> Result<RecallContextResponse, (String, String)> {
    let started = Instant::now();
    let authorized_ns =
        resolve_authorized_namespace(&session.bound_namespace, req.namespace.as_deref())
            .map_err(|msg| ("NAMESPACE_BOLA_DENIED".to_string(), msg.to_string()))?;

    let params = BackendRecallParams {
        query: req.query.clone(),
        namespace: authorized_ns,
        egress_mode: session.effective_egress_mode,
        token_budget: req.token_budget.max(64),
        code_db_budget: state.config.code_db_sub_budget,
    };

    let raw_out = state
        .backend
        .recall(&params)
        .map_err(|e| ("RECALL_BACKEND_ERROR".to_string(), e))?;

    let sanitized = enforce_epistemic_and_egress_wall(raw_out.envelope, session.effective_egress_mode);
    let nonce = generate_csprng_nonce_128()
        .map_err(|e| ("CSPRNG_ERROR".to_string(), e.to_string()))?;
    let xml_context = render_cortex_context_xml(&nonce, &sanitized, params.token_budget)
        .map_err(|e| ("XML_ENVELOPE_ERROR".to_string(), e.to_string()))?;

    let total_latency_us = started.elapsed().as_micros() as u64;
    Ok(RecallContextResponse {
        xml_context,
        nonce,
        effective_egress_mode: session.effective_egress_mode.to_string(),
        bound_namespace: session.bound_namespace.clone(),
        matched_nodes: sanitized.active_nodes.len(),
        revoked_count: sanitized.revoked_decisions.len(),
        code_symbols_count: sanitized.code_symbols.len(),
        total_latency_us,
        code_db_latency_us: raw_out.code_db_latency_us,
    })
}

async fn handle_client_connection(stream: UnixStream, state: Arc<DaemonState>) {
    if verify_stream_peer_uid(&stream).is_err() {
        return;
    }

    let mut conn = FramedUdsConn::new(stream);
    let mut session: Option<AuthenticatedSession> = None;

    loop {
        let next_msg = match conn.recv_frame::<IpcRequest>().await {
            Ok(Some(req)) => req,
            Ok(None) | Err(_) => return,
        };

        match (&session, next_msg) {
            (None, IpcRequest::Hello(hello)) => match validate_hello_frame(&hello, &state) {
                Ok(verified) => {
                    let ack = HelloAck {
                        ok: true,
                        effective_egress_mode: verified.effective_egress_mode.to_string(),
                        bound_namespace: verified.bound_namespace.clone(),
                        error_code: None,
                        message: None,
                    };
                    session = Some(verified);
                    if conn.send_frame(&IpcResponse::Hello(ack)).await.is_err() {
                        return;
                    }
                }
                Err((code, msg)) => {
                    let ack = HelloAck {
                        ok: false,
                        effective_egress_mode: "cloud_llm".to_string(),
                        bound_namespace: String::new(),
                        error_code: Some(code),
                        message: Some(msg),
                    };
                    let _ = conn.send_frame(&IpcResponse::Hello(ack)).await;
                    return;
                }
            },
            (None, _) => {
                let _ = conn
                    .send_frame(&IpcResponse::Error {
                        code: "HELLO_REQUIRED".to_string(),
                        message: "HELLO handshake must complete before invoking RPC methods"
                            .to_string(),
                    })
                    .await;
                return;
            }
            (Some(_), IpcRequest::Hello(_)) => {
                let _ = conn
                    .send_frame(&IpcResponse::Error {
                        code: "DUPLICATE_HELLO".to_string(),
                        message: "HELLO already completed on this connection".to_string(),
                    })
                    .await;
                return;
            }
            (Some(sess), IpcRequest::RecallContext(req)) => {
                let resp = match execute_recall_context(&req, sess, &state) {
                    Ok(ok) => IpcResponse::RecallContext(ok),
                    Err((code, message)) => IpcResponse::Error { code, message },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::SteelmanChallenge(req)) => {
                let resp = match resolve_authorized_namespace(
                    &sess.bound_namespace,
                    req.namespace.as_deref(),
                ) {
                    Ok(auth_ns) => match state.backend.steelman_challenge(
                        &sess.canonical_workspace_root,
                        &auth_ns,
                        sess.effective_egress_mode,
                        &req,
                    ) {
                        Ok(ok) => IpcResponse::SteelmanChallenge(ok),
                        Err(message) => {
                            let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                                "POLICY_TAMPER_DETECTED"
                            } else {
                                "STEELMAN_BACKEND_ERROR"
                            };
                            IpcResponse::Error {
                                code: code.to_string(),
                                message,
                            }
                        }
                    },
                    Err(msg) => IpcResponse::Error {
                        code: "NAMESPACE_BOLA_DENIED".to_string(),
                        message: msg.to_string(),
                    },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::TeachRule(req)) => {
                let resp = if sess.is_subagent() {
                    IpcResponse::Error {
                        code: "PERMISSION_DENIED".to_string(),
                        message: "PermissionDenied: cortex_teach_rule is forbidden in subagent sessions (HELLO.origin_trace_id is non-null)".to_string(),
                    }
                } else {
                    match resolve_authorized_namespace(
                        &sess.bound_namespace,
                        req.namespace.as_deref(),
                    ) {
                        Ok(auth_ns) => match state.backend.teach_rule(
                            &sess.canonical_workspace_root,
                            &auth_ns,
                            sess.origin_trace_id.as_deref(),
                            &req,
                        ) {
                            Ok(ok) => IpcResponse::TeachRule(ok),
                            Err(message) => {
                                let code = if message.contains("PermissionDenied")
                                    || message.contains("PERMISSION_DENIED")
                                {
                                    "PERMISSION_DENIED"
                                } else {
                                    "TEACH_RULE_BACKEND_ERROR"
                                };
                                IpcResponse::Error {
                                    code: code.to_string(),
                                    message,
                                }
                            }
                        },
                        Err(msg) => IpcResponse::Error {
                            code: "NAMESPACE_BOLA_DENIED".to_string(),
                            message: msg.to_string(),
                        },
                    }
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::SocraticExplain(req)) => {
                let resp = match resolve_authorized_namespace(
                    &sess.bound_namespace,
                    req.namespace.as_deref(),
                ) {
                    Ok(auth_ns) => match state.backend.socratic_explain(
                        &sess.canonical_workspace_root,
                        &auth_ns,
                        sess.effective_egress_mode,
                        &req,
                    ) {
                        Ok(ok) => IpcResponse::SocraticExplain(ok),
                        Err(message) => IpcResponse::Error {
                            code: "SOCRATIC_BACKEND_ERROR".to_string(),
                            message,
                        },
                    },
                    Err(msg) => IpcResponse::Error {
                        code: "NAMESPACE_BOLA_DENIED".to_string(),
                        message: msg.to_string(),
                    },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::IngestTranscript(req)) => {
                let resp = match resolve_authorized_namespace(
                    &sess.bound_namespace,
                    req.namespace.as_deref(),
                ) {
                    Ok(auth_ns) => match state.backend.ingest_transcript(
                        &sess.canonical_workspace_root,
                        &auth_ns,
                        sess.origin_trace_id.as_deref(),
                        &req,
                    ) {
                        Ok(ok) => IpcResponse::IngestTranscript(ok),
                        Err(message) => IpcResponse::Error {
                            code: "INGEST_TRANSCRIPT_ERROR".to_string(),
                            message,
                        },
                    },
                    Err(msg) => IpcResponse::Error {
                        code: "NAMESPACE_BOLA_DENIED".to_string(),
                        message: msg.to_string(),
                    },
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::RunScip(req)) => {
                let resp = if sess.is_subagent() && req.custom_cmd.is_some() {
                    IpcResponse::Error {
                        code: "PERMISSION_DENIED".to_string(),
                        message: "PermissionDenied: custom SCIP commands are forbidden in subagent sessions (HELLO.origin_trace_id is non-null)".to_string(),
                    }
                } else {
                    match resolve_authorized_namespace(
                        &sess.bound_namespace,
                        req.namespace.as_deref(),
                    ) {
                        Ok(auth_ns) => match state.backend.run_scip(
                            &sess.canonical_workspace_root,
                            &auth_ns,
                            sess.origin_trace_id.as_deref(),
                            &req,
                        ) {
                            Ok(ok) => IpcResponse::RunScip(ok),
                            Err(message) => {
                                let code = if message.starts_with("POLICY_TAMPER_DETECTED") {
                                    "POLICY_TAMPER_DETECTED"
                                } else if message.contains("PermissionDenied")
                                    || message.contains("PERMISSION_DENIED")
                                {
                                    "PERMISSION_DENIED"
                                } else {
                                    "RUN_SCIP_BACKEND_ERROR"
                                };
                                IpcResponse::Error {
                                    code: code.to_string(),
                                    message,
                                }
                            }
                        },
                        Err(msg) => IpcResponse::Error {
                            code: "NAMESPACE_BOLA_DENIED".to_string(),
                            message: msg.to_string(),
                        },
                    }
                };
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(sess), IpcRequest::Status) => {
                let active_nodes = state
                    .backend
                    .active_node_count(&sess.bound_namespace)
                    .unwrap_or(0);
                let resp = IpcResponse::Status(DaemonStatusResponse {
                    version: crate::CORTEX_CLI_VERSION.to_string(),
                    build_version: crate::CORTEX_BUILD_VERSION.to_string(),
                    git_sha: crate::CORTEX_GIT_SHA.to_string(),
                    protocol_version: state.config.expected_version.clone(),
                    schema_version: cortex_core::CORTEX_SCHEMA_VERSION.to_string(),
                    model_id: active_quant_profile_id().to_string(),
                    effective_egress_mode: sess.effective_egress_mode.to_string(),
                    bound_namespace: sess.bound_namespace.clone(),
                    uptime_secs: state.started_at.elapsed().as_secs(),
                    active_nodes,
                });
                if conn.send_frame(&resp).await.is_err() {
                    return;
                }
            }
            (Some(_), IpcRequest::Shutdown) => {
                state.shutdown_flag.store(true, Ordering::SeqCst);
                let _ = conn.send_frame(&IpcResponse::ShuttingDown).await;
                return;
            }
        }
    }
}

/// Run the `cortex serve` accept loop on an acquired `UnixListener` until `shutdown_flag`
/// is set or SIGINT/SIGTERM is received.
pub async fn serve_with_listener(
    listener: UnixListener,
    state: Arc<DaemonState>,
) -> io::Result<()> {
    if state.config.systemd_notify {
        let _ = notify_systemd_ready()?;
    }

    loop {
        if state.shutdown_flag.load(Ordering::SeqCst) {
            return Ok(());
        }

        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_client_connection(stream, st).await;
                        });
                    }
                    Err(e) => {
                        if state.shutdown_flag.load(Ordering::SeqCst) {
                            return Ok(());
                        }
                        return Err(e);
                    }
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(25)) => {
                if state.shutdown_flag.load(Ordering::SeqCst) {
                    return Ok(());
                }
            }
        }
    }
}
