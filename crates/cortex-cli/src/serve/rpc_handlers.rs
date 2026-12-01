//! `CortexCoreBackend` `RecallBackend` RPC implementations, privacy/quarantine wall,
//! and session delta deduplication wiring (`D3`, `D4`).

#![forbid(unsafe_code)]

use super::session_dedup::compute_scoped_session_key_with_epoch;
use super::{
    AuthenticatedSession, BackendRecallOutput, BackendRecallParams, CortexCoreBackend, DaemonState,
    RecallBackend,
};
use crate::ipc::{
    resolve_authorized_namespace, IngestTranscriptRequest, IngestTranscriptResponse,
    RecallContextRequest, RecallContextResponse, RequestAccessRequest, RequestAccessResponse,
    RunScipRequest, RunScipResponse, SocraticRequest, SocraticResponse, SteelmanRequest,
    SteelmanResponse, TeachRuleRequest, TeachRuleResponse,
};
use crate::xml_envelope::{
    generate_csprng_nonce_128, load_recall_grants_for_workspace,
    render_cortex_context_xml_with_report, CodeSymbolItem, LoadedRecallGrants, RecallEnvelopeData,
    RecallNodeItem, ReviewReminderItem, RevokedDecisionItem,
};
use cortex_core::RecallRequest;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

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
            .recall_context_for_paths(&core_req, &params.active_paths)
            .map_err(|e| format!("cortex_core hybrid recall failed: {e}"))?;
        let snap = self.engine.rcu().load_snapshot();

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
        let mut node_wal_seqs = HashMap::with_capacity(resp.active_hits.len());
        let active_nodes = resp
            .active_hits
            .into_iter()
            .map(|h| {
                if let Some(live) = snap.find_live_node_in_namespace(&params.namespace, &h.uid) {
                    node_wal_seqs.insert(h.uid.clone(), live.wal_seq.max(1));
                }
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
                    (Some(doc), false) => Some(format!(
                        "{doc} | relations: {}",
                        sym.outgoing_relations.join(", ")
                    )),
                    (None, false) => {
                        Some(format!("relations: {}", sym.outgoing_relations.join(", ")))
                    }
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
                active_grants: Vec::new(),
            },
            code_db_latency_us: resp.code_db_latency_micros,
            node_wal_seqs,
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
        self.exec_steelman(workspace_root, authorized_namespace, egress_mode, req)
    }

    fn teach_rule(
        &self,
        _workspace_root: &Path,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &TeachRuleRequest,
    ) -> Result<TeachRuleResponse, String> {
        self.exec_teach_rule(authorized_namespace, origin_trace_id, req)
    }

    fn socratic_explain(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        egress_mode: &'static str,
        req: &SocraticRequest,
    ) -> Result<SocraticResponse, String> {
        self.exec_socratic(workspace_root, authorized_namespace, egress_mode, req)
    }

    fn ingest_transcript(
        &self,
        _workspace_root: &Path,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &IngestTranscriptRequest,
    ) -> Result<IngestTranscriptResponse, String> {
        self.exec_ingest_transcript(authorized_namespace, origin_trace_id, req)
    }

    fn run_scip(
        &self,
        workspace_root: &Path,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &RunScipRequest,
    ) -> Result<RunScipResponse, String> {
        self.exec_run_scip(workspace_root, authorized_namespace, origin_trace_id, req)
    }

    fn as_cortex_backend(&self) -> Option<&CortexCoreBackend> {
        Some(self)
    }

    fn on_graceful_shutdown(&self) -> Result<(), String> {
        self.exec_graceful_shutdown()
    }
}

/// Defense-in-depth post-filter guaranteeing `PROVISIONAL` nodes never leave `recall_context`,
/// `local_only` records never leave when `effective_egress_mode != "strictly_local"`, and
/// subagents (`origin_trace_id.is_some()`) never see `<active_grants>` (`ADR-0002` §4).
pub(crate) fn enforce_epistemic_and_egress_wall(
    mut envelope: RecallEnvelopeData,
    effective_egress_mode: &str,
    is_subagent: bool,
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
    let live_uids: HashSet<&str> = envelope.active_nodes.iter().map(|n| n.uid.as_str()).collect();
    envelope
        .review_reminders
        .retain(|rem| live_uids.contains(rem.uid.as_str()));
    if is_subagent {
        envelope.active_grants.clear();
    }
    envelope
}

pub(crate) fn execute_recall_context(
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
        active_paths: req.active_paths.clone(),
    };

    let mut raw_out = state
        .backend
        .recall(&params)
        .map_err(|e| ("RECALL_BACKEND_ERROR".to_string(), e))?;

    let is_subagent = session.is_subagent();
    let loaded_grants = if !is_subagent {
        let cortex_backend = state.backend.as_cortex_backend();
        let ch_env = cortex_backend
            .and_then(|cb| cb.cortex_home_override.clone())
            .or_else(|| {
                std::env::var_os("CORTEX_HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            });
        let home_env = cortex_backend
            .and_then(|cb| cb.home_dir_override.clone())
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            });
        let grants_dir_opt = crate::grants::resolve_strict_cortex_home_with_env(
            ch_env.as_deref(),
            home_env.as_deref(),
        )
        .ok()
        .map(|root| root.join("grants"));
        let now_unix = cortex_backend
            .and_then(|cb| cb.now_iso_override.as_deref())
            .and_then(cortex_core::grants::parse_rfc3339_utc_to_unix)
            .unwrap_or_else(crate::grants::current_unix_secs);
        grants_dir_opt
            .as_deref()
            .map(|gd| {
                load_recall_grants_for_workspace(
                    gd,
                    &session.canonical_workspace_root,
                    &session.bound_namespace,
                    req.session_id.as_deref(),
                    home_env.as_deref(),
                    now_unix,
                )
            })
            .unwrap_or_default()
    } else {
        LoadedRecallGrants::default()
    };

    if !is_subagent && raw_out.envelope.active_grants.is_empty() {
        raw_out.envelope.active_grants = loaded_grants.active;
    }

    let sanitized = enforce_epistemic_and_egress_wall(
        raw_out.envelope,
        session.effective_egress_mode,
        is_subagent,
    );
    let scoped_key_opt = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|sid| {
            compute_scoped_session_key_with_epoch(
                sid,
                &params.namespace,
                session.effective_egress_mode,
                session.origin_trace_id.as_deref(),
                req.compaction_epoch.as_deref(),
            )
        });
    let (deduped, session_nonce_opt, _saved_tokens) = state
        .session_dedup
        .filter_envelope_scoped_with_grant_deltas(
            scoped_key_opt.as_deref(),
            sanitized,
            &raw_out.node_wal_seqs,
            &loaded_grants.inactive,
        );

    let nonce = match session_nonce_opt {
        Some(n) => n,
        None => generate_csprng_nonce_128().map_err(|e| ("CSPRNG_ERROR".to_string(), e.to_string()))?,
    };
    let report = render_cortex_context_xml_with_report(&nonce, &deduped, params.token_budget)
        .map_err(|e| ("XML_ENVELOPE_ERROR".to_string(), e.to_string()))?;
    state.session_dedup.record_rendered_scoped(
        scoped_key_opt.as_deref(),
        &deduped,
        &report,
        &raw_out.node_wal_seqs,
    );

    let total_latency_us = started.elapsed().as_micros() as u64;
    Ok(RecallContextResponse {
        xml_context: report.xml,
        nonce,
        effective_egress_mode: session.effective_egress_mode.to_string(),
        bound_namespace: session.bound_namespace.clone(),
        matched_nodes: report.rendered_active_uids.len(),
        revoked_count: report.rendered_revoked_uids.len(),
        code_symbols_count: report.rendered_symbols.len(),
        active_grants_count: report.rendered_grant_ids.len(),
        total_latency_us,
        code_db_latency_us: raw_out.code_db_latency_us,
    })
}

/// Stage a `PROVISIONAL` Tier-2 access request from an authenticated non-subagent UDS session (`ADR-0002`).
pub(crate) fn execute_request_access(
    req: &RequestAccessRequest,
    session: &AuthenticatedSession,
) -> Result<RequestAccessResponse, (String, String)> {
    let grants_dir = crate::grants::resolve_strict_grants_dir()
        .map_err(|e| ("PERMISSION_DENIED".to_string(), e.to_string()))?;
    let events_db = crate::grants::resolve_strict_events_db_path().ok();
    let home_opt = crate::commands::common::resolve_home_dir_opt();
    let cortex_home_opt = grants_dir.parent();

    let input = crate::grants::StageAccessRequestInput {
        target: req.target.clone(),
        capability: req.capability.clone(),
        recursive: req.recursive,
        reason: req.reason.clone(),
        suggested_duration: req.suggested_duration.clone(),
        session_id: req.session_id.clone(),
    };
    let out = crate::grants::stage_access_request_for_workspace(
        &grants_dir,
        events_db.as_deref(),
        &session.canonical_workspace_root,
        &session.bound_namespace,
        home_opt.as_deref(),
        cortex_home_opt,
        &input,
        crate::grants::current_unix_secs(),
    )
    .map_err(|e| match e {
        crate::grants::StageAccessRequestError::PermissionDenied(m) => {
            ("PERMISSION_DENIED".to_string(), m)
        }
        crate::grants::StageAccessRequestError::InvalidParams(m) => {
            ("INVALID_PARAMS".to_string(), m)
        }
        crate::grants::StageAccessRequestError::ResourceLimit(m) => {
            ("RESOURCE_LIMIT".to_string(), m)
        }
        crate::grants::StageAccessRequestError::Internal(m) => ("INTERNAL_ERROR".to_string(), m),
    })?;

    Ok(RequestAccessResponse {
        status: out.status,
        request_id: out.request_id,
        tier: out.tier,
        capability: out.capability,
        canonical_target: out.canonical_target,
        recursive: out.recursive,
        reason: out.reason,
        expires_at: out.expires_at,
        human_command: out.human_command,
        alternatives: out.alternatives,
        warning: out.warning,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve::DaemonConfig;
    use cortex_core::CortexEngine;
    use cortex_core::grants::{
        GrantCapability, GrantDuration, GrantTarget, GrantTier, format_unix_to_rfc3339_utc,
    };
    use std::fs;
    use std::sync::Arc;

    #[test]
    fn execute_recall_context_injects_grants_enforces_subagent_wall_and_live_freshness() {
        let nonce = generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-rpc-grants-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let cortex_home = home.join(".cortex");
        let grants_dir = cortex_home.join("grants");
        let ws = base.join("repo");
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::write(ws.join(".github/workflows/rust-ci.yml"), "name: rust\n").unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ws_ns = "ws:abcdef0123456789abcdef0123456789";

        let now = 1_795_000_000u64;
        let now_iso = format_unix_to_rfc3339_utc(now + 10);
        let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
        let backend = Arc::new(
            CortexCoreBackend::with_now_iso(engine, &now_iso)
                .with_home_dir(&home)
                .with_cortex_home(&cortex_home),
        );
        let cfg = DaemonConfig {
            socket_path: base.join("serve.sock"),
            launchd_socket_name: None,
            systemd_notify: false,
            local_endpoint_verified: false,
            expected_version: "3.7.0".to_string(),
            expected_build_hash: "test-hash".to_string(),
            code_db_sub_budget: std::time::Duration::from_millis(15),
        };
        let state = DaemonState::new(
            cfg,
            backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );

        let classified = crate::grants::classify_target_for_workspace(
            ".github/workflows/rust-ci.yml",
            &ws_canon,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();
        let g1 = crate::grants::mint_grant_into_store(
            &grants_dir,
            None,
            ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: classified.canonical_path,
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Once { max_idle_secs: 600 },
            "SENSITIVE_REASON_NEVER_IN_XML",
            "human_tty_pin",
            Some(now + 600),
            Some(format_unix_to_rfc3339_utc(now + 600)),
            now,
        )
        .unwrap();

        let human_session = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
        };
        let req = RecallContextRequest {
            query: "ci workflow".to_string(),
            namespace: None,
            token_budget: 1200,
            session_id: Some("sess-rpc-1".to_string()),
            active_paths: Vec::new(),
            compaction_epoch: None,
        };

        // Turn 1: non-subagent sees `<active_grants>` even with 0 matched nodes, without restart.
        let r1 = execute_recall_context(&req, &human_session, &state).expect("recall turn 1");
        assert_eq!(r1.matched_nodes, 0);
        assert_eq!(r1.active_grants_count, 1);
        assert!(r1.xml_context.contains("<active_grants>"));
        assert!(r1.xml_context.contains(&g1.grant_id));
        assert!(!r1.xml_context.contains("SENSITIVE_REASON_NEVER_IN_XML"));

        // Turn 2: unchanged -> suppressed (0 tokens).
        let r2 = execute_recall_context(&req, &human_session, &state).expect("recall turn 2");
        assert_eq!(r2.active_grants_count, 0);
        assert!(!r2.xml_context.contains("<active_grants>"));

        // Subagent session (`origin_trace_id.is_some()`): MUST strip `<active_grants>` completely!
        let subagent_session = AuthenticatedSession {
            canonical_workspace_root: ws_canon,
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: Some("trace-sub-001".to_string()),
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: false,
        };
        let r_sub = execute_recall_context(&req, &subagent_session, &state).expect("recall subagent");
        assert_eq!(r_sub.active_grants_count, 0);
        assert!(!r_sub.xml_context.contains("<active_grants>"));
        assert!(!r_sub.xml_context.contains(&g1.grant_id));

        // Revoke grant -> Turn 3 for human session emits one-shot `"revoked"` delta without daemon restart!
        crate::grants::revoke_grants_in_store(
            &grants_dir,
            None,
            ws_ns,
            Some(&g1.grant_id),
            false,
            "human_tty",
            now + 20,
        )
        .unwrap();
        let r3 = execute_recall_context(&req, &human_session, &state).expect("recall turn 3");
        assert_eq!(r3.active_grants_count, 1);
        assert!(r3.xml_context.contains("status=\"revoked\""));

        // Turn 4: delta already delivered -> suppressed!
        let r4 = execute_recall_context(&req, &human_session, &state).expect("recall turn 4");
        assert_eq!(r4.active_grants_count, 0);
        assert!(!r4.xml_context.contains("<active_grants>"));

        // Backward-compatible RecallContextResponse deserialization without `active_grants_count`.
        let legacy_json = serde_json::json!({
            "xml_context": "<cortex_context_0000/>",
            "nonce": "0000",
            "effective_egress_mode": "cloud_llm",
            "bound_namespace": ws_ns,
            "matched_nodes": 1,
            "revoked_count": 0,
            "code_symbols_count": 0,
            "total_latency_us": 100,
            "code_db_latency_us": 10
        });
        let parsed: RecallContextResponse = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(parsed.active_grants_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recall_populates_node_wal_seqs_strictly_within_requested_namespace() {
        use cortex_core::{
            ApprovalAttestation, EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity,
            StageStatus,
        };

        let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "rpc-ns-test".to_string(),
        };
        let rec_a = engine
            .insert_node_attested(
                &NewNode {
                    uid: "ADR-0002".to_string(),
                    namespace: "ws:repo-a".to_string(),
                    node_type: NodeType::Decision,
                    title: "Repo A Cryptographic Isolation Policy".to_string(),
                    body: "Workspace repo-a unique alpha cryptographic isolation policy.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-12-01T10:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T10:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert repo-a ADR-0002");
        let rec_b = engine
            .insert_node_attested(
                &NewNode {
                    uid: "ADR-0002".to_string(),
                    namespace: "ws:repo-b".to_string(),
                    node_type: NodeType::Decision,
                    title: "Repo B Telemetry Batching Policy".to_string(),
                    body: "Workspace repo-b unique beta telemetry batching policy.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-12-01T10:01:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T10:01:00Z".to_string(),
                },
                &att,
            )
            .expect("insert repo-b ADR-0002");
        assert!(rec_b.wal_seq > rec_a.wal_seq);
        engine.compact().expect("compact");

        let backend = CortexCoreBackend::with_now_iso(engine, "2026-12-01T12:00:00Z");
        let out_a = backend
            .recall(&BackendRecallParams {
                query: "alpha cryptographic isolation".to_string(),
                namespace: "ws:repo-a".to_string(),
                egress_mode: "cloud_llm",
                token_budget: 1200,
                code_db_budget: std::time::Duration::from_millis(15),
                active_paths: Vec::new(),
            })
            .expect("recall repo-a");
        assert_eq!(
            out_a.node_wal_seqs.get("ADR-0002").copied(),
            Some((rec_a.wal_seq as u64).max(1)),
            "ws:repo-a recall must resolve ADR-0002 wal_seq from ws:repo-a, not colliding ws:repo-b"
        );

        let out_b = backend
            .recall(&BackendRecallParams {
                query: "beta telemetry batching".to_string(),
                namespace: "ws:repo-b".to_string(),
                egress_mode: "cloud_llm",
                token_budget: 1200,
                code_db_budget: std::time::Duration::from_millis(15),
                active_paths: Vec::new(),
            })
            .expect("recall repo-b");
        assert_eq!(
            out_b.node_wal_seqs.get("ADR-0002").copied(),
            Some((rec_b.wal_seq as u64).max(1)),
            "ws:repo-b recall must resolve ADR-0002 wal_seq from ws:repo-b"
        );
    }
}