//! `CortexCoreBackend` `RecallBackend` RPC implementations, privacy/quarantine wall,
//! and session delta deduplication wiring (`D3`, `D4`).

#![forbid(unsafe_code)]

use super::backend_ops_scip::augment_prose_paths_from_scip;
use super::session_dedup::{ActiveNodeClauseMeta, compute_scoped_session_key_with_epoch};
use super::{
    AuthenticatedSession, BackendRecallOutput, BackendRecallParams, CortexCoreBackend, DaemonState,
    RecallBackend,
};
use crate::ipc::{
    resolve_authorized_namespace, AdrHealthRequest, AdrHealthResponse, IngestTranscriptRequest,
    IngestTranscriptResponse, RecallContextRequest, RecallContextResponse, RequestAccessRequest,
    RequestAccessResponse, RunScipRequest, RunScipResponse, SocraticRequest, SocraticResponse,
    SteelmanRequest, SteelmanResponse, TeachRuleRequest, TeachRuleResponse,
};
use crate::xml_envelope::{
    CodeSymbolItem, LoadedRecallGrants, RecallEnvelopeData, RecallGrantsVisibility, RecallNodeItem,
    ReviewReminderItem, RevokedDecisionItem, generate_csprng_nonce_128,
    is_grant_item_visible_to_subagent, load_recall_grants_for_workspace_with_visibility,
    render_cortex_context_xml_with_report_for_query,
};
use cortex_core::{RecallRequest, Sensitivity};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

#[cfg(test)]
const MAX_COMPACT_RELATIONS: usize = 3;
#[cfg(test)]
const MAX_COMPACT_RELATIONS_BYTES: usize = 160;
#[cfg(test)]
const MAX_COMPACT_RELATIONS_WITH_DOC_BYTES: usize = 110;
#[cfg(test)]
const MAX_CODE_SYMBOL_SUMMARY_BYTES: usize = 200;

#[cfg(test)]
pub(crate) fn format_code_symbol_doc_summary(
    doc_summary: Option<String>,
    outgoing: &[String],
) -> Option<String> {
    let doc_opt = doc_summary.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let rel_cap = if doc_opt.is_some() {
        MAX_COMPACT_RELATIONS_WITH_DOC_BYTES
    } else {
        MAX_COMPACT_RELATIONS_BYTES
    };
    let rel_str =
        cortex_core::format_compact_scip_relations(outgoing, MAX_COMPACT_RELATIONS, rel_cap);
    let rel_opt = (!rel_str.is_empty()).then_some(rel_str);
    match (doc_opt, rel_opt) {
        (Some(doc), Some(rel)) => {
            let doc_budget =
                MAX_CODE_SYMBOL_SUMMARY_BYTES.saturating_sub(rel.len().saturating_add(3));
            let short_doc = crate::xml_envelope::truncate_symbol_summary_clean(doc, doc_budget);
            if short_doc.is_empty() {
                Some(rel)
            } else {
                Some(format!("{short_doc} | {rel}"))
            }
        }
        (Some(doc), None) => {
            let short_doc = crate::xml_envelope::truncate_symbol_summary_clean(
                doc,
                MAX_CODE_SYMBOL_SUMMARY_BYTES,
            );
            (!short_doc.is_empty()).then_some(short_doc)
        }
        (None, Some(rel)) => Some(rel),
        (None, None) => None,
    }
}

impl CortexCoreBackend {
    pub(crate) fn recall_with_code_db_policy(
        &self,
        params: &BackendRecallParams,
        suppress_code_db: bool,
    ) -> Result<BackendRecallOutput, String> {
        self.recall_with_code_db_policy_and_standing_rules(params, suppress_code_db, false)
    }

    pub(crate) fn recall_with_code_db_policy_and_standing_rules(
        &self,
        params: &BackendRecallParams,
        suppress_code_db: bool,
        include_standing_rules: bool,
    ) -> Result<BackendRecallOutput, String> {
        self.recall_with_code_db_policy_and_standing_rules_budgeted(
            params,
            suppress_code_db,
            include_standing_rules,
            None,
            None,
        )
    }

    pub(crate) fn recall_with_code_db_policy_and_standing_rules_budgeted(
        &self,
        params: &BackendRecallParams,
        suppress_code_db: bool,
        include_standing_rules: bool,
        preacquired_code_conn: Option<&cortex_core::db::PooledConnection>,
        code_db_budget: Option<Duration>,
    ) -> Result<BackendRecallOutput, String> {
        self.recall_with_code_db_policy_budgeted_cache_opt(
            params,
            suppress_code_db,
            include_standing_rules,
            preacquired_code_conn,
            code_db_budget,
            true,
        )
    }

    pub(crate) fn recall_with_code_db_policy_budgeted_cache_opt(
        &self,
        params: &BackendRecallParams,
        suppress_code_db: bool,
        include_standing_rules: bool,
        preacquired_code_conn: Option<&cortex_core::db::PooledConnection>,
        code_db_budget: Option<Duration>,
        allow_cache_insert: bool,
    ) -> Result<BackendRecallOutput, String> {
        let _fg_guard = self.foreground_activity.enter();
        self.sync_external_sqlite_wal()?;
        let effective_now = self
            .now_iso_override
            .clone()
            .unwrap_or_else(super::monotonic_iso8601_utc);
        let core_req = RecallRequest {
            query: &params.query,
            namespace: &params.namespace,
            egress_mode: params.egress_mode,
            top_k: 12,
            token_budget: params.token_budget,
            now_iso_opt: Some(effective_now.as_str()),
        };
        let code_pool_opt = if suppress_code_db {
            None
        } else {
            self.engine.code_pool()
        };
        let effective_preacquired = (!suppress_code_db)
            .then_some(preacquired_code_conn)
            .flatten();
        let decision_head = self.engine.decision_head();
        let workspace_head_sha = (!suppress_code_db)
            .then_some(params.workspace_head_sha.as_deref())
            .flatten();
        let resp = cortex_core::retrieval::execute_hybrid_recall_with_options(
            self.engine.cortex_pool(),
            self.engine.rcu(),
            self.engine.embedder().as_ref(),
            self.engine.cache(),
            &core_req,
            &cortex_core::retrieval::RecallExecutionOptions {
                code_pool: code_pool_opt,
                preacquired_code_conn: effective_preacquired,
                code_db_budget,
                decision_head: Some(decision_head.as_ref()),
                active_paths: &params.active_paths,
                path_scope_mode: params.path_scope_mode,
                include_revoked: true,
                allow_cache_insert,
                workspace_head_sha,
                allow_multi_clause: true,
            },
        )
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
                superseded_by: r.superseded_by,
                revocation_kind: r.revocation_kind,
            })
            .collect();

        let mut review_reminders = Vec::new();
        let mut node_wal_seqs = HashMap::with_capacity(resp.active_hits.len());
        let mut node_clause_meta = HashMap::with_capacity(resp.active_hits.len());
        let mut active_nodes: Vec<RecallNodeItem> = resp
            .active_hits
            .into_iter()
            .map(|h| {
                let live_opt = snap.find_live_node_in_namespace(&params.namespace, &h.uid);
                if let Some(live) = live_opt {
                    node_wal_seqs.insert(h.uid.clone(), live.wal_seq.max(1));
                }
                if h.review_due {
                    review_reminders.push(ReviewReminderItem {
                        uid: h.uid.clone(),
                        title: h.title.clone(),
                        review_horizon_days: h.review_horizon_days,
                    });
                }
                let valid_from = (!h.valid_from.trim().is_empty()).then_some(h.valid_from);
                let item = RecallNodeItem {
                    uid: h.uid,
                    node_type: h.node_type.as_str().to_string(),
                    title: h.title,
                    body: h.body,
                    epistemic_status: h.epistemic_status.as_str().to_string(),
                    reversibility: h.reversibility.as_str().to_string(),
                    sensitivity: h.sensitivity.as_str().to_string(),
                    omitted_clauses: h.omitted_clauses,
                    valid_from,
                    review_due: h.review_due,
                    amended_by: h.amended_by,
                    conflicts_with: h.conflicts_with,
                    last_reviewed_at: h.last_reviewed_at,
                    contest_status: h.contest_status,
                };
                if h.total_clauses > 0 || !h.matched_bullet_flags.is_empty() || h.stage1_incomplete {
                    let explicit_uid_mentioned =
                        cortex_core::retrieval::query_explicitly_mentions_uid(
                            &params.query,
                            &item.uid,
                        );
                    let fallback_ordered_clauses = if explicit_uid_mentioned && item.omitted_clauses > 0
                        && let Some(live) = live_opt
                    {
                        let clause_q = cortex_core::bpe_budget::strip_self_uid_from_clause_query(
                            &params.query,
                            &item.uid,
                        );
                        cortex_core::bpe_budget::extract_ordered_clauses_for_query(
                            &live.body,
                            &clause_q,
                        )
                    } else {
                        Vec::new()
                    };
                    let mut meta = ActiveNodeClauseMeta {
                        matched_bullet_flags: h.matched_bullet_flags,
                        total_clauses: h.total_clauses,
                        explicit_uid_mentioned,
                        bullet_source_indices: h.bullet_source_indices,
                        bullet_uncondensed_flags: h.bullet_uncondensed_flags,
                        stage1_incomplete: h.stage1_incomplete,
                        fallback_ordered_clauses,
                        uncondensed_orig_idx_by_digest: HashMap::new(),
                    };
                    meta.index_uncondensed_digests_for_node(&item);
                    node_clause_meta.insert(item.uid.clone(), meta);
                }
                item
            })
            .collect();

        let code_symbols: Vec<CodeSymbolItem> = resp
            .code_symbols
            .into_iter()
            .map(|sym| CodeSymbolItem {
                file_path: sym.file_path,
                symbol: sym.symbol,
                kind: sym.kind,
                display_name: sym.display_name,
                doc_summary: sym.doc_summary,
                outgoing_relations: sym.outgoing_relations,
            })
            .collect();

        if include_standing_rules
            && !resp.chatter_abstained
            && !params.query.trim().is_empty()
        {
            append_standing_workflow_rules_if_eligible(
                params,
                &snap,
                &effective_now,
                &code_symbols,
                &mut active_nodes,
                &mut review_reminders,
                &mut node_wal_seqs,
            );
        }

        Ok(BackendRecallOutput {
            envelope: RecallEnvelopeData {
                revoked_decisions,
                active_nodes,
                code_symbols,
                review_reminders,
                active_grants: Vec::new(),
            },
            code_db_latency_us: resp.code_db_latency_micros,
            scip_aug_us: 0,
            scip_aug_timed_out: false,
            code_db_timed_out: resp.code_db_timed_out,
            code_db_timeout_cause: resp.code_db_timeout_cause.map(|c| c.as_str().to_string()),
            code_db_stats_complete: resp.code_db_stats_complete,
            code_db_path_stats_state: resp
                .code_db_path_stats_state
                .map(|s| s.as_str().to_string()),
            cache_hit: resp.cache_hit,
            chatter_abstained: resp.chatter_abstained,
            node_wal_seqs,
            node_clause_meta,
        })
    }
}

fn append_standing_workflow_rules_if_eligible(
    params: &BackendRecallParams,
    snap: &cortex_core::ActiveSnapshot,
    effective_now: &str,
    code_symbols: &[CodeSymbolItem],
    active_nodes: &mut Vec<RecallNodeItem>,
    review_reminders: &mut Vec<ReviewReminderItem>,
    node_wal_seqs: &mut HashMap<String, u64>,
) {
    let effective_body_tokens = params
        .token_budget
        .max(64)
        .saturating_sub(cortex_core::HEX_NONCE_PAIR_TOKENS);
    let has_tail = !code_symbols.is_empty() || !review_reminders.is_empty();
    let active_budget_tokens = if has_tail {
        let active_pct = crate::xml_envelope::effective_active_budget_pct(
            params.token_budget,
            Some(params.query.as_str()),
            code_symbols,
        );
        (effective_body_tokens * active_pct) / 100
    } else {
        effective_body_tokens
    };
    let standing_cap_tokens =
        cortex_core::retrieval::MAX_STANDING_WORKFLOW_TOKENS.min(active_budget_tokens / 3);
    let standing_rules = {
        let existing_uids: HashSet<&str> = active_nodes.iter().map(|n| n.uid.as_str()).collect();
        cortex_core::retrieval::collect_standing_workflow_rules(
            snap,
            &params.namespace,
            params.egress_mode,
            Some(effective_now),
            &existing_uids,
            cortex_core::retrieval::MAX_STANDING_WORKFLOW_RULES,
            standing_cap_tokens,
        )
    };
    if standing_rules.is_empty() {
        return;
    }
    let estimate_item_tokens = |item: &RecallNodeItem| -> usize {
        cortex_core::retrieval::estimate_standing_rule_tokens(&item.uid, &item.title, &item.body)
    };
    let standing_tokens: usize = standing_rules.iter().map(|r| r.estimated_tokens).sum();
    let mut used_active: usize = active_nodes.iter().map(estimate_item_tokens).sum();
    while active_nodes.len() > 2
        && used_active.saturating_add(standing_tokens) > active_budget_tokens
    {
        if let Some(popped) = active_nodes.pop() {
            used_active = used_active.saturating_sub(estimate_item_tokens(&popped));
        }
    }
    let task_adr_count = active_nodes.len();
    let effective_egress = cortex_core::retrieval::normalize_retrieval_egress(params.egress_mode);
    for rule in standing_rules {
        let fits_directly =
            used_active.saturating_add(rule.estimated_tokens) <= active_budget_tokens;
        let shares_two_adr_budget = task_adr_count <= 2 && params.token_budget >= 256;
        if !fits_directly && !shares_two_adr_budget {
            continue;
        }
        used_active = used_active.saturating_add(rule.estimated_tokens);
        node_wal_seqs.insert(rule.uid.clone(), rule.wal_seq.max(1));
        if rule.review_due {
            review_reminders.push(ReviewReminderItem {
                uid: rule.uid.clone(),
                title: rule.title.clone(),
                review_horizon_days: rule.review_horizon_days,
            });
        }
        let valid_from = (!rule.valid_from.trim().is_empty()).then_some(rule.valid_from);
        let amended_by = snap.resolve_amended_by_for(&params.namespace, &rule.uid, effective_egress);
        let conflicts_with =
            snap.resolve_conflicts_with_for(&params.namespace, &rule.uid, effective_egress);
        active_nodes.push(RecallNodeItem {
            uid: rule.uid,
            node_type: rule.node_type.as_str().to_string(),
            title: rule.title,
            body: rule.body,
            epistemic_status: rule.epistemic_status.as_str().to_string(),
            reversibility: rule.reversibility.as_str().to_string(),
            sensitivity: rule.sensitivity.as_str().to_string(),
            omitted_clauses: 0,
            valid_from,
            review_due: rule.review_due,
            amended_by,
            conflicts_with,
            last_reviewed_at: rule.last_reviewed_at,
            contest_status: rule.contest_status,
        });
    }
}

impl RecallBackend for CortexCoreBackend {
    fn recall(&self, params: &BackendRecallParams) -> Result<BackendRecallOutput, String> {
        self.recall_with_code_db_policy(params, false)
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
        workspace_root: &Path,
        authorized_namespace: &str,
        egress_mode: &'static str,
        origin_trace_id: Option<&str>,
        req: &TeachRuleRequest,
    ) -> Result<TeachRuleResponse, String> {
        self.exec_teach_rule(
            Some(workspace_root),
            authorized_namespace,
            egress_mode,
            origin_trace_id,
            req,
        )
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
        workspace_root: &Path,
        authorized_namespace: &str,
        origin_trace_id: Option<&str>,
        req: &IngestTranscriptRequest,
    ) -> Result<IngestTranscriptResponse, String> {
        self.exec_ingest_transcript(Some(workspace_root), authorized_namespace, origin_trace_id, req)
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

    fn adr_health(
        &self,
        workspace_root: &Path,
        bound_namespace: &str,
        egress_mode: &'static str,
        req: &AdrHealthRequest,
    ) -> Result<AdrHealthResponse, String> {
        self.exec_adr_health(workspace_root, bound_namespace, egress_mode, req)
    }

    fn as_cortex_backend(&self) -> Option<&CortexCoreBackend> {
        Some(self)
    }

    fn on_listener_ready(&self, local_endpoint_verified: bool) {
        self.exec_on_listener_ready(local_endpoint_verified);
    }

    fn on_graceful_shutdown(&self) -> Result<(), String> {
        self.exec_graceful_shutdown()
    }
}

pub(crate) use super::recall_grants::{
    resolve_daemon_grants_dir_and_home, resolve_session_recall_grants_scope,
};
#[cfg(test)]
pub(crate) use super::recall_grants::resolve_session_recall_grants_visibility;

/// Defense-in-depth post-filter guaranteeing `PROVISIONAL` nodes never leave `recall_context`,
/// `local_only` records never leave when `effective_egress_mode != "strictly_local"`, and
/// `<active_grants>` honors strict 3-state `ADR-0027` visibility.
#[cfg(test)]
pub(crate) fn enforce_epistemic_and_egress_wall(
    envelope: RecallEnvelopeData,
    effective_egress_mode: &str,
    is_subagent: bool,
) -> RecallEnvelopeData {
    let visibility = if is_subagent {
        RecallGrantsVisibility::None
    } else {
        RecallGrantsVisibility::AllWorkspaceGrants
    };
    enforce_epistemic_and_egress_wall_with_visibility(envelope, effective_egress_mode, visibility)
}

/// Defense-in-depth post-filter enforcing epistemic status, egress ceiling, and 3-state
/// `<active_grants>` visibility (`ADR-0002` §4, `ADR-0027`).
pub(crate) fn enforce_epistemic_and_egress_wall_with_visibility(
    mut envelope: RecallEnvelopeData,
    effective_egress_mode: &str,
    visibility: RecallGrantsVisibility,
) -> RecallEnvelopeData {
    let allow_local_only = effective_egress_mode == "strictly_local";
    envelope.active_nodes.retain(|node| {
        let verified = matches!(
            node.epistemic_status.as_str(),
            "HUMAN_VERIFIED" | "CONSTITUTIONAL"
        );
        let sens_ok = allow_local_only || node.sensitivity != "local_only";
        verified && sens_ok
    });
    if !allow_local_only {
        envelope
            .revoked_decisions
            .retain(|revoked| revoked.sensitivity != "local_only");
    }
    let live_uids: HashSet<&str> = envelope
        .active_nodes
        .iter()
        .map(|node| node.uid.as_str())
        .collect();
    envelope
        .review_reminders
        .retain(|rem| live_uids.contains(rem.uid.as_str()));
    match visibility {
        RecallGrantsVisibility::AllWorkspaceGrants => {}
        RecallGrantsVisibility::SubagentReadOnlyOnly => {
            envelope
                .active_grants
                .retain(is_grant_item_visible_to_subagent);
        }
        RecallGrantsVisibility::None => {
            envelope.active_grants.clear();
        }
    }
    envelope
}

fn execute_cortex_backend_recall(
    cb: &CortexCoreBackend,
    workspace_root: &Path,
    params: &mut BackendRecallParams,
    suppress_code_db: bool,
    is_fresh_scoped_session: bool,
) -> Result<BackendRecallOutput, (String, String)> {
    let effective_code_budget = if cfg!(debug_assertions) && !params.code_db_budget.is_zero() {
        params.code_db_budget.max(Duration::from_millis(250))
    } else {
        params.code_db_budget
    };
    let code_pool_opt = (!suppress_code_db)
        .then(|| cb.engine.code_pool())
        .flatten();
    if !suppress_code_db && code_pool_opt.is_some() {
        params.workspace_head_sha = cb.resolve_cached_git_head_sha(workspace_root);
    }
    let aug_budget = super::backend_ops_scip::compute_augment_prose_budget(effective_code_budget);
    let (scip_aug_us, scip_aug_cause) = augment_prose_paths_from_scip(
        code_pool_opt,
        workspace_root,
        params,
        suppress_code_db,
        Some(aug_budget),
    );
    let scip_aug_timed_out = scip_aug_cause.is_some();
    let remaining_code_budget = if effective_code_budget.is_zero() {
        Duration::ZERO
    } else {
        effective_code_budget.saturating_sub(Duration::from_micros(scip_aug_us))
    };
    let mut out = cb
        .recall_with_code_db_policy_budgeted_cache_opt(
            params,
            suppress_code_db,
            is_fresh_scoped_session,
            None,
            Some(remaining_code_budget),
            !scip_aug_timed_out,
        )
        .map_err(|e| ("RECALL_BACKEND_ERROR".to_string(), e))?;
    super::backend_ops_scip::reconcile_scip_aug_recall_metrics(
        &mut out,
        scip_aug_us,
        scip_aug_cause,
        effective_code_budget,
        remaining_code_budget,
    );
    Ok(out)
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

    let (initial_paths, path_scope_mode) = crate::commands::prose_paths::resolve_initial_recall_paths(
        &req.active_paths,
        &req.query,
        &session.canonical_workspace_root,
    );
    let mut params = BackendRecallParams {
        query: req.query.clone(),
        namespace: authorized_ns,
        egress_mode: session.effective_egress_mode,
        token_budget: req.token_budget.max(64),
        code_db_budget: state.config.code_db_sub_budget,
        active_paths: initial_paths,
        path_scope_mode,
        workspace_head_sha: None,
    };

    let cortex_backend = state.backend.as_cortex_backend();
    let (grants_dir_opt, home_env) = resolve_daemon_grants_dir_and_home(cortex_backend);
    let now_unix = cortex_backend
        .and_then(|cb| cb.now_iso_override.as_deref())
        .and_then(cortex_core::grants::parse_rfc3339_utc_to_unix)
        .unwrap_or_else(crate::grants::current_unix_secs);

    let resolved_grants =
        resolve_session_recall_grants_scope(session, grants_dir_opt.as_deref(), now_unix);
    let grants_visibility = resolved_grants.visibility;
    let scope_origin_trace = resolved_grants.dedup_origin_trace.as_deref();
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
                scope_origin_trace,
                req.compaction_epoch.as_deref(),
            )
        });
    let is_fresh_scoped_session = scoped_key_opt
        .as_deref()
        .is_some_and(|key| !state.session_dedup.has_session(Some(key)));

    let mut raw_out = if let Some(cb) = state.backend.as_cortex_backend() {
        let suppress_code_db = match cb.resolve_verified_repo_scip_ceiling_and_sync_constitution(
            &session.canonical_workspace_root,
            &params.namespace,
            Some(session.effective_egress_mode),
        ) {
            Ok(ceiling) => {
                if session.effective_egress_mode == "strictly_local" {
                    false
                } else {
                    ceiling == Sensitivity::LocalOnly
                }
            }
            Err(msg) if msg.starts_with("POLICY_TAMPER_DETECTED") => {
                return Err(("POLICY_TAMPER_DETECTED".to_string(), msg));
            }
            Err(msg) if msg.starts_with("POLICY_EGRESS_DENIED") => {
                return Err(("POLICY_EGRESS_DENIED".to_string(), msg));
            }
            Err(msg) => {
                return Err(("RECALL_BACKEND_ERROR".to_string(), msg));
            }
        };
        if req.session_bootstrap {
            cb.maybe_prewarm_workspace_path_stats(
                &params.namespace,
                session.effective_egress_mode,
                Some(suppress_code_db),
            );
            cb.recall_session_bootstrap(&params)
                .map_err(|e| ("RECALL_BACKEND_ERROR".to_string(), e))?
        } else {
            execute_cortex_backend_recall(
                cb,
                &session.canonical_workspace_root,
                &mut params,
                suppress_code_db,
                is_fresh_scoped_session,
            )?
        }
    } else {
        state
            .backend
            .recall(&params)
            .map_err(|e| ("RECALL_BACKEND_ERROR".to_string(), e))?
    };

    let loaded_grants = if grants_visibility != RecallGrantsVisibility::None {
        grants_dir_opt
            .as_deref()
            .map(|gd| {
                load_recall_grants_for_workspace_with_visibility(
                    gd,
                    &session.canonical_workspace_root,
                    &session.bound_namespace,
                    req.session_id.as_deref(),
                    home_env.as_deref(),
                    now_unix,
                    grants_visibility,
                )
            })
            .unwrap_or_default()
    } else {
        LoadedRecallGrants::default()
    };

    if grants_visibility != RecallGrantsVisibility::None
        && raw_out.envelope.active_grants.is_empty()
    {
        raw_out.envelope.active_grants = loaded_grants.active;
    }

    let sanitized = enforce_epistemic_and_egress_wall_with_visibility(
        raw_out.envelope,
        session.effective_egress_mode,
        grants_visibility,
    );
    let (deduped, session_nonce_opt, saved_tokens) = state
        .session_dedup
        .filter_envelope_scoped_with_clause_meta(
            scoped_key_opt.as_deref(),
            sanitized,
            &raw_out.node_wal_seqs,
            &raw_out.node_clause_meta,
            &loaded_grants.inactive,
            grants_visibility,
        );

    let nonce = match session_nonce_opt {
        Some(n) => n,
        None => generate_csprng_nonce_128().map_err(|e| ("CSPRNG_ERROR".to_string(), e.to_string()))?,
    };
    let render_query =
        (!req.session_bootstrap && !params.query.trim().is_empty()).then_some(params.query.as_str());
    let report = render_cortex_context_xml_with_report_for_query(
        &nonce,
        &deduped,
        params.token_budget,
        render_query,
    )
    .map_err(|e| ("XML_ENVELOPE_ERROR".to_string(), e.to_string()))?;
    state.session_dedup.record_rendered_scoped_with_clause_meta(
        scoped_key_opt.as_deref(),
        &deduped,
        &report,
        &raw_out.node_wal_seqs,
        &raw_out.node_clause_meta,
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
        dedup_suppressed_tokens: saved_tokens,
        total_latency_us,
        code_db_latency_us: raw_out.code_db_latency_us,
        scip_aug_us: raw_out.scip_aug_us,
        scip_aug_timed_out: raw_out.scip_aug_timed_out,
        code_db_timed_out: raw_out.code_db_timed_out,
        code_db_timeout_cause: raw_out.code_db_timeout_cause,
        code_db_stats_complete: raw_out.code_db_stats_complete,
        code_db_path_stats_state: raw_out.code_db_path_stats_state,
        cache_hit: raw_out.cache_hit,
        chatter_abstained: raw_out.chatter_abstained,
    })
}

/// Stage a `PROVISIONAL` Tier-2 access request from an authenticated non-subagent UDS session (`ADR-0002`).
pub(crate) fn execute_request_access(
    req: &RequestAccessRequest,
    session: &AuthenticatedSession,
    state: &DaemonState,
) -> Result<RequestAccessResponse, (String, String)> {
    let (grants_dir_opt, home_opt) =
        resolve_daemon_grants_dir_and_home(state.backend.as_cortex_backend());
    let grants_dir = grants_dir_opt.ok_or_else(|| {
        (
            "PERMISSION_DENIED".to_string(),
            "POLICY_TAMPER_DETECTED: both CORTEX_HOME and HOME are unavailable; refusing /tmp/.cortex fallback for grant store"
                .to_string(),
        )
    })?;
    let cortex_home_opt = grants_dir.parent();
    let events_db = cortex_home_opt.map(|ch| ch.join("events.sqlite"));

    let input = crate::grants::StageAccessRequestInput {
        target: req.target.clone(),
        capability: req.capability.clone(),
        recursive: req.recursive,
        reason: req.reason.clone(),
        suggested_duration: req.suggested_duration.clone(),
        session_id: req.session_id.clone(),
        request_subagent_read: req.request_subagent_read,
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
    use cortex_core::{
        CortexEngine, PathGlobScopeMode, resolve_unambiguous_scip_paths_for_pool,
    };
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
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        let req = RecallContextRequest {
            query: "ci workflow".to_string(),
            namespace: None,
            token_budget: 1200,
            session_id: Some("sess-rpc-1".to_string()),
            active_paths: Vec::new(),
            compaction_epoch: None,
            session_bootstrap: false,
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
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::QuarantinedSubagent {
                trace_id: "trace-sub-001".to_string(),
            },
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
        assert!(!parsed.code_db_timed_out);
        assert!(!parsed.cache_hit);
        assert!(!parsed.chatter_abstained);
        let serialized = serde_json::to_value(&parsed).unwrap();
        assert_eq!(serialized.get("code_db_timed_out"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(serialized.get("cache_hit"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(serialized.get("chatter_abstained"), Some(&serde_json::Value::Bool(false)));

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
                path_scope_mode: PathGlobScopeMode::StrictFilter,
                workspace_head_sha: None,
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
                path_scope_mode: PathGlobScopeMode::StrictFilter,
                workspace_head_sha: None,
            })
            .expect("recall repo-b");
        assert_eq!(
            out_b.node_wal_seqs.get("ADR-0002").copied(),
            Some((rec_b.wal_seq as u64).max(1)),
            "ws:repo-b recall must resolve ADR-0002 wal_seq from ws:repo-b"
        );
    }

    #[test]
    fn adr0013_compact_relations_and_instant_read_time_scip_revocation() {
        use cortex_core::db::upsert_scip_symbol_for_namespace;
        use cortex_core::{build_constitution_from_template, PolicyTemplateKind, ScipSymbol};

        // 1. Compact relations filters stdlib <external> noise, prioritizes workspace ahead of
        // non-stdlib <external>, strips verbose SCIP prefixes, deduplicates, caps <= 3 and <= 160 B.
        let verbose_rels = vec![
            "CALLS -> <external>::rust-analyzer cargo std 0.0.0 vec/Vec#push().".to_string(),
            "IMPLEMENTS -> <external>::sqlx::query_as".to_string(),
            "CALLS -> crates/cortex-core/src/db.rs::rust-analyzer cargo cortex-core 3.11.2 db/SqlitePool#acquire().".to_string(),
            "CALLS -> crates/cortex-core/src/db.rs::rust-analyzer cargo cortex-core 3.11.2 db/SqlitePool#acquire().".to_string(),
            "REFERENCES -> crates/cortex-core/src/retrieval.rs::rust-analyzer cargo cortex-core 3.11.2 retrieval/execute_hybrid_recall_for_paths().".to_string(),
            "CALLS -> crates/cortex-core/src/extra.rs::rust-analyzer cargo cortex-core 3.11.2 extra/fourth_ignored().".to_string(),
        ];
        let compact = cortex_core::format_compact_scip_relations(
            &verbose_rels,
            MAX_COMPACT_RELATIONS,
            MAX_COMPACT_RELATIONS_BYTES,
        );
        assert!(!compact.is_empty(), "compact relations");
        assert!(compact.len() <= MAX_COMPACT_RELATIONS_BYTES, "len={}", compact.len());
        assert!(compact.starts_with("relations: "));
        assert!(!compact.contains("rust-analyzer cargo"));
        assert!(!compact.contains("push"), "stdlib noise must be dropped: {compact}");
        assert!(compact.contains("SqlitePool"), "workspace relation missing: {compact}");
        assert!(!compact.contains("sqlx::query_as"), "3 workspace rels should fill slots before <external>: {compact}");

        let ext_only = cortex_core::format_compact_scip_relations(
            &verbose_rels[..2],
            MAX_COMPACT_RELATIONS,
            MAX_COMPACT_RELATIONS_BYTES,
        );
        assert!(!ext_only.contains("push"), "stdlib noise must be dropped: {ext_only}");
        assert!(ext_only.contains("sqlx::query_as"), "non-stdlib external must survive: {ext_only}");

        // Long Rustdoc (>200 B) + compact relations must fit strictly within <= 200 B so
        // `xml_envelope.rs` never truncates off `| relations: ...`.
        let long_doc = "Enforces strict parameterized SQL bindings and zero-allocation WAL replay across all concurrent storage pool connections while guaranteeing deterministic fail-closed boundary checks on every query path.".repeat(3);
        let combined = format_code_symbol_doc_summary(Some(long_doc), &verbose_rels)
            .expect("combined doc + relations");
        assert!(combined.len() <= MAX_CODE_SYMBOL_SUMMARY_BYTES, "combined len={}", combined.len());
        assert!(combined.contains(" | relations: "), "combined={combined}");
        assert_eq!(
            cortex_core::truncate_doc_summary_utf8(&combined, MAX_CODE_SYMBOL_SUMMARY_BYTES),
            combined,
            "xml_envelope 200 B truncation must preserve `| relations: ...` intact"
        );

        // 2. Instant zero-window read-time SCIP revocation when constitution tightens to local_only.
        let base = std::env::temp_dir().join(format!("cx-rpc-adr0013-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let ch = base.join("cortex-home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ws_ns = "ws:adr0013revoketest00000000000000";

        let mut c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("rev-demo"));
        c.scip_sensitivity = Some(Sensitivity::Shareable);
        c.write_to_workspace_nofollow(&ws_canon).unwrap();

        let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
        {
            let conn = engine.code_pool().unwrap().acquire().unwrap();
            upsert_scip_symbol_for_namespace(
                &conn,
                ws_ns,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "src/ledger.rs".to_string(),
                    symbol: "rust-analyzer cargo demo 0.1.0 ledger/settle_payment().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "settle_payment".to_string(),
                    doc_summary: Some("Settles idempotent payment transfer".to_string()),
                },
            )
            .unwrap();
        }
        let backend = Arc::new(CortexCoreBackend::new(engine).with_cortex_home(&ch));
        let state = DaemonState::new(
            DaemonConfig::default(),
            backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let cloud_sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        let req = RecallContextRequest {
            query: "settle_payment".to_string(),
            namespace: None,
            token_budget: 1200,
            session_id: None,
            active_paths: Vec::new(),
            compaction_epoch: None,
            session_bootstrap: false,
        };

        // Visible while constitution allows `shareable`.
        let before = execute_recall_context(&req, &cloud_sess, &state).expect("before revoke");
        assert_eq!(before.code_symbols_count, 1);
        assert!(before.xml_context.contains("settle_payment"));

        // Tighten constitution back to `local_only` -> instant zero-window suppression under `cloud_llm`!
        c.scip_sensitivity = Some(Sensitivity::LocalOnly);
        c.write_to_workspace_nofollow(&ws_canon).unwrap();
        let after = execute_recall_context(&req, &cloud_sess, &state).expect("after revoke");
        assert_eq!(after.code_symbols_count, 0);
        assert!(!after.xml_context.contains("settle_payment"));

        // Verified `strictly_local` still sees the symbol!
        let local_sess = AuthenticatedSession {
            effective_egress_mode: "strictly_local",
            ..cloud_sess
        };
        let local_out = execute_recall_context(&req, &local_sess, &state).expect("strictly_local");
        assert_eq!(local_out.code_symbols_count, 1);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df314_16_hot_sync_constitution_across_recall_egress_modes_policy_tamper_and_absent_yaml() {
        use cortex_core::policy_ratchet::{
            PolicyControls, PolicyTemplateKind, compute_policy_lock, write_policy_lock_nofollow,
        };
        use cortex_core::{Constitution, ConstitutionAxiom, Reversibility};

        let nonce = generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-rpc-df314-16-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let empty_ws = base.join("empty_ws");
        let ch = base.join("cortex-home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&empty_ws).unwrap();
        fs::create_dir_all(&ch).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let empty_canon = fs::canonicalize(&empty_ws).unwrap();
        let ws_ns = "ws:df31416hotsynctest0000000000000";
        let empty_ns = "ws:df31416emptywstest0000000000000";

        let mut c = Constitution::default_profile();
        c.axioms[0].statement = "Payment ledger idempotency key invariant omega-one.".to_string();
        c.axioms[1].statement = "Zero trust OIDC tenant isolation invariant omega-two.".to_string();
        c.axioms[2].statement = "Defer premature framework abstraction invariant omega-three.".to_string();
        c.write_to_workspace_nofollow(&ws_canon).unwrap();

        let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
        let backend = Arc::new(CortexCoreBackend::new(engine).with_cortex_home(&ch));
        let state = DaemonState::new(
            DaemonConfig::default(),
            Arc::clone(&backend) as Arc<dyn RecallBackend>,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );

        // 1. Workspace WITHOUT `_genesis/constitution.yaml` must insert 0 default axioms across all surfaces.
        backend.maybe_sync_startup_workspace(&empty_canon);
        let empty_sess = AuthenticatedSession {
            canonical_workspace_root: empty_canon.clone(),
            bound_namespace: empty_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        let empty_recall = execute_recall_context(
            &RecallContextRequest {
                query: "idempotency OIDC premature framework".to_string(),
                namespace: None,
                token_budget: 1200,
                session_id: None,
                active_paths: Vec::new(),
                compaction_epoch: None,
                session_bootstrap: false,
            },
            &empty_sess,
            &state,
        )
        .expect("empty ws recall");
        assert_eq!(empty_recall.matched_nodes, 0);
        assert_eq!(backend.active_node_count(empty_ns).unwrap(), 0);

        // 2. Initial `cloud_llm` recall hot-syncs `_genesis/constitution.yaml` (3 active axioms).
        let cloud_sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        let local_sess = AuthenticatedSession {
            effective_egress_mode: "strictly_local",
            ..cloud_sess.clone()
        };

        let r1 = execute_recall_context(
            &RecallContextRequest {
                query: "Zero trust OIDC tenant isolation invariant omega-two".to_string(),
                namespace: None,
                token_budget: 1200,
                session_id: None,
                active_paths: Vec::new(),
                compaction_epoch: None,
                session_bootstrap: false,
            },
            &cloud_sess,
            &state,
        )
        .expect("initial recall");
        assert!(r1.xml_context.contains("AX-002"), "xml={}", r1.xml_context);
        assert_eq!(backend.active_node_count(ws_ns).unwrap(), 3);

        // 3. Remove `AX-002` on disk -> next `cloud_llm` recall immediately tombstones it (0 zombies, active_count=2).
        c.axioms.retain(|a| a.id != "AX-002");
        c.write_to_workspace_nofollow(&ws_canon).unwrap();
        let r2 = execute_recall_context(
            &RecallContextRequest {
                query: "Zero trust OIDC tenant isolation invariant omega-two".to_string(),
                namespace: None,
                token_budget: 1200,
                session_id: None,
                active_paths: Vec::new(),
                compaction_epoch: None,
                session_bootstrap: false,
            },
            &cloud_sess,
            &state,
        )
        .expect("post-removal cloud recall");
        assert_eq!(backend.active_node_count(ws_ns).unwrap(), 2);
        assert!(
            backend
                .engine()
                .rcu()
                .load_snapshot()
                .find_live_node_in_namespace(ws_ns, "AX-002")
                .is_none()
        );
        assert!(
            !r2.xml_context.contains("uid=\"AX-002\"")
                || r2.xml_context.contains("<revoked_decisions>"),
            "AX-002 must never appear as an active node: {}",
            r2.xml_context
        );
        assert!(!r2.xml_context.contains("<node uid=\"AX-002\""));

        // 4. Remove `AX-003` on disk -> next `strictly_local` recall immediately tombstones it too (active_count=1).
        c.axioms.retain(|a| a.id != "AX-003");
        c.write_to_workspace_nofollow(&ws_canon).unwrap();
        let r3 = execute_recall_context(
            &RecallContextRequest {
                query: "Defer premature framework abstraction invariant omega-three".to_string(),
                namespace: None,
                token_budget: 1200,
                session_id: None,
                active_paths: Vec::new(),
                compaction_epoch: None,
                session_bootstrap: false,
            },
            &local_sess,
            &state,
        )
        .expect("post-removal strictly_local recall");
        assert_eq!(backend.active_node_count(ws_ns).unwrap(), 1);
        assert!(
            backend
                .engine()
                .rcu()
                .load_snapshot()
                .find_live_node_in_namespace(ws_ns, "AX-003")
                .is_none()
        );
        assert!(!r3.xml_context.contains("<node uid=\"AX-003\""));

        // 5. Seal `policy.lock.json`, then tamper `_genesis/constitution.yaml` -> fail-closed across
        //    BOTH `cloud_llm` and `strictly_local`, and zero unsealed axioms synced!
        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let lock = compute_policy_lock(&ws_canon, &controls, &["org:test".into()]).unwrap();
        write_policy_lock_nofollow(&ws_canon, &lock).unwrap();

        c.axioms.push(ConstitutionAxiom {
            id: "AX-TAMPER".to_string(),
            statement: "Unsealed tampered axiom must never enter SQLite.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            weight: 0.99,
            review_horizon_days: 180,
        });
        c.write_to_workspace_nofollow(&ws_canon).unwrap();

        for sess in [&cloud_sess, &local_sess] {
            let (code, _) = execute_recall_context(
                &RecallContextRequest {
                    query: "Unsealed tampered axiom".to_string(),
                    namespace: None,
                    token_budget: 1200,
                    session_id: None,
                    active_paths: Vec::new(),
                    compaction_epoch: None,
                    session_bootstrap: false,
                },
                sess,
                &state,
            )
            .expect_err("tampered policy.lock.json must fail closed");
            assert_eq!(code, "POLICY_TAMPER_DETECTED");
        }
        assert!(backend.sync_verified_workspace_constitution(&ws_canon, ws_ns).is_err());
        assert_eq!(backend.active_node_count(ws_ns).unwrap(), 1);
        assert!(
            backend
                .engine()
                .rcu()
                .load_snapshot()
                .find_live_node_in_namespace(ws_ns, "AX-TAMPER")
                .is_none()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df314_21_production_backend_emits_review_reminders_without_now_iso_override() {
        use cortex_core::{
            ApprovalAttestation, EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity,
            StageStatus,
        };

        let nonce = generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-rpc-df314-21-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let ch = base.join("cortex-home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ws_ns = "ws:df31421reviewhorizontest000000";

        let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "df314-21-test".to_string(),
        };
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "DEC-HORIZON-EXPIRED".to_string(),
                    namespace: ws_ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Legacy Payment Gateway Horizon".to_string(),
                    body: "Enforce payment gateway idempotency tokens and bounded timeout retries."
                        .to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2020-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(30),
                    created_at: "2020-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert expired horizon decision");

        // 1. Production constructor `CortexCoreBackend::new` (no `now_iso_override`) falls back to
        //    `monotonic_iso8601_utc()` and emits `<review_reminders>` for the expired decision.
        let prod_backend = Arc::new(CortexCoreBackend::new(Arc::clone(&engine)).with_cortex_home(&ch));
        let prod_state = DaemonState::new(
            DaemonConfig::default(),
            prod_backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon,
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        let req = RecallContextRequest {
            query: "payment gateway idempotency tokens timeout retries".to_string(),
            namespace: None,
            token_budget: 1200,
            session_id: None,
            active_paths: Vec::new(),
            compaction_epoch: None,
            session_bootstrap: false,
        };
        let prod_resp = execute_recall_context(&req, &sess, &prod_state).expect("prod recall");
        assert!(
            prod_resp.xml_context.contains("<review_reminders>"),
            "DF-314-21: production CortexCoreBackend::new must emit <review_reminders>: {}",
            prod_resp.xml_context
        );
        assert!(
            prod_resp
                .xml_context
                .contains("<reminder uid=\"DEC-HORIZON-EXPIRED\" horizon_days=\"30\">"),
            "DF-314-21: expected DEC-HORIZON-EXPIRED reminder, got: {}",
            prod_resp.xml_context
        );

        // 2. Deterministic `with_now_iso` override stays exact for tests (9 days < 30-day horizon).
        let det_backend = Arc::new(
            CortexCoreBackend::with_now_iso(engine, "2020-01-10T00:00:00Z").with_cortex_home(&ch),
        );
        let det_state = DaemonState::new(
            DaemonConfig::default(),
            det_backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let det_resp = execute_recall_context(&req, &sess, &det_state).expect("det recall");
        assert!(
            !det_resp.xml_context.contains("<review_reminders>"),
            "deterministic with_now_iso before horizon must NOT emit <review_reminders>: {}",
            det_resp.xml_context
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df314_45_step1_standing_rules_inject_dedup_reemit_after_compaction_and_enforce_walls() {
        use cortex_core::{
            ApprovalAttestation, EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity,
            StageStatus,
        };

        let nonce = generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-rpc-df314-45-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let ch = base.join("cortex-home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ws_ns = "ws:df31445standingruletest0000000";
        let other_ns = "ws:df31445othernamespace000000000";

        let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "df314-45-test".to_string(),
        };
        let insert_rule = |uid: &str, ns: &str, sens: Sensitivity, title: &str, body: &str| {
            engine
                .insert_node_attested(
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: ns.to_string(),
                        node_type: NodeType::Rule,
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(sens),
                        model_id: None,
                        valid_from: "2026-12-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert rule");
        };

        insert_rule(
            "RULE-BRANCH-OFF-MAIN",
            ws_ns,
            Sensitivity::Shareable,
            "Branch Off Main Before Edits",
            "Before multi-file edits, check the active Git branch; switch to feat/<slug> if on main.",
        );
        insert_rule(
            "RULE-LOCAL-ONLY-SECRET",
            ws_ns,
            Sensitivity::LocalOnly,
            "Internal Vault Rotation",
            "Rotate local HSM keys through the private workstation bastion only.",
        );
        insert_rule(
            "RULE-OTHER-TENANT",
            other_ns,
            Sensitivity::Public,
            "Foreign Tenant Rule",
            "Foreign workspace rule that must never cross namespace walls.",
        );

        let backend = Arc::new(
            CortexCoreBackend::with_now_iso(engine, "2026-12-06T00:00:00Z").with_cortex_home(&ch),
        );
        let state = DaemonState::new(
            DaemonConfig::default(),
            backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let cloud_sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };

        // 0. Stateless recall (`session_id: None`, e.g. `cortex eval --suite recall-e2e`) MUST NOT
        //    inject standing rules on an unrelated prompt (OOD abstention preserved 100%).
        let stateless = execute_recall_context(
            &RecallContextRequest {
                query: "refactor telemetry histogram buckets for latency reporting".to_string(),
                namespace: None,
                token_budget: 1200,
                session_id: None,
                active_paths: Vec::new(),
                compaction_epoch: None,
                session_bootstrap: false,
            },
            &cloud_sess,
            &state,
        )
        .expect("stateless recall");
        assert_eq!(stateless.matched_nodes, 0);
        assert!(!stateless.xml_context.contains("RULE-BRANCH-OFF-MAIN"));

        // 1. Fresh scoped session Step 1 on unrelated prompt injects `RULE-BRANCH-OFF-MAIN`,
        //    hides `RULE-LOCAL-ONLY-SECRET` (`cloud_llm` wall) and `RULE-OTHER-TENANT` (BOLA wall),
        //    and fits strictly within the 1200-token BPE budget.
        let step1_req = RecallContextRequest {
            query: "refactor telemetry histogram buckets for latency reporting".to_string(),
            namespace: None,
            token_budget: 1200,
            session_id: Some("sess-df45-main".to_string()),
            active_paths: Vec::new(),
            compaction_epoch: None,
            session_bootstrap: false,
        };
        let step1 = execute_recall_context(&step1_req, &cloud_sess, &state).expect("step 1");
        assert_eq!(step1.matched_nodes, 1);
        assert!(step1.xml_context.contains("RULE-BRANCH-OFF-MAIN"));
        assert!(!step1.xml_context.contains("RULE-LOCAL-ONLY-SECRET"));
        assert!(!step1.xml_context.contains("RULE-OTHER-TENANT"));
        assert!(
            cortex_core::estimate_bpe_tokens(&step1.xml_context) <= 1200,
            "Step-1 standing-rule envelope must fit strictly inside 1200 BPE tokens"
        );

        // 2. Step 2 on the same session suppresses repeat injection completely!
        let step2 = execute_recall_context(
            &RecallContextRequest {
                query: "implement csv export formatter for quarterly reports".to_string(),
                ..step1_req.clone()
            },
            &cloud_sess,
            &state,
        )
        .expect("step 2");
        assert_eq!(step2.matched_nodes, 0);
        assert!(!step2.xml_context.contains("RULE-BRANCH-OFF-MAIN"));

        // 3. After `compaction_epoch` advances, standing rule cleanly re-emits once and then re-suppresses!
        let post_compact_req = RecallContextRequest {
            compaction_epoch: Some("count=1".to_string()),
            ..step1_req.clone()
        };
        let step3 = execute_recall_context(&post_compact_req, &cloud_sess, &state)
            .expect("step 3 post-compaction");
        assert_eq!(step3.matched_nodes, 1);
        assert!(step3.xml_context.contains("RULE-BRANCH-OFF-MAIN"));
        let step4 = execute_recall_context(&post_compact_req, &cloud_sess, &state)
            .expect("step 4 post-compaction dedup");
        assert_eq!(step4.matched_nodes, 0);

        // 4. Verified `strictly_local` fresh session sees BOTH `RULE-LOCAL-ONLY-SECRET` and
        //    `RULE-BRANCH-OFF-MAIN`, while still enforcing namespace isolation against `other_ns`!
        let local_sess = AuthenticatedSession {
            effective_egress_mode: "strictly_local",
            ..cloud_sess
        };
        let local_step1 = execute_recall_context(&step1_req, &local_sess, &state)
            .expect("strictly_local step 1");
        assert_eq!(local_step1.matched_nodes, 2);
        assert!(local_step1.xml_context.contains("RULE-LOCAL-ONLY-SECRET"));
        assert!(local_step1.xml_context.contains("RULE-BRANCH-OFF-MAIN"));
        assert!(!local_step1.xml_context.contains("RULE-OTHER-TENANT"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df317_05_execute_recall_context_large_adr_clause_delta_and_suppressed_metrics() {
        use cortex_core::{
            ApprovalAttestation, EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity,
            StageStatus,
        };

        let extract_active_node_bullets = |xml: &str, uid: &str| -> Vec<String> {
            let marker = format!("<node uid=\"{uid}\"");
            let Some(start) = xml.find(&marker) else {
                return Vec::new();
            };
            let rest = &xml[start..];
            let Some(end) = rest.find("</node>") else {
                return Vec::new();
            };
            rest[..end]
                .lines()
                .map(str::trim)
                .filter(|line| line.starts_with("- "))
                .map(ToOwned::to_owned)
                .collect()
        };

        let nonce = generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-rpc-df317-05-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let ch = base.join("cortex-home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ws_ns = "ws:df31705largeadrclausededup0000";

        let large_adr_body = "\
# ADR-0006: Runtime and FFI Isolation Architecture\n\n\
## Decision\n\n\
### 1. Neural Runtime\n\n\
- Load ModelProto descriptor files strictly through O_NOFOLLOW handles with an immutable sixteen megabyte read ceiling across every platform.\n\
- Share the pure-Rust SpFairseqTokenizer implementation across Candle and ORT backends so multilingual SentencePiece tokenization stays deterministic.\n\
- Enforce strict SHA-256 verification on every downloaded model weight artifact before initializing runtime tensors or vector indices.\n\
- Validate toolchains.lock.json cryptographic digests at startup and fail closed whenever an unpinned neural runtime binary is detected.\n\
- Bind backend-qualified model_id tags inside every cached vector snapshot so distinct runtime engines never cross-pollinate search scores.\n\
- Run Candle inference on Apple Metal and CPU targets without linking external native tokenizer shared libraries into workspace binaries.\n\
- Run ORT neural execution strictly inside bounded worker threads with deterministic single-flight warmups and explicit memory ceilings.\n\
- Reject unverified quantized model checkpoints that lack canonical checksum manifests or reproducible evaluation provenance tags.\n\n\
### 2. Stateless Runtime Guards\n\n\
- Enforce StatelessZeroDb isolation on every PreToolUse hook invocation so zero SQLite handles or neural weights open on tool checks.\n\
- Verify O_NOFOLLOW file descriptors across every policy lockfile, token file, and constitution read boundary to defeat symlink races.\n\
- Keep SQLite connection pools exclusively inside the single background daemon process and never open writable databases from thin hooks.\n\
- Execute macOS Seatbelt SCIP sandboxes with network disabled and read-only filesystem mounts outside the explicit scratch output directory.\n\
- Drain queued JSONL telemetry events into events.sqlite during daemon shutdown without blocking interactive agent hook execution paths.\n\
- Bound every offline stateless XML fallback envelope to strict token ceilings with fresh 128-bit CSPRNG boundary nonces.\n\
- Preserve deterministic exit codes across tamper denials, egress blocks, and missing capability token failures on every CLI subcommand.\n\
- Enforce strict workspace namespace isolation so recalled records and code symbols never cross tenant repository boundaries.\n\n\
### 3. POSIX FFI Isolation\n\n\
- Confine all forty POSIX and operating system FFI unsafe blocks strictly inside the audited crates/cortex-sys wrapper crate.\n\
- Enforce mechanical #![forbid(unsafe_code)] across cortex-core, cortex-admin, and cortex-cli so zero unsafe blocks escape crates/cortex-sys.\n\
- Wrap raw libc file descriptor and signal primitives behind safe Rust abstractions that verify every errno return fail-closed.\n\
- Isolate POSIX termios echo-suppression guards inside crates/cortex-sys so human TTY PIN prompts always restore terminal state safely.\n\
- Isolate POSIX flock advisory locks behind RAII guards inside crates/cortex-sys to serialize single-instance daemon socket startup.\n\
- Verify Unix domain socket peer credentials via SO_PEERCRED and LOCAL_PEERCRED wrappers inside crates/cortex-sys before dispatching RPCs.\n\
- Audit every crates/cortex-sys FFI boundary in CI and reject any pull request introducing raw unsafe blocks outside crates/cortex-sys.\n\
- Keep runtime isolation wrappers zero-dependency on third-party C libraries so cross-platform Linux and macOS builds stay reproducible.\n";

        let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "df317-05-test".to_string(),
        };
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "ADR-0006".to_string(),
                    namespace: ws_ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Runtime and FFI Isolation Architecture".to_string(),
                    body: large_adr_body.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-12-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert large ADR-0006");
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "ADR-0007".to_string(),
                    namespace: ws_ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Runtime Isolation Telemetry Audit".to_string(),
                    body: "All runtime isolation components must emit structured latency metrics without leaking workspace secrets.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-12-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert companion ADR-0007");
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "RULE-STAND-01".to_string(),
                    namespace: ws_ns.to_string(),
                    node_type: NodeType::Rule,
                    title: "Branch Off Main Before Edits".to_string(),
                    body: "Before multi-file edits, verify the active Git branch and switch to a feature branch if on main.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-12-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert standing rule");

        let backend = Arc::new(
            CortexCoreBackend::with_now_iso(engine, "2026-12-06T00:00:00Z").with_cortex_home(&ch),
        );
        let state = DaemonState::new(
            DaemonConfig::default(),
            backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon,
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };

        let query_sec3 =
            "runtime isolation POSIX FFI unsafe crates/cortex-sys forbid unsafe_code wrappers";
        let query_overlap_sec1_sec3 = "runtime isolation SpFairseqTokenizer SHA-256 toolchains.lock.json Candle crates/cortex-sys forbid unsafe_code";

        // Turn 1: §3 query emits partial ADR-0006 §3 clauses + Step-1 standing rule RULE-STAND-01.
        let turn1 = execute_recall_context(
            &RecallContextRequest {
                query: query_sec3.to_string(),
                namespace: None,
                token_budget: 760,
                session_id: Some("sess-df317-05".to_string()),
                active_paths: Vec::new(),
                compaction_epoch: None,
                session_bootstrap: false,
            },
            &sess,
            &state,
        )
        .expect("turn 1 recall");
        assert!(turn1.matched_nodes >= 2);
        assert_eq!(turn1.dedup_suppressed_tokens, 0);
        assert!(turn1.xml_context.contains("ADR-0006"));
        assert!(turn1.xml_context.contains("RULE-STAND-01"));
        assert!(
            turn1.xml_context.contains("omitted_clauses="),
            "large ADR-0006 must be partially distilled on turn 1: {}",
            turn1.xml_context
        );
        let turn1_bullets = extract_active_node_bullets(&turn1.xml_context, "ADR-0006");
        assert!(!turn1_bullets.is_empty());
        assert!(
            turn1_bullets
                .iter()
                .any(|line| line.contains("crates/cortex-sys") || line.contains("unsafe_code")),
            "turn 1 must surface §3 FFI clauses: {turn1_bullets:?}"
        );

        // Turn 2: overlapping §1+§3 query emits ONLY unseen delta clauses with dedup_suppressed_tokens > 0
        // and does NOT re-inject RULE-STAND-01 or ADR-0007.
        let turn2 = execute_recall_context(
            &RecallContextRequest {
                query: query_overlap_sec1_sec3.to_string(),
                namespace: None,
                token_budget: 760,
                session_id: Some("sess-df317-05".to_string()),
                active_paths: Vec::new(),
                compaction_epoch: None,
                session_bootstrap: false,
            },
            &sess,
            &state,
        )
        .expect("turn 2 delta recall");
        assert_eq!(turn2.matched_nodes, 1);
        assert!(turn2.dedup_suppressed_tokens > 0);
        assert_eq!(turn2.nonce, turn1.nonce);
        assert!(turn2.xml_context.contains("ADR-0006"));
        assert!(!turn2.xml_context.contains("RULE-STAND-01"));
        assert!(!turn2.xml_context.contains("ADR-0007"));
        let turn2_bullets = extract_active_node_bullets(&turn2.xml_context, "ADR-0006");
        assert!(!turn2_bullets.is_empty());
        assert!(
            turn2_bullets
                .iter()
                .all(|bullet| !turn1_bullets.contains(bullet)),
            "turn 2 delta must NOT repeat any turn 1 rendered bullet: t1={turn1_bullets:?} t2={turn2_bullets:?}"
        );
        assert!(
            turn2_bullets.iter().any(|bullet| {
                bullet.contains("SpFairseqTokenizer")
                    || bullet.contains("SHA-256")
                    || bullet.contains("toolchains.lock.json")
                    || bullet.contains("Candle")
            }),
            "turn 2 delta must surface newly pierced §1 neural clauses: {turn2_bullets:?}"
        );

        // Turn 3: subset query whose clauses were all delivered across Turn 1 + Turn 2 suppresses
        // cleanly to matched_nodes == 0 with dedup_suppressed_tokens > 0 (classified as "dedup_suppressed").
        let turn3 = execute_recall_context(
            &RecallContextRequest {
                query: query_overlap_sec1_sec3.to_string(),
                namespace: None,
                token_budget: 760,
                session_id: Some("sess-df317-05".to_string()),
                active_paths: Vec::new(),
                compaction_epoch: None,
                session_bootstrap: false,
            },
            &sess,
            &state,
        )
        .expect("turn 3 subset recall");
        assert_eq!(turn3.matched_nodes, 0);
        assert_eq!(turn3.revoked_count, 0);
        assert_eq!(turn3.code_symbols_count, 0);
        assert_eq!(turn3.active_grants_count, 0);
        assert!(turn3.dedup_suppressed_tokens > 0);
        assert!(!turn3.xml_context.contains("<active_decisions>"));
        assert_eq!(turn3.nonce, turn1.nonce);

        // Turn 4: post-compaction epoch resets clause dedup AND re-injects Step-1 standing rule once.
        let turn4 = execute_recall_context(
            &RecallContextRequest {
                query: query_sec3.to_string(),
                namespace: None,
                token_budget: 760,
                session_id: Some("sess-df317-05".to_string()),
                active_paths: Vec::new(),
                compaction_epoch: Some("count=1".to_string()),
                session_bootstrap: false,
            },
            &sess,
            &state,
        )
        .expect("turn 4 post-compaction recall");
        assert!(turn4.matched_nodes >= 2);
        assert_eq!(turn4.dedup_suppressed_tokens, 0);
        assert_ne!(turn4.nonce, turn1.nonce);
        assert!(turn4.xml_context.contains("ADR-0006"));
        assert!(turn4.xml_context.contains("RULE-STAND-01"));

        let turn4_followup = execute_recall_context(
            &RecallContextRequest {
                query: "format quarterly billing csv spreadsheet export".to_string(),
                namespace: None,
                token_budget: 760,
                session_id: Some("sess-df317-05".to_string()),
                active_paths: Vec::new(),
                compaction_epoch: Some("count=1".to_string()),
                session_bootstrap: false,
            },
            &sess,
            &state,
        )
        .expect("turn 4 followup standing-rule suppression");
        assert_eq!(turn4_followup.matched_nodes, 0);
        assert!(!turn4_followup.xml_context.contains("RULE-STAND-01"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn adr0027_recall_grants_3state_visibility_subagent_unverified_orphan_and_parent() {
        use crate::xml_envelope::ActiveGrantItem;
        use cortex_core::grants::{
            ActiveGrant, GRANT_STORE_SCHEMA_VERSION, GrantStatus, GrantStoreSnapshot,
        };

        let nonce = generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-rpc-vis-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let cortex_home = base.join("cortex_home");
        let grants_dir = cortex_home.join("grants");
        let workspace = base.join("repo");
        fs::create_dir_all(workspace.join(".github/workflows")).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(
            workspace.join(".github/workflows/sub-ro.yml"),
            "name: sub-ro\n",
        )
        .unwrap();
        fs::write(
            workspace.join(".github/workflows/parent-ro.yml"),
            "name: parent-ro\n",
        )
        .unwrap();
        fs::write(
            workspace.join(".github/workflows/parent-wr.yml"),
            "name: parent-wr\n",
        )
        .unwrap();
        fs::write(workspace.join(".env.local"), "API_KEY=secret\n").unwrap();
        let ws_canon = fs::canonicalize(&workspace).unwrap();
        let ws_ns = "ws:11223344556677889900aabbccddeeff";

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
            expected_version: "3.18.0".to_string(),
            expected_build_hash: "test-hash".to_string(),
            code_db_sub_budget: std::time::Duration::from_millis(15),
        };
        let state = DaemonState::new(
            cfg,
            backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );

        let classify = |rel: &str| {
            crate::grants::classify_target_for_workspace(
                rel,
                &ws_canon,
                Some(&home),
                Some(&cortex_home),
            )
            .unwrap()
        };
        let sub_ro_cls = classify(".github/workflows/sub-ro.yml");
        let parent_ro_cls = classify(".github/workflows/parent-ro.yml");
        let parent_wr_cls = classify(".github/workflows/parent-wr.yml");
        let t2b_cls = classify(".env.local");

        let mk_grant = |grant_id: &str,
                        tier: GrantTier,
                        capability: GrantCapability,
                        canonical_path: String,
                        duration: GrantDuration,
                        allow_subagents: bool,
                        reason: &str,
                        ttl_secs: u64| ActiveGrant {
            grant_id: grant_id.to_string(),
            request_id: None,
            workspace_ns: ws_ns.to_string(),
            tier,
            capability,
            target: GrantTarget::Path {
                canonical_path,
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            duration,
            status: GrantStatus::Active,
            reason: reason.to_string(),
            approved_by: "human_tty_pin".to_string(),
            created_at: format_unix_to_rfc3339_utc(now),
            created_at_unix: now,
            expires_at: Some(format_unix_to_rfc3339_utc(now + ttl_secs)),
            expires_at_unix: Some(now + ttl_secs),
            consumed_at: None,
            revoked_at: None,
            use_count: 0,
            allow_subagents,
            mac_hex: String::new(),
        };

        let mut snap = GrantStoreSnapshot {
            schema_version: GRANT_STORE_SCHEMA_VERSION,
            workspace_ns: ws_ns.to_string(),
            store_generation: 0,
            updated_at: format_unix_to_rfc3339_utc(now),
            grants: vec![
                mk_grant(
                    "GRT-RPC-SUB-RO",
                    GrantTier::Tier2Grantable,
                    GrantCapability::FsRead,
                    sub_ro_cls.canonical_path,
                    GrantDuration::Ttl { ttl_secs: 1800 },
                    true,
                    "SUB_RO_SECRET_REASON",
                    1800,
                ),
                mk_grant(
                    "GRT-RPC-PARENT-RO",
                    GrantTier::Tier2Grantable,
                    GrantCapability::FsRead,
                    parent_ro_cls.canonical_path,
                    GrantDuration::Ttl { ttl_secs: 1800 },
                    false,
                    "PARENT_RO_SECRET_REASON",
                    1800,
                ),
                mk_grant(
                    "GRT-RPC-PARENT-WR",
                    GrantTier::Tier2Grantable,
                    GrantCapability::FsWrite,
                    parent_wr_cls.canonical_path,
                    GrantDuration::Once { max_idle_secs: 600 },
                    false,
                    "PARENT_WR_SECRET_REASON",
                    600,
                ),
                mk_grant(
                    "GRT-RPC-T2B-RO",
                    GrantTier::Tier2SensitiveBreakGlass,
                    GrantCapability::FsRead,
                    t2b_cls.canonical_path,
                    GrantDuration::Ttl { ttl_secs: 900 },
                    false,
                    "T2B_RO_SECRET_REASON",
                    900,
                ),
            ],
            revoked_tombstones: Vec::new(),
            store_mac_hex: String::new(),
        };
        {
            let _lock = crate::grants::acquire_grants_lock(&grants_dir).unwrap();
            let key = crate::grants::load_or_create_grants_key(&grants_dir).unwrap();
            crate::grants::save_verified_workspace_grants_locked(&grants_dir, &key, &mut snap)
                .unwrap();
        }

        let req = RecallContextRequest {
            query: "workflow audit".to_string(),
            namespace: None,
            token_budget: 1200,
            session_id: Some("sess-adr0027-rpc".to_string()),
            active_paths: Vec::new(),
            compaction_epoch: None,
            session_bootstrap: false,
        };

        // 1. Unverified orphan (`__unverified_ancestry__:*`): MUST see 0 grants!
        let orphan_session = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: Some("__unverified_ancestry__:pid1_untrusted".to_string()),
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: false,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::Unverified {
                reason: "pid1_untrusted".to_string(),
            },
        };
        assert_eq!(
            resolve_session_recall_grants_visibility(&orphan_session),
            RecallGrantsVisibility::None
        );
        let orphan_resp = execute_recall_context(&req, &orphan_session, &state).unwrap();
        assert_eq!(orphan_resp.active_grants_count, 0);
        assert!(!orphan_resp.xml_context.contains("<active_grants>"));
        assert!(!orphan_resp.xml_context.contains("GRT-RPC-SUB-RO"));

        // 2. Unverified peer (`origin_trace_id: None`, `peer_privilege_verified: false`): 0 grants!
        let unverified_peer = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: None,
            peer_privilege_verified: false,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::Unverified {
                reason: "missing_peer_pid".to_string(),
            },
        };
        assert_eq!(
            resolve_session_recall_grants_visibility(&unverified_peer),
            RecallGrantsVisibility::None
        );
        let unverified_resp = execute_recall_context(&req, &unverified_peer, &state).unwrap();
        assert_eq!(unverified_resp.active_grants_count, 0);
        assert!(!unverified_resp.xml_context.contains("<active_grants>"));

        // 3. Real subagent (`origin_trace_id: Some("trace-sub-ro")`): sees strictly `GRT-RPC-SUB-RO`!
        let subagent_session = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: Some("trace-sub-ro".to_string()),
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: false,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::QuarantinedSubagent {
                trace_id: "trace-sub-ro".to_string(),
            },
        };
        assert_eq!(
            resolve_session_recall_grants_visibility(&subagent_session),
            RecallGrantsVisibility::SubagentReadOnlyOnly
        );
        let sub_t1 = execute_recall_context(&req, &subagent_session, &state).unwrap();
        assert_eq!(sub_t1.active_grants_count, 1);
        assert!(sub_t1.xml_context.contains("GRT-RPC-SUB-RO"));
        for forbidden in [
            "GRT-RPC-PARENT-RO",
            "GRT-RPC-PARENT-WR",
            "GRT-RPC-T2B-RO",
            "SUB_RO_SECRET_REASON",
            "PARENT_RO_SECRET_REASON",
            "PARENT_WR_SECRET_REASON",
            "T2B_RO_SECRET_REASON",
        ] {
            assert!(
                !sub_t1.xml_context.contains(forbidden),
                "subagent RPC recall leaked `{forbidden}`: {}",
                sub_t1.xml_context
            );
        }

        // Turn 2: unchanged -> suppressed.
        let sub_t2 = execute_recall_context(&req, &subagent_session, &state).unwrap();
        assert_eq!(sub_t2.active_grants_count, 0);

        // Revoking a parent-only grant emits ZERO delta to subagent.
        crate::grants::revoke_grants_in_store(
            &grants_dir,
            None,
            ws_ns,
            Some("GRT-RPC-PARENT-WR"),
            false,
            "human_tty_pin",
            now + 15,
        )
        .unwrap();
        let sub_t2b = execute_recall_context(&req, &subagent_session, &state).unwrap();
        assert_eq!(sub_t2b.active_grants_count, 0);
        assert!(!sub_t2b.xml_context.contains("GRT-RPC-PARENT-WR"));

        // 4. Verified human parent sees all remaining active workspace grants (3 active).
        let parent_session = AuthenticatedSession {
            canonical_workspace_root: ws_canon,
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        assert_eq!(
            resolve_session_recall_grants_visibility(&parent_session),
            RecallGrantsVisibility::AllWorkspaceGrants
        );
        let parent_resp = execute_recall_context(&req, &parent_session, &state).unwrap();
        assert_eq!(parent_resp.active_grants_count, 3);
        assert!(parent_resp.xml_context.contains("GRT-RPC-SUB-RO"));
        assert!(parent_resp.xml_context.contains("GRT-RPC-PARENT-RO"));
        assert!(parent_resp.xml_context.contains("GRT-RPC-T2B-RO"));

        // Revoking `GRT-RPC-SUB-RO` delivers a one-shot `"revoked"` delta to subagent, then suppresses.
        crate::grants::revoke_grants_in_store(
            &grants_dir,
            None,
            ws_ns,
            Some("GRT-RPC-SUB-RO"),
            false,
            "human_tty_pin",
            now + 20,
        )
        .unwrap();
        let sub_t3 = execute_recall_context(&req, &subagent_session, &state).unwrap();
        assert_eq!(sub_t3.active_grants_count, 1);
        assert!(sub_t3.xml_context.contains("GRT-RPC-SUB-RO"));
        assert!(sub_t3.xml_context.contains("status=\"revoked\""));
        let sub_t4 = execute_recall_context(&req, &subagent_session, &state).unwrap();
        assert_eq!(sub_t4.active_grants_count, 0);

        // 5. Defense-in-depth wall unit check across all 3 visibility levels + legacy wrapper.
        let sample_env = RecallEnvelopeData {
            active_grants: vec![
                ActiveGrantItem {
                    grant_id: "GRT-WALL-SUB".to_string(),
                    tier: "2a".to_string(),
                    cap: "fs_read".to_string(),
                    scope: ".github/workflows/sub-ro.yml".to_string(),
                    mode: "ttl".to_string(),
                    expires_at: None,
                    status: "active".to_string(),
                    allow_subagents: true,
                },
                ActiveGrantItem {
                    grant_id: "GRT-WALL-PARENT".to_string(),
                    tier: "2a".to_string(),
                    cap: "fs_write".to_string(),
                    scope: ".github/workflows/parent-wr.yml".to_string(),
                    mode: "once".to_string(),
                    expires_at: None,
                    status: "active".to_string(),
                    allow_subagents: false,
                },
            ],
            ..RecallEnvelopeData::default()
        };
        let sub_filtered = enforce_epistemic_and_egress_wall_with_visibility(
            sample_env.clone(),
            "cloud_llm",
            RecallGrantsVisibility::SubagentReadOnlyOnly,
        );
        assert_eq!(sub_filtered.active_grants.len(), 1);
        assert_eq!(sub_filtered.active_grants[0].grant_id, "GRT-WALL-SUB");
        let none_filtered =
            enforce_epistemic_and_egress_wall(sample_env.clone(), "cloud_llm", true);
        assert!(none_filtered.active_grants.is_empty());
        let all_filtered = enforce_epistemic_and_egress_wall(sample_env, "cloud_llm", false);
        assert_eq!(all_filtered.active_grants.len(), 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn prose_fallback_paths_boost_without_excluding_and_respect_scip_egress_ceiling() {
        use crate::serve::{DaemonConfig, DaemonState};
        use cortex_core::db::upsert_scip_symbol_for_namespace;
        use cortex_core::policy_ratchet::PolicyTemplateKind;
        use cortex_core::schema::{
            EpistemicStatus, NewNode, NodeType, Reversibility, ScipSymbol, StageStatus,
        };
        use cortex_core::{
            ApprovalAttestation, CortexEngine, build_constitution_from_template,
        };
        use std::sync::Arc;

        let base = std::env::temp_dir().join(format!("cx-rpc-prose-paths-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let ch = base.join("cortex-home");
        fs::create_dir_all(ws.join("crates/cortex-cli/src/serve/rpc_admin")).unwrap();
        fs::create_dir_all(ws.join("crates/cortex-cli/src/a")).unwrap();
        fs::create_dir_all(ws.join("crates/cortex-cli/src/b")).unwrap();
        fs::create_dir_all(ws.join("crates/cortex-cli/src/c")).unwrap();
        fs::create_dir_all(&ch).unwrap();
        fs::write(ws.join("crates/cortex-cli/src/serve.rs"), "pub fn serve() {}\n").unwrap();
        fs::write(
            ws.join("crates/cortex-cli/src/serve/rpc_admin/mod.rs"),
            "pub fn admin() {}\n",
        )
        .unwrap();
        for d in ["a", "b", "c"] {
            fs::write(ws.join(format!("crates/cortex-cli/src/{d}/mod.rs")), "pub fn x() {}\n")
                .unwrap();
        }
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ws_ns = "ws:prosepathse2e0000000000000000";

        let mut c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("prose-e2e"));
        c.scip_sensitivity = Some(Sensitivity::Shareable);
        c.write_to_workspace_nofollow(&ws_canon).unwrap();

        let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "prose-rpc-test".to_string(),
        };
        for (uid, title, body) in [
            (
                "ADR-ADMIN",
                "Admin RPC Handler Invariants",
                "path_globs: [\"crates/cortex-cli/src/serve/rpc_admin/**\"]\n## Decision\n- Enforce zephyrine quota validation on admin handlers.",
            ),
            (
                "ADR-SIBLING",
                "Sibling Quota Subsystem",
                "path_globs: [\"crates/other/**\"]\n## Decision\n- Maintain zephyrine quota validation across sibling modules.",
            ),
        ] {
            engine
                .insert_node_attested(
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: ws_ns.to_string(),
                        node_type: NodeType::Decision,
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-01-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-01-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .unwrap();
        }
        engine.compact().unwrap();

        {
            let code_conn = engine.code_pool().unwrap().acquire().unwrap();
            for fp in [
                "crates/cortex-cli/src/serve.rs",
                "crates/cortex-cli/src/serve/rpc_admin/mod.rs",
                "crates/cortex-cli/src/a/mod.rs",
                "crates/cortex-cli/src/b/mod.rs",
                "crates/cortex-cli/src/c/mod.rs",
            ] {
                upsert_scip_symbol_for_namespace(
                    &code_conn,
                    ws_ns,
                    Sensitivity::Shareable,
                    &ScipSymbol {
                        file_path: fp.to_string(),
                        symbol: format!("rust-analyzer cargo demo 0.1.0 {fp}/entry()."),
                        kind: "Function".to_string(),
                        display_name: "entry".to_string(),
                        doc_summary: Some("Handler entry.".to_string()),
                    },
                )
                .unwrap();
            }
        }

        let backend = Arc::new(CortexCoreBackend::new(engine).with_cortex_home(&ch));
        let state = DaemonState::new(
            DaemonConfig::default(),
            backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let cloud_sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ws_ns.to_string(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };

        // 1. Prose mention of `rpc_admin/mod.rs` (unambiguous SCIP suffix) with empty active_paths
        //    boosts ADR-ADMIN to #1 WITHOUT excluding sibling ADR-SIBLING (`BoostOnly`), while
        //    directory-only mention (`crates/cortex-cli`) does NOT materialize arbitrary files.
        let prose_resp = execute_recall_context(
            &RecallContextRequest {
                query: "check zephyrine quota validation in rpc_admin/mod.rs and mod.rs".to_string(),
                namespace: Some(ws_ns.to_string()),
                token_budget: 2048,
                session_id: None,
                active_paths: Vec::new(),
                compaction_epoch: None,
                session_bootstrap: false,
            },
            &cloud_sess,
            &state,
        )
        .expect("prose rpc");
        let pos_admin = prose_resp
            .xml_context
            .find("ADR-ADMIN")
            .expect("ADR-ADMIN present");
        let pos_sibling = prose_resp
            .xml_context
            .find("ADR-SIBLING")
            .expect("BoostOnly must keep ADR-SIBLING");
        assert!(
            pos_admin < pos_sibling,
            "SCIP-resolved rpc_admin/mod.rs prose boost must lift ADR-ADMIN ahead of ADR-SIBLING"
        );

        let cb_ref = state.backend.as_cortex_backend().unwrap();
        let mut dir_params = BackendRecallParams {
            query: "check zephyrine quota validation in crates/cortex-cli and src/serve".to_string(),
            namespace: ws_ns.to_string(),
            egress_mode: "cloud_llm",
            token_budget: 2048,
            code_db_budget: state.config.code_db_sub_budget,
            active_paths: Vec::new(),
            path_scope_mode: PathGlobScopeMode::BoostOnly,
            workspace_head_sha: None,
        };
        let code_pool = cb_ref.engine.code_pool();
        let _ = augment_prose_paths_from_scip(code_pool, &ws_canon, &mut dir_params, false, None);
        assert!(
            dir_params.active_paths.is_empty(),
            "directory-prefix prose must not populate BoostOnly active_paths: {:?}",
            dir_params.active_paths
        );

        let mut plain_params = BackendRecallParams {
            query: "thanks a lot.".to_string(),
            namespace: ws_ns.to_string(),
            egress_mode: "cloud_llm",
            token_budget: 2048,
            code_db_budget: state.config.code_db_sub_budget,
            active_paths: Vec::new(),
            path_scope_mode: PathGlobScopeMode::BoostOnly,
            workspace_head_sha: None,
        };
        assert_eq!(
            augment_prose_paths_from_scip(code_pool, &ws_canon, &mut plain_params, false, None),
            (0, None),
            "chatter/plain-prose queries must skip SCIP path augmentation before DB acquire"
        );
        assert!(plain_params.active_paths.is_empty());

        // 2. Explicit structured `active_paths` keeps StrictFilter exclusion of ADR-SIBLING.
        let strict_resp = execute_recall_context(
            &RecallContextRequest {
                query: "check zephyrine quota validation".to_string(),
                namespace: Some(ws_ns.to_string()),
                token_budget: 2048,
                session_id: None,
                active_paths: vec!["crates/cortex-cli/src/serve/rpc_admin/mod.rs".to_string()],
                compaction_epoch: None,
                session_bootstrap: false,
            },
            &cloud_sess,
            &state,
        )
        .expect("strict rpc");
        assert!(strict_resp.xml_context.contains("ADR-ADMIN"));
        assert!(!strict_resp.xml_context.contains("ADR-SIBLING"));

        // 3. Per-file LocalOnly SCIP row is excluded from SCIP suffix resolution under `cloud_llm`
        //    even while workspace `scip_sensitivity` is `shareable`.
        fs::write(ws.join("crates/cortex-cli/src/secret_only.rs"), "pub fn s() {}\n").unwrap();
        {
            let code_conn = state
                .backend
                .as_cortex_backend()
                .unwrap()
                .engine
                .code_pool()
                .unwrap()
                .acquire()
                .unwrap();
            upsert_scip_symbol_for_namespace(
                &code_conn,
                ws_ns,
                Sensitivity::LocalOnly,
                &ScipSymbol {
                    file_path: "crates/cortex-cli/src/secret_only.rs".to_string(),
                    symbol: "rust-analyzer cargo demo 0.1.0 secret_only/s().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "s".to_string(),
                    doc_summary: None,
                },
            )
            .unwrap();
            let resolved = resolve_unambiguous_scip_paths_for_pool(
                &code_conn,
                ws_ns,
                "cloud_llm",
                "inspect secret_only.rs",
                16,
            )
            .unwrap();
            assert!(
                resolved.is_empty(),
                "per-file LocalOnly SCIP row must never resolve under cloud_llm: {resolved:?}"
            );
        }

        // 4. When constitution tightens `scip_sensitivity` to `local_only`, SCIP suffix resolution
        //    and SCIP symbol lookup are both suppressed under `cloud_llm`.
        c.scip_sensitivity = Some(Sensitivity::LocalOnly);
        c.write_to_workspace_nofollow(&ws_canon).unwrap();
        let suppressed_resp = execute_recall_context(
            &RecallContextRequest {
                query: "check zephyrine quota validation in rpc_admin/mod.rs".to_string(),
                namespace: Some(ws_ns.to_string()),
                token_budget: 2048,
                session_id: None,
                active_paths: Vec::new(),
                compaction_epoch: None,
                session_bootstrap: false,
            },
            &cloud_sess,
            &state,
        )
        .expect("suppressed rpc");
        assert_eq!(
            suppressed_resp.code_symbols_count, 0,
            "local_only SCIP ceiling must suppress SCIP lookup under cloud_llm"
        );
        assert_eq!(
            suppressed_resp.code_db_latency_us, 0,
            "suppressed code DB must skip SCIP suffix augmentation completely"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn format_code_symbol_doc_summary_avoids_mid_identifier_cuts_and_empty_prefixes() {
        let rels = vec![
            "CALLS cortex-core/db/revoked/search_revoked_decisions_strict().".to_string(),
        ];
        // Unbroken >200-byte identifier must never chop mid-identifier or emit leading `" | "`.
        let unbroken = "x".repeat(240);
        let formatted = format_code_symbol_doc_summary(Some(unbroken), &rels).expect("relations kept");
        assert!(
            !formatted.starts_with(" | ") && formatted.starts_with("relations:"),
            "unbroken oversized doc must omit empty prefix cleanly: {formatted}"
        );

        // Prose ending with a long snake_case identifier snaps cleanly to a word boundary before it.
        let prose_with_ident = format!(
            "{} very_long_unbreakable_identifier_name_that_exceeds_the_remaining_budget_bytes",
            "Verifies workspace security invariants ".repeat(4)
        );
        let clean = format_code_symbol_doc_summary(Some(prose_with_ident), &[]).expect("clean doc");
        assert!(
            !clean.contains("very_long_unbreakable"),
            "clean boundary truncation must not slice inside trailing identifier: {clean}"
        );
        assert!(clean.ends_with("..."), "truncated doc should end with ellipsis: {clean}");
    }

    #[test]
    fn execute_recall_context_surfaces_code_db_timeout_on_zero_budget_and_recovers_on_normal_budget() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-rpc-scip-budget-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let cortex_home = base.join("cortex-home");
        fs::create_dir_all(ws.join("src/payments")).unwrap();
        fs::create_dir_all(&cortex_home).unwrap();
        fs::write(ws.join("src/payments/webhook.rs"), "pub fn verify_stripe_sig() {}\n").unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ws_ns = crate::commands::common::compute_workspace_namespace_readonly(&ws_canon);

        let mut c = cortex_core::Constitution {
            scip_sensitivity: Some(Sensitivity::Public),
            ..Default::default()
        };
        c.write_to_workspace_nofollow(&ws_canon).unwrap();

        let eng = Arc::new(
            cortex_core::CortexEngine::open_with_embedder(
                &cortex_home.join("cortex.sqlite"),
                Some(&cortex_home.join("cortex_code.sqlite")),
                None,
                None,
                2,
                Arc::new(cortex_core::DeterministicEmbedder::default()),
            )
            .expect("open engine"),
        );
        {
            let code_conn = eng.code_pool().unwrap().acquire().unwrap();
            cortex_core::db::upsert_scip_symbol_for_namespace(
                &code_conn,
                &ws_ns,
                Sensitivity::Public,
                &cortex_core::ScipSymbol {
                    file_path: "src/payments/webhook.rs".to_string(),
                    symbol: "rust-analyzer cargo payments 1.0 webhook/verify_stripe_sig()."
                        .to_string(),
                    kind: "Function".to_string(),
                    display_name: "verify_stripe_sig".to_string(),
                    doc_summary: Some("Verifies Stripe webhook HMAC signatures".to_string()),
                },
            )
            .unwrap();
        }
        let backend = Arc::new(
            CortexCoreBackend::new(Arc::clone(&eng))
                .with_cortex_home(&cortex_home)
                .with_home_dir(&base),
        );
        let cfg = DaemonConfig {
            code_db_sub_budget: Duration::ZERO,
            ..Default::default()
        };
        let state_zero = DaemonState::new(
            cfg,
            backend.clone(),
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon,
            bound_namespace: ws_ns.clone(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: None,
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        let req = RecallContextRequest {
            query: "verify_stripe_sig".to_string(),
            namespace: Some(ws_ns),
            token_budget: 2048,
            session_id: None,
            active_paths: Vec::new(),
            compaction_epoch: None,
            session_bootstrap: false,
        };

        let timed_out = execute_recall_context(&req, &sess, &state_zero).expect("zero-budget rpc");
        assert!(timed_out.code_db_timed_out);
        assert_eq!(
            timed_out.code_db_timeout_cause.as_deref(),
            Some("pre_stamp_timeout")
        );
        assert_eq!(timed_out.code_symbols_count, 0);

        let state_normal = DaemonState::new(
            DaemonConfig::default(),
            backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let recovered = execute_recall_context(&req, &sess, &state_normal).expect("normal-budget rpc");
        assert!(!recovered.code_db_timed_out);
        assert_eq!(recovered.code_db_timeout_cause, None);
        assert!(
            recovered.code_symbols_count >= 1,
            "expected SCIP symbol hit after zero-budget call: {}",
            recovered.xml_context
        );
        assert!(recovered.xml_context.contains("verify_stripe_sig"));

        // File-leaf prose query under zero budget must also surface timeout cleanly.
        let prose_req = RecallContextRequest {
            query: "inspect signature verification in webhook.rs".to_string(),
            ..req.clone()
        };
        let prose_timed_out =
            execute_recall_context(&prose_req, &sess, &state_zero).expect("prose zero-budget rpc");
        assert!(prose_timed_out.code_db_timed_out);
        assert_eq!(
            prose_timed_out.code_db_timeout_cause.as_deref(),
            Some("augment_timeout")
        );
        assert_eq!(prose_timed_out.code_symbols_count, 0);

        // When SCIP is suppressed by local_only ceiling under cloud_llm, zero budget must not
        // report a false code_db_timed_out.
        c.scip_sensitivity = Some(Sensitivity::LocalOnly);
        c.write_to_workspace_nofollow(&sess.canonical_workspace_root)
            .unwrap();
        let suppressed_zero =
            execute_recall_context(&prose_req, &sess, &state_zero).expect("suppressed zero rpc");
        assert!(!suppressed_zero.code_db_timed_out);
        assert_eq!(suppressed_zero.code_db_timeout_cause, None);
        assert_eq!(suppressed_zero.code_symbols_count, 0);
        assert_eq!(suppressed_zero.code_db_latency_us, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn session_bootstrap_recall_emits_axioms_rules_revoked_and_respects_egress_wall() {
        use cortex_core::{
            ApprovalAttestation, EpistemicStatus, NewNode, NodeType, Reversibility, StageStatus,
        };
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-session-bootstrap-rpc-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let cortex_home = base.join("cortex-home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&cortex_home).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ns = crate::commands::common::compute_workspace_namespace_readonly(&ws_canon);

        let c = cortex_core::build_constitution_from_template(
            cortex_core::PolicyTemplateKind::Strict,
            Some("bootstrap-rpc"),
        );
        c.write_to_workspace_nofollow(&ws_canon).unwrap();

        let engine = Arc::new(
            cortex_core::CortexEngine::open_with_embedder(
                &cortex_home.join("cortex.sqlite"),
                None,
                None,
                None,
                2,
                Arc::new(cortex_core::DeterministicEmbedder::default()),
            )
            .expect("open engine"),
        );
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "bootstrap-test".to_string(),
        };
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "RULE-STAND-01".to_string(),
                    namespace: ns.clone(),
                    node_type: NodeType::Rule,
                    title: "Never edit directly on main".to_string(),
                    body: "Always branch off main before editing files.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .unwrap();
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "RULE-LOCAL-SECRET".to_string(),
                    namespace: ns.clone(),
                    node_type: NodeType::Rule,
                    title: "Private local rule".to_string(),
                    body: "INTERNAL_SECRET_TOKEN must never leak to cloud_llm.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .unwrap();
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "ADR-OLD-REVOKED".to_string(),
                    namespace: ns.clone(),
                    node_type: NodeType::Decision,
                    title: "Deprecated legacy auth".to_string(),
                    body: "Do not use static bearer tokens.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2025-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2025-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .unwrap();

        let backend = Arc::new(
            CortexCoreBackend::new(Arc::clone(&engine))
                .with_cortex_home(&cortex_home)
                .with_home_dir(&base),
        );
        let state = DaemonState::new(
            DaemonConfig::default(),
            backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon,
            bound_namespace: ns,
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: None,
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        let req = RecallContextRequest {
            query: String::new(),
            namespace: None,
            token_budget: cortex_core::DEFAULT_HOOK_TOKEN_BUDGET,
            session_id: Some("boot-sess-1".to_string()),
            active_paths: Vec::new(),
            compaction_epoch: None,
            session_bootstrap: true,
        };
        let resp = execute_recall_context(&req, &sess, &state).expect("bootstrap recall");
        assert!(
            resp.matched_nodes >= 2,
            "expected axioms + standing rules: {}",
            resp.xml_context
        );
        assert!(
            resp.revoked_count >= 1,
            "expected revoked warning: {}",
            resp.xml_context
        );
        assert_eq!(resp.code_symbols_count, 0);
        assert!(resp.xml_context.contains("RULE-STAND-01"));
        assert!(resp.xml_context.contains("ADR-OLD-REVOKED"));
        assert!(
            !resp.xml_context.contains("RULE-LOCAL-SECRET")
                && !resp.xml_context.contains("INTERNAL_SECRET_TOKEN"),
            "local_only rule must NEVER leak under cloud_llm: {}",
            resp.xml_context
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn session_bootstrap_enforces_policy_tamper_grant_visibility_and_local_only_ceiling() {
        use cortex_core::{
            ApprovalAttestation, EpistemicStatus, NewNode, NodeType, PolicyControls,
            PolicyTemplateKind, Reversibility, StageStatus, compute_policy_lock,
            write_policy_lock_nofollow,
        };
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-boot-sec-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let cortex_home = home.join(".cortex");
        let grants_dir = cortex_home.join("grants");
        let ws = base.join("ws");
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::write(ws.join(".github/workflows/sub-ro.yml"), "name: sub-ro\n").unwrap();
        fs::write(ws.join(".github/workflows/parent-wr.yml"), "name: parent-wr\n").unwrap();
        fs::create_dir_all(&cortex_home).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();
        let ns = crate::commands::common::compute_workspace_namespace_readonly(&ws_canon);

        let c = cortex_core::build_constitution_from_template(
            PolicyTemplateKind::Balanced,
            Some("boot-sec"),
        );
        c.write_to_workspace_nofollow(&ws_canon).unwrap();
        let lock = compute_policy_lock(
            &ws_canon,
            &PolicyControls::from_template(PolicyTemplateKind::Balanced),
            &[],
        )
        .expect("compute policy lock");
        write_policy_lock_nofollow(&ws_canon, &lock).unwrap();

        let now = 1_795_100_000u64;
        let now_iso = format_unix_to_rfc3339_utc(now + 5);
        let engine = Arc::new(
            CortexEngine::open_with_embedder(
                &cortex_home.join("cortex.sqlite"),
                None,
                None,
                None,
                2,
                Arc::new(cortex_core::DeterministicEmbedder::default()),
            )
            .expect("open engine"),
        );
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "boot-sec-test".to_string(),
        };
        for (uid, node_type, title, body, epistemic, stage, sens) in [
            (
                "AX-PUBLIC-01",
                NodeType::Axiom,
                "Public constitutional invariant",
                "Always preserve cryptographic verification.",
                EpistemicStatus::Constitutional,
                StageStatus::Active,
                Sensitivity::Public,
            ),
            (
                "AX-LOCAL-SECRET",
                NodeType::Axiom,
                "Local-only constitutional invariant",
                "LOCAL_ONLY_AXIOM_SECRET_BODY",
                EpistemicStatus::Constitutional,
                StageStatus::Active,
                Sensitivity::LocalOnly,
            ),
            (
                "ADR-REVOKED-LOCAL",
                NodeType::Decision,
                "Local-only revoked decision",
                "LOCAL_ONLY_REVOKED_SECRET_BODY",
                EpistemicStatus::HumanVerified,
                StageStatus::Deprecated,
                Sensitivity::LocalOnly,
            ),
        ] {
            engine
                .insert_node_attested(
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: ns.clone(),
                        node_type,
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: epistemic,
                        stage_status: stage,
                        sensitivity: Some(sens),
                        model_id: None,
                        valid_from: "2026-01-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-01-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .unwrap();
        }

        let sub_ro_cls = crate::grants::classify_target_for_workspace(
            ".github/workflows/sub-ro.yml",
            &ws_canon,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();
        let parent_wr_cls = crate::grants::classify_target_for_workspace(
            ".github/workflows/parent-wr.yml",
            &ws_canon,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();
        let g_sub_ro = crate::grants::cli::mint_grant_into_store_with_subagents(
            &grants_dir,
            None,
            &ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            GrantTarget::Path {
                canonical_path: sub_ro_cls.canonical_path,
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Ttl { ttl_secs: 1800 },
            "subagent readable workflow",
            "human_tty_pin",
            Some(now + 1800),
            Some(format_unix_to_rfc3339_utc(now + 1800)),
            now,
            true,
        )
        .unwrap();
        let g_parent_wr = crate::grants::mint_grant_into_store(
            &grants_dir,
            None,
            &ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: parent_wr_cls.canonical_path,
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Once { max_idle_secs: 600 },
            "parent write workflow",
            "human_tty_pin",
            Some(now + 600),
            Some(format_unix_to_rfc3339_utc(now + 600)),
            now,
        )
        .unwrap();

        let backend = Arc::new(
            CortexCoreBackend::with_now_iso(Arc::clone(&engine), &now_iso)
                .with_cortex_home(&cortex_home)
                .with_home_dir(&home),
        );
        let state = DaemonState::new(
            DaemonConfig::default(),
            backend,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let mk_req = |sid: &str| RecallContextRequest {
            query: String::new(),
            namespace: None,
            token_budget: cortex_core::DEFAULT_HOOK_TOKEN_BUDGET,
            session_id: Some(sid.to_string()),
            active_paths: Vec::new(),
            compaction_epoch: None,
            session_bootstrap: true,
        };

        // 1. Human parent under `cloud_llm`: sees both grants and public axiom, zero `local_only` leaks.
        let parent_cloud = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ns.clone(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        let r_parent = execute_recall_context(&mk_req("boot-parent-cloud"), &parent_cloud, &state)
            .expect("parent cloud bootstrap");
        assert!(r_parent.xml_context.contains("AX-PUBLIC-01"));
        assert!(!r_parent.xml_context.contains("AX-LOCAL-SECRET"));
        assert!(!r_parent.xml_context.contains("LOCAL_ONLY_AXIOM_SECRET_BODY"));
        assert!(!r_parent.xml_context.contains("ADR-REVOKED-LOCAL"));
        assert!(!r_parent.xml_context.contains("LOCAL_ONLY_REVOKED_SECRET_BODY"));
        assert!(r_parent.xml_context.contains(&g_sub_ro.grant_id));
        assert!(r_parent.xml_context.contains(&g_parent_wr.grant_id));

        // 2. Quarantined subagent: sees ONLY `allow_subagents=true` read grant; parent write stripped.
        let subagent_sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ns.clone(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: Some("trace-boot-sub".to_string()),
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: false,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::QuarantinedSubagent {
                trace_id: "trace-boot-sub".to_string(),
            },
        };
        let r_sub = execute_recall_context(&mk_req("boot-sub"), &subagent_sess, &state)
            .expect("subagent bootstrap");
        assert!(r_sub.xml_context.contains(&g_sub_ro.grant_id));
        assert!(!r_sub.xml_context.contains(&g_parent_wr.grant_id));

        // 3. Unverified orphan: sees ZERO `<active_grants>`.
        let orphan_sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ns.clone(),
            effective_egress_mode: "cloud_llm",
            origin_trace_id: Some(format!(
                "{}no-ancestry",
                crate::ipc::peer_process::UNVERIFIED_ANCESTRY_TRACE_PREFIX
            )),
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: false,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::Unverified {
                reason: "no-ancestry".to_string(),
            },
        };
        let r_orphan = execute_recall_context(&mk_req("boot-orphan"), &orphan_sess, &state)
            .expect("orphan bootstrap");
        assert_eq!(r_orphan.active_grants_count, 0);
        assert!(!r_orphan.xml_context.contains("<active_grants>"));

        // 4. `strictly_local` parent receives `local_only` axiom and revoked warning.
        let parent_local = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ns,
            effective_egress_mode: "strictly_local",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        let r_local = execute_recall_context(&mk_req("boot-parent-local"), &parent_local, &state)
            .expect("local bootstrap");
        assert!(r_local.xml_context.contains("AX-LOCAL-SECRET"));
        assert!(r_local.xml_context.contains("ADR-REVOKED-LOCAL"));

        // 5. Tampered `policy.lock.json` fails closed with `POLICY_TAMPER_DETECTED`.
        fs::write(
            ws_canon.join("_genesis/constitution.yaml"),
            format!("{}\n# tampered\n", c.to_yaml_string()),
        )
        .unwrap();
        let err = execute_recall_context(&mk_req("boot-tampered"), &parent_cloud, &state)
            .expect_err("tampered policy lock must fail closed");
        assert_eq!(err.0, "POLICY_TAMPER_DETECTED");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn augment_prose_budget_respects_zero_and_caps_nonzero_and_suppresses_cache_on_aug_timeout() {
        assert_eq!(
            crate::serve::backend_ops_scip::compute_augment_prose_budget(Duration::ZERO),
            Duration::ZERO
        );
        assert_eq!(
            crate::serve::backend_ops_scip::compute_augment_prose_budget(Duration::from_millis(40)),
            Duration::from_millis(10)
        );
        let expected_large_cap = if cfg!(debug_assertions) {
            Duration::from_millis(60)
        } else {
            Duration::from_millis(10)
        };
        assert_eq!(
            crate::serve::backend_ops_scip::compute_augment_prose_budget(Duration::from_millis(
                400
            )),
            expected_large_cap
        );

        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-aug-cap-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let cortex_home = base.join("cortex_home");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(&cortex_home).unwrap();
        fs::write(ws.join("src/serve.rs"), "pub fn handle_rpc() {}\n").unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();

        let mut c = cortex_core::build_constitution_from_template(
            cortex_core::PolicyTemplateKind::Balanced,
            Some("aug-cap"),
        );
        c.scip_sensitivity = Some(Sensitivity::Shareable);
        c.write_to_workspace_nofollow(&ws_canon).unwrap();
        let lock = cortex_core::compute_policy_lock(
            &ws_canon,
            &cortex_core::PolicyControls::from_template(cortex_core::PolicyTemplateKind::Balanced),
            &["org:aug-cap".into()],
        )
        .expect("lock");
        cortex_core::write_policy_lock_nofollow(&ws_canon, &lock).unwrap();

        let db_path = cortex_home.join("cortex.sqlite");
        let code_db_path = cortex_home.join("cortex_code.sqlite");
        let engine = Arc::new(
            cortex_core::CortexEngine::open_with_embedder(
                &db_path,
                Some(&code_db_path),
                None,
                None,
                2,
                Arc::new(cortex_core::DeterministicEmbedder::default()),
            )
            .expect("open engine"),
        );
        let ns = "ws:aug-cap-test".to_string();
        {
            let cp = engine.code_pool().expect("code pool");
            let conn = cp.acquire().expect("seed conn");
            cortex_core::db::upsert_scip_symbol_for_namespace(
                &conn,
                &ns,
                Sensitivity::Shareable,
                &cortex_core::ScipSymbol {
                    file_path: "src/serve.rs".to_string(),
                    symbol: "rust-analyzer cargo app 1.0 serve/handle_rpc().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "handle_rpc".to_string(),
                    doc_summary: Some("RPC entry".to_string()),
                },
            )
            .expect("seed sym");
        }

        let backend = Arc::new(
            crate::serve::CortexCoreBackend::new(Arc::clone(&engine))
                .with_cortex_home(&cortex_home),
        );
        let sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ns,
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        let req = RecallContextRequest {
            query: "check handle_rpc inside serve.rs".to_string(),
            namespace: None,
            token_budget: cortex_core::DEFAULT_HOOK_TOKEN_BUDGET,
            session_id: None,
            active_paths: Vec::new(),
            compaction_epoch: None,
            session_bootstrap: false,
        };

        // 1. Zero code-DB budget triggers augment_timeout and MUST NOT cache the degraded response.
        let zero_state = DaemonState::new(
            DaemonConfig {
                code_db_sub_budget: Duration::ZERO,
                ..DaemonConfig::default()
            },
            Arc::clone(&backend) as Arc<dyn crate::serve::RecallBackend>,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let zero_resp =
            execute_recall_context(&req, &sess, &zero_state).expect("zero-budget recall");
        assert!(zero_resp.code_db_timed_out);
        assert!(zero_resp.scip_aug_timed_out);
        assert_eq!(
            zero_resp.code_db_timeout_cause.as_deref(),
            Some("augment_timeout")
        );
        assert_eq!(zero_resp.code_symbols_count, 0);

        // 2. Identical query with normal budget misses QueryLruCache and returns SCIP hits + state.
        let normal_state = DaemonState::new(
            DaemonConfig::default(),
            Arc::clone(&backend) as Arc<dyn crate::serve::RecallBackend>,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let ok_resp =
            execute_recall_context(&req, &sess, &normal_state).expect("normal-budget recall");
        assert!(
            !ok_resp.cache_hit,
            "timed-out augment recall must never poison QueryLruCache"
        );
        assert!(!ok_resp.code_db_timed_out);
        assert!(!ok_resp.scip_aug_timed_out);
        assert!(ok_resp.code_symbols_count >= 1);
        assert!(ok_resp.code_db_path_stats_state.is_some());

        // 3. Repeating the filename query hits QueryLruCache and keeps code_db_latency_us == 0
        //    even when prose augmentation runs, preventing cache hits from diluting SCIP percentiles.
        let cached_resp =
            execute_recall_context(&req, &sess, &normal_state).expect("cached recall");
        assert!(cached_resp.cache_hit);
        assert_eq!(cached_resp.code_db_latency_us, 0);
        assert!(cached_resp.code_db_path_stats_state.is_none());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn execute_recall_context_threads_cached_git_head_for_stale_scip_and_skips_when_suppressed() {
        use cortex_core::{build_constitution_from_template, PolicyTemplateKind};
        use std::fs;
        use std::sync::Arc;

        let base = std::env::temp_dir().join(format!(
            "cx-rpc-git-head-stale-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let ws = base.join("ws");
        let cortex_home = base.join("cortex-home");
        fs::create_dir_all(ws.join(".git/refs/heads")).unwrap();
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(&cortex_home).unwrap();

        let head_1 = "1111111111111111111111111111111111111111";
        let head_2 = "2222222222222222222222222222222222222222";
        fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(ws.join(".git/refs/heads/main"), format!("{head_1}\n")).unwrap();

        // Start private (`local_only` SCIP ceiling) to verify suppressed cloud recall skips HEAD cache.
        let mut private_const =
            build_constitution_from_template(PolicyTemplateKind::Balanced, Some("ws-stale-test"));
        private_const.scip_sensitivity = Some(Sensitivity::LocalOnly);
        fs::write(
            ws.join("_genesis/constitution.yaml"),
            serde_yaml::to_string(&private_const).unwrap(),
        )
        .unwrap();

        let ws_canon = fs::canonicalize(&ws).unwrap();
        let db_path = cortex_home.join("cortex.sqlite");
        let code_db_path = cortex_home.join("cortex_code.sqlite");
        let engine = Arc::new(
            cortex_core::CortexEngine::open_with_embedder(
                &db_path,
                Some(&code_db_path),
                None,
                None,
                2,
                Arc::new(cortex_core::DeterministicEmbedder::default()),
            )
            .expect("open engine"),
        );
        let ns = "ws:rpc-head-stale".to_string();
        {
            let cp = engine.code_pool().expect("code pool");
            let conn = cp.acquire().expect("seed conn");
            cortex_core::db::code_search::upsert_scip_meta_for_namespace(
                &conn,
                &ns,
                "0.4.0",
                head_1,
                "2026-12-27T00:00:00Z",
            )
            .expect("seed meta");
            cortex_core::db::upsert_scip_symbol_for_namespace(
                &conn,
                &ns,
                Sensitivity::Shareable,
                &cortex_core::ScipSymbol {
                    file_path: "src/pipeline.rs".to_string(),
                    symbol: "rust-analyzer cargo app 1.0 pipeline/hybrid_recall_pipeline()."
                        .to_string(),
                    kind: "Function".to_string(),
                    display_name: "hybrid_recall_pipeline".to_string(),
                    doc_summary: Some("Hybrid recall pipeline".to_string()),
                },
            )
            .expect("seed sym");
        }

        let backend = Arc::new(
            crate::serve::CortexCoreBackend::new(Arc::clone(&engine))
                .with_cortex_home(&cortex_home),
        );
        let state = DaemonState::new(
            DaemonConfig::default(),
            Arc::clone(&backend) as Arc<dyn crate::serve::RecallBackend>,
            Arc::new(cortex_core::ipc_auth::resolve_cortex_git_token_path),
        );
        let sess = AuthenticatedSession {
            canonical_workspace_root: ws_canon.clone(),
            bound_namespace: ns,
            effective_egress_mode: "cloud_llm",
            origin_trace_id: None,
            peer_pid: Some(std::process::id()),
            peer_privilege_verified: true,
            peer_tier: crate::ipc::peer_process::PeerAncestryTier::VerifiedHumanParent,
        };
        let prose_req = RecallContextRequest {
            query: "inspect hybrid recall pipeline".to_string(),
            namespace: None,
            token_budget: cortex_core::DEFAULT_HOOK_TOKEN_BUDGET,
            session_id: None,
            active_paths: Vec::new(),
            compaction_epoch: None,
            session_bootstrap: false,
        };

        // 1. Suppressed cloud recall must NOT resolve or populate git_head_cache.
        std::thread::sleep(Duration::from_millis(60));
        let suppressed = execute_recall_context(&prose_req, &sess, &state).expect("suppressed");
        assert_eq!(suppressed.code_symbols_count, 0);
        assert!(backend.git_head_cache.lock().unwrap().is_empty());

        // 2. Opt into shareable SCIP: fresh HEAD matches scip_meta -> prose recalls symbol.
        private_const.scip_sensitivity = Some(Sensitivity::Shareable);
        fs::write(
            ws.join("_genesis/constitution.yaml"),
            serde_yaml::to_string(&private_const).unwrap(),
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(60));
        let fresh = execute_recall_context(&prose_req, &sess, &state).expect("fresh recall");
        assert_eq!(fresh.code_symbols_count, 1);
        assert!(backend.git_head_cache.lock().unwrap().contains_key(&ws_canon));

        // 3. Advancing HEAD busts git_head_cache + QueryLruCache -> prose abstains, exact works.
        fs::write(ws.join(".git/refs/heads/main"), format!("{head_2}\n")).unwrap();
        let stale_prose =
            execute_recall_context(&prose_req, &sess, &state).expect("stale prose recall");
        assert!(!stale_prose.cache_hit);
        assert_eq!(stale_prose.code_symbols_count, 0);

        let exact_req = RecallContextRequest {
            query: "inspect hybrid_recall_pipeline".to_string(),
            ..prose_req
        };
        let stale_exact =
            execute_recall_context(&exact_req, &sess, &state).expect("stale exact recall");
        assert_eq!(stale_exact.code_symbols_count, 1);

        let _ = fs::remove_dir_all(&base);
    }
}
