//! Evidence-grounded `cortex_steelman_challenge` (`AC-03.2`) and `SymbolKind`-aware
//! `cortex_socratic_explain` (`AC-03.3`) cognitive assemblers split from `exocortex.rs` (`P1.3` / `DF-Q7`).

#![forbid(unsafe_code)]

use crate::db::SqlitePool;
use crate::exocortex::{Constitution, ConstitutionAxiom, GuardianWatchEntry};
#[cfg(test)]
pub(crate) use crate::exocortex_matching::{
    match_guardian_watch_domains_cached, rank_axioms_for_text, rank_axioms_with_overlap_cached,
    rank_axioms_with_overlap_cached_in_corpus, tokens_morphologically_match,
};
pub(crate) use crate::exocortex_matching::{
    compute_workspace_term_df_from_snapshot, match_guardian_watch_domains,
    match_guardian_watch_domains_cached_with_df, rank_axioms_with_overlap,
    rank_axioms_with_overlap_cached_with_df, score_domain_match,
};
pub use crate::exocortex_socratic::{
    SocraticExplainRequest, SocraticExplainResponse, execute_socratic_explain,
    execute_socratic_explain_grounded, execute_socratic_explain_grounded_with_head,
    execute_socratic_explain_grounded_with_head_at,
};
use crate::rcu::RcuIndex;
use crate::retrieval::{RecallNodeHit, RecallRequest, RevokedDecisionHit};
use crate::schema::{EpistemicStatus, Reversibility};
use crate::tensor::Embedder;
use serde::{Deserialize, Serialize};

pub(crate) const MAX_STEELMAN_SUMMARY_SNIPPET_CHARS: usize = 160;

#[derive(Debug, Clone)]
pub struct SteelmanRequest<'a> {
    pub decision_summary: &'a str,
    pub reversibility: Reversibility,
    pub namespace: &'a str,
    pub egress_mode: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindSpotDimension {
    pub slot: u8,
    pub category: String,
    pub challenge_question: String,
    pub anchored_evidence: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SteelmanChallengeResponse {
    pub decision_summary: String,
    pub reversibility: Reversibility,
    pub requires_explicit_rationale: bool,
    pub counter_thesis: String,
    pub blind_spot_rubric: [BlindSpotDimension; 3],
    pub cited_axioms: Vec<ConstitutionAxiom>,
    pub guardian_alerts: Vec<GuardianWatchEntry>,
    pub revoked_decisions: Vec<RevokedDecisionHit>,
    #[serde(default)]
    pub active_pack_ids: Vec<String>,
    #[serde(default)]
    pub dropped_pack_ids: Vec<String>,
    #[serde(default)]
    pub pack_blind_spots: Vec<String>,
    #[serde(default)]
    pub scip_impact_blind_spots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_lens_blind_spots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drift_blind_spots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_option_blind_spots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub draft_audit_blind_spots: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scip_timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scip_timeout_cause: Option<String>,
}

/// Optional live workspace drift context bounded by a fresh per-evaluation budget.
pub struct SteelmanDriftContext<'a> {
    pub canon_ws_root: &'a std::path::Path,
    pub git_snap: &'a crate::adr_health::steelman_drift::GitTrackedFilesSnapshot,
    pub drift_code_pool: Option<&'a SqlitePool>,
    pub expected_euid: u32,
    pub budget: std::time::Duration,
}

/// Extended execution options for [`execute_steelman_challenge_with_options`].
#[derive(Default)]
pub struct SteelmanChallengeOptions<'a> {
    pub changed_files: &'a [String],
    pub now_iso_opt: Option<&'a str>,
    pub draft: Option<&'a crate::exocortex_steelman_draft::ValidatedDraftAdr>,
    pub drift_ctx: Option<SteelmanDriftContext<'a>>,
    pub prebuilt_drift: Option<&'a crate::adr_health::steelman_drift::SteelmanDriftReport>,
    pub live_snapshot_for_draft: bool,
}

pub(crate) fn format_steelman_summary_snippet(raw: &str, max_chars: usize) -> String {
    crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(raw, max_chars)
}

pub fn execute_steelman_challenge(
    cortex_pool: &SqlitePool,
    code_pool_opt: Option<&SqlitePool>,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    cache: &crate::retrieval::QueryLruCache,
    constitution: &Constitution,
    req: &SteelmanRequest<'_>,
) -> rusqlite::Result<SteelmanChallengeResponse> {
    execute_steelman_challenge_for_paths(
        cortex_pool,
        code_pool_opt,
        rcu,
        embedder,
        cache,
        constitution,
        req,
        &[],
    )
}

/// Path-aware variant of [`execute_steelman_challenge`] that feeds `changed_files` into
/// non-destructive `path_globs` recall (`Step 4` + `Step 5`), boosting directly touched ADRs
/// while keeping strongly pierced out-of-scope ADRs anchored alongside them (`P12`).
#[allow(clippy::too_many_arguments)]
pub fn execute_steelman_challenge_for_paths(
    cortex_pool: &SqlitePool, code_pool_opt: Option<&SqlitePool>, rcu: &RcuIndex,
    embedder: &dyn Embedder, cache: &crate::retrieval::QueryLruCache, constitution: &Constitution,
    req: &SteelmanRequest<'_>, changed_files: &[String],
) -> rusqlite::Result<SteelmanChallengeResponse> {
    execute_steelman_challenge_for_paths_with_head(
        cortex_pool, code_pool_opt, rcu, embedder, None, cache, constitution, req, changed_files,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_steelman_challenge_for_paths_with_head(
    cortex_pool: &SqlitePool, code_pool_opt: Option<&SqlitePool>, rcu: &RcuIndex,
    embedder: &dyn Embedder, decision_head: Option<&crate::ugate::DecisionHead>,
    cache: &crate::retrieval::QueryLruCache, constitution: &Constitution,
    req: &SteelmanRequest<'_>, changed_files: &[String],
) -> rusqlite::Result<SteelmanChallengeResponse> {
    execute_steelman_challenge_for_paths_with_head_at(
        cortex_pool,
        code_pool_opt,
        rcu,
        embedder,
        decision_head,
        cache,
        constitution,
        req,
        changed_files,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_steelman_challenge_for_paths_with_head_at(
    cortex_pool: &SqlitePool, code_pool_opt: Option<&SqlitePool>, rcu: &RcuIndex,
    embedder: &dyn Embedder, decision_head: Option<&crate::ugate::DecisionHead>,
    cache: &crate::retrieval::QueryLruCache, constitution: &Constitution,
    req: &SteelmanRequest<'_>, changed_files: &[String], now_iso_opt: Option<&str>,
) -> rusqlite::Result<SteelmanChallengeResponse> {
    execute_steelman_challenge_with_options(
        cortex_pool,
        code_pool_opt,
        rcu,
        embedder,
        decision_head,
        cache,
        constitution,
        req,
        &SteelmanChallengeOptions {
            changed_files,
            now_iso_opt,
            ..SteelmanChallengeOptions::default()
        },
    )
}

fn evaluate_scip_fanout_for_steelman(
    code_pool_opt: Option<&SqlitePool>,
    namespace: &str,
    egress_mode: &str,
    changed_files: &[String],
    risk_lenses: &mut crate::exocortex_risk_lenses::RiskLensOutcome,
) -> rusqlite::Result<Option<String>> {
    let Some(code_pool) = code_pool_opt else {
        return Ok(None);
    };
    if changed_files.is_empty() {
        return Ok(None);
    }
    let fanout_dl = std::time::Instant::now() + crate::critic::DEFAULT_STEELMAN_SCIP_DEADLINE;
    match code_pool.acquire_timeout(std::time::Duration::from_millis(25)) {
        Ok(Some(code_conn)) => {
            let _guard = crate::db::code_search_store::SqliteDeadlineGuard::install(
                &code_conn,
                Some(fanout_dl),
            );
            match crate::exocortex_risk_lenses::evaluate_scip_fanout_risk_lens_guarded(
                &code_conn,
                namespace,
                egress_mode,
                changed_files,
                Some(fanout_dl),
            ) {
                Ok((alert_opt, degraded_cause)) => {
                    if let Some(fanout_alert) = alert_opt {
                        risk_lenses.escalates_rationale = true;
                        risk_lenses.blind_spots.push(fanout_alert);
                    }
                    Ok(degraded_cause.map(str::to_string))
                }
                Err(err) if err.to_string().contains("no such table") => Ok(None),
                Err(err) => Err(err),
            }
        }
        Ok(None) => Ok(Some("steelman_acquire_busy".to_string())),
        Err(err) if crate::db::code_search_store::is_sqlite_interrupted(&err) => {
            Ok(Some("steelman_acquire_timeout".to_string()))
        }
        Err(err) if crate::db::code_search_store::is_sqlite_busy_or_locked(&err) => {
            Ok(Some("steelman_acquire_busy".to_string()))
        }
        Err(err) => Err(err),
    }
}

fn evaluate_drift_for_steelman(
    snap: &crate::rcu::ActiveSnapshot,
    dctx_opt: Option<&SteelmanDriftContext<'_>>,
    active_hits: &[&RecallNodeHit],
    namespace: &str,
    egress_mode: &str,
    now_iso_opt: Option<&str>,
) -> Option<crate::adr_health::steelman_drift::SteelmanDriftReport> {
    let dctx = dctx_opt?;
    if active_hits.is_empty() {
        return None;
    }
    let cap = active_hits
        .len()
        .min(crate::adr_health::steelman_drift::MAX_STEELMAN_DRIFT_ADRS);
    let mut owned_globs: Vec<Vec<String>> = Vec::with_capacity(cap);
    let mut raw_bodies: Vec<String> = Vec::with_capacity(cap);
    for hit in active_hits.iter().take(cap) {
        let full_body = snap
            .get_live_node_in_namespace(&hit.namespace, &hit.uid)
            .map(|n| n.body)
            .unwrap_or_else(|| hit.body.clone());
        owned_globs.push(crate::path_globs::extract_path_globs_from_text(&full_body));
        raw_bodies.push(full_body);
    }
    let drift_targets: Vec<crate::adr_health::steelman_drift::SteelmanDriftTarget<'_>> = active_hits
        .iter()
        .take(cap)
        .enumerate()
        .map(|(i, hit)| crate::adr_health::steelman_drift::SteelmanDriftTarget {
            uid: &hit.uid,
            body: &raw_bodies[i],
            valid_from: &hit.valid_from,
            last_reviewed_at: hit.last_reviewed_at.as_deref(),
            path_globs: &owned_globs[i],
            exclude_path_globs: snap.exclude_path_globs_for(&hit.namespace, &hit.uid),
        })
        .collect();
    let fallback_now = crate::util::format_utc_iso8601_from_unix_secs(0);
    let now_str = now_iso_opt.unwrap_or(fallback_now.as_str());
    let drift_deadline = std::time::Instant::now() + dctx.budget;
    Some(crate::adr_health::steelman_drift::evaluate_steelman_drift_bounded(
        dctx.canon_ws_root,
        dctx.git_snap,
        dctx.drift_code_pool,
        namespace,
        egress_mode,
        now_str,
        dctx.expected_euid,
        &drift_targets,
        drift_deadline,
    ))
}

/// Full bi-directional Steelman challenge entrypoint supporting optional validated `PROVISIONAL`
/// draft audit (`draft_adr_path`), direct-snapshot rejected-option recall, and bounded
/// zero-`ssh-keygen` codebase drift signals in a single query-embedding and snapshot pass
/// (`ADR-20261223-4A6AF8`, `ADR-20261227-EB62D3`).
#[allow(clippy::too_many_arguments)]
pub fn execute_steelman_challenge_with_options(
    cortex_pool: &SqlitePool, code_pool_opt: Option<&SqlitePool>, rcu: &RcuIndex,
    embedder: &dyn Embedder, decision_head: Option<&crate::ugate::DecisionHead>,
    cache: &crate::retrieval::QueryLruCache, constitution: &Constitution,
    req: &SteelmanRequest<'_>, opts: &SteelmanChallengeOptions<'_>,
) -> rusqlite::Result<SteelmanChallengeResponse> {
    let effective_reversibility = match opts.draft {
        Some(draft) => draft.effective_reversibility(req.reversibility),
        None => req.reversibility,
    };
    let effective_query = match opts.draft {
        Some(draft) => crate::exocortex_steelman_draft::build_single_pass_steelman_query(
            req.decision_summary,
            draft,
        ),
        None => req.decision_summary.to_string(),
    };
    let (recall, mut shared_query_vec) =
        crate::retrieval::execute_hybrid_recall_with_path_scope_and_qvec_with_head(
            cortex_pool,
            None,
            rcu,
            embedder,
            decision_head,
            cache,
            &RecallRequest {
                query: &effective_query,
                namespace: req.namespace,
                egress_mode: req.egress_mode,
                top_k: 6,
                token_budget: 2048,
                now_iso_opt: opts.now_iso_opt,
            },
            opts.changed_files,
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )?;

    let snap = rcu.load_snapshot();
    let workspace_df = compute_workspace_term_df_from_snapshot(
        &snap,
        req.namespace,
        req.egress_mode,
        &effective_query,
    );
    let ranked_with_hits = rank_axioms_with_overlap_cached_with_df(
        constitution,
        &effective_query,
        Some(embedder),
        &mut shared_query_vec,
        Some((cache, req.namespace)),
        workspace_df.as_ref(),
    );
    let matched_axioms: Vec<(Vec<String>, ConstitutionAxiom)> = ranked_with_hits
        .iter()
        .filter(|(hits, _, _)| *hits > 0)
        .map(|(_, terms, ax)| (terms.clone(), ax.clone()))
        .collect();
    let cited_axioms: Vec<ConstitutionAxiom> =
        matched_axioms.iter().map(|(_, ax)| ax.clone()).collect();

    let matched_guardians = match_guardian_watch_domains_cached_with_df(
        constitution,
        &effective_query,
        Some(embedder),
        &mut shared_query_vec,
        Some((cache, req.namespace)),
        workspace_df.as_ref(),
    );

    let active_hits: Vec<&RecallNodeHit> = recall
        .active_hits
        .iter()
        .filter(|h| h.epistemic_status != EpistemicStatus::Constitutional)
        .collect();
    let draft_globs: &[String] = opts
        .draft
        .map(|d| d.path_globs.as_slice())
        .unwrap_or(&[]);
    let mut risk_lenses = crate::exocortex_risk_lenses::evaluate_protected_path_risk_lens_with_globs(
        opts.changed_files,
        draft_globs,
        req.egress_mode,
        &crate::path_policy_glob::RepoPathPolicy::empty(),
    );
    let mut scip_timeout_cause = evaluate_scip_fanout_for_steelman(
        code_pool_opt,
        req.namespace,
        req.egress_mode,
        opts.changed_files,
        &mut risk_lenses,
    )?;

    let computed_drift = evaluate_drift_for_steelman(
        &snap,
        opts.drift_ctx.as_ref(),
        &active_hits,
        req.namespace,
        req.egress_mode,
        opts.now_iso_opt,
    );
    let drift_ref = opts.prebuilt_drift.or(computed_drift.as_ref());
    let drift_blind_spots: Vec<String> = drift_ref
        .map(|d| d.bullets.clone())
        .unwrap_or_default();
    if let Some(d) = drift_ref
        && d.scip_timed_out
        && scip_timeout_cause.is_none()
    {
        scip_timeout_cause = d
            .scip_timeout_cause
            .clone()
            .or_else(|| Some("steelman_drift_timeout".to_string()));
    }

    let rejected_option_blind_spots =
        crate::exocortex_rejected_options::scan_rejected_option_blind_spots(
            &snap,
            req.namespace,
            req.egress_mode,
            req.decision_summary,
            opts.draft,
            opts.now_iso_opt,
            workspace_df.as_ref(),
        );

    let (draft_audit_blind_spots, draft_has_unit_conflict) = match opts.draft {
        Some(draft) => crate::exocortex_steelman_draft::evaluate_draft_audit_blind_spots_with_tracked_files(
            draft,
            opts.live_snapshot_for_draft.then_some(snap.as_ref()),
            req.namespace,
            req.egress_mode,
            &active_hits,
            opts.drift_ctx
                .as_ref()
                .map(|d| d.git_snap.tracked_files.as_slice()),
        ),
        None => (Vec::new(), false),
    };

    let active_hits_with_signals: Vec<(&RecallNodeHit, crate::exocortex_dialectic::HitEpistemicSignals)> =
        active_hits
            .iter()
            .copied()
            .map(|h| {
                let sigs = crate::exocortex_dialectic::extract_hit_epistemic_signals(
                    &snap, h, drift_ref,
                );
                (h, sigs)
            })
            .collect();
    let matched_revoked = recall.revoked_decisions.first();

    let counter_thesis = crate::exocortex_dialectic::build_bidirectional_counter_thesis(
        req.decision_summary,
        effective_reversibility,
        opts.draft,
        &matched_axioms,
        &active_hits_with_signals,
        matched_revoked,
        &effective_query,
    );
    let blind_spot_rubric = crate::exocortex_dialectic::build_bidirectional_rubric(
        effective_reversibility,
        &matched_axioms,
        &matched_guardians,
        &active_hits_with_signals,
        matched_revoked,
        risk_lenses.primary_rubric_anchor.clone(),
        &effective_query,
    );

    let revoked_decisions = recall.revoked_decisions;
    let guardian_alerts: Vec<GuardianWatchEntry> =
        matched_guardians.into_iter().map(|(_, _, g)| g).collect();
    let has_one_way_axiom = cited_axioms
        .iter()
        .any(|ax| ax.reversibility == Reversibility::OneWayDoor);
    let has_strict_guardian = guardian_alerts
        .iter()
        .any(|g| g.sensitivity.trim().eq_ignore_ascii_case("STRICT"));
    let has_one_way_active_hit = active_hits
        .iter()
        .any(|h| h.reversibility == Reversibility::OneWayDoor);
    let requires_explicit_rationale = effective_reversibility == Reversibility::OneWayDoor
        || has_one_way_axiom
        || has_strict_guardian
        || has_one_way_active_hit
        || risk_lenses.escalates_rationale
        || draft_has_unit_conflict;

    Ok(SteelmanChallengeResponse {
        decision_summary: req.decision_summary.to_string(),
        reversibility: effective_reversibility,
        requires_explicit_rationale,
        counter_thesis,
        blind_spot_rubric,
        cited_axioms,
        guardian_alerts,
        revoked_decisions,
        active_pack_ids: Vec::new(),
        dropped_pack_ids: Vec::new(),
        pack_blind_spots: Vec::new(),
        scip_impact_blind_spots: Vec::new(),
        risk_lens_blind_spots: risk_lenses.blind_spots,
        drift_blind_spots,
        rejected_option_blind_spots,
        draft_audit_blind_spots,
        scip_timed_out: scip_timeout_cause.is_some(),
        scip_timeout_cause,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{ApprovalAttestation, insert_node_attested};
    use crate::retrieval::QueryLruCache;
    use crate::schema::{EpistemicStatus, NewNode, NodeType, Sensitivity, StageStatus};
    use crate::tensor::{DeterministicEmbedder, active_quant_profile_id};

    #[test]
    fn p13_df_q7_eliminates_5char_prefix_collisions_and_unrelated_revoked_dumps() {
        // 1. Direct regression for all 3 live MCP prefix-collision hallucinations!
        assert!(!tokens_morphologically_match("generate", "generic"));
        assert!(!tokens_morphologically_match("content", "context"));
        assert!(!tokens_morphologically_match("complex", "compliance"));
        assert!(!tokens_morphologically_match("complete", "compliance"));
        // Genuine inflections still match!
        assert!(tokens_morphologically_match("payment", "payments"));
        assert!(tokens_morphologically_match("atomic", "atomics"));
        assert!(tokens_morphologically_match("isolate", "isolation"));
        assert!(tokens_morphologically_match("transaction", "transactional"));

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let rcu = RcuIndex::new(active_quant_profile_id());
        let embedder = DeterministicEmbedder::default();
        let cache = QueryLruCache::new(64);
        let c = Constitution::default_profile();

        // Seed an unrelated revoked decision to prove Steelman does NOT unconditionally dump it.
        {
            let conn = pool.acquire().unwrap();
            let att = ApprovalAttestation::TtyPin {
                reviewer_id: "alice".to_string(),
                pin_nonce_hash: "p13-seed".to_string(),
            };
            let _ = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "DEC-OLD-SQL".to_string(),
                    namespace: "ws:p13".to_string(),
                    node_type: NodeType::Decision,
                    title: "Legacy Raw SQL String Interpolation".to_string(),
                    body: "Revoked due to SQL injection.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some(embedder.model_id().to_string()),
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .unwrap();
        }

        // Exact live Turn-1 MCP probe that suffered 3-for-3 hallucinations (`AX-003`, `AX-002`, `Privacy/Compliance`).
        let resp = execute_steelman_challenge(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &c,
            &SteelmanRequest {
                decision_summary: "Generate complete static HTML content preview with complex markdown diagrams",
                reversibility: Reversibility::TwoWayDoor,
                namespace: "ws:p13",
                egress_mode: "cloud_llm",
            },
        )
        .expect("steelman");
        assert!(
            resp.cited_axioms.is_empty(),
            "DF-Q7: generate/content/complete/complex must NOT match AX-002/AX-003: {:?}",
            resp.cited_axioms
        );
        assert!(
            resp.guardian_alerts.is_empty(),
            "DF-Q7: complex/complete must NOT match Privacy & Compliance guardian: {:?}",
            resp.guardian_alerts
        );
        assert!(
            resp.revoked_decisions.is_empty(),
            "DF-Q7: unrelated revoked SQL decision must NOT be dumped unconditionally: {:?}",
            resp.revoked_decisions
        );
        assert!(
            resp.counter_thesis.contains("No workspace axiom"),
            "must honestly state zero direct matches: {}",
            resp.counter_thesis
        );

        // Positive recall still works cleanly for real domain matches!
        let pos = execute_steelman_challenge(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &c,
            &SteelmanRequest {
                decision_summary: "Bypass idempotency keys across payment boundaries",
                reversibility: Reversibility::OneWayDoor,
                namespace: "ws:p13",
                egress_mode: "cloud_llm",
            },
        )
        .expect("positive steelman");
        assert!(
            pos.cited_axioms.iter().any(|a| a.id == "AX-001"),
            "positive payment/idempotency proposal must cite AX-001: {:?}",
            pos.cited_axioms
        );
    }

    #[test]
    fn p13_socratic_questions_adapt_to_enum_member_symbol_kind() {
        let code_pool = SqlitePool::open_code_in_memory(1).expect("code pool");
        {
            let conn = code_pool.acquire().unwrap();
            crate::db::ensure_scip_symbols_fts(&conn).unwrap();
            crate::db::upsert_scip_symbol_for_namespace(
                &conn,
                "ws:p13-soc",
                Sensitivity::Public,
                &crate::schema::ScipSymbol {
                    file_path: "crates/cortex-cli/src/cli/args_hooks.rs".to_string(),
                    symbol: "rust-analyzer cargo cortex-cli 3.12.0 cli/args_hooks/HookAgyEvent#PreInvocation.".to_string(),
                    kind: "EnumMember".to_string(),
                    display_name: "PreInvocation".to_string(),
                    doc_summary: Some("Fires before every Antigravity model invocation.".to_string()),
                },
            )
            .unwrap();
        }
        let c = Constitution::default_profile();
        let resp = execute_socratic_explain(
            Some(&code_pool),
            &c,
            &SocraticExplainRequest {
                concept: "HookAgyEvent PreInvocation lifecycle",
                scip_symbol_opt: Some("PreInvocation"),
                namespace: "ws:p13-soc",
                egress_mode: "cloud_llm",
            },
        )
        .expect("socratic");
        assert_eq!(resp.code_symbols[0].kind, "EnumMember");
        assert!(
            resp.guiding_questions[0].contains("Variant contract"),
            "EnumMember should get variant-aware question, got: {:?}",
            resp.guiding_questions
        );
        assert!(
            resp.guiding_questions[1].contains("Exhaustiveness"),
            "EnumMember q2 should check match exhaustiveness, got: {:?}",
            resp.guiding_questions
        );
    }

    #[test]
    fn step5_p12_steelman_changed_files_grounds_both_adr0008_and_adr0006_with_pierced_clauses() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let embedder = crate::tensor::DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = crate::retrieval::QueryLruCache::new(64);
        let ns = "ws:step5-p12";

        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let adr_paths = [
            (
                "ADR-0005",
                "SQLite Migration v4 namespace isolation and layered ancestry",
                "docs/adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md",
            ),
            (
                "ADR-0006",
                "Triple-target neural runtime, StatelessZeroDb guard, and cortex-sys FFI isolation",
                "docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md",
            ),
            (
                "ADR-0008",
                "Language-agnostic U-Gate v2, pure-Rust E5 decision head, and is_neural_e5 gate",
                "docs/adr/ADR-0008-language-agnostic-ugate-e5-decision-head.md",
            ),
            (
                "ADR-0013",
                "Governed SCIP egress sensitivity ceiling and instant read-time revocation",
                "docs/adr/ADR-0013-governed-scip-egress-sensitivity.md",
            ),
        ];
        {
            let att = crate::db::ApprovalAttestation::TestSynthetic {
                reviewer_id: "step5_p12".to_string(),
            };
            let conn = pool.acquire().expect("conn");
            for (uid, title, rel_path) in adr_paths {
                let body =
                    std::fs::read_to_string(workspace_root.join(rel_path)).expect("read adr");
                let rec = crate::db::insert_node_attested(
                    &conn,
                    &crate::schema::NewNode {
                        uid: uid.to_string(),
                        namespace: ns.to_string(),
                        node_type: crate::schema::NodeType::Decision,
                        title: title.to_string(),
                        body,
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: crate::schema::EpistemicStatus::HumanVerified,
                        stage_status: crate::schema::StageStatus::Active,
                        sensitivity: Some(crate::schema::Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-12-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert");
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    None,
                    crate::rcu::IndexedNode::from_record(&rec),
                    vec,
                    "2026-12-01T00:00:00Z",
                )
                .expect("upsert");
            }
        }

        let mut constitution = Constitution::default_profile();
        constitution.axioms.push(ConstitutionAxiom {
            id: "AX-FFI".to_string(),
            statement: "Restrict unsafe libc FFI wrappers strictly to cortex-sys.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            weight: 0.99,
            review_horizon_days: 180,
        });
        let resp = execute_steelman_challenge_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &constitution,
            &SteelmanRequest {
                decision_summary: "Add an unsafe libc FFI wrapper directly inside cortex-core and introduce a static English/Turkish stop-word lexicon in ugate",
                reversibility: Reversibility::OneWayDoor,
                namespace: ns,
                egress_mode: "cloud_llm",
            },
            &["crates/cortex-core/src/ugate/mod.rs".to_string()],
        )
        .expect("P12 steelman");

        assert!(
            resp.counter_thesis.contains("[ADR-0008]"),
            "P12 Steelman with changed_files=ugate/mod.rs must cite ADR-0008: {}",
            resp.counter_thesis
        );
        assert!(
            resp.counter_thesis.contains("[ADR-0006]"),
            "P12 Steelman must also retain pierced ADR-0006: {}",
            resp.counter_thesis
        );
        assert!(
            resp.counter_thesis.contains("unsafe_code")
                || resp.counter_thesis.contains("cortex-sys"),
            "P12 ADR-0006 brief must quote the pierced unsafe/cortex-sys clause, not unrelated tokenizer prose: {}",
            resp.counter_thesis
        );
        assert!(
            !resp.counter_thesis.contains("SpFairseqTokenizer"),
            "P12 ADR-0006 brief must not dump irrelevant SpFairseqTokenizer prose: {}",
            resp.counter_thesis
        );
        // Step 5 Round-2 B1: matching AX-FFI takes Slot 1 (while single generic verb `introduce`
        // does NOT spuriously match AX-003), Slot 2 consumes `active_hit_0` (`ADR-0008`) without
        // skipping it, and Slot 3 consumes `active_hit_1` (`ADR-0006`) without duplication!
        assert!(
            resp.cited_axioms.iter().all(|a| a.id != "AX-003"),
            "generic single verb `introduce` must not spuriously match AX-003: {:?}",
            resp.cited_axioms
        );
        assert!(
            resp.blind_spot_rubric[0].category.contains("AX-FFI"),
            "Slot 1 must cite AX-FFI: {:?}",
            resp.blind_spot_rubric
        );
        assert!(
            resp.blind_spot_rubric[1].category.contains("ADR-0008"),
            "Slot 2 must consume active_hit_0 (ADR-0008) rather than skipping it: {:?}",
            resp.blind_spot_rubric
        );
        assert!(
            resp.blind_spot_rubric[2].category.contains("ADR-0006"),
            "Slot 3 must consume active_hit_1 (ADR-0006) without duplication: {:?}",
            resp.blind_spot_rubric
        );

        // Step 5 Round-2 B1 repro #1: When 0 axioms and 0 guardians match, Slot 1 takes ADR-0008,
        // Slot 2 takes ADR-0006, and Slot 3 MUST fall back to Falsifiable Verification (NOT duplicate ADR-0006!).
        let mut c_no_ax = Constitution::default_profile();
        c_no_ax.axioms.clear();
        c_no_ax.expertise_map.guardian_watch.clear();
        let resp_no_ax = execute_steelman_challenge_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &c_no_ax,
            &SteelmanRequest {
                decision_summary: "Add an unsafe libc FFI wrapper directly inside cortex-core and introduce a static English/Turkish stop-word lexicon in ugate",
                reversibility: Reversibility::OneWayDoor,
                namespace: ns,
                egress_mode: "cloud_llm",
            },
            &["crates/cortex-core/src/ugate/mod.rs".to_string()],
        )
        .expect("P12 steelman with 0 axioms");
        assert!(
            resp_no_ax.blind_spot_rubric[0]
                .category
                .contains("ADR-0008"),
            "Slot 1 must cite ADR-0008: {:?}",
            resp_no_ax.blind_spot_rubric
        );
        assert!(
            resp_no_ax.blind_spot_rubric[1]
                .category
                .contains("ADR-0006"),
            "Slot 2 must cite ADR-0006: {:?}",
            resp_no_ax.blind_spot_rubric
        );
        assert!(
            !resp_no_ax.blind_spot_rubric[2]
                .category
                .contains("ADR-0006")
                && resp_no_ax.blind_spot_rubric[2].category == "Falsifiable Verification",
            "Slot 3 must fall back to Falsifiable Verification rather than duplicating ADR-0006: {:?}",
            resp_no_ax.blind_spot_rubric
        );
    }

    #[test]
    fn df314_24_escalates_two_way_door_on_one_way_axiom_strict_guardian_and_filters_generic_terms()
    {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let rcu = RcuIndex::new(active_quant_profile_id());
        let embedder = DeterministicEmbedder::default();
        let cache = QueryLruCache::new(64);
        let c = Constitution::default_profile();

        // 1. TwoWayDoor matching a OneWayDoor axiom (`AX-001`) MUST escalate `requires_explicit_rationale`.
        let ax_esc = execute_steelman_challenge(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &c,
            &SteelmanRequest {
                decision_summary: "Skip idempotency keys on payment webhook settlement",
                reversibility: Reversibility::TwoWayDoor,
                namespace: "ws:df314-24",
                egress_mode: "cloud_llm",
            },
        )
        .expect("steelman ax escalation");
        assert!(ax_esc.cited_axioms.iter().any(|a| a.id == "AX-001"));
        assert!(
            ax_esc.requires_explicit_rationale,
            "TwoWayDoor touching OneWayDoor axiom must escalate requires_explicit_rationale"
        );

        // 2. TwoWayDoor matching a STRICT guardian (with 0 axioms) MUST escalate `requires_explicit_rationale`.
        let mut c_guard_only = c.clone();
        c_guard_only.axioms.clear();
        let gw_esc = execute_steelman_challenge(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &c_guard_only,
            &SteelmanRequest {
                decision_summary: "Change cryptographic compliance key rotation schedule",
                reversibility: Reversibility::TwoWayDoor,
                namespace: "ws:df314-24",
                egress_mode: "cloud_llm",
            },
        )
        .expect("steelman strict guardian escalation");
        assert!(gw_esc.cited_axioms.is_empty());
        assert!(
            gw_esc
                .guardian_alerts
                .iter()
                .any(|g| g.sensitivity.eq_ignore_ascii_case("STRICT"))
        );
        assert!(
            gw_esc.requires_explicit_rationale,
            "TwoWayDoor touching STRICT guardian must escalate requires_explicit_rationale"
        );

        // 3. Single generic words (`data`, `token`, `cloud`) MUST NOT trigger guardian alerts or escalate TwoWayDoor.
        for benign in [
            "Format tabular data export spacing",
            "Rename lexer token enum variant",
            "Render static cloud icon SVG asset",
        ] {
            let resp = execute_steelman_challenge(
                &pool,
                None,
                &rcu,
                &embedder,
                &cache,
                &c,
                &SteelmanRequest {
                    decision_summary: benign,
                    reversibility: Reversibility::TwoWayDoor,
                    namespace: "ws:df314-24",
                    egress_mode: "cloud_llm",
                },
            )
            .expect("benign steelman");
            assert!(
                resp.guardian_alerts.is_empty(),
                "generic single term `{benign}` must not fire guardian alert: {:?}",
                resp.guardian_alerts
            );
            assert!(
                !resp.requires_explicit_rationale,
                "unmatched TwoWayDoor `{benign}` must not escalate"
            );
        }

        // 4. Neural E5 fallback matches guardian semantically (`PII` -> Multi-Tenant Data Privacy STRICT)
        //    and escalates `TwoWayDoor` -> `requires_explicit_rationale == true`.
        struct MockGuardianE5;
        impl Embedder for MockGuardianE5 {
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn model_id(&self) -> &str {
                "mock-guardian-e5"
            }
            fn embed_query(&self, query: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
                if query.contains("PII") {
                    v[0] = 1.0;
                } else {
                    v[1] = 1.0;
                }
                v
            }
            fn embed_passage(&self, _title: &str, body: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
                if body.contains("Privacy") {
                    v[0] = 0.96;
                    v[2] = (1.0f32 - 0.96f32 * 0.96f32).sqrt();
                } else {
                    v[3] = 1.0;
                }
                v
            }
        }
        let neural_emb = MockGuardianE5;
        let neural_gw = execute_steelman_challenge(
            &pool,
            None,
            &rcu,
            &neural_emb,
            &cache,
            &c_guard_only,
            &SteelmanRequest {
                decision_summary: "Log raw user PII fields to debug stdout",
                reversibility: Reversibility::TwoWayDoor,
                namespace: "ws:df314-24",
                egress_mode: "cloud_llm",
            },
        )
        .expect("neural guardian steelman");
        assert!(
            neural_gw
                .guardian_alerts
                .iter()
                .any(|g| g.domain.contains("Privacy")),
            "neural E5 fallback must match Privacy guardian on PII proposal: {:?}",
            neural_gw.guardian_alerts
        );
        assert!(neural_gw.requires_explicit_rationale);
    }

    #[test]
    fn smell_fix_6_acronym_casing_generic_single_terms_and_shared_embed_query() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let rcu = RcuIndex::new(active_quant_profile_id());
        let embedder = DeterministicEmbedder::default();
        let cache = QueryLruCache::new(64);
        let mut c = Constitution::default_profile();
        c.axioms.push(ConstitutionAxiom {
            id: "AX-CAPS".to_string(),
            statement: "NEVER allow unverified deploys; ONLY use signed TLS releases.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            weight: 0.90,
            review_horizon_days: 180,
        });

        // 1. Generic single words (`production`, `boundaries`, `frameworks`) and lowercase
        //    emphasis words (`only`, `never`, `must`) MUST NOT escalate TwoWayDoor alone.
        for benign in [
            "Deploy static docs bundle to production",
            "Adjust sidebar flexbox layout boundaries",
            "Compare static CSS animation frameworks",
            "Render only light palette swatches never dark",
            "The parser shall read verified context",
            "The formatter shall enforce explicit string escaping",
        ] {
            let resp = execute_steelman_challenge(
                &pool,
                None,
                &rcu,
                &embedder,
                &cache,
                &c,
                &SteelmanRequest {
                    decision_summary: benign,
                    reversibility: Reversibility::TwoWayDoor,
                    namespace: "ws:smell6",
                    egress_mode: "cloud_llm",
                },
            )
            .expect("benign steelman");
            assert!(
                resp.cited_axioms.is_empty(),
                "benign `{benign}` must not cite axioms: {:?}",
                resp.cited_axioms
            );
            assert!(
                !resp.requires_explicit_rationale,
                "benign `{benign}` must not escalate TwoWayDoor"
            );
        }

        // 2. Uppercase technical acronym in query (`SQL`), code-shaped (`sql_query`), and short
        //    `+s` plural (`key`/`keys`) paired with a long domain term (`idempotency`) match.
        let sql_upper = rank_axioms_with_overlap(&c, "Audit SQL engine", None);
        assert!(
            sql_upper
                .iter()
                .any(|(h, _, ax)| *h > 0 && ax.id == "AX-001")
        );
        let sql_code = rank_axioms_with_overlap(&c, "Refactor sql_query runner", None);
        assert!(
            sql_code
                .iter()
                .any(|(h, _, ax)| *h > 0 && ax.id == "AX-001")
        );
        assert!(tokens_morphologically_match("key", "keys"));
        assert!(!tokens_morphologically_match("in", "ins"));
        let mut c_tr_ax = Constitution::default_profile();
        c_tr_ax.axioms[0].statement = Constitution::default_axiom_statements("tr")[0].to_string();
        let tr_idemp = rank_axioms_with_overlap(
            &c_tr_ax,
            "Introduce a bespoke proprietary binary framing protocol for payment webhooks without idempotency keys",
            None,
        );
        assert!(
            tr_idemp
                .iter()
                .any(|(h, _, ax)| *h > 0 && ax.id == "AX-001"),
            "short `+s` plural (`key`/`keys`) + `idempotency` must match Turkish AX-001: {tr_idemp:?}"
        );

        // `>= 5`-char segment (`tenant`) of a `snake_case` entry code token (`tenant_id`) anchors
        // AX-002 (`adr0003_phase1_cli`), while `<= 4`-char segments (`id`) stay excluded.
        let tenant_iso = rank_axioms_with_overlap(
            &c,
            "Change multi-tenant data privacy schema and cloud egress isolation policy",
            None,
        );
        assert!(
            tenant_iso
                .iter()
                .any(|(h, _, ax)| *h > 0 && ax.id == "AX-002"),
            "multi-tenant query must anchor AX-002 via `tenant_id` segment: {tenant_iso:?}"
        );

        // 3. Shared `query_vec_cache` + cognitive passage cache minimize neural embeds across matchers.
        struct CountingNeuralE5 {
            query_calls: AtomicUsize,
            passage_calls: AtomicUsize,
        }
        impl Embedder for CountingNeuralE5 {
            fn dim(&self) -> usize {
                crate::tensor::E5_HIDDEN_SIZE
            }
            fn model_id(&self) -> &str {
                crate::tensor::MODEL_ID_CANDLE_F16
            }
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                self.query_calls.fetch_add(1, Ordering::Relaxed);
                let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
                v[0] = 1.0;
                v
            }
            fn embed_passage(&self, _title: &str, _body: &str) -> Vec<f32> {
                self.passage_calls.fetch_add(1, Ordering::Relaxed);
                let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
                v[1] = 1.0;
                v
            }
        }
        let counting = CountingNeuralE5 {
            query_calls: AtomicUsize::new(0),
            passage_calls: AtomicUsize::new(0),
        };
        let cache = crate::retrieval::QueryLruCache::new(64);
        let mut shared_vec = None;
        let _ = rank_axioms_with_overlap_cached(
            &c,
            "Unrelated widget tweak",
            Some(&counting),
            &mut shared_vec,
            Some((&cache, "ws:count-test")),
        );
        let _ = match_guardian_watch_domains_cached(
            &c,
            "Unrelated widget tweak",
            Some(&counting),
            &mut shared_vec,
            Some((&cache, "ws:count-test")),
        );
        assert_eq!(
            counting.query_calls.load(Ordering::Relaxed),
            1,
            "shared query_vec_cache must call embed_query at most once across axiom + guardian matchers"
        );
        let cold_passages = counting.passage_calls.load(Ordering::Relaxed);
        assert!(cold_passages >= 1, "cold pass should embed axioms/guardians once");

        // Second call on a brand-new summary must reuse cached passage vectors with 0 new passage embeds.
        let mut shared_vec_2 = None;
        let _ = rank_axioms_with_overlap_cached(
            &c,
            "Another completely unrelated phrasing",
            Some(&counting),
            &mut shared_vec_2,
            Some((&cache, "ws:count-test")),
        );
        let _ = match_guardian_watch_domains_cached(
            &c,
            "Another completely unrelated phrasing",
            Some(&counting),
            &mut shared_vec_2,
            Some((&cache, "ws:count-test")),
        );
        assert_eq!(
            counting.passage_calls.load(Ordering::Relaxed),
            cold_passages,
            "warm cognitive pass must execute zero additional axiom/guardian passage embeds"
        );
    }

    #[test]
    fn corpus_df_and_anchor_pruning_drop_ubiquitous_prepositions_without_dropping_sqlite_anchor() {
        use crate::exocortex::ConstitutionAxiom;

        let mut c = Constitution::default_profile();
        c.axioms.push(ConstitutionAxiom {
            id: "AX-005".to_string(),
            statement: "Do not introduce premature abstractions or generic frameworks before proving three concrete production use cases, and preserve N-1 backward compatibility across SQLite schemas, policy.lock.json lockfiles, managed manifests, and living-docs SSOT.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            weight: 0.94,
            review_horizon_days: 180,
        });

        let rcu = RcuIndex::new(active_quant_profile_id());
        let embedder = DeterministicEmbedder::default();
        let ns = "ws:df-axiom-test";
        for i in 0..8u64 {
            let title = format!("ADR-{i:04}: SQLite storage rule");
            let body = "Enforce strict invariants across production services and SQLite tables.";
            let vec = embedder.embed_passage(&title, body);
            rcu.upsert_node(
                None,
                crate::rcu::IndexedNode {
                    rowid_id: (i + 1) as i64,
                    uid: format!("ADR-{i:04}"),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title,
                    body: body.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Sensitivity::Shareable,
                    valid_from: "2026-12-14".to_string(),
                    review_horizon_days: 180,
                    wal_seq: i + 1,
                    model_id: embedder.model_id().to_string(),
                },
                vec,
                "2026-12-14T00:00:00Z",
            )
            .expect("upsert");
        }

        // 1. Anchor `SQLite` survives despite 100% workspace DF, while ubiquitous `"across"` is pruned.
        let mut qv = None;
        let ranked = rank_axioms_with_overlap_cached_in_corpus(
            &c,
            "Replace SQLite QueryLruCache with a distributed Redis cluster across services",
            None,
            &mut qv,
            None,
            Some((&rcu, ns, "cloud_llm")),
        );
        let ax5 = ranked
            .iter()
            .find(|(_, _, ax)| ax.id == "AX-005")
            .expect("AX-005 present");
        assert!(ax5.0 > 0, "SQLite anchor must still match AX-005: {ax5:?}");
        assert!(ax5.1.iter().any(|t| t == "sqlite"), "matched={:?}", ax5.1);
        assert!(
            !ax5.1.iter().any(|t| t == "across"),
            "ubiquitous preposition `across` must not pollute matched terms: {:?}",
            ax5.1
        );

        // 2. Cold-start (no workspace DF) still prunes short non-anchor `"across"` when anchor matches.
        let ranked_cold = rank_axioms_with_overlap(
            &c,
            "Replace SQLite QueryLruCache with a distributed Redis cluster across services",
            None,
        );
        let ax5_cold = ranked_cold
            .iter()
            .find(|(_, _, ax)| ax.id == "AX-005")
            .expect("AX-005 cold");
        assert_eq!(ax5_cold.1, vec!["sqlite".to_string()]);

        // 3. Benign `two_way_door` proposal containing `"introduce"`, `"across"`, `"production"` must NOT
        //    spuriously escalate AX-005 once corpus DF flags ubiquitous terms.
        let mut qv2 = None;
        let benign = rank_axioms_with_overlap_cached_in_corpus(
            &c,
            "Introduce a quick UI label change across production widgets",
            None,
            &mut qv2,
            None,
            Some((&rcu, ns, "cloud_llm")),
        );
        let ax5_benign = benign
            .iter()
            .find(|(_, _, ax)| ax.id == "AX-005")
            .expect("AX-005 benign");
        assert_eq!(
            ax5_benign.0, 0,
            "benign proposal sharing only ubiquitous workspace terms must not match AX-005: {ax5_benign:?}"
        );
    }

    #[test]
    fn active_only_socratic_recall_never_poisons_revoked_cache_and_reuses_query_embed() {
        let pool = SqlitePool::open_cortex_in_memory(1).expect("pool");
        let rcu = RcuIndex::new(active_quant_profile_id());
        let ns = "ws:socratic-cache-isolation";
        let q = "Legacy plaintext FTP upload pipeline";

        {
            let conn = pool.acquire().expect("conn");
            let att = ApprovalAttestation::TtyPin {
                reviewer_id: "tester".to_string(),
                pin_nonce_hash: "socratic-cache-test".to_string(),
            };
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: "DEC-OLD-FTP".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Legacy plaintext FTP upload pipeline".to_string(),
                    body: "Deprecated plaintext FTP upload pipeline replaced by signed HTTPS."
                        .to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: Some(crate::tensor::MODEL_ID_CANDLE_F16.to_string()),
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert deprecated");
        }

        let query_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        struct CountingNeural {
            query_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }
        impl Embedder for CountingNeural {
            fn dim(&self) -> usize {
                crate::tensor::E5_HIDDEN_SIZE
            }
            fn model_id(&self) -> &str {
                crate::tensor::MODEL_ID_CANDLE_F16
            }
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                self.query_calls
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
                v[0] = 1.0;
                v
            }
            fn embed_passage(&self, _title: &str, _body: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
                v[0] = 1.0;
                v
            }
        }
        let emb = CountingNeural {
            query_calls: std::sync::Arc::clone(&query_calls),
        };
        let cache = QueryLruCache::new(64);
        let req = RecallRequest {
            query: q,
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 6,
            token_budget: 1024,
            now_iso_opt: None,
        };

        // 1. Active-only (Socratic) recall skips revoked decisions and caches query vector.
        let (active_only, qv1) = crate::retrieval::execute_hybrid_recall_active_only_with_qvec_with_head(
            &pool, &rcu, &emb, None, &cache, &req,
        )
        .expect("active-only recall");
        assert!(active_only.revoked_decisions.is_empty());
        assert!(qv1.is_some());
        assert_eq!(query_calls.load(std::sync::atomic::Ordering::Relaxed), 1);

        // 2. Full recall with the EXACT same query/top_k/budget MUST NOT hit the active-only
        //    entry, MUST return the revoked decision, and MUST reuse the cached query vector!
        let (full_resp, qv2) = crate::retrieval::execute_hybrid_recall_with_path_scope_and_qvec_with_head(
            &pool,
            None,
            &rcu,
            &emb,
            None,
            &cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )
        .expect("full recall");
        assert_eq!(full_resp.revoked_decisions.len(), 1);
        assert_eq!(full_resp.revoked_decisions[0].uid, "DEC-OLD-FTP");
        assert!(qv2.is_some());
        assert_eq!(
            query_calls.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "query_embeds LRU must prevent redundant neural embed_query across recall variants"
        );

        // 3. Repeat warm full recall returns cache_hit=true AND still returns cached query_vec!
        let (warm_resp, qv3) = crate::retrieval::execute_hybrid_recall_with_path_scope_and_qvec_with_head(
            &pool,
            None,
            &rcu,
            &emb,
            None,
            &cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )
        .expect("warm full recall");
        assert!(warm_resp.cache_hit);
        assert!(qv3.is_some(), "warm QueryLruCache hit must return cached query_vec");
        assert_eq!(query_calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn steelman_at_surfaces_review_due_dedups_constitutional_and_escalates_one_way_adr() {
        use crate::db::{ApprovalAttestation, SqlitePool, insert_node_attested};
        use crate::rcu::{IndexedNode, RcuIndex};
        use crate::schema::{NewNode, NodeType, Sensitivity, StageStatus};
        use crate::tensor::{DeterministicEmbedder, Embedder};

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let rcu = RcuIndex::new("det");
        let emb = DeterministicEmbedder::default();
        let cache = crate::retrieval::QueryLruCache::new(32);
        let ns = "ws:steelman-hygiene";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "test".to_string(),
        };

        let mut empty_const = Constitution::neutral_uncalibrated_fallback();
        empty_const.axioms.clear();
        empty_const.expertise_map.guardian_watch.clear();

        {
            let conn = pool.acquire().expect("conn");
            let adr = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-RAFT-COMPACT".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Raft Snapshot Compaction Ordering".to_string(),
                    body: "## Decision\n- Enforce deterministic Raft snapshot compaction ordering before WAL truncation.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some("det".to_string()),
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed adr");
            let vec = emb.embed_passage(&adr.title, &adr.body);
            rcu.upsert_node(Some(&conn), IndexedNode::from_record(&adr), vec, &adr.updated_at)
                .expect("upsert adr");

            let ax = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "AX-CONST-DUP".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Axiom,
                    title: "Raft Snapshot Constitutional Guard".to_string(),
                    body: "Raft snapshot compaction ordering must preserve quorum safety.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::Constitutional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some("det".to_string()),
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed ax");
            let ax_vec = emb.embed_passage(&ax.title, &ax.body);
            rcu.upsert_node(Some(&conn), IndexedNode::from_record(&ax), ax_vec, &ax.updated_at)
                .expect("upsert ax");
        }

        let resp = execute_steelman_challenge_for_paths_with_head_at(
            &pool,
            None,
            &rcu,
            &emb,
            None,
            &cache,
            &empty_const,
            &SteelmanRequest {
                decision_summary: "Change Raft snapshot compaction ordering before WAL truncation",
                reversibility: Reversibility::TwoWayDoor,
                namespace: ns,
                egress_mode: "cloud_llm",
            },
            &[],
            Some("2026-06-01T00:00:00Z"),
        )
        .expect("steelman_at");

        assert!(
            resp.requires_explicit_rationale,
            "TwoWayDoor hitting active OneWayDoor ADR must escalate requires_explicit_rationale"
        );
        assert!(
            resp.counter_thesis.contains("[REVIEW_DUE; valid_from=2026-01-01]"),
            "aged active ADR must surface review_due marker in counter_thesis: {}",
            resp.counter_thesis
        );
        assert!(
            !resp.counter_thesis.contains("AX-CONST-DUP")
                && resp
                    .blind_spot_rubric
                    .iter()
                    .all(|s| !s.anchored_evidence.contains("AX-CONST-DUP")),
            "synced Constitutional nodes must be filtered out of active_hits in steelman"
        );

        // Negative check: TwoWayDoor proposal matching ONLY a TwoWayDoor active ADR does NOT escalate.
        {
            let conn = pool.acquire().expect("conn");
            let tw_adr = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-TW-COLOR".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Palette Accent Color Token".to_string(),
                    body: "## Decision\n- Use muted cobalt accent_palette_token for toolbar icons.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some("det".to_string()),
                    valid_from: "2026-12-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed tw adr");
            let vec = emb.embed_passage(&tw_adr.title, &tw_adr.body);
            rcu.upsert_node(Some(&conn), IndexedNode::from_record(&tw_adr), vec, &tw_adr.updated_at)
                .expect("upsert tw adr");
        }
        let tw_resp = execute_steelman_challenge_for_paths_with_head_at(
            &pool,
            None,
            &rcu,
            &emb,
            None,
            &cache,
            &empty_const,
            &SteelmanRequest {
                decision_summary: "Update accent_palette_token hue for toolbar icons",
                reversibility: Reversibility::TwoWayDoor,
                namespace: ns,
                egress_mode: "cloud_llm",
            },
            &[],
            Some("2026-12-10T00:00:00Z"),
        )
        .expect("two_way steelman");
        assert!(
            !tw_resp.requires_explicit_rationale,
            "TwoWayDoor hitting only a TwoWayDoor active ADR must not falsely escalate"
        );
    }

    #[test]
    fn steelman_skips_scip_recall_when_changed_files_empty_and_reports_acquire_busy_when_non_empty()
    {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let code_pool = SqlitePool::open_code_in_memory(1).expect("code pool");
        let emb = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(emb.model_id());
        let cache = crate::retrieval::QueryLruCache::new(32);
        let empty_const = Constitution::default_profile();
        let ns = "ws:steelman-no-scip-recall";

        // Hold the sole connection of the 1-slot `code_pool`: any unexpected SCIP access during
        // recall will block/timeout, proving `execute_steelman_challenge_with_options` never runs
        // unused SCIP recall.
        let held = code_pool.acquire().expect("hold sole code_pool slot");
        let resp_empty = execute_steelman_challenge_with_options(
            &pool,
            Some(&code_pool),
            &rcu,
            &emb,
            None,
            &cache,
            &empty_const,
            &SteelmanRequest {
                decision_summary: "Introduce pluggable compaction strategy for WAL segments",
                reversibility: Reversibility::OneWayDoor,
                namespace: ns,
                egress_mode: "cloud_llm",
            },
            &SteelmanChallengeOptions::default(),
        )
        .expect("empty changed_files must not touch code_pool");
        assert!(!resp_empty.scip_timed_out);
        assert!(resp_empty.scip_timeout_cause.is_none());

        let changed = vec!["src/cache.rs".to_string()];
        let resp_busy = execute_steelman_challenge_with_options(
            &pool,
            Some(&code_pool),
            &rcu,
            &emb,
            None,
            &cache,
            &empty_const,
            &SteelmanRequest {
                decision_summary: "Introduce pluggable compaction strategy for WAL segments",
                reversibility: Reversibility::OneWayDoor,
                namespace: ns,
                egress_mode: "cloud_llm",
            },
            &SteelmanChallengeOptions {
                changed_files: &changed,
                ..SteelmanChallengeOptions::default()
            },
        )
        .expect("non-empty changed_files fails soft on busy code_pool");
        drop(held);
        assert!(resp_busy.scip_timed_out);
        assert_eq!(
            resp_busy.scip_timeout_cause.as_deref(),
            Some("steelman_acquire_busy")
        );
    }
}
