//! Explicit `--stage-shadow` selection/staging and 30-day corroboration review telemetry helpers
//! for `cortex consolidate` (`ADR-0009` §2).

#![forbid(unsafe_code)]

use super::common::{
    compute_workspace_namespace_readonly, guard_default_db_migration_while_daemon_active,
};
use cortex_core::Embedder;
use cortex_core::db::SqlitePool;
use cortex_core::db::shadow_ops::{
    MAX_SHADOW_GENERATIONS, MAX_SHADOW_VARIANT_SIBLINGS, PriorLifecycleVerdict,
    RejectedBodyEmbeddingCache, SHADOW_RECENT_REJECTED_SCAN_LIMIT, SemanticRejectedMatch,
    ShadowCandidateRow, ShadowPromotionRequest, ShadowPromotionResult, StagedShadowEvidenceInput,
    UGateIngestGuard, build_staged_shadow_evidence_json, canonicalize_shadow_utc_iso,
    compute_shadow_corroboration_map, count_active_shadow_candidates,
    get_shadow_candidate_by_namespace_and_id, get_unpromoted_active_shadow_candidate_by_id,
    list_recent_rejected_provisional_nodes, list_unpromoted_shadow_candidates,
    prune_expired_shadow_candidates, resolve_prior_lifecycle_in_tx,
    scan_semantic_rejected_matches_out_of_lock, stage_shadow_promotion,
};
use cortex_core::is_unverified_shadow_session_id;
use cortex_core::schema_v5::{SHADOW_MAX_ROWS_PER_NAMESPACE, SHADOW_PROMOTE_HIT_THRESHOLD};
use cortex_core::util::parse_iso8601_unix_secs_and_nanos;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const MAX_STAGE_SHADOW_IDS: usize = 16;
pub const SHADOW_REVIEW_OUTCOMES_WINDOW_DAYS: i64 = 30;
const SHADOW_REVIEW_OUTCOMES_WINDOW_SECS: i64 = SHADOW_REVIEW_OUTCOMES_WINDOW_DAYS * 86_400;
pub const SHADOW_REVIEW_OUTCOMES_MIN_RESOLVED: usize = 10;
pub const SHADOW_CORROBORATION_ACTOR: &str = "shadow_buffer_corroboration";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowReviewOutcomes {
    pub window_days: i64,
    pub approved: usize,
    pub rejected: usize,
    pub resolved: usize,
    pub rejection_rate: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<String>,
}

impl Default for ShadowReviewOutcomes {
    fn default() -> Self {
        Self {
            window_days: SHADOW_REVIEW_OUTCOMES_WINDOW_DAYS,
            approved: 0,
            rejected: 0,
            resolved: 0,
            rejection_rate: 0.0,
            recommendation: None,
        }
    }
}

fn validate_shadow_id_list(raw_ids: &[String], flag_name: &str) -> Result<Vec<String>, String> {
    if raw_ids.len() > MAX_STAGE_SHADOW_IDS {
        return Err(format!(
            "too many {flag_name} candidate IDs ({}; maximum {MAX_STAGE_SHADOW_IDS} per run)",
            raw_ids.len()
        ));
    }
    let mut seen: HashSet<&str> = HashSet::with_capacity(raw_ids.len());
    let mut out = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(format!("invalid empty {flag_name} candidate ID"));
        }
        if !seen.insert(trimmed) {
            return Err(format!("duplicate {flag_name} candidate ID `{trimmed}`"));
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

/// Validate and normalize explicit `--stage-shadow` candidate IDs before opening SQLite.
/// Enforces the per-run cap (`<= 16`), rejects empty/whitespace-only IDs, and rejects duplicates.
pub fn validate_stage_shadow_ids(raw_ids: &[String]) -> Result<Vec<String>, String> {
    validate_shadow_id_list(raw_ids, "--stage-shadow")
}

/// Validate and normalize explicit `--dismiss-shadow` candidate IDs before opening SQLite.
/// Enforces the per-run cap (`<= 16`), rejects empty/whitespace-only IDs, and rejects duplicates.
pub fn validate_dismiss_shadow_ids(raw_ids: &[String]) -> Result<Vec<String>, String> {
    validate_shadow_id_list(raw_ids, "--dismiss-shadow")
}

fn fetch_active_unpromoted_shadow_candidate_in_tx(
    conn: &Connection,
    namespace: &str,
    candidate_id: &str,
    canon_now: &str,
    flag_name: &str,
) -> Result<ShadowCandidateRow, String> {
    if let Some(row) =
        get_unpromoted_active_shadow_candidate_by_id(conn, namespace, candidate_id, canon_now)
            .map_err(|e| e.to_string())?
    {
        return Ok(row);
    }
    // Strictly namespace-scoped diagnostic lookup so foreign-namespace IDs never leak existence.
    match get_shadow_candidate_by_namespace_and_id(conn, namespace, candidate_id)
        .map_err(|e| e.to_string())?
    {
        None => Err(format!(
            "unknown or out-of-namespace {flag_name} candidate ID `{candidate_id}`"
        )),
        Some(row) if row.promoted_mutation_id.is_some() => Err(format!(
            "already-promoted {flag_name} candidate ID `{candidate_id}` (promoted_mutation_id=`{}`)",
            row.promoted_mutation_id.as_deref().unwrap_or_default()
        )),
        Some(row) if row.expires_at.as_str() <= canon_now => Err(format!(
            "expired {flag_name} candidate ID `{candidate_id}` (expires_at=`{}` <= `{canon_now}`)",
            row.expires_at
        )),
        Some(_) => Err(format!(
            "candidate ID `{candidate_id}` is not eligible for {flag_name}"
        )),
    }
}

pub(super) fn fetch_stageable_shadow_candidate_in_tx(
    conn: &Connection,
    namespace: &str,
    candidate_id: &str,
    canon_now: &str,
) -> Result<ShadowCandidateRow, String> {
    fetch_active_unpromoted_shadow_candidate_in_tx(
        conn,
        namespace,
        candidate_id,
        canon_now,
        "--stage-shadow",
    )
}

pub(super) fn fetch_dismissable_shadow_candidate_in_tx(
    conn: &Connection,
    namespace: &str,
    candidate_id: &str,
    canon_now: &str,
) -> Result<ShadowCandidateRow, String> {
    fetch_active_unpromoted_shadow_candidate_in_tx(
        conn,
        namespace,
        candidate_id,
        canon_now,
        "--dismiss-shadow",
    )
}

/// Atomically delete validated active unpromoted shadow candidates inside the active transaction,
/// refusing any promoted row (`promoted_mutation_id IS NULL`) and returning an error if any
/// expected row disappears concurrently so the transaction rolls back all-or-nothing.
pub(super) fn dismiss_selected_shadow_candidates_in_tx(
    conn: &Connection,
    namespace: &str,
    selected: &[ShadowCandidateRow],
) -> Result<Vec<String>, String> {
    let mut dismissed_ids = Vec::with_capacity(selected.len());
    for row in selected {
        let changed = conn
            .execute(
                "DELETE FROM shadow_rule_candidates
                 WHERE candidate_id = ?1 AND namespace = ?2 AND promoted_mutation_id IS NULL",
                params![row.candidate_id, namespace],
            )
            .map_err(|e| e.to_string())?;
        if changed != 1 {
            return Err(format!(
                "concurrent --dismiss-shadow state change for candidate ID `{}`; rolled back",
                row.candidate_id
            ));
        }
        dismissed_ids.push(row.candidate_id.clone());
    }
    Ok(dismissed_ids)
}

/// Compact SQLite-only summary returned by `cortex consolidate --dismiss-shadow` (`SqliteOnlyZeroModel`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DismissShadowReport {
    pub ok: bool,
    pub dry_run: bool,
    pub dismissed_shadow_ids: Vec<String>,
    pub shadow_pruned: usize,
    pub shadow_active: usize,
    pub shadow_unpromoted: usize,
    pub now_iso: String,
}

/// Fast SQLite-only (`SqliteOnlyZeroModel`) handler for `cortex consolidate --dismiss-shadow`.
/// Validates every requested ID inside one `BEGIN IMMEDIATE` transaction before mutating or
/// pruning, atomically deletes strictly active unpromoted (`promoted_mutation_id IS NULL`) rows,
/// prunes expired shadow entries, and checkpoints WAL without loading any embedding model or
/// running pairwise Tier-1 node analysis.
pub fn execute_dismiss_shadow_for_workspace(
    workspace: &Path,
    db_path: &Path,
    dismiss_shadow_ids: &[String],
    now_iso: &str,
) -> Result<DismissShadowReport, String> {
    let requested_dismiss_ids = validate_dismiss_shadow_ids(dismiss_shadow_ids)?;
    if requested_dismiss_ids.is_empty() {
        return Err("invalid empty --dismiss-shadow candidate ID list".to_string());
    }
    let canon_now = canonicalize_shadow_utc_iso(now_iso).map_err(|e| e.to_string())?;
    let namespace = compute_workspace_namespace_readonly(workspace);
    guard_default_db_migration_while_daemon_active(db_path)?;
    let pool = SqlitePool::open_cortex(db_path, 1).map_err(|e| e.to_string())?;
    let conn = pool.acquire().map_err(|e| e.to_string())?;

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| format!("failed starting dismiss-shadow tx: {e}"))?;
    let tx_res: Result<(Vec<String>, usize, usize, usize), String> = (|| {
        let mut selected: Vec<ShadowCandidateRow> =
            Vec::with_capacity(requested_dismiss_ids.len());
        for cand_id in &requested_dismiss_ids {
            selected.push(fetch_dismissable_shadow_candidate_in_tx(
                &conn,
                &namespace,
                cand_id,
                &canon_now,
            )?);
        }
        let dismissed_ids =
            dismiss_selected_shadow_candidates_in_tx(&conn, &namespace, &selected)?;
        let shadow_pruned = prune_expired_shadow_candidates(&conn, Some(&namespace), &canon_now)
            .map_err(|e| e.to_string())?;
        let shadow_active = count_active_shadow_candidates(&conn, &namespace, &canon_now)
            .map_err(|e| e.to_string())?;
        let shadow_unpromoted = list_unpromoted_shadow_candidates(
            &conn,
            &namespace,
            &canon_now,
            SHADOW_MAX_ROWS_PER_NAMESPACE,
        )
        .map_err(|e| e.to_string())?
        .len();
        Ok((dismissed_ids, shadow_pruned, shadow_active, shadow_unpromoted))
    })();

    let (dismissed_shadow_ids, shadow_pruned, shadow_active, shadow_unpromoted) = match tx_res {
        Ok(res) => {
            if let Err(err) = conn.execute_batch("COMMIT;") {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(format!("failed committing dismiss-shadow tx: {err}"));
            }
            res
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(err);
        }
    };

    let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");

    Ok(DismissShadowReport {
        ok: true,
        dry_run: false,
        dismissed_shadow_ids,
        shadow_pruned,
        shadow_active,
        shadow_unpromoted,
        now_iso: canon_now,
    })
}

/// Sanitized corroborating non-verbatim variant sibling shown under `--show-shadow`
/// (`ADR-20261227-E037AA`). Strictly omits raw session IDs, `dedup_hash`, and `embedding_q8`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowVariantSiblingView {
    pub candidate_id: String,
    pub cosine: f64,
    pub text: String,
}

/// Sanitized read-only projection of one `shadow_rule_candidates` row for `--show-shadow`.
/// Deliberately omits raw session IDs (`first_session_id`/`last_session_id`) and `embedding_q8`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowCandidateView {
    pub candidate_id: String,
    pub text: String,
    pub hits: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_hits: Option<i64>,
    pub verified: bool,
    pub provenance: String,
    pub decision_score: f64,
    pub expired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promoted_mutation_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variant_siblings: Vec<ShadowVariantSiblingView>,
}

/// Fetch one namespace-scoped shadow candidate for read-only inspection (`--show-shadow`).
/// Reports expired same-namespace rows with `expired: true` while returning an identical
/// `"unknown or out-of-namespace"` diagnostic for missing and foreign-namespace IDs.
pub(super) fn fetch_shadow_candidate_for_show(
    conn: &Connection,
    namespace: &str,
    candidate_id: &str,
    canon_now: &str,
) -> Result<ShadowCandidateView, String> {
    let trimmed = candidate_id.trim();
    if trimmed.is_empty() {
        return Err("invalid empty --show-shadow candidate ID".to_string());
    }
    let Some(row) = get_shadow_candidate_by_namespace_and_id(conn, namespace, trimmed)
        .map_err(|e| e.to_string())?
    else {
        return Err(format!(
            "unknown or out-of-namespace --show-shadow candidate ID `{trimmed}`"
        ));
    };
    let verified = !is_unverified_shadow_session_id(&row.first_session_id);
    let expired = row.expires_at.as_str() <= canon_now;
    let (effective_hits, variant_siblings) = if !expired && row.promoted_mutation_id.is_none() {
        let unpromoted = list_unpromoted_shadow_candidates(
            conn,
            namespace,
            canon_now,
            SHADOW_MAX_ROWS_PER_NAMESPACE,
        )
        .map_err(|e| e.to_string())?;
        let corrob_map = compute_shadow_corroboration_map(&unpromoted);
        if let Some(summary) = corrob_map.get(&row.candidate_id) {
            let eff = (summary.effective_hits > row.hit_count).then_some(summary.effective_hits);
            let sibs = summary
                .variant_siblings
                .iter()
                .map(|s| ShadowVariantSiblingView {
                    candidate_id: s.candidate_id.clone(),
                    cosine: (f64::from(s.cosine) * 10_000.0).round() / 10_000.0,
                    text: s.text.clone(),
                })
                .collect();
            (eff, sibs)
        } else {
            (None, Vec::new())
        }
    } else {
        (None, Vec::new())
    };
    Ok(ShadowCandidateView {
        candidate_id: row.candidate_id,
        text: row.text,
        hits: row.hit_count,
        effective_hits,
        verified,
        provenance: if verified {
            "verified".to_string()
        } else {
            "unverified".to_string()
        },
        decision_score: (row.decision_score * 10_000.0).round() / 10_000.0,
        expired,
        promoted_mutation_id: row.promoted_mutation_id,
        created_at: row.created_at,
        updated_at: row.updated_at,
        expires_at: row.expires_at,
        variant_siblings,
    })
}

pub(super) struct StageShadowPrecomputed {
    pub(super) semantic_rejections: HashMap<String, Vec<SemanticRejectedMatch>>,
    pub(super) scanned_texts: HashMap<String, String>,
}

/// Pre-read stageable `--stage-shadow` candidate rows (plus their top corroborating variant
/// siblings) and up to 64 recent distinct rejected `PROVISIONAL` nodes strictly BEFORE opening
/// `BEGIN IMMEDIATE`, caching each rejected node's `try_embed_query(&node.body)` embedding once
/// across all requested IDs (`ADR-20261219-FAACBC` §3, `ADR-20261227-E037AA`). Skips uncalibrated
/// semantic paraphrase checks cleanly whenever `!embedder.is_neural_e5()`.
pub(super) fn precompute_stage_shadow_semantic_rejections_out_of_lock(
    conn: &Connection,
    namespace: &str,
    requested_ids: &[String],
    canon_now: &str,
    embedder: &dyn Embedder,
) -> Result<StageShadowPrecomputed, String> {
    let mut out = StageShadowPrecomputed {
        semantic_rejections: HashMap::new(),
        scanned_texts: HashMap::new(),
    };
    if requested_ids.is_empty() || !embedder.is_neural_e5() {
        return Ok(out);
    }

    let mut preview_rows: Vec<ShadowCandidateRow> = Vec::with_capacity(requested_ids.len());
    for cand_id in requested_ids {
        if let Some(row) =
            get_unpromoted_active_shadow_candidate_by_id(conn, namespace, cand_id, canon_now)
                .map_err(|e| e.to_string())?
        {
            out.scanned_texts
                .insert(row.candidate_id.clone(), row.text.clone());
            preview_rows.push(row);
        }
    }
    if preview_rows.is_empty() {
        return Ok(out);
    }

    let recent_rejected =
        list_recent_rejected_provisional_nodes(conn, namespace, SHADOW_RECENT_REJECTED_SCAN_LIMIT)
            .map_err(|e| e.to_string())?;
    if recent_rejected.is_empty() {
        return Ok(out);
    }

    let active_unpromoted = list_unpromoted_shadow_candidates(
        conn,
        namespace,
        canon_now,
        SHADOW_MAX_ROWS_PER_NAMESPACE,
    )
    .map_err(|e| e.to_string())?;
    let corrob_map = compute_shadow_corroboration_map(&active_unpromoted);

    let local_cache = RejectedBodyEmbeddingCache::default();
    let mut shadow_text_embeds: HashMap<&str, Vec<f32>> = HashMap::new();
    let guard = UGateIngestGuard::default();
    for row in &preview_rows {
        let mut texts: Vec<&str> = Vec::with_capacity(1 + MAX_SHADOW_VARIANT_SIBLINGS);
        texts.push(row.text.as_str());
        if let Some(summary) = corrob_map.get(&row.candidate_id) {
            for sib in summary
                .variant_siblings
                .iter()
                .take(MAX_SHADOW_VARIANT_SIBLINGS)
            {
                if !texts.contains(&sib.text.as_str()) {
                    texts.push(sib.text.as_str());
                }
            }
        }
        for &txt in &texts {
            if !shadow_text_embeds.contains_key(txt) {
                let emb = embedder.try_embed_query(txt).map_err(|e| {
                    format!(
                        "failed embedding --stage-shadow candidate `{}`: {e}",
                        row.candidate_id
                    )
                })?;
                shadow_text_embeds.insert(txt, emb);
            }
        }
        let emb_refs: Vec<&[f32]> = texts
            .iter()
            .map(|t| shadow_text_embeds[t].as_slice())
            .collect();
        let matches = scan_semantic_rejected_matches_out_of_lock(
            &recent_rejected,
            &texts,
            &emb_refs,
            embedder,
            &local_cache,
            &guard,
        )?;
        if !matches.is_empty() {
            out.semantic_rejections
                .insert(row.candidate_id.clone(), matches);
        }
    }
    Ok(out)
}

pub(super) struct StageShadowTxCtx<'a> {
    pub(super) namespace: &'a str,
    pub(super) selected: &'a [ShadowCandidateRow],
    pub(super) unpromoted_snapshot: &'a [ShadowCandidateRow],
    pub(super) precomputed_semantic_rejections: &'a HashMap<String, Vec<SemanticRejectedMatch>>,
    pub(super) model_id: &'a str,
    pub(super) now_iso: &'a str,
    pub(super) canon_now: &'a str,
}

pub(super) fn stage_selected_shadow_candidates_in_tx(
    conn: &Connection,
    ctx: &StageShadowTxCtx<'_>,
) -> Result<Vec<String>, String> {
    let cooldown_now = ctx.now_iso.trim();
    let corrob_map = compute_shadow_corroboration_map(ctx.unpromoted_snapshot);
    let mut promoted_in_tx: HashSet<String> = HashSet::new();
    let mut staged_ids = Vec::new();
    for row in ctx.selected {
        let summary_opt = corrob_map.get(&row.candidate_id);
        let effective_hits = summary_opt.map_or(row.hit_count, |s| s.effective_hits);
        let all_variants = summary_opt
            .map(|s| s.variant_siblings.as_slice())
            .unwrap_or(&[]);
        let evidence_variants: Vec<_> = all_variants
            .iter()
            .filter(|s| !promoted_in_tx.contains(&s.candidate_id))
            .cloned()
            .collect();
        let verified = !is_unverified_shadow_session_id(&row.first_session_id);
        let corroborated = verified && effective_hits >= SHADOW_PROMOTE_HIT_THRESHOLD;
        let variant_note = if evidence_variants.len() > MAX_SHADOW_VARIANT_SIBLINGS {
            format!(
                " variants={} shown_variants={MAX_SHADOW_VARIANT_SIBLINGS}",
                evidence_variants.len()
            )
        } else if !evidence_variants.is_empty() {
            format!(" variants={}", evidence_variants.len())
        } else {
            String::new()
        };
        let reason = format!(
            "[consolidation:shadow_candidate] Staged Tier-2 shadow candidate {} (manual_selection=true hits={effective_hits} corroborated={corroborated}{variant_note} score={:.2})",
            row.candidate_id, row.decision_score
        );
        // Explicit human `--stage-shadow` is NEVER blocked by the passive 30-day cooldown, but
        // still surfaces cap-exempt `prior_rejection` / `prior_deprecation` context for review.
        let top_variant_dedup = evidence_variants
            .first()
            .or_else(|| all_variants.first())
            .map(|s| s.dedup_hash.as_str())
            .filter(|h| !h.is_empty() && *h != row.dedup_hash.as_str());
        let lifecycle = resolve_prior_lifecycle_in_tx(
            conn,
            ctx.namespace,
            &row.dedup_hash,
            top_variant_dedup,
            ctx.precomputed_semantic_rejections
                .get(&row.candidate_id)
                .map(Vec::as_slice),
            cooldown_now,
        )
        .map_err(|e| e.to_string())?;
        let prior_evidence = match lifecycle {
            PriorLifecycleVerdict::CooldownBlocked { evidence, .. }
            | PriorLifecycleVerdict::PriorRejectionElapsed { evidence }
            | PriorLifecycleVerdict::PriorDeprecation { evidence } => Some(evidence),
            PriorLifecycleVerdict::None => None,
        };
        let mut unit_texts: Vec<&str> = Vec::with_capacity(1 + MAX_SHADOW_VARIANT_SIBLINGS);
        unit_texts.push(row.text.as_str());
        for sib in evidence_variants.iter().take(MAX_SHADOW_VARIANT_SIBLINGS) {
            unit_texts.push(sib.text.as_str());
        }
        let adr_unit_ev =
            cortex_core::exocortex_teach::scan_active_adr_unit_conflicts_for_texts_in_sqlite(
                conn,
                ctx.namespace,
                &unit_texts,
            )
            .map_err(|e| e.to_string())?;
        let related_json = build_staged_shadow_evidence_json(
            conn,
            &StagedShadowEvidenceInput {
                namespace: ctx.namespace,
                target: row,
                variant_siblings: &evidence_variants,
                prior_lifecycle: prior_evidence.as_ref(),
                adr_unit_conflicts: &adr_unit_ev,
                related_verified: &[],
                canon_now: ctx.canon_now,
            },
        )
        .map_err(|e| e.to_string())?;
        let eff_mut_id = match stage_shadow_promotion(
            conn,
            &ShadowPromotionRequest {
                namespace: ctx.namespace,
                dedup_hash: &row.dedup_hash,
                text: &row.text,
                model_id: ctx.model_id,
                actor: "cortex_consolidate_shadow",
                reason: &reason,
                related_candidates_json: related_json.as_deref(),
                now_iso: ctx.canon_now,
            },
        )
        .map_err(|e| e.to_string())?
        {
            ShadowPromotionResult::Created { mutation_id, .. } => {
                staged_ids.push(mutation_id.clone());
                mutation_id
            }
            ShadowPromotionResult::ExistingPending { mutation_id, .. } => mutation_id,
            ShadowPromotionResult::AlreadyVerified {
                node_uid,
                approved_mutation_id,
            } => approved_mutation_id.unwrap_or_else(|| format!("VERIFIED:{node_uid}")),
            ShadowPromotionResult::Exhausted => {
                return Err(format!(
                    "exhausted shadow promotion generation slots (0..={MAX_SHADOW_GENERATIONS}) for --stage-shadow candidate ID `{}`",
                    row.candidate_id
                ));
            }
        };
        conn.execute(
            "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3, updated_at = ?4
             WHERE candidate_id = ?1 AND namespace = ?2 AND promoted_mutation_id IS NULL",
            params![row.candidate_id, ctx.namespace, eff_mut_id, ctx.canon_now],
        )
        .map_err(|e| e.to_string())?;
        promoted_in_tx.insert(row.candidate_id.clone());
    }
    Ok(staged_ids)
}

fn parse_utc_secs_for_window(ts: &str) -> Option<i64> {
    let canon = canonicalize_shadow_utc_iso(ts).ok()?;
    parse_iso8601_unix_secs_and_nanos(&canon).map(|(secs, _)| secs)
}

/// Summarize 30-day approved/rejected review outcomes for `actor = 'shadow_buffer_corroboration'`
/// strictly scoped to verified workspace `namespace`. Emits a threshold-tuning recommendation when
/// resolved count is at least `10` and the rejection rate strictly exceeds `50%`.
pub fn query_shadow_review_outcomes_30d(
    conn: &Connection,
    namespace: &str,
    now_iso: &str,
) -> Result<ShadowReviewOutcomes, String> {
    let ns = namespace.trim();
    if ns.is_empty() {
        return Err(
            "NAMESPACE_BOLA_DENIED: query_shadow_review_outcomes_30d requires verified non-empty namespace"
                .to_string(),
        );
    }
    let canon_now = canonicalize_shadow_utc_iso(now_iso).map_err(|e| e.to_string())?;
    let (now_secs, _) = parse_iso8601_unix_secs_and_nanos(&canon_now)
        .ok_or_else(|| format!("invalid canonical timestamp `{canon_now}`"))?;
    let cutoff_secs = now_secs
        .saturating_sub(SHADOW_REVIEW_OUTCOMES_WINDOW_SECS)
        .max(0);

    let mut stmt = conn
        .prepare(
            "SELECT status, resolved_at, created_at
             FROM pending_hitl_mutations
             WHERE target_namespace = ?1
               AND actor = ?2
               AND status IN ('APPROVED', 'REJECTED')",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![ns, SHADOW_CORROBORATION_ACTOR], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(|e| e.to_string())?;

    let (mut approved, mut rejected) = (0usize, 0usize);
    for row_res in rows {
        let (status, resolved_at_opt, created_at) = row_res.map_err(|e| e.to_string())?;
        let eff_secs = match resolved_at_opt.as_deref().map(str::trim) {
            Some(ts) if !ts.is_empty() => parse_utc_secs_for_window(ts),
            _ => parse_utc_secs_for_window(&created_at),
        };
        let Some(ts_secs) = eff_secs else {
            continue;
        };
        if ts_secs < cutoff_secs || ts_secs > now_secs {
            continue;
        }
        match status.as_str() {
            "APPROVED" => approved += 1,
            "REJECTED" => rejected += 1,
            _ => {}
        }
    }

    let resolved = approved.saturating_add(rejected);
    let rejection_rate = if resolved == 0 {
        0.0
    } else {
        rejected as f64 / resolved as f64
    };
    let recommendation = (resolved >= SHADOW_REVIEW_OUTCOMES_MIN_RESOLVED
        && rejected.saturating_mul(2) > resolved)
        .then(|| {
            format!(
                "Shadow corroboration rejection rate is {:.1}% ({rejected}/{resolved} resolved in last {SHADOW_REVIEW_OUTCOMES_WINDOW_DAYS}d); consider raising the shadow corroboration cosine threshold.",
                rejection_rate * 100.0
            )
        });

    Ok(ShadowReviewOutcomes {
        window_days: SHADOW_REVIEW_OUTCOMES_WINDOW_DAYS,
        approved,
        rejected,
        resolved,
        rejection_rate,
        recommendation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::db::{
        ApprovalAttestation, ShadowRelatedEvidence, get_hitl_mutation_row, insert_node_attested,
    };
    use cortex_core::{EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity, StageStatus};

    #[test]
    fn stage_shadow_attaches_zero_model_adr_unit_conflict_evidence() {
        let pool = SqlitePool::open_cortex_in_memory(1).expect("pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:stage-shadow-adr";
        let att = ApprovalAttestation::TtyPin {
            reviewer_id: "lead".to_string(),
            pin_nonce_hash: "ff".repeat(32),
        };
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-POOL-WAIT".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Decision,
                title: "Connection Pool Timeout".to_string(),
                body: "## Decision\n\nDatabase pool timeout must be 30 s.\n".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-12-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-01T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("seed adr");

        let text = "Database pool timeout must be 5 s under load.";
        let dedup = cortex_core::ugate::exact_dedup_hash(ns, text);
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES ('SHAD-POOL-1', ?1, ?2, ?3, 0.92, X'00',
                       'vt:s1', 'vt:s2', 1, NULL,
                       '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z', '2027-01-05T10:00:00Z')",
            params![ns, &dedup, text],
        )
        .expect("seed shadow row");
        let row = get_unpromoted_active_shadow_candidate_by_id(
            &conn,
            ns,
            "SHAD-POOL-1",
            "2026-12-25T10:00:00Z",
        )
        .unwrap()
        .expect("load shadow");

        let empty_map = HashMap::new();
        let staged = stage_selected_shadow_candidates_in_tx(
            &conn,
            &StageShadowTxCtx {
                namespace: ns,
                selected: std::slice::from_ref(&row),
                unpromoted_snapshot: std::slice::from_ref(&row),
                precomputed_semantic_rejections: &empty_map,
                model_id: "deterministic-fnv1a-v1",
                now_iso: "2026-12-25T10:00:00Z",
                canon_now: "2026-12-25T10:00:00Z",
            },
        )
        .expect("stage shadow");
        assert_eq!(staged.len(), 1);
        let hitl = get_hitl_mutation_row(&conn, &staged[0]).unwrap().unwrap();
        let rel: Vec<ShadowRelatedEvidence> =
            serde_json::from_str(hitl.related_candidates_json.as_deref().unwrap()).unwrap();
        assert!(
            rel.iter().any(|e| {
                e.uid == "ADR-POOL-WAIT" && e.kind.as_deref() == Some("adr_unit_conflict")
            }),
            "--stage-shadow must attach zero-model adr_unit_conflict evidence: {rel:?}"
        );
    }
}
