//! Explicit `--stage-shadow` selection/staging and 30-day corroboration review telemetry helpers
//! for `cortex consolidate` (`ADR-0009` §2).

#![forbid(unsafe_code)]

use cortex_core::Embedder;
use cortex_core::db::shadow_ops::{
    MAX_SHADOW_GENERATIONS, PriorLifecycleVerdict, RejectedBodyEmbeddingCache,
    SHADOW_RECENT_REJECTED_SCAN_LIMIT, SemanticRejectedMatch, ShadowCandidateRow,
    ShadowPromotionRequest, ShadowPromotionResult, UGateIngestGuard, canonicalize_shadow_utc_iso,
    get_shadow_candidate_by_namespace_and_id, get_unpromoted_active_shadow_candidate_by_id,
    list_recent_rejected_provisional_nodes, resolve_prior_lifecycle_in_tx,
    scan_semantic_rejected_matches_out_of_lock, stage_shadow_promotion,
};
use cortex_core::schema_v5::SHADOW_PROMOTE_HIT_THRESHOLD;
use cortex_core::util::parse_iso8601_unix_secs_and_nanos;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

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

/// Validate and normalize explicit `--stage-shadow` candidate IDs before opening SQLite.
/// Enforces the per-run cap (`<= 16`), rejects empty/whitespace-only IDs, and rejects duplicates.
pub fn validate_stage_shadow_ids(raw_ids: &[String]) -> Result<Vec<String>, String> {
    if raw_ids.len() > MAX_STAGE_SHADOW_IDS {
        return Err(format!(
            "too many --stage-shadow candidate IDs ({}; maximum {MAX_STAGE_SHADOW_IDS} per run)",
            raw_ids.len()
        ));
    }
    let mut seen: HashSet<&str> = HashSet::with_capacity(raw_ids.len());
    let mut out = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("invalid empty --stage-shadow candidate ID".to_string());
        }
        if !seen.insert(trimmed) {
            return Err(format!("duplicate --stage-shadow candidate ID `{trimmed}`"));
        }
        out.push(trimmed.to_string());
    }
    Ok(out)
}

pub(super) fn fetch_stageable_shadow_candidate_in_tx(
    conn: &Connection,
    namespace: &str,
    candidate_id: &str,
    canon_now: &str,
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
            "unknown or out-of-namespace --stage-shadow candidate ID `{candidate_id}`"
        )),
        Some(row) if row.promoted_mutation_id.is_some() => Err(format!(
            "already-promoted --stage-shadow candidate ID `{candidate_id}` (promoted_mutation_id=`{}`)",
            row.promoted_mutation_id.as_deref().unwrap_or_default()
        )),
        Some(row) if row.expires_at.as_str() <= canon_now => Err(format!(
            "expired --stage-shadow candidate ID `{candidate_id}` (expires_at=`{}` <= `{canon_now}`)",
            row.expires_at
        )),
        Some(_) => Err(format!(
            "candidate ID `{candidate_id}` is not eligible for --stage-shadow"
        )),
    }
}

pub(super) struct StageShadowPrecomputed {
    pub(super) semantic_rejections: HashMap<String, Vec<SemanticRejectedMatch>>,
    pub(super) scanned_texts: HashMap<String, String>,
}

/// Pre-read stageable `--stage-shadow` candidate rows and up to 64 recent distinct rejected
/// `PROVISIONAL` nodes strictly BEFORE opening `BEGIN IMMEDIATE`, caching each rejected node's
/// `try_embed_query(&node.body)` embedding once across all requested IDs (`ADR-20261219-FAACBC` §3).
/// Skips uncalibrated semantic paraphrase checks cleanly whenever `!embedder.is_neural_e5()`.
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

    let local_cache = RejectedBodyEmbeddingCache::default();
    let guard = UGateIngestGuard::default();
    for row in &preview_rows {
        let cand_vec = embedder
            .try_embed_query(&row.text)
            .map_err(|e| format!("failed embedding --stage-shadow candidate `{}`: {e}", row.candidate_id))?;
        let matches = scan_semantic_rejected_matches_out_of_lock(
            &recent_rejected,
            &[row.text.as_str()],
            &[cand_vec.as_slice()],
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

pub(super) fn stage_selected_shadow_candidates_in_tx(
    conn: &Connection,
    namespace: &str,
    selected: &[ShadowCandidateRow],
    precomputed_semantic_rejections: &HashMap<String, Vec<SemanticRejectedMatch>>,
    model_id: &str,
    canon_now: &str,
) -> Result<Vec<String>, String> {
    let mut staged_ids = Vec::new();
    for row in selected {
        let corroborated = row.hit_count >= SHADOW_PROMOTE_HIT_THRESHOLD;
        let reason = format!(
            "[consolidation:shadow_candidate] Staged Tier-2 shadow candidate {} (manual_selection=true hits={} corroborated={} score={:.2})",
            row.candidate_id, row.hit_count, corroborated, row.decision_score
        );
        // Explicit human `--stage-shadow` is NEVER blocked by the passive 30-day cooldown, but
        // still surfaces cap-exempt `prior_rejection` / `prior_deprecation` context for review.
        let lifecycle = resolve_prior_lifecycle_in_tx(
            conn,
            namespace,
            &row.dedup_hash,
            None,
            precomputed_semantic_rejections
                .get(&row.candidate_id)
                .map(Vec::as_slice),
            canon_now,
        )
        .map_err(|e| e.to_string())?;
        let prior_evidence = match lifecycle {
            PriorLifecycleVerdict::CooldownBlocked { evidence, .. }
            | PriorLifecycleVerdict::PriorRejectionElapsed { evidence }
            | PriorLifecycleVerdict::PriorDeprecation { evidence } => Some(evidence),
            PriorLifecycleVerdict::None => None,
        };
        let related_json = prior_evidence
            .as_ref()
            .and_then(|ev| serde_json::to_string(std::slice::from_ref(ev)).ok());
        let eff_mut_id = match stage_shadow_promotion(
            conn,
            &ShadowPromotionRequest {
                namespace,
                dedup_hash: &row.dedup_hash,
                text: &row.text,
                model_id,
                actor: "cortex_consolidate_shadow",
                reason: &reason,
                related_candidates_json: related_json.as_deref(),
                now_iso: canon_now,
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
            params![row.candidate_id, namespace, eff_mut_id, canon_now],
        )
        .map_err(|e| e.to_string())?;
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
