//! Exact-hash and Q8-cosine candidate selection for `shadow_rule_candidates`
//! (`ADR-20261219-BF757B` §2–§3, `ADR-20261219-DF5688` §1).

#![forbid(unsafe_code)]

use super::live::is_shadow_promotion_live;
use super::{ShadowCandidateRow, decode_embedding_q8, list_shadow_candidates, map_shadow_row};
use crate::schema_v5::{SHADOW_CORROBORATION_COSINE_THRESHOLD, SHADOW_MAX_ROWS_PER_NAMESPACE};
use crate::tensor::cosine_similarity;
use crate::ugate::session_provenance::is_unverified_shadow_session_id;
use crate::ugate::units::{
    canonicalize_units_for_verbatim_eq, extract_canonical_unit_params, unit_params_conflict,
};
use rusqlite::{Connection, OptionalExtension, params};

pub(super) struct MatchedShadowCandidate {
    pub(super) row: ShadowCandidateRow,
    pub(super) cosine: f32,
    pub(super) is_exact_or_verbatim: bool,
}

pub(super) struct ShadowMatchLookup {
    pub(super) matched: Option<MatchedShadowCandidate>,
    /// Non-live exact `dedup_hash` row ID that may be overwritten in place on insert so a stale
    /// promoted tombstone never blocks live cosine corroboration or triggers `UNIQUE` collisions.
    pub(super) stale_exact_id: Option<String>,
    pub(super) q8_decode_skips: usize,
}

pub(super) struct ShadowMatchQuery<'a> {
    pub(super) namespace: &'a str,
    pub(super) dedup_hash: &'a str,
    pub(super) incoming_text: &'a str,
    pub(super) embedding_f32: &'a [f32],
    pub(super) now_iso: &'a str,
    pub(super) effective_session_id: &'a str,
    pub(super) incoming_unverified: bool,
}

pub(super) fn find_exact_or_cosine_match(
    conn: &Connection,
    q: &ShadowMatchQuery<'_>,
) -> rusqlite::Result<ShadowMatchLookup> {
    let ShadowMatchQuery {
        namespace,
        dedup_hash,
        incoming_text,
        embedding_f32,
        now_iso,
        effective_session_id,
        incoming_unverified,
    } = *q;
    let exact: Option<ShadowCandidateRow> = conn
        .query_row(
            "SELECT candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                    first_session_id, last_session_id, hit_count, promoted_mutation_id,
                    created_at, updated_at, expires_at
             FROM shadow_rule_candidates
             WHERE namespace = ?1 AND dedup_hash = ?2 AND expires_at > ?3",
            params![namespace, dedup_hash, now_iso],
            map_shadow_row,
        )
        .optional()?;

    let mut stale_exact_id: Option<String> = None;
    let mut skip_exact_id: Option<String> = None;
    // Exact `dedup_hash` hits on a live already-promoted row intentionally short-circuit
    // immediately (aligned with pre-embed `shadow_dup` in `ugate/ingest.rs`) to prevent
    // duplicate promotions of an already-live canonical rule. Otherwise, unit-compatible cosine
    // matches (`unit_params_conflict == false`) rank strictly by precedence tier (`ADR-20261219-DF5688` §1;
    // higher wins, tie-break by cosine DESC then candidate_id ASC):
    // 3: unpromoted verified Verbatim
    // 2: unpromoted unverified Verbatim
    // 1: unpromoted verified Variant (distinct verified sessions only; unverified callers,
    //    unverified rows, and same-session variants are excluded so variants never shadow
    //    eligible distinct-session siblings or live Verbatim rows)
    // 0: live already-promoted Verbatim (Variant hits on live promoted rows are excluded so they
    //    insert as independent sibling rows per `ADR-20261219-DF5688` §2)
    let mut best: Option<(u8, ShadowCandidateRow, f32, bool)> = None;

    if let Some(row) = exact {
        if let Some(ref mid) = row.promoted_mutation_id {
            if is_shadow_promotion_live(conn, namespace, mid)? {
                return Ok(ShadowMatchLookup {
                    matched: Some(MatchedShadowCandidate {
                        row,
                        cosine: 1.0f32,
                        is_exact_or_verbatim: true,
                    }),
                    stale_exact_id: None,
                    q8_decode_skips: 0,
                });
            }
            // Non-live exact tombstone: do NOT short-circuit before scanning live candidates;
            // retain its ID strictly for quota-checked in-place overwrite if no live row matches.
            stale_exact_id = Some(row.candidate_id);
        } else if !is_unverified_shadow_session_id(&row.first_session_id) {
            // Tier-3 verified unpromoted Exact match cannot be outranked.
            return Ok(ShadowMatchLookup {
                matched: Some(MatchedShadowCandidate {
                    row,
                    cosine: 1.0f32,
                    is_exact_or_verbatim: true,
                }),
                stale_exact_id: None,
                q8_decode_skips: 0,
            });
        } else {
            // Tier-2 unverified unpromoted Exact match: seed `best` at Tier 2 and continue scanning
            // so any Tier-3 verified unpromoted `Verbatim` sibling still outranks it.
            skip_exact_id = Some(row.candidate_id.clone());
            best = Some((2u8, row, 1.0f32, true));
        }
    }

    let incoming_units = extract_canonical_unit_params(incoming_text);
    let incoming_canon = canonicalize_units_for_verbatim_eq(incoming_text);
    let active_rows =
        list_shadow_candidates(conn, namespace, Some(now_iso), SHADOW_MAX_ROWS_PER_NAMESPACE)?;
    let mut q8_decode_skips = 0usize;
    for row in active_rows {
        if stale_exact_id.as_deref() == Some(row.candidate_id.as_str())
            || skip_exact_id.as_deref() == Some(row.candidate_id.as_str())
        {
            continue;
        }
        if let Some(ref mid) = row.promoted_mutation_id
            && !is_shadow_promotion_live(conn, namespace, mid)?
        {
            continue;
        }
        let Some(decoded) = decode_embedding_q8(&row.embedding_q8, embedding_f32.len()) else {
            q8_decode_skips = q8_decode_skips.saturating_add(1);
            continue;
        };
        let cos = cosine_similarity(embedding_f32, &decoded);
        if !cos.is_finite() || cos < SHADOW_CORROBORATION_COSINE_THRESHOLD {
            continue;
        }
        let row_units = extract_canonical_unit_params(&row.text);
        if unit_params_conflict(&row_units, &incoming_units) {
            // `UnitConflict` (`ADR-20261219-DF5688` §1): excluded from corroboration matching.
            continue;
        }
        let is_verbatim = canonicalize_units_for_verbatim_eq(&row.text) == incoming_canon;
        let row_unverified = is_unverified_shadow_session_id(&row.first_session_id);
        if !is_verbatim {
            // Exclude non-verbatim `Variant` matches on:
            // - unverified callers or unverified stored rows (`ADR-20261219-BF757B` §2);
            // - live already-promoted rows (`ADR-20261219-DF5688` §2 — insert independent sibling);
            // - same-session rows (`ADR-20261219-DF5688` §1 — self-correction inserts independently
            //   and must not shadow an eligible distinct-session `Variant` row).
            if incoming_unverified
                || row_unverified
                || row.promoted_mutation_id.is_some()
                || row.first_session_id == effective_session_id
                || row.last_session_id == effective_session_id
            {
                continue;
            }
        }
        let tier = if row.promoted_mutation_id.is_some() {
            0u8
        } else if is_verbatim && !row_unverified {
            3u8
        } else if is_verbatim {
            2u8
        } else {
            1u8
        };
        let replace = match best.as_ref() {
            None => true,
            Some((best_tier, best_row, best_cos, _)) => {
                tier > *best_tier
                    || (tier == *best_tier
                        && (cos > *best_cos
                            || (cos == *best_cos && row.candidate_id < best_row.candidate_id)))
            }
        };
        if replace {
            best = Some((tier, row, cos, is_verbatim));
        }
    }

    Ok(ShadowMatchLookup {
        matched: best.map(|(_, row, cosine, is_exact_or_verbatim)| MatchedShadowCandidate {
            row,
            cosine,
            is_exact_or_verbatim,
        }),
        stale_exact_id,
        q8_decode_skips,
    })
}
