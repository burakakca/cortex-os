//! Exact-hash and Q8-cosine candidate selection for `shadow_rule_candidates`
//! (`ADR-20261219-BF757B` §2–§3, `ADR-20261219-DF5688` §1).

#![forbid(unsafe_code)]

use super::evidence::hash_shadow_variant_session_tag;
use super::live::is_shadow_promotion_live;
use super::{
    ShadowCandidateRow, decode_embedding_q8, decode_embedding_q8_any_dim, list_shadow_candidates,
    map_shadow_row,
};
use crate::schema_v5::{SHADOW_CORROBORATION_COSINE_THRESHOLD, SHADOW_MAX_ROWS_PER_NAMESPACE};
use crate::tensor::cosine_similarity;
use crate::ugate::session_provenance::is_unverified_shadow_session_id;
use crate::ugate::units::{
    CanonicalUnitParam, canonicalize_units_for_verbatim_eq, extract_canonical_unit_params,
    unit_params_conflict,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{HashMap, HashSet};

/// Sanitized corroborating non-verbatim sibling metadata computed in memory from stored `Q8_0`
/// embeddings (`ADR-20261227-E037AA`). Omits raw session IDs in favor of a pre-hashed 12-hex
/// `BLAKE3` session tag.
#[derive(Debug, Clone, PartialEq)]
pub struct ShadowVariantSiblingRow {
    pub candidate_id: String,
    pub text: String,
    pub cosine: f32,
    pub session_tag: String,
    pub dedup_hash: String,
}

/// Zero-model same-namespace corroboration summary for an active unpromoted shadow candidate.
#[derive(Debug, Clone, PartialEq)]
pub struct ShadowCorroborationSummary {
    pub effective_hits: i64,
    pub variant_siblings: Vec<ShadowVariantSiblingRow>,
}

struct PreparedShadowRow<'a> {
    row: &'a ShadowCandidateRow,
    verified: bool,
    embedding: Option<Vec<f32>>,
    units: Vec<CanonicalUnitParam>,
    canon_verbatim: String,
    verified_sessions: Vec<&'a str>,
}

fn collect_verified_row_sessions(row: &ShadowCandidateRow) -> Vec<&str> {
    let mut out = Vec::with_capacity(2);
    for raw in [row.first_session_id.as_str(), row.last_session_id.as_str()] {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && !is_unverified_shadow_session_id(trimmed)
            && !out.contains(&trimmed)
        {
            out.push(trimmed);
        }
    }
    out
}

fn prepare_unpromoted_shadow_rows(rows: &[ShadowCandidateRow]) -> Vec<PreparedShadowRow<'_>> {
    rows.iter()
        .map(|row| {
            let unpromoted = row.promoted_mutation_id.is_none();
            let verified = unpromoted
                && !row.first_session_id.trim().is_empty()
                && !is_unverified_shadow_session_id(&row.first_session_id);
            let embedding = verified
                .then(|| decode_embedding_q8_any_dim(&row.embedding_q8))
                .flatten();
            let units = if verified {
                extract_canonical_unit_params(&row.text)
            } else {
                Vec::new()
            };
            let canon_verbatim = if verified {
                canonicalize_units_for_verbatim_eq(&row.text)
            } else {
                String::new()
            };
            let verified_sessions = if verified {
                collect_verified_row_sessions(row)
            } else {
                Vec::new()
            };
            PreparedShadowRow {
                row,
                verified,
                embedding,
                units,
                canon_verbatim,
                verified_sessions,
            }
        })
        .collect()
}

/// Compute same-namespace zero-model `effective_hits` and ranked non-verbatim `variant_siblings`
/// across active unpromoted `shadow_rule_candidates` using stored `embedding_q8` blobs
/// (`ADR-20261227-E037AA`). Strictly skips cross-namespace pairs, promoted rows, unverified rows,
/// same-session pairs, malformed/mismatched embeddings, and `unit_params_conflict` pairs.
pub fn compute_shadow_corroboration_map(
    unpromoted_rows: &[ShadowCandidateRow],
) -> HashMap<String, ShadowCorroborationSummary> {
    let prepared = prepare_unpromoted_shadow_rows(unpromoted_rows);
    let mut out: HashMap<String, ShadowCorroborationSummary> =
        HashMap::with_capacity(prepared.len());

    for (i, target) in prepared.iter().enumerate() {
        let mut extra_sessions: HashSet<&str> = HashSet::new();
        let mut variant_siblings: Vec<ShadowVariantSiblingRow> = Vec::new();

        if target.verified
            && let Some(ref target_emb) = target.embedding
        {
            for (j, other) in prepared.iter().enumerate() {
                if i == j
                    || !other.verified
                    || other.row.namespace != target.row.namespace
                    || other.row.candidate_id == target.row.candidate_id
                {
                    continue;
                }
                let Some(ref other_emb) = other.embedding else {
                    continue;
                };
                if other_emb.len() != target_emb.len() {
                    continue;
                }
                let cos = cosine_similarity(target_emb, other_emb);
                if !cos.is_finite() || cos < SHADOW_CORROBORATION_COSINE_THRESHOLD {
                    continue;
                }
                if unit_params_conflict(&target.units, &other.units) {
                    continue;
                }
                // Identify distinct verified sessions on `other` absent from `target`'s stored slots.
                // Prefer `other.first_session_id` (immutable for verified rows) for deterministic
                // `SHADOW-VARIANT` session tagging, falling back to `last_session_id` on overlap.
                let mut distinct_tag_session: Option<&str> = None;
                for &sess in &other.verified_sessions {
                    if !target.verified_sessions.contains(&sess) {
                        extra_sessions.insert(sess);
                        distinct_tag_session.get_or_insert(sess);
                    }
                }
                let Some(tag_sess) = distinct_tag_session else {
                    continue;
                };
                if other.canon_verbatim != target.canon_verbatim {
                    variant_siblings.push(ShadowVariantSiblingRow {
                        candidate_id: other.row.candidate_id.clone(),
                        text: other.row.text.clone(),
                        cosine: cos,
                        session_tag: hash_shadow_variant_session_tag(tag_sess),
                        dedup_hash: other.row.dedup_hash.clone(),
                    });
                }
            }
        }

        variant_siblings.sort_by(|a, b| {
            b.cosine
                .total_cmp(&a.cosine)
                .then_with(|| a.candidate_id.cmp(&b.candidate_id))
        });
        let effective_hits = target
            .row
            .hit_count
            .saturating_add(extra_sessions.len() as i64);
        out.insert(
            target.row.candidate_id.clone(),
            ShadowCorroborationSummary {
                effective_hits,
                variant_siblings,
            },
        );
    }

    out
}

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
