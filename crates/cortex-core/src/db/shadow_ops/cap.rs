//! Per-session uncorroborated quota (`32`) and namespace row-cap (`256`) eviction logic for
//! `shadow_rule_candidates` (`ADR-0009` §2, `ADR-20261219-DF5688` §1 & §3).

#![forbid(unsafe_code)]

use super::live::is_shadow_promotion_live;
use crate::db::shadow_ops::canonicalize_shadow_utc_iso;
use crate::schema_v5::{
    SHADOW_MAX_ROWS_PER_NAMESPACE, SHADOW_MAX_UNCORROBORATED_PER_SESSION,
    SHADOW_PROMOTE_HIT_THRESHOLD,
};
use crate::ugate::session_provenance::is_unverified_shadow_session_id;
use rusqlite::{Connection, params};

fn canonicalize_row_ts_for_cmp(raw: &str) -> String {
    canonicalize_shadow_utc_iso(raw).unwrap_or_else(|_| raw.to_string())
}

#[inline]
fn normalize_score_for_cmp(score: f64) -> f64 {
    if score.is_nan() {
        f64::NEG_INFINITY
    } else if score == 0.0 {
        0.0
    } else {
        score
    }
}

/// Returns `true` iff newcomer `(new_now, new_score)` strictly outranks an existing row's
/// canonical `(row_canon_updated_at, row_score)` (used by the per-session uncorroborated quota).
fn newcomer_strictly_outranks_row(
    new_now: &str,
    new_score: f64,
    row_canon_updated_at: &str,
    row_score: f64,
) -> bool {
    match new_now.cmp(row_canon_updated_at) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => new_score.total_cmp(&row_score) == std::cmp::Ordering::Greater,
    }
}

/// Returns `true` iff an existing unprotected row's canonical `(row_canon_updated_at, row_score)`
/// ranks strictly ahead of newcomer `(new_now, new_score)` (used by the namespace 256-row cap).
fn row_strictly_outranks_newcomer(
    row_canon_updated_at: &str,
    row_score: f64,
    new_now: &str,
    new_score: f64,
) -> bool {
    match row_canon_updated_at.cmp(new_now) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => row_score.total_cmp(&new_score) == std::cmp::Ordering::Greater,
    }
}

/// Namespace 256-row cap eviction tier (lower tier is evicted first):
/// - `NonLivePromoted` (0): terminal/stale/absent promoted tombstone — unprotected and bypasses
///   `row_strictly_outranks_newcomer` so dead tombstones never block live newcomers.
/// - `Unpromoted` (1): live unpromoted candidate — evictable only when not strictly ahead of newcomer.
/// - `Protected` (2): live promoted row or verified corroborated (`hit_count >= 2`) unpromoted row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EvictionTier {
    NonLivePromoted = 0,
    Unpromoted = 1,
    Protected = 2,
}

struct CapRowMeta {
    candidate_id: String,
    first_session_id: String,
    eviction_tier: EvictionTier,
    canon_updated_at: String,
    decision_score: f64,
}

fn load_namespace_cap_rows(
    conn: &Connection,
    namespace: &str,
    protected_candidate_id: Option<&str>,
) -> rusqlite::Result<Vec<CapRowMeta>> {
    let mut stmt = conn.prepare(
        "SELECT candidate_id, first_session_id, hit_count,
                promoted_mutation_id, updated_at, decision_score
         FROM shadow_rule_candidates
         WHERE namespace = ?1",
    )?;
    let raw_rows: Vec<(String, String, i64, Option<String>, String, f64)> = stmt
        .query_map(params![namespace], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);

    let mut rows: Vec<CapRowMeta> = Vec::with_capacity(raw_rows.len());
    for (candidate_id, first_session_id, hit_count, promoted_mid, updated_at, score) in raw_rows {
        let eviction_tier = if protected_candidate_id == Some(candidate_id.as_str()) {
            EvictionTier::Protected
        } else {
            match promoted_mid.as_deref() {
                Some(mid) => {
                    if is_shadow_promotion_live(conn, namespace, mid)? {
                        EvictionTier::Protected
                    } else {
                        EvictionTier::NonLivePromoted
                    }
                }
                None => {
                    if !is_unverified_shadow_session_id(&first_session_id)
                        && hit_count >= SHADOW_PROMOTE_HIT_THRESHOLD
                    {
                        EvictionTier::Protected
                    } else {
                        EvictionTier::Unpromoted
                    }
                }
            }
        };
        rows.push(CapRowMeta {
            candidate_id,
            first_session_id,
            eviction_tier,
            canon_updated_at: canonicalize_row_ts_for_cmp(&updated_at),
            decision_score: normalize_score_for_cmp(score),
        });
    }
    Ok(rows)
}

/// Enforce the per-session uncorroborated quota (`32`) and namespace row cap (`256`) using a
/// single namespace scan and canonical UTC timestamp + normalized score ordering (immune to
/// legacy `.nnnnnnnnnZ` / space-separated ASCII collation drift).
///
/// When `recycling_candidate_id` is `Some(id)`, that existing row will be overwritten in place
/// (zero net increase against the 256-row namespace cap) while still enforcing the 32-row
/// per-session uncorroborated quota for `session_id` (grouping all unverified sentinel rows
/// together under the shared unverified quota). When `protected_candidate_id` is `Some(id)`,
/// that matched candidate is transiently classified as `EvictionTier::Protected` so inserting a
/// corroborating variant sibling never self-evicts its primary row.
///
/// Returns `Ok(true)` when room is available (evicting only after both caps validate: strictly
/// weaker own rows at the 32-row per-session quota, and unprotected non-strictly-higher-ranked
/// rows at the 256-row namespace cap), or `Ok(false)` when the insert must be skipped
/// (`ShadowUpsertOutcome::SkippedCapFull`) with zero rows deleted.
pub(super) fn enforce_namespace_row_cap(
    conn: &Connection,
    namespace: &str,
    session_id: &str,
    canon_now: &str,
    decision_score: f64,
    recycling_candidate_id: Option<&str>,
    protected_candidate_id: Option<&str>,
) -> rusqlite::Result<bool> {
    let new_score = normalize_score_for_cmp(decision_score);
    let session_is_unverified = is_unverified_shadow_session_id(session_id);
    let rows = load_namespace_cap_rows(conn, namespace, protected_candidate_id)?;

    let mut evicted = vec![false; rows.len()];
    let mut evicted_count = 0usize;

    let mut own_indices: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            recycling_candidate_id != Some(r.candidate_id.as_str())
                && r.eviction_tier == EvictionTier::Unpromoted
                && if session_is_unverified {
                    is_unverified_shadow_session_id(&r.first_session_id)
                } else {
                    r.first_session_id == session_id
                }
        })
        .map(|(i, _)| i)
        .collect();
    if own_indices.len() >= SHADOW_MAX_UNCORROBORATED_PER_SESSION {
        own_indices.sort_by(|&a, &b| {
            let (ra, rb) = (&rows[a], &rows[b]);
            ra.canon_updated_at
                .cmp(&rb.canon_updated_at)
                .then_with(|| ra.decision_score.total_cmp(&rb.decision_score))
                .then_with(|| ra.candidate_id.cmp(&rb.candidate_id))
        });
        let need_own = own_indices.len() - SHADOW_MAX_UNCORROBORATED_PER_SESSION + 1;
        for &idx in &own_indices[..need_own] {
            let r = &rows[idx];
            if !newcomer_strictly_outranks_row(
                canon_now,
                new_score,
                &r.canon_updated_at,
                r.decision_score,
            ) {
                return Ok(false);
            }
            evicted[idx] = true;
            evicted_count += 1;
        }
    }

    let recycling_in_table = recycling_candidate_id
        .is_some_and(|rid| rows.iter().any(|r| r.candidate_id == rid));
    let remaining_after_own = rows
        .len()
        .saturating_sub(evicted_count)
        .saturating_sub(usize::from(recycling_in_table));
    if remaining_after_own >= SHADOW_MAX_ROWS_PER_NAMESPACE {
        let mut rem_indices: Vec<usize> = (0..rows.len())
            .filter(|&i| !evicted[i] && recycling_candidate_id != Some(rows[i].candidate_id.as_str()))
            .collect();
        rem_indices.sort_by(|&a, &b| {
            let (ra, rb) = (&rows[a], &rows[b]);
            ra.eviction_tier
                .cmp(&rb.eviction_tier)
                .then_with(|| ra.canon_updated_at.cmp(&rb.canon_updated_at))
                .then_with(|| ra.decision_score.total_cmp(&rb.decision_score))
                .then_with(|| ra.candidate_id.cmp(&rb.candidate_id))
        });
        let need_ns = remaining_after_own - SHADOW_MAX_ROWS_PER_NAMESPACE + 1;
        if rem_indices.len() < need_ns {
            return Ok(false);
        }
        for &idx in &rem_indices[..need_ns] {
            let r = &rows[idx];
            match r.eviction_tier {
                EvictionTier::Protected => return Ok(false),
                EvictionTier::NonLivePromoted => {
                    // Dead/terminal tombstones are unconditionally evictable regardless of
                    // timestamp or score so they can never starve live newcomers (`SkippedCapFull`).
                }
                EvictionTier::Unpromoted => {
                    if row_strictly_outranks_newcomer(
                        &r.canon_updated_at,
                        r.decision_score,
                        canon_now,
                        new_score,
                    ) {
                        return Ok(false);
                    }
                }
            }
            evicted[idx] = true;
        }
    }

    for (idx, r) in rows.iter().enumerate() {
        if evicted[idx] {
            conn.execute(
                "DELETE FROM shadow_rule_candidates WHERE candidate_id = ?1 AND namespace = ?2",
                params![r.candidate_id, namespace],
            )?;
        }
    }
    Ok(true)
}
