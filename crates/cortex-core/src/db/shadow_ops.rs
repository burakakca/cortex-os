//! Tier-2 `shadow_rule_candidates` corroboration buffer operations (`ADR-0009` §2,
//! `ADR-20261219-BF757B`, `ADR-20261219-DF5688`).
//!
//! Enforces strict verified-namespace isolation (`security-stride #1`), `AC-06.1` subagent
//! quarantine (`is_subagent || origin_trace_id.is_some()` never inserts, increments `hit_count`,
//! or triggers promotion), `256` active rows/namespace cap, `14`-day TTL pruning with live-`PENDING`
//! refresh, and calibrated cross-session corroboration (`cos >= 0.93`, `hit_count >= 2` ->
//! `PROVISIONAL` + `local_only` node + `PENDING` `PROMOTE_TEACH_RULE` mutation).

#![forbid(unsafe_code)]

mod cap;
mod codec;
pub mod cooldown;
mod evidence;
mod live;
mod matching;
mod promote;

use self::cap::enforce_namespace_row_cap;
use self::codec::compute_shadow_expires_at;
pub(crate) use self::codec::{deterministic_shadow_id, sanitize_reason_flag_value};
pub use self::codec::{canonicalize_shadow_utc_iso, decode_embedding_q8, encode_embedding_q8};
pub use self::cooldown::{
    PriorLifecycleVerdict, RecentRejectedProvisionalNode, RejectedBodyEmbeddingCache,
    SHADOW_RECENT_REJECTED_SCAN_LIMIT, SHADOW_REJECTION_COOLDOWN_DAYS,
    SHADOW_REJECTION_COOLDOWN_SECS, SemanticRejectedMatch, ShadowSemanticScanState,
    ShadowUpsertCheckedOutcome, UGateIngestGuard, deterministic_lifecycle_uids,
    is_shadow_cooldown_scan_deferred_error, list_recent_rejected_provisional_nodes,
    preview_shadow_promotion_candidate, resolve_prior_lifecycle_in_tx,
    scan_semantic_rejected_matches_out_of_lock,
};
use self::live::is_shadow_promotion_live_pending;
pub use self::live::{
    count_expired_shadow_candidates, is_shadow_promotion_live, prune_expired_shadow_candidates,
};
use self::matching::{MatchedShadowCandidate, ShadowMatchQuery, find_exact_or_cosine_match};
use self::promote::{PromoteMatchedParams, promote_matched_shadow_candidate_in_tx};
pub use self::promote::stage_shadow_promotion;
use crate::db::migrations::msg_err_to_sqlite;
use crate::schema_v5::{SHADOW_MAX_ROWS_PER_NAMESPACE, SHADOW_PROMOTE_HIT_THRESHOLD};
use crate::ugate::session_provenance::{
    UNVERIFIED_CLI_TEXT_SESSION_ID, is_unverified_shadow_session_id,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

/// Primary BLAKE3 domain used to derive deterministic `PROV-SHADOW-*` / `HITL-SHADOW-*` IDs.
pub const SHADOW_PROMOTE_DOMAIN: &str = "shadow-promote-v1";
/// Legacy consolidate BLAKE3 domain checked alongside generation 0 so ingest and consolidate converge.
pub const SHADOW_CONSOLIDATE_LEGACY_DOMAIN: &str = "shadow-consolidate-stage-v1";
/// Maximum re-proposal generation suffix (`0..=MAX_SHADOW_GENERATIONS`) for deterministic shadow promotion.
pub const MAX_SHADOW_GENERATIONS: u32 = 8;

/// Input to [`stage_shadow_promotion`] for idempotent, lifecycle-aware Tier-1 promotion staging.
#[derive(Debug, Clone)]
pub struct ShadowPromotionRequest<'a> {
    pub namespace: &'a str,
    pub dedup_hash: &'a str,
    pub text: &'a str,
    pub model_id: &'a str,
    pub actor: &'a str,
    pub reason: &'a str,
    pub related_candidates_json: Option<&'a str>,
    pub now_iso: &'a str,
}

/// Outcome of [`stage_shadow_promotion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShadowPromotionResult {
    /// Inserted a fresh `PROVISIONAL` + `local_only` node and `PENDING` `PROMOTE_TEACH_RULE` mutation.
    Created {
        node_uid: String,
        mutation_id: String,
        generation: u32,
    },
    /// Found an active `PROVISIONAL` node in this dedup family that already has a live `PENDING` mutation.
    ExistingPending {
        node_uid: String,
        mutation_id: String,
    },
    /// Found an active `HUMAN_VERIFIED` or `CONSTITUTIONAL` node in this dedup family; no re-proposal needed.
    AlreadyVerified {
        node_uid: String,
        approved_mutation_id: Option<String>,
    },
    /// Every generation slot (`0..=MAX_SHADOW_GENERATIONS`) has already been consumed; safe no-op.
    Exhausted,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowCandidateRow {
    pub candidate_id: String,
    pub namespace: String,
    pub dedup_hash: String,
    pub text: String,
    pub decision_score: f64,
    pub embedding_q8: Vec<u8>,
    pub first_session_id: String,
    pub last_session_id: String,
    pub hit_count: i64,
    pub promoted_mutation_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub expires_at: String,
}

/// Review evidence entry serialized into `pending_hitl_mutations.related_candidates_json`
/// for shadow-corroborated and conflict-escalated promotions (`ADR-0009` §3.1,
/// `ADR-20261219-DF5688` §1–§2).
///
/// Keeps `RelatedRuleCandidate` source-compatible for existing callers while optionally tagging
/// governance-critical evidence kinds (`"shadow_variant"`, `"prior_rejection"`,
/// `"prior_deprecation"`, `"related_pending"`, `"constitutional"`) and sibling `mutation_id`s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowRelatedEvidence {
    pub uid: String,
    pub title: String,
    pub cosine: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ShadowUpsertInput<'a> {
    pub namespace: &'a str,
    pub dedup_hash: &'a str,
    pub text: &'a str,
    pub decision_score: f64,
    pub embedding_f32: &'a [f32],
    pub session_id: &'a str,
    pub is_subagent: bool,
    pub origin_trace_id: Option<&'a str>,
    pub model_id: &'a str,
    pub now_iso: &'a str,
    /// Optional ingestion provenance label recorded as `source=<label>` in the promotion reason.
    pub source: Option<&'a str>,
    /// Nearby live `HUMAN_VERIFIED` (`kind: None`) and `CONSTITUTIONAL` (`kind: Some("constitutional")`)
    /// rules serialized into `pending_hitl_mutations.related_candidates_json` when promoted.
    pub related_verified: &'a [ShadowRelatedEvidence],
    /// Top nearby `CONSTITUTIONAL` neighbour UID (`s_hat >= 0.65`, non-verbatim) surfaced as
    /// `constitutional_conflict=<uid>` in the promotion reason for pre-PIN reviewer warning.
    pub constitutional_conflict_uid: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ShadowUpsertOutcome {
    /// Blocked fail-closed under `AC-06.1` (`is_subagent == true` or `origin_trace_id.is_some()`).
    SubagentQuarantined,
    /// Newly staged into `shadow_rule_candidates` with `hit_count = 1`.
    Inserted { candidate_id: String },
    /// Matched an existing active row within the SAME session (no `hit_count` increment).
    DuplicateSameSession { candidate_id: String, hit_count: i64, cosine: f32 },
    /// Corroborated from a distinct primary session (`hit_count` incremented), already promoted
    /// previously or below promotion threshold.
    Corroborated {
        candidate_id: String,
        hit_count: i64,
        cosine: f32,
        already_promoted_mutation_id: Option<String>,
    },
    /// Cross-session corroboration reached `hit_count >= 2` on an unpromoted candidate:
    /// atomically created `PROVISIONAL` + `local_only` node + `PENDING` `PROMOTE_TEACH_RULE`.
    PromotedToHitl {
        candidate_id: String,
        hit_count: i64,
        cosine: f32,
        node_uid: String,
        mutation_id: String,
    },
    /// Insert skipped without eviction because either the per-session uncorroborated quota (`32`)
    /// or the namespace row cap (`256`) is full with protected or higher-ranked candidates.
    SkippedCapFull,
}

pub(super) fn map_shadow_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ShadowCandidateRow> {
    Ok(ShadowCandidateRow {
        candidate_id: row.get(0)?,
        namespace: row.get(1)?,
        dedup_hash: row.get(2)?,
        text: row.get(3)?,
        decision_score: row.get(4)?,
        embedding_q8: row.get(5)?,
        first_session_id: row.get(6)?,
        last_session_id: row.get(7)?,
        hit_count: row.get(8)?,
        promoted_mutation_id: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
        expires_at: row.get(12)?,
    })
}

/// Look up a single shadow rule candidate strictly scoped to verified `namespace`.
pub fn get_shadow_candidate_by_namespace_and_id(
    conn: &Connection,
    namespace: &str,
    candidate_id: &str,
) -> rusqlite::Result<Option<ShadowCandidateRow>> {
    let ns = namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite(
            "NAMESPACE_BOLA_DENIED: get_shadow_candidate_by_namespace_and_id requires verified non-empty namespace",
        ));
    }
    conn.query_row(
        "SELECT candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                first_session_id, last_session_id, hit_count, promoted_mutation_id,
                created_at, updated_at, expires_at
         FROM shadow_rule_candidates
         WHERE candidate_id = ?1 AND namespace = ?2",
        params![candidate_id, ns],
        map_shadow_row,
    )
    .optional()
}

/// Look up an active, unpromoted shadow rule candidate strictly scoped to verified `namespace`
/// (`promoted_mutation_id IS NULL AND expires_at > canon_now`).
pub fn get_unpromoted_active_shadow_candidate_by_id(
    conn: &Connection,
    namespace: &str,
    candidate_id: &str,
    now_iso: &str,
) -> rusqlite::Result<Option<ShadowCandidateRow>> {
    let ns = namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite(
            "NAMESPACE_BOLA_DENIED: get_unpromoted_active_shadow_candidate_by_id requires verified non-empty namespace",
        ));
    }
    let canon_now = canonicalize_shadow_utc_iso(now_iso)?;
    conn.query_row(
        "SELECT candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                first_session_id, last_session_id, hit_count, promoted_mutation_id,
                created_at, updated_at, expires_at
         FROM shadow_rule_candidates
         WHERE candidate_id = ?1 AND namespace = ?2
           AND promoted_mutation_id IS NULL AND expires_at > ?3",
        params![candidate_id, ns, canon_now],
        map_shadow_row,
    )
    .optional()
}

/// List shadow rule candidates strictly scoped to verified `namespace`.
/// When `now_iso` is `Some(ts)`, excludes expired rows (`expires_at <= ts`).
pub fn list_shadow_candidates(
    conn: &Connection,
    namespace: &str,
    now_iso: Option<&str>,
    limit: usize,
) -> rusqlite::Result<Vec<ShadowCandidateRow>> {
    let ns = namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite("NAMESPACE_BOLA_DENIED: list_shadow_candidates requires verified non-empty namespace"));
    }
    if limit == 0 {
        return Ok(Vec::new());
    }
    let cap = limit.min(SHADOW_MAX_ROWS_PER_NAMESPACE) as i64;
    if let Some(ts) = now_iso {
        let canon_ts = canonicalize_shadow_utc_iso(ts)?;
        let mut stmt = conn.prepare(
            "SELECT candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                    first_session_id, last_session_id, hit_count, promoted_mutation_id,
                    created_at, updated_at, expires_at
             FROM shadow_rule_candidates
             WHERE namespace = ?1 AND expires_at > ?2
             ORDER BY hit_count DESC, decision_score DESC, updated_at DESC, candidate_id ASC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![ns, canon_ts, cap], map_shadow_row)?;
        rows.collect()
    } else {
        let mut stmt = conn.prepare(
            "SELECT candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                    first_session_id, last_session_id, hit_count, promoted_mutation_id,
                    created_at, updated_at, expires_at
             FROM shadow_rule_candidates
             WHERE namespace = ?1
             ORDER BY hit_count DESC, decision_score DESC, updated_at DESC, candidate_id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![ns, cap], map_shadow_row)?;
        rows.collect()
    }
}

/// Atomically stage or corroborate a passive rule candidate inside `shadow_rule_candidates`
/// (`ADR-0009` §2, `AC-06.1` subagent quarantine, `32` uncorroborated rows/session quota,
/// `256` rows/ns cap, `14`-day TTL).
pub fn upsert_or_corroborate_shadow_candidate(
    conn: &Connection,
    input: &ShadowUpsertInput<'_>,
) -> rusqlite::Result<ShadowUpsertOutcome> {
    upsert_or_corroborate_shadow_candidate_with_stats(conn, input).map(|(outcome, _)| outcome)
}

/// Same as [`upsert_or_corroborate_shadow_candidate`], also returning the number of active
/// shadow candidates skipped during Q8 cosine matching due to embedding dimension mismatch.
pub fn upsert_or_corroborate_shadow_candidate_with_stats(
    conn: &Connection,
    input: &ShadowUpsertInput<'_>,
) -> rusqlite::Result<(ShadowUpsertOutcome, usize)> {
    match upsert_or_corroborate_shadow_candidate_checked(
        conn,
        input,
        ShadowSemanticScanState::DeterministicOnly,
    )? {
        ShadowUpsertCheckedOutcome::Done(outcome, q8_skips) => Ok((outcome, q8_skips)),
        ShadowUpsertCheckedOutcome::NeedsSemanticScan { .. } => {
            unreachable!("DeterministicOnly never requests semantic rescan")
        }
    }
}

/// Internal insertion policy controlling whether novel uncorroborated rows may be created
/// when a single text block exceeds the per-block shadow insertion budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShadowInsertPolicy {
    /// Permit corroboration, duplicate suppression, and novel row insertion/recycling.
    AllowNovelInsert,
    /// Permit existing-row matching (`DuplicateSameSession`, `Corroborated`, `PromotedToHitl`,
    /// and in-place verified adoption), returning `SkippedCapFull` instead of inserting a new row
    /// or recycling a stale tombstone.
    CorroborateExistingOnly,
}

/// Lifecycle-aware shadow corroboration entrypoint supporting out-of-lock neural semantic
/// rejection checks (`ADR-20261219-FAACBC` §2–§3) without ever running model inference inside
/// SQLite write locks.
pub fn upsert_or_corroborate_shadow_candidate_checked(
    conn: &Connection,
    input: &ShadowUpsertInput<'_>,
    scan_state: ShadowSemanticScanState<'_>,
) -> rusqlite::Result<ShadowUpsertCheckedOutcome> {
    upsert_or_corroborate_shadow_candidate_checked_with_policy(
        conn,
        input,
        scan_state,
        ShadowInsertPolicy::AllowNovelInsert,
    )
}

pub(crate) fn upsert_or_corroborate_shadow_candidate_checked_with_policy(
    conn: &Connection,
    input: &ShadowUpsertInput<'_>,
    scan_state: ShadowSemanticScanState<'_>,
    insert_policy: ShadowInsertPolicy,
) -> rusqlite::Result<ShadowUpsertCheckedOutcome> {
    let ns = input.namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite("NAMESPACE_BOLA_DENIED: shadow candidate requires verified non-empty namespace"));
    }
    let (dedup_hash, text, session_id) = (input.dedup_hash.trim(), input.text.trim(), input.session_id.trim());
    if dedup_hash.is_empty() || text.is_empty() || session_id.is_empty() || !input.decision_score.is_finite() {
        return Err(msg_err_to_sqlite("INVALID_SHADOW_CANDIDATE: non-empty dedup_hash/text/session_id and finite score required"));
    }
    if input.is_subagent || input.origin_trace_id.map(str::trim).filter(|s| !s.is_empty()).is_some() {
        return Ok(ShadowUpsertCheckedOutcome::Done(
            ShadowUpsertOutcome::SubagentQuarantined,
            0,
        ));
    }

    let incoming_unverified = is_unverified_shadow_session_id(input.session_id);
    let effective_session_id = if incoming_unverified {
        UNVERIFIED_CLI_TEXT_SESSION_ID
    } else {
        session_id
    };

    let embedding_q8 = encode_embedding_q8(input.embedding_f32)?;
    let canon_now = canonicalize_shadow_utc_iso(input.now_iso)?;
    let expires_at = compute_shadow_expires_at(&canon_now)?;
    let use_savepoint = !conn.is_autocommit();
    conn.execute_batch(if use_savepoint { "SAVEPOINT cortex_shadow_upsert;" } else { "BEGIN IMMEDIATE;" })?;

    let tx_res = (|| -> rusqlite::Result<ShadowUpsertCheckedOutcome> {
        let _ = prune_expired_shadow_candidates(conn, Some(ns), &canon_now)?;
        let lookup = find_exact_or_cosine_match(
            conn,
            &ShadowMatchQuery {
                namespace: ns,
                dedup_hash,
                incoming_text: text,
                embedding_f32: input.embedding_f32,
                now_iso: &canon_now,
                effective_session_id,
                incoming_unverified,
            },
        )?;
        let q8_skips = lookup.q8_decode_skips;
        if let Some(MatchedShadowCandidate {
            row: matched,
            cosine,
            is_exact_or_verbatim,
        }) = lookup.matched
        {
            if incoming_unverified {
                if is_exact_or_verbatim {
                    return Ok(ShadowUpsertCheckedOutcome::Done(
                        ShadowUpsertOutcome::DuplicateSameSession {
                            candidate_id: matched.candidate_id,
                            hit_count: matched.hit_count,
                            cosine,
                        },
                        q8_skips,
                    ));
                }
            } else if is_unverified_shadow_session_id(&matched.first_session_id) {
                if !is_exact_or_verbatim {
                } else if matched.promoted_mutation_id.is_some() {
                    return Ok(ShadowUpsertCheckedOutcome::Done(
                        ShadowUpsertOutcome::DuplicateSameSession {
                            candidate_id: matched.candidate_id,
                            hit_count: matched.hit_count,
                            cosine,
                        },
                        q8_skips,
                    ));
                } else {
                    if !enforce_namespace_row_cap(
                        conn,
                        ns,
                        effective_session_id,
                        &canon_now,
                        matched.decision_score,
                        Some(&matched.candidate_id),
                    )? {
                        return Ok(ShadowUpsertCheckedOutcome::Done(
                            ShadowUpsertOutcome::SkippedCapFull,
                            q8_skips,
                        ));
                    }
                    conn.execute(
                        "UPDATE shadow_rule_candidates
                         SET first_session_id = ?3, last_session_id = ?3, hit_count = 1,
                             updated_at = ?4, expires_at = ?5
                         WHERE candidate_id = ?1 AND namespace = ?2",
                        params![
                            matched.candidate_id,
                            ns,
                            effective_session_id,
                            &canon_now,
                            &expires_at
                        ],
                    )?;
                    return Ok(ShadowUpsertCheckedOutcome::Done(
                        ShadowUpsertOutcome::Corroborated {
                            candidate_id: matched.candidate_id,
                            hit_count: 1,
                            cosine,
                            already_promoted_mutation_id: None,
                        },
                        q8_skips,
                    ));
                }
            } else {
                let same_session = matched.first_session_id == effective_session_id
                    || matched.last_session_id == effective_session_id;
                if same_session {
                    if is_exact_or_verbatim {
                        return Ok(ShadowUpsertCheckedOutcome::Done(
                            ShadowUpsertOutcome::DuplicateSameSession {
                                candidate_id: matched.candidate_id,
                                hit_count: matched.hit_count,
                                cosine,
                            },
                            q8_skips,
                        ));
                    }
                } else if !is_exact_or_verbatim && matched.promoted_mutation_id.is_some() {
                } else {
                    let new_hit_count = matched.hit_count.saturating_add(1);
                    if let Some(ref existing_mid) = matched.promoted_mutation_id {
                        let next_exp =
                            if is_shadow_promotion_live_pending(conn, ns, existing_mid)? {
                                &expires_at
                            } else {
                                &matched.expires_at
                            };
                        conn.execute(
                            "UPDATE shadow_rule_candidates
                             SET hit_count = ?3, last_session_id = ?4, updated_at = ?5, expires_at = ?6
                             WHERE candidate_id = ?1 AND namespace = ?2",
                            params![
                                matched.candidate_id,
                                ns,
                                new_hit_count,
                                effective_session_id,
                                &canon_now,
                                next_exp
                            ],
                        )?;
                        return Ok(ShadowUpsertCheckedOutcome::Done(
                            ShadowUpsertOutcome::Corroborated {
                                candidate_id: matched.candidate_id,
                                hit_count: new_hit_count,
                                cosine,
                                already_promoted_mutation_id: matched.promoted_mutation_id,
                            },
                            q8_skips,
                        ));
                    } else if new_hit_count >= SHADOW_PROMOTE_HIT_THRESHOLD {
                        if let Some(done) = promote_matched_shadow_candidate_in_tx(
                            conn,
                            input,
                            scan_state,
                            PromoteMatchedParams {
                                ns,
                                dedup_hash,
                                text,
                                effective_session_id,
                                canon_now: &canon_now,
                                expires_at: &expires_at,
                                matched,
                                cosine,
                                is_exact_or_verbatim,
                                new_hit_count,
                                q8_skips,
                            },
                        )? {
                            return Ok(done);
                        }
                    } else if is_exact_or_verbatim {
                        conn.execute(
                            "UPDATE shadow_rule_candidates
                             SET hit_count = ?3, last_session_id = ?4, updated_at = ?5, expires_at = ?6
                             WHERE candidate_id = ?1 AND namespace = ?2",
                            params![
                                matched.candidate_id,
                                ns,
                                new_hit_count,
                                effective_session_id,
                                &canon_now,
                                &expires_at
                            ],
                        )?;
                        return Ok(ShadowUpsertCheckedOutcome::Done(
                            ShadowUpsertOutcome::Corroborated {
                                candidate_id: matched.candidate_id,
                                hit_count: new_hit_count,
                                cosine,
                                already_promoted_mutation_id: None,
                            },
                            q8_skips,
                        ));
                    }
                }
            }
        }

        if matches!(insert_policy, ShadowInsertPolicy::CorroborateExistingOnly) {
            return Ok(ShadowUpsertCheckedOutcome::Done(
                ShadowUpsertOutcome::SkippedCapFull,
                q8_skips,
            ));
        }

        if !enforce_namespace_row_cap(
            conn,
            ns,
            effective_session_id,
            &canon_now,
            input.decision_score,
            lookup.stale_exact_id.as_deref(),
        )? {
            return Ok(ShadowUpsertCheckedOutcome::Done(
                ShadowUpsertOutcome::SkippedCapFull,
                q8_skips,
            ));
        }
        if let Some(stale_cid) = lookup.stale_exact_id {
            conn.execute(
                "UPDATE shadow_rule_candidates
                 SET text = ?3, decision_score = ?4, embedding_q8 = ?5,
                     first_session_id = ?6, last_session_id = ?6, hit_count = 1,
                     promoted_mutation_id = NULL, created_at = ?7, updated_at = ?7,
                     expires_at = ?8
                 WHERE candidate_id = ?1 AND namespace = ?2",
                params![
                    stale_cid,
                    ns,
                    text,
                    input.decision_score,
                    &embedding_q8,
                    effective_session_id,
                    &canon_now,
                    &expires_at
                ],
            )?;
            return Ok(ShadowUpsertCheckedOutcome::Done(
                ShadowUpsertOutcome::Inserted {
                    candidate_id: stale_cid,
                },
                q8_skips,
            ));
        }
        let id_hex = deterministic_shadow_id("shadow-candidate-v1", ns, dedup_hash);
        let candidate_id = format!("SHAD-{}", &id_hex[..20]);
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1, NULL, ?8, ?8, ?9)",
            params![candidate_id, ns, dedup_hash, text, input.decision_score, embedding_q8, effective_session_id, &canon_now, &expires_at],
        )?;
        Ok(ShadowUpsertCheckedOutcome::Done(
            ShadowUpsertOutcome::Inserted { candidate_id },
            q8_skips,
        ))
    })();

    let rollback_sql = if use_savepoint {
        "ROLLBACK TO SAVEPOINT cortex_shadow_upsert; RELEASE SAVEPOINT cortex_shadow_upsert;"
    } else {
        "ROLLBACK;"
    };
    match tx_res {
        Ok(res @ ShadowUpsertCheckedOutcome::NeedsSemanticScan { .. }) => {
            let _ = conn.execute_batch(rollback_sql);
            Ok(res)
        }
        Ok(outcome) => {
            let commit_sql = if use_savepoint {
                "RELEASE SAVEPOINT cortex_shadow_upsert;"
            } else {
                "COMMIT;"
            };
            if let Err(err) = conn.execute_batch(commit_sql) {
                let _ = conn.execute_batch(rollback_sql);
                return Err(err);
            }
            Ok(outcome)
        }
        Err(err) => {
            let _ = conn.execute_batch(rollback_sql);
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::nodes::{get_node_by_namespace_and_uid, insert_node};
    use crate::db::{SqlitePool, get_hitl_mutation_row};
    use crate::schema::{
        EpistemicStatus, HitlAction, NewNode, NodeType, Reversibility, Sensitivity, StageStatus,
    };
    use crate::schema_v5::SHADOW_MAX_UNCORROBORATED_PER_SESSION;
    use crate::tensor::{cosine_similarity, l2_normalize_in_place};

    fn basis_vec(seed: usize) -> Vec<f32> {
        let mut v = vec![0.0f32; 32];
        v[seed % 32] = 1.0;
        v[(seed * 7 + 3) % 32] += 0.35;
        l2_normalize_in_place(&mut v);
        v
    }

    fn perturbed_high_cos_vec(base: &[f32]) -> Vec<f32> {
        let mut v = base.to_vec();
        v[31] += 0.12;
        l2_normalize_in_place(&mut v);
        v
    }

    #[test]
    fn shadow_cross_session_corroboration_promotes_atomically_and_same_session_never_escalates() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");

        let v1 = basis_vec(2);
        let v2 = perturbed_high_cos_vec(&v1);
        assert!(cosine_similarity(&v1, &v2) >= 0.95);

        let out1 = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:team-a",
                dedup_hash: "hash-sql-1",
                text: "Always parameterize SQLite queries across auth boundaries.",
                decision_score: 0.91,
                embedding_f32: &v1,
                session_id: "sess-1",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "multilingual-e5-small-v1-candle-f16",
                now_iso: "2026-11-01T10:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("insert 1");
        let cid = match out1 {
            ShadowUpsertOutcome::Inserted { candidate_id } => candidate_id,
            other => panic!("expected Inserted, got {other:?}"),
        };

        let same_sess = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:team-a",
                dedup_hash: "hash-sql-1-verbatim",
                text: "Always parameterize SQLite queries across auth boundaries.",
                decision_score: 0.92,
                embedding_f32: &v2,
                session_id: "sess-1",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "multilingual-e5-small-v1-candle-f16",
                now_iso: "2026-11-01T10:05:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("same session verbatim");
        assert!(matches!(same_sess, ShadowUpsertOutcome::DuplicateSameSession { hit_count: 1, .. }));
        assert!(crate::db::list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());

        let out2 = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:team-a",
                dedup_hash: "hash-sql-2",
                text: "Always bind SQLite parameters across auth boundaries.",
                decision_score: 0.93,
                embedding_f32: &v2,
                session_id: "sess-2",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "multilingual-e5-small-v1-candle-f16",
                now_iso: "2026-11-02T10:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("corroborate & promote");
        let (node_uid, mutation_id) = match out2 {
            ShadowUpsertOutcome::PromotedToHitl { candidate_id, hit_count, node_uid, mutation_id, .. } => {
                assert_eq!(candidate_id, cid);
                assert_eq!(hit_count, 2);
                (node_uid, mutation_id)
            }
            other => panic!("expected PromotedToHitl, got {other:?}"),
        };

        let node = get_node_by_namespace_and_uid(&conn, "ws:team-a", &node_uid).unwrap().unwrap();
        assert_eq!(node.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(node.sensitivity, Sensitivity::LocalOnly);
        let mut_row = get_hitl_mutation_row(&conn, &mutation_id).unwrap().unwrap();
        assert_eq!(mut_row.target_namespace, "ws:team-a");
        assert_eq!(mut_row.target_uid, node_uid);
        assert_eq!(mut_row.status, "PENDING");
        assert_eq!(mut_row.requested_action, "PROMOTE_TEACH_RULE");

        // Post-promotion non-verbatim Variant inserts as an independent sibling row without
        // mutating the PENDING mutation (`ADR-20261219-DF5688` §2).
        let out3_var = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:team-a",
                dedup_hash: "hash-sql-3-var",
                text: "Bind SQLite parameters in auth.",
                decision_score: 0.94,
                embedding_f32: &v1,
                session_id: "sess-3",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "multilingual-e5-small-v1-candle-f16",
                now_iso: "2026-11-03T10:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("session 3 variant");
        assert!(matches!(out3_var, ShadowUpsertOutcome::Inserted { .. }));

        // Post-promotion Verbatim repeat from a distinct session corroborates the existing
        // promoted row cleanly without creating duplicate mutations.
        let out3 = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:team-a",
                dedup_hash: "hash-sql-1",
                text: "Always parameterize SQLite queries across auth boundaries.",
                decision_score: 0.94,
                embedding_f32: &v1,
                session_id: "sess-3",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "multilingual-e5-small-v1-candle-f16",
                now_iso: "2026-11-03T10:05:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("session 3 verbatim");
        assert!(matches!(
            out3,
            ShadowUpsertOutcome::Corroborated { hit_count: 3, already_promoted_mutation_id: Some(ref mid), .. }
            if mid == &mutation_id
        ));
        assert_eq!(crate::db::list_pending_hitl_mutations(&conn, 10).unwrap().len(), 1);
    }

    #[test]
    fn shadow_ac061_subagent_never_increments_promotes_or_inserts() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let v1 = basis_vec(5);

        let sub_new = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:ac061",
                dedup_hash: "sub-new",
                text: "Subagent attempted rule candidate.",
                decision_score: 0.99,
                embedding_f32: &v1,
                session_id: "sub-sess-1",
                is_subagent: true,
                origin_trace_id: Some("trace-sub-01"),
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("sub new");
        assert_eq!(sub_new, ShadowUpsertOutcome::SubagentQuarantined);
        assert!(list_shadow_candidates(&conn, "ws:ac061", None, 10).unwrap().is_empty());

        let prim = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:ac061",
                dedup_hash: "prim-1",
                text: "Primary user rule candidate.",
                decision_score: 0.85,
                embedding_f32: &v1,
                session_id: "prim-sess-1",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("prim insert");
        assert!(matches!(prim, ShadowUpsertOutcome::Inserted { .. }));

        let sub_corrob = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:ac061",
                dedup_hash: "prim-1",
                text: "Primary user rule candidate.",
                decision_score: 0.95,
                embedding_f32: &v1,
                session_id: "sub-sess-2",
                is_subagent: false,
                origin_trace_id: Some("trace-sub-02"),
                model_id: "m1",
                now_iso: "2026-11-02T10:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("sub corrob blocked");
        assert_eq!(sub_corrob, ShadowUpsertOutcome::SubagentQuarantined);

        let rows = list_shadow_candidates(&conn, "ws:ac061", None, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].hit_count, 1);
        assert_eq!(rows[0].promoted_mutation_id, None);
        assert!(crate::db::list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());
    }

    #[test]
    fn shadow_enforces_256_cap_eviction_14d_ttl_pruning_and_namespace_isolation() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");

        let shared_vec = basis_vec(1);
        let a1 = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:ns-a",
                dedup_hash: "same-hash",
                text: "Use 30s timeouts for RPC.",
                decision_score: 0.80,
                embedding_f32: &shared_vec,
                session_id: "sess-a1",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T00:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("ns-a insert");
        let b1 = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:ns-b",
                dedup_hash: "same-hash",
                text: "Use 30s timeouts for RPC.",
                decision_score: 0.80,
                embedding_f32: &shared_vec,
                session_id: "sess-b1",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T00:01:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("ns-b insert");
        assert!(matches!(a1, ShadowUpsertOutcome::Inserted { .. }));
        assert!(matches!(b1, ShadowUpsertOutcome::Inserted { .. }));

        assert_eq!(prune_expired_shadow_candidates(&conn, Some("ws:ns-a"), "2026-11-14T23:59:59Z").unwrap(), 0);
        assert_eq!(prune_expired_shadow_candidates(&conn, Some("ws:ns-a"), "2026-11-15T00:00:00Z").unwrap(), 1);
        assert!(list_shadow_candidates(&conn, "ws:ns-a", None, 10).unwrap().is_empty());
        assert_eq!(list_shadow_candidates(&conn, "ws:ns-b", None, 10).unwrap().len(), 1);

        let exp = compute_shadow_expires_at("2026-11-01T00:00:00Z").unwrap();
        let dummy_q8 = encode_embedding_q8(&basis_vec(0)).unwrap();
        for idx in 0..256usize {
            let score = if idx == 7 { 0.10 } else { 0.60 + (idx as f64) * 0.001 };
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, 'ws:cap', ?2, ?3, ?4, ?5, 's0', 's0', 1, NULL,
                           '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', ?6)",
                params![format!("SHAD-CAP-{idx:03}"), format!("h-{idx:03}"), format!("Rule candidate #{idx}"), score, dummy_q8, exp],
            )
            .expect("seed cap row");
        }
        let mut orth = vec![0.0f32; 32];
        orth[19] = 1.0;
        let out_cap = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:cap",
                dedup_hash: "h-257",
                text: "High-value 257th candidate.",
                decision_score: 0.99,
                embedding_f32: &orth,
                session_id: "s-new",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T00:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("257th insert");
        assert!(matches!(out_cap, ShadowUpsertOutcome::Inserted { .. }));

        let remaining = list_shadow_candidates(&conn, "ws:cap", None, 300).unwrap();
        assert_eq!(remaining.len(), 256);
        assert!(remaining.iter().all(|r| r.candidate_id != "SHAD-CAP-007"));
        assert_eq!(list_shadow_candidates(&conn, "ws:ns-b", None, 10).unwrap().len(), 1);
    }

    #[test]
    fn stage_shadow_promotion_handles_legacy_domain_already_verified_orphan_mid_and_exhaustion() {
        use crate::db::nodes::{
            ApprovalAttestation, insert_node_attested, reject_hitl_mutation,
            request_hitl_mutation_for_namespace,
        };

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");

        // 1. Legacy consolidate-domain active PENDING node is converged without creating duplicates.
        let ns_leg = "ws:legacy-converge";
        let leg_hex = deterministic_shadow_id(SHADOW_CONSOLIDATE_LEGACY_DOMAIN, ns_leg, "h-leg");
        let leg_uid = format!("PROV-SHADOW-{}", leg_hex[..12].to_ascii_uppercase());
        let leg_mid = format!("HITL-CONSOL-SHAD-{}", &leg_hex[..12]);
        let rec = insert_node(
            &conn,
            &NewNode {
                uid: leg_uid.clone(),
                namespace: ns_leg.to_string(),
                node_type: NodeType::Rule,
                title: "Legacy staged rule".to_string(),
                body: "Legacy staged rule".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
        )
        .expect("insert legacy node");
        request_hitl_mutation_for_namespace(
            &conn,
            &leg_mid,
            ns_leg,
            &rec.uid,
            rec.rev_seq,
            HitlAction::PromoteTeachRule,
            "cortex_consolidate_shadow",
            "legacy consolidate",
            "2026-11-01T00:00:00Z",
        )
        .expect("insert legacy mut");

        let res_leg = stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns_leg,
                dedup_hash: "h-leg",
                text: "Legacy staged rule",
                model_id: "m1",
                actor: "shadow_buffer_corroboration",
                reason: "corroborated",
                related_candidates_json: None,
                now_iso: "2026-11-02T00:00:00Z",
            },
        )
        .expect("stage legacy");
        assert_eq!(
            res_leg,
            ShadowPromotionResult::ExistingPending {
                node_uid: leg_uid,
                mutation_id: leg_mid,
            }
        );

        // 2. Active HUMAN_VERIFIED gen-0 node returns AlreadyVerified without creating new rows.
        let ns_hv = "ws:already-hv";
        let hv_hex = deterministic_shadow_id(SHADOW_PROMOTE_DOMAIN, ns_hv, "h-hv");
        let hv_uid = format!("PROV-SHADOW-{}", hv_hex[..12].to_ascii_uppercase());
        insert_node_attested(
            &conn,
            &NewNode {
                uid: hv_uid.clone(),
                namespace: ns_hv.to_string(),
                node_type: NodeType::Rule,
                title: "Verified rule".to_string(),
                body: "Verified rule".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
            &ApprovalAttestation::TestSynthetic {
                reviewer_id: "lead".to_string(),
            },
        )
        .expect("insert verified");
        let res_hv = stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns_hv,
                dedup_hash: "h-hv",
                text: "Verified rule",
                model_id: "m1",
                actor: "shadow_buffer_corroboration",
                reason: "corroborated",
                related_candidates_json: None,
                now_iso: "2026-11-02T00:00:00Z",
            },
        )
        .expect("stage hv");
        assert_eq!(
            res_hv,
            ShadowPromotionResult::AlreadyVerified {
                node_uid: hv_uid,
                approved_mutation_id: None,
            }
        );

        // 3. Pre-existing colliding gen-0 mutation_id on another node skips gen 0 without creating
        //    a dangling node, and cleanly allocates gen 1.
        let ns_col = "ws:orphan-mid";
        let col_hex = deterministic_shadow_id(SHADOW_PROMOTE_DOMAIN, ns_col, "h-col");
        let col_gen0_uid = format!("PROV-SHADOW-{}", col_hex[..12].to_ascii_uppercase());
        let col_gen0_mid = format!("HITL-SHADOW-{}", &col_hex[..12]);
        let decoy = insert_node(
            &conn,
            &NewNode {
                uid: "DECOY-NODE".to_string(),
                namespace: ns_col.to_string(),
                node_type: NodeType::Rule,
                title: "Decoy".to_string(),
                body: "Decoy".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
        )
        .expect("insert decoy");
        request_hitl_mutation_for_namespace(
            &conn,
            &col_gen0_mid,
            ns_col,
            &decoy.uid,
            decoy.rev_seq,
            HitlAction::PromoteTeachRule,
            "test",
            "pre-existing id",
            "2026-11-01T00:00:00Z",
        )
        .expect("insert colliding mid");

        let res_col = stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns_col,
                dedup_hash: "h-col",
                text: "Real candidate",
                model_id: "m1",
                actor: "shadow_buffer_corroboration",
                reason: "corroborated",
                related_candidates_json: None,
                now_iso: "2026-11-02T00:00:00Z",
            },
        )
        .expect("stage skip collision");
        assert!(matches!(
            res_col,
            ShadowPromotionResult::Created { generation: 1, .. }
        ));
        assert!(
            get_node_by_namespace_and_uid(&conn, ns_col, &col_gen0_uid)
                .unwrap()
                .is_none(),
            "colliding gen-0 slot must not leave a dangling node behind"
        );

        // 4. Exhausting all generations returns Exhausted cleanly with zero errors.
        let ns_ex = "ws:exhaust";
        for expected_gen in 0..=MAX_SHADOW_GENERATIONS {
            let res = stage_shadow_promotion(
                &conn,
                &ShadowPromotionRequest {
                    namespace: ns_ex,
                    dedup_hash: "h-ex",
                    text: "Repeatedly rejected rule",
                    model_id: "m1",
                    actor: "shadow_buffer_corroboration",
                    reason: "corroborated",
                    related_candidates_json: None,
                    now_iso: "2026-11-02T00:00:00Z",
                },
            )
            .expect("stage gen");
            let mid = match res {
                ShadowPromotionResult::Created {
                    mutation_id,
                    generation,
                    ..
                } => {
                    assert_eq!(generation, expected_gen);
                    mutation_id
                }
                other => panic!("expected Created gen {expected_gen}, got {other:?}"),
            };
            assert!(reject_hitl_mutation(&conn, &mid, "2026-11-03T00:00:00Z", "nope").unwrap());
        }
        let exhausted = stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns_ex,
                dedup_hash: "h-ex",
                text: "Repeatedly rejected rule",
                model_id: "m1",
                actor: "shadow_buffer_corroboration",
                reason: "corroborated",
                related_candidates_json: None,
                now_iso: "2026-11-04T00:00:00Z",
            },
        )
        .expect("exhausted must not error");
        assert_eq!(exhausted, ShadowPromotionResult::Exhausted);
    }

    #[test]
    fn stage_shadow_promotion_cross_namespace_collision_hides_foreign_metadata_and_manages_tx() {
        use crate::db::nodes::{reject_hitl_mutation, request_hitl_mutation_for_namespace};

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        assert!(conn.is_autocommit());

        let ns_local = "ws:local-shadow";
        let ns_foreign = "ws:foreign-secret-tenant";
        let dedup_hash = "h-xns-collision";
        let gen0_hex = deterministic_shadow_id(SHADOW_PROMOTE_DOMAIN, ns_local, dedup_hash);
        let gen0_uid = format!("PROV-SHADOW-{}", gen0_hex[..12].to_ascii_uppercase());
        let gen0_mid = format!("HITL-SHADOW-{}", &gen0_hex[..12]);

        let foreign_node = insert_node(
            &conn,
            &NewNode {
                uid: "PROV-FOREIGN-01".to_string(),
                namespace: ns_foreign.to_string(),
                node_type: NodeType::Rule,
                title: "Foreign tenant secret rule".to_string(),
                body: "Foreign tenant secret rule".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
        )
        .expect("insert foreign node");
        request_hitl_mutation_for_namespace(
            &conn,
            &gen0_mid,
            ns_foreign,
            &foreign_node.uid,
            foreign_node.rev_seq,
            HitlAction::PromoteTeachRule,
            "foreign_actor",
            "foreign reason",
            "2026-11-01T00:00:00Z",
        )
        .expect("insert colliding foreign mutation");
        assert!(reject_hitl_mutation(&conn, &gen0_mid, "2026-11-01T01:00:00Z", "foreign reject").unwrap());

        let res = stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns_local,
                dedup_hash,
                text: "Local workspace standing rule.",
                model_id: "m1",
                actor: "shadow_buffer_corroboration",
                reason: "corroborated across sessions",
                related_candidates_json: None,
                now_iso: "2026-11-02T00:00:00Z",
            },
        )
        .expect("stage local promotion past foreign mutation collision");
        assert!(conn.is_autocommit(), "autocommit connection must remain clean after return");

        let (mid1, gen1) = match res {
            ShadowPromotionResult::Created {
                mutation_id,
                generation,
                ..
            } => (mutation_id, generation),
            other => panic!("expected Created gen 1, got {other:?}"),
        };
        assert_eq!(gen1, 1);
        assert!(
            get_node_by_namespace_and_uid(&conn, ns_local, &gen0_uid)
                .unwrap()
                .is_none(),
            "skipped gen-0 slot must not leave an orphan node"
        );
        let row = get_hitl_mutation_row(&conn, &mid1).unwrap().unwrap();
        assert!(row.reason.contains("[generation=1]"), "{}", row.reason);
        assert!(!row.reason.contains("prior="), "must omit empty prior=: {}", row.reason);
        assert!(!row.reason.contains(&gen0_mid), "must not leak foreign mutation_id: {}", row.reason);
        assert!(!row.reason.contains("REJECTED"), "must not leak foreign status: {}", row.reason);
        assert!(!row.reason.contains(ns_foreign), "must not leak foreign namespace: {}", row.reason);
    }

    #[test]
    fn shadow_utc_timestamp_canonicalization_normalizes_and_rejects_offsets_and_invalid_dates() {
        assert_eq!(
            canonicalize_shadow_utc_iso("2026-11-15T00:00:00Z").unwrap(),
            "2026-11-15T00:00:00Z"
        );
        assert_eq!(
            canonicalize_shadow_utc_iso("2026-11-15T00:00:00.500000000Z").unwrap(),
            "2026-11-15T00:00:00Z"
        );
        assert_eq!(
            canonicalize_shadow_utc_iso("2026-11-15 00:00:00").unwrap(),
            "2026-11-15T00:00:00Z"
        );

        for bad in [
            "-123-01-01T00:00:00Z",
            "+2026-01-01T00:00:00Z",
            "2026-11-15T00:00:00+03:00",
            "2026-11-15T00:00:00-05:00",
            "2026-11-15T00:00:00+00:00",
            "2026-02-30T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-11-15T00:00:00.Z",
            "2026-11-15T00:00:00Zextra",
        ] {
            assert!(
                canonicalize_shadow_utc_iso(bad).is_err(),
                "expected invalid timestamp error for `{bad}`"
            );
        }
        assert!(
            compute_shadow_expires_at("9999-12-20T00:00:00Z").is_err(),
            "year-10000 TTL rollover must be rejected"
        );

        // Fractional-second UTC timestamps must prune rows expiring at the same whole second
        // instead of failing lexicographic comparison (`'.' < 'Z'`).
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let v = basis_vec(3);
        upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:ts",
                dedup_hash: "h-ts",
                text: "Always validate timestamps.",
                decision_score: 0.9,
                embedding_f32: &v,
                session_id: "s1",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01 00:00:00",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("insert space-sep ts");
        assert_eq!(
            prune_expired_shadow_candidates(&conn, Some("ws:ts"), "2026-11-15T00:00:00.500000000Z")
                .unwrap(),
            1
        );
    }

    #[test]
    fn shadow_candidate_id_lookups_enforce_namespace_expiry_and_unpromoted_guards() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let q8 = encode_embedding_q8(&basis_vec(5)).unwrap();

        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES
             ('SHAD-ACTIVE', 'ws:a', 'h1', 'Active unpromoted rule.', 0.9, ?1, 's1', 's1', 1, NULL,
              '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z'),
             ('SHAD-PROMOTED', 'ws:a', 'h2', 'Already promoted rule.', 0.9, ?1, 's1', 's2', 2, 'HITL-SHADOW-111111111111',
              '2026-11-01T00:00:00Z', '2026-11-02T00:00:00Z', '2026-11-15T00:00:00Z'),
             ('SHAD-EXPIRED', 'ws:a', 'h3', 'Expired rule.', 0.9, ?1, 's1', 's1', 1, NULL,
              '2026-10-01T00:00:00Z', '2026-10-01T00:00:00Z', '2026-10-15T00:00:00Z'),
             ('SHAD-FOREIGN', 'ws:b', 'h4', 'Foreign rule.', 0.9, ?1, 's1', 's1', 1, NULL,
              '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z')",
            params![q8],
        )
        .expect("seed rows");

        assert!(
            get_shadow_candidate_by_namespace_and_id(&conn, "   ", "SHAD-ACTIVE").is_err(),
            "empty namespace must fail closed"
        );
        assert!(
            get_unpromoted_active_shadow_candidate_by_id(
                &conn,
                "   ",
                "SHAD-ACTIVE",
                "2026-11-05T00:00:00Z"
            )
            .is_err(),
            "empty namespace must fail closed"
        );

        let now = "2026-11-05T00:00:00.500000000Z";
        assert_eq!(
            get_unpromoted_active_shadow_candidate_by_id(&conn, "ws:a", "SHAD-ACTIVE", now)
                .unwrap()
                .map(|r| r.candidate_id),
            Some("SHAD-ACTIVE".to_string())
        );
        assert!(
            get_unpromoted_active_shadow_candidate_by_id(&conn, "ws:a", "SHAD-PROMOTED", now)
                .unwrap()
                .is_none()
        );
        assert!(
            get_unpromoted_active_shadow_candidate_by_id(&conn, "ws:a", "SHAD-EXPIRED", now)
                .unwrap()
                .is_none()
        );
        assert!(
            get_unpromoted_active_shadow_candidate_by_id(&conn, "ws:a", "SHAD-FOREIGN", now)
                .unwrap()
                .is_none()
        );
        // Exact expiry boundary (`expires_at == canon_now`) is expired and excluded.
        assert!(
            get_unpromoted_active_shadow_candidate_by_id(
                &conn,
                "ws:a",
                "SHAD-ACTIVE",
                "2026-11-15T00:00:00.999999999Z"
            )
            .unwrap()
            .is_none()
        );

        // Diagnostic lookup still isolates foreign namespace while distinguishing local states.
        assert!(
            get_shadow_candidate_by_namespace_and_id(&conn, "ws:a", "SHAD-FOREIGN")
                .unwrap()
                .is_none()
        );
        assert!(
            get_shadow_candidate_by_namespace_and_id(&conn, "ws:a", "SHAD-PROMOTED")
                .unwrap()
                .and_then(|r| r.promoted_mutation_id)
                .is_some()
        );
        assert!(
            get_shadow_candidate_by_namespace_and_id(&conn, "ws:a", "SHAD-EXPIRED")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn shadow_promotion_persists_related_evidence_and_metadata_flags_before_generation_suffix() {
        use crate::db::nodes::reject_hitl_mutation;

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:shadow-ctx";
        let v1 = basis_vec(4);
        let v2 = perturbed_high_cos_vec(&v1);
        let evidence = vec![
            ShadowRelatedEvidence {
                uid: "AX-001".to_string(),
                title: "Never disable TLS".to_string(),
                cosine: 0.93,
                kind: Some("constitutional".to_string()),
                mutation_id: None,
            },
            ShadowRelatedEvidence {
                uid: "AX-001".to_string(),
                title: "Duplicate UID must be deduplicated".to_string(),
                cosine: 0.92,
                kind: Some("constitutional".to_string()),
                mutation_id: None,
            },
            ShadowRelatedEvidence {
                uid: "RULE-HV-1".to_string(),
                title: "Prefer TLS 1.3".to_string(),
                cosine: 0.86,
                kind: None,
                mutation_id: None,
            },
            ShadowRelatedEvidence {
                uid: "RULE-NAN".to_string(),
                title: "Must be filtered".to_string(),
                cosine: f32::NAN,
                kind: None,
                mutation_id: None,
            },
            ShadowRelatedEvidence {
                uid: "RULE-HV-2".to_string(),
                title: "Verify cert chains".to_string(),
                cosine: 0.82,
                kind: None,
                mutation_id: None,
            },
            ShadowRelatedEvidence {
                uid: "RULE-HV-OVERFLOW".to_string(),
                title: "Fourth unique entry must be capped".to_string(),
                cosine: 0.80,
                kind: None,
                mutation_id: None,
            },
        ];

        // 1. Unit-equivalent restatement (`30s` vs `30000ms`) sets `verbatim=true, unit_conflict=false`.
        upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-equiv-1",
                text: "Use 30s timeouts for outbound webhooks.",
                decision_score: 0.90,
                embedding_f32: &v1,
                session_id: "sess-1",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: Some("auto_ingest_hook"),
                related_verified: &evidence,
                constitutional_conflict_uid: Some("AX-001"),
            },
        )
        .expect("insert equiv");
        let prom1 = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-equiv-2",
                text: "Use 30000ms timeouts for outbound webhooks.",
                decision_score: 0.91,
                embedding_f32: &v2,
                session_id: "sess-2",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T10:00:00Z",
                source: Some("auto_ingest_hook"),
                related_verified: &evidence,
                constitutional_conflict_uid: Some("AX-001"),
            },
        )
        .expect("promote equiv");
        let mid1 = match prom1 {
            ShadowUpsertOutcome::PromotedToHitl { mutation_id, .. } => mutation_id,
            other => panic!("expected PromotedToHitl, got {other:?}"),
        };
        let row1 = get_hitl_mutation_row(&conn, &mid1).unwrap().unwrap();
        assert!(row1.reason.contains("verbatim=true"), "{}", row1.reason);
        assert!(row1.reason.contains("unit_conflict=false"), "{}", row1.reason);
        assert!(row1.reason.contains("constitutional_conflict=AX-001"), "{}", row1.reason);
        assert!(row1.reason.contains("source=auto_ingest_hook"), "{}", row1.reason);
        assert!(
            !row1.reason.contains("outbound webhooks"),
            "promotion reason must carry metadata flags only, never raw user text: {}",
            row1.reason
        );
        let parsed_rel: Vec<ShadowRelatedEvidence> = serde_json::from_str(
            row1.related_candidates_json.as_deref().expect("related_candidates_json persisted"),
        )
        .expect("valid related evidence JSON");
        assert_eq!(
            parsed_rel.len(),
            3,
            "NaN, duplicate UID, and overflow entries must be filtered/capped at 3: {parsed_rel:?}"
        );
        assert_eq!(parsed_rel[0].uid, "AX-001");
        assert_eq!(parsed_rel[0].kind.as_deref(), Some("constitutional"));
        assert_eq!(parsed_rel[1].uid, "RULE-HV-1");
        assert_eq!(parsed_rel[1].kind, None);
        assert_eq!(parsed_rel[2].uid, "RULE-HV-2");
        assert_eq!(
            sanitize_reason_flag_value("foo=constitutional_conflict=AX-FAKE,bar);"),
            "fooconstitutional_conflictAX-FAKEbar"
        );

        // 2. Unit-conflicting utterance (`5s` vs `30s`) MUST be excluded (`Inserted`, zero
        //    corroboration); during the 30-day cooldown (`2026-11-21`, 18d after rejection), a
        //    non-verbatim `Variant` is suppressed without mutating `matched` (`Inserted` as an
        //    independent row); once >= 30 days elapse (`2026-12-06` / `2026-12-07`), a `Variant`
        //    promotes gen 1 with BOTH `shadow_variant` (slot 0) and `prior_rejection` (slot 1),
        //    both exempt from the 3-entry verified cap, and all flags BEFORE `[generation=..., prior=...]`.
        assert!(reject_hitl_mutation(&conn, &mid1, "2026-11-03T10:00:00Z", "rejected once").unwrap());
        upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-equiv-1",
                text: "Use 30s timeouts for outbound webhooks.",
                decision_score: 0.90,
                embedding_f32: &v1,
                session_id: "sess-3",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-20T10:00:00Z",
                source: Some("auto_ingest_hook"),
                related_verified: &evidence,
                constitutional_conflict_uid: Some("AX-001"),
            },
        )
        .expect("re-insert after TTL");
        let unit_conflict_out = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-conflict-5s",
                text: "Use 5s timeouts for outbound webhooks.",
                decision_score: 0.92,
                embedding_f32: &v2,
                session_id: "sess-4",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-21T10:00:00Z",
                source: Some("auto_ingest_hook"),
                related_verified: &evidence,
                constitutional_conflict_uid: Some("AX-001"),
            },
        )
        .expect("unit conflict must insert independently");
        assert!(
            matches!(unit_conflict_out, ShadowUpsertOutcome::Inserted { .. }),
            "unit conflict must never corroborate: {unit_conflict_out:?}"
        );
        let variant_text = "Never use 30s timeouts for outbound webhooks.";
        let cooldown_variant = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-variant-neg-cooldown",
                text: variant_text,
                decision_score: 0.92,
                embedding_f32: &v2,
                session_id: "sess-5",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-21T11:00:00Z",
                source: Some("auto_ingest_hook"),
                related_verified: &evidence,
                constitutional_conflict_uid: Some("AX-001"),
            },
        )
        .expect("cooldown-suppressed variant inserts independently");
        assert!(
            matches!(cooldown_variant, ShadowUpsertOutcome::Inserted { .. }),
            "non-verbatim variant during 30d cooldown must insert independently: {cooldown_variant:?}"
        );

        // Advance past 30-day cooldown + 14-day TTL (`2026-12-06` / `2026-12-07`): 2 fresh
        // sessions corroborate and promote gen 1 with both `shadow_variant` and `prior_rejection`.
        upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-equiv-1",
                text: "Use 30s timeouts for outbound webhooks.",
                decision_score: 0.90,
                embedding_f32: &v1,
                session_id: "sess-6",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-12-06T10:00:00Z",
                source: Some("auto_ingest_hook"),
                related_verified: &evidence,
                constitutional_conflict_uid: Some("AX-001"),
            },
        )
        .expect("post-cooldown fresh seed");
        let prom2 = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-variant-neg",
                text: variant_text,
                decision_score: 0.92,
                embedding_f32: &v2,
                session_id: "sess-7",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-12-07T11:00:00Z",
                source: Some("auto_ingest_hook"),
                related_verified: &evidence,
                constitutional_conflict_uid: Some("AX-001"),
            },
        )
        .expect("promote gen 1 after 30d cooldown with variant + prior_rejection evidence");
        let mid2 = match prom2 {
            ShadowUpsertOutcome::PromotedToHitl { mutation_id, .. } => mutation_id,
            other => panic!("expected PromotedToHitl gen 1, got {other:?}"),
        };
        let row2 = get_hitl_mutation_row(&conn, &mid2).unwrap().unwrap();
        let gen_pos = row2
            .reason
            .find("[generation=1, prior=")
            .unwrap_or_else(|| panic!("expected generation suffix in `{}`", row2.reason));
        let prefix_300 = &row2.reason[..row2.reason.len().min(300)];
        for flag in [
            "verbatim=false",
            "unit_conflict=false",
            "constitutional_conflict=AX-001",
            "source=auto_ingest_hook",
        ] {
            let pos = row2
                .reason
                .find(flag)
                .unwrap_or_else(|| panic!("missing `{flag}` in `{}`", row2.reason));
            assert!(
                pos < gen_pos,
                "`{flag}` must appear before `[generation=..., prior=...]`: {}",
                row2.reason
            );
            assert!(
                prefix_300.contains(flag),
                "`{flag}` must stay visible inside first 300 chars: {prefix_300}"
            );
        }
        let parsed_rel2: Vec<ShadowRelatedEvidence> = serde_json::from_str(
            row2.related_candidates_json
                .as_deref()
                .expect("variant related_candidates_json persisted"),
        )
        .expect("valid variant evidence JSON");
        assert_eq!(
            parsed_rel2.len(),
            5,
            "shadow_variant + prior_rejection must not evict the 3 verified/constitutional neighbours: {parsed_rel2:?}"
        );
        assert_eq!(parsed_rel2[0].kind.as_deref(), Some("shadow_variant"));
        assert!(parsed_rel2[0].uid.starts_with("SHADOW-VARIANT:"));
        assert_eq!(parsed_rel2[0].title, variant_text);
        assert_eq!(parsed_rel2[1].kind.as_deref(), Some("prior_rejection"));
        assert_eq!(parsed_rel2[1].mutation_id.as_deref(), Some(mid1.as_str()));
        assert!(parsed_rel2[1].title.contains("rejected once"));
        assert_eq!(parsed_rel2[2].uid, "AX-001");
        assert_eq!(parsed_rel2[3].uid, "RULE-HV-1");
        assert_eq!(parsed_rel2[4].uid, "RULE-HV-2");
    }

    #[test]
    fn variant_zero_loss_preserves_existing_pending_exhausted_and_recycles_stale_exact() {
        use crate::db::nodes::reject_hitl_mutation;
        let pool = SqlitePool::open_cortex_in_memory(1).unwrap();
        let conn = pool.acquire().unwrap();
        let ns = "ws:variant-edge-cases";
        let v1 = basis_vec(11);
        let mut v2 = v1.clone();
        v2[12] += 0.04;
        l2_normalize_in_place(&mut v2);

        // 1. Variant + ExistingPending: pre-stage gen-0 PENDING externally, insert shadow seed
        //    with promoted_mutation_id = NULL, then arrive with Variant -> must backfill ONLY
        //    promoted_mutation_id on seed (hit_count stays 1) and insert Variant independently.
        let pre = stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns,
                dedup_hash: "h-pre-pend",
                text: "Always validate JWT audiences on API gateways.",
                model_id: "m1",
                actor: "cortex_consolidate_shadow",
                reason: "pre-staged",
                related_candidates_json: None,
                now_iso: "2026-11-01T00:00:00Z",
            },
        )
        .unwrap();
        let pre_mid = match pre {
            ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
            other => panic!("expected Created, got {other:?}"),
        };
        let seed_cid = match upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-pre-pend",
                text: "Always validate JWT audiences on API gateways.",
                decision_score: 0.9,
                embedding_f32: &v1,
                session_id: "s1",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T01:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap()
        {
            ShadowUpsertOutcome::Inserted { candidate_id } => candidate_id,
            other => panic!("expected Inserted, got {other:?}"),
        };
        let var_pend = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-pre-pend-var",
                text: "Never skip JWT audience checks on API gateways.",
                decision_score: 0.9,
                embedding_f32: &v2,
                session_id: "s2",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T01:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(matches!(var_pend, ShadowUpsertOutcome::Inserted { .. }));
        let seed_after = get_shadow_candidate_by_namespace_and_id(&conn, ns, &seed_cid)
            .unwrap()
            .unwrap();
        assert_eq!(seed_after.hit_count, 1, "Variant must not mutate matched hit_count");
        assert_eq!(seed_after.promoted_mutation_id.as_deref(), Some(pre_mid.as_str()));

        // 2. Variant + Exhausted (after 30d cooldown): exhaust slots 0..=8 with rejected mutations
        //    at 2026-10-01, then corroborate with Variant at 2026-11-15 -> leaves seed untouched
        //    and inserts Variant independently.
        let v3 = basis_vec(19);
        let mut v4 = v3.clone();
        v4[20] += 0.04;
        l2_normalize_in_place(&mut v4);
        for slot in 0..=MAX_SHADOW_GENERATIONS {
            let mid = match stage_shadow_promotion(
                &conn,
                &ShadowPromotionRequest {
                    namespace: ns,
                    dedup_hash: "h-ex-var",
                    text: "Exhausted shadow rule text.",
                    model_id: "m1",
                    actor: "shadow_buffer_corroboration",
                    reason: "slot",
                    related_candidates_json: None,
                    now_iso: &format!("2026-10-{:02}T00:00:00Z", 1 + slot),
                },
            )
            .unwrap()
            {
                ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
                other => panic!("expected Created slot {slot}, got {other:?}"),
            };
            assert!(
                reject_hitl_mutation(
                    &conn,
                    &mid,
                    &format!("2026-10-{:02}T01:00:00Z", 1 + slot),
                    "rejected"
                )
                .unwrap()
            );
        }
        let ex_seed = match upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-ex-var",
                text: "Exhausted shadow rule text.",
                decision_score: 0.9,
                embedding_f32: &v3,
                session_id: "s-ex1",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-20T00:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap()
        {
            ShadowUpsertOutcome::Inserted { candidate_id } => candidate_id,
            other => panic!("expected Inserted, got {other:?}"),
        };
        let var_ex = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-ex-var-2",
                text: "Alternate exhausted shadow rule text.",
                decision_score: 0.9,
                embedding_f32: &v4,
                session_id: "s-ex2",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-21T00:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(matches!(var_ex, ShadowUpsertOutcome::Inserted { .. }));
        let ex_after = get_shadow_candidate_by_namespace_and_id(&conn, ns, &ex_seed)
            .unwrap()
            .unwrap();
        assert_eq!(ex_after.hit_count, 1);

        // 3. Variant + stale_exact_id recycling: when incoming Variant's own exact dedup_hash
        //    already exists as a non-live promoted tombstone AND cooldown suppresses promotion,
        //    falling through recycles stale_exact_id in place without UNIQUE constraint failure.
        let stale_var_cid = match upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-ex-var-2",
                text: "Alternate exhausted shadow rule text.",
                decision_score: 0.9,
                embedding_f32: &v4,
                session_id: "s-ex3",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-22T00:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap()
        {
            ShadowUpsertOutcome::PromotedToHitl {
                candidate_id,
                mutation_id,
                ..
            } => {
                assert!(
                    reject_hitl_mutation(&conn, &mutation_id, "2026-11-22T01:00:00Z", "rej")
                        .unwrap()
                );
                candidate_id
            }
            other => panic!("expected PromotedToHitl, got {other:?}"),
        };
        let recycled = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-ex-var-2",
                text: "Alternate exhausted shadow rule text.",
                decision_score: 0.9,
                embedding_f32: &v4,
                session_id: "s-ex4",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-23T00:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert_eq!(
            recycled,
            ShadowUpsertOutcome::Inserted {
                candidate_id: stale_var_cid
            },
            "stale exact row must recycle cleanly in place on cooldown-suppressed Variant fallthrough"
        );
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn shadow_per_session_quota_256_protection_and_q8_decode_skip_telemetry() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let make_orth_vec = |dim: usize, idx: usize| {
            let mut v = vec![0.0f32; dim];
            v[idx % dim] = 1.0;
            v
        };

        // 1. Per-session uncorroborated quota (32): same-second burst skips <= weakest score,
        //    evicts weakest own row when strictly higher score or newer timestamp arrives, and
        //    never evicts for older timestamps.
        let ns_sess = "ws:quota-sess";
        for i in 0..SHADOW_MAX_UNCORROBORATED_PER_SESSION {
            let v = make_orth_vec(64, i);
            let score = if i == 5 { 0.70 } else { 0.85 };
            let out = upsert_or_corroborate_shadow_candidate(
                &conn,
                &ShadowUpsertInput {
                    namespace: ns_sess,
                    dedup_hash: &format!("hs-{i:02}"),
                    text: &format!("Session rule {i}."),
                    decision_score: score,
                    embedding_f32: &v,
                    session_id: "sess-a",
                    is_subagent: false,
                    origin_trace_id: None,
                    model_id: "m1",
                    now_iso: "2026-11-01T10:00:00Z",
                    source: None,
                    related_verified: &[],
                    constitutional_conflict_uid: None,
                },
            )
            .expect("seed 32 own rows");
            assert!(matches!(out, ShadowUpsertOutcome::Inserted { .. }));
        }
        // Same-second weaker (0.60) and equal (0.70) newcomers do not outrank weakest -> SkippedCapFull.
        for (tag, score, ts) in [
            ("hs-weaker", 0.60, "2026-11-01T10:00:00Z"),
            ("hs-tie", 0.70, "2026-11-01T10:00:00Z"),
            ("hs-older", 0.99, "2026-11-01T09:59:59Z"),
        ] {
            let v = make_orth_vec(64, 40);
            let out = upsert_or_corroborate_shadow_candidate(
                &conn,
                &ShadowUpsertInput {
                    namespace: ns_sess,
                    dedup_hash: tag,
                    text: "Should be skipped.",
                    decision_score: score,
                    embedding_f32: &v,
                    session_id: "sess-a",
                    is_subagent: false,
                    origin_trace_id: None,
                    model_id: "m1",
                    now_iso: ts,
                    source: None,
                    related_verified: &[],
                    constitutional_conflict_uid: None,
                },
            )
            .expect("quota skip");
            assert_eq!(out, ShadowUpsertOutcome::SkippedCapFull, "{tag}");
        }
        assert!(
            list_shadow_candidates(&conn, ns_sess, None, 100)
                .unwrap()
                .iter()
                .any(|r| r.dedup_hash == "hs-05"),
            "weakest own row must remain untouched when newcomers do not outrank it"
        );
        // Same-second strictly higher score (0.95 > 0.70) evicts hs-05 cleanly.
        let v_hi = make_orth_vec(64, 41);
        let out_hi = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_sess,
                dedup_hash: "hs-higher",
                text: "High-priority same-second rule.",
                decision_score: 0.95,
                embedding_f32: &v_hi,
                session_id: "sess-a",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("higher score evicts weakest own");
        assert!(matches!(out_hi, ShadowUpsertOutcome::Inserted { .. }));
        let sess_rows = list_shadow_candidates(&conn, ns_sess, None, 100).unwrap();
        assert_eq!(sess_rows.len(), SHADOW_MAX_UNCORROBORATED_PER_SESSION);
        assert!(sess_rows.iter().all(|r| r.dedup_hash != "hs-05"));
        assert!(sess_rows.iter().any(|r| r.dedup_hash == "hs-higher"));

        // 2. 256-row cap with 256 live protected (corroborated / live-PENDING) rows -> SkippedCapFull, 0 evictions.
        let ns_prot = "ws:cap-protected";
        let q8_32 = encode_embedding_q8(&basis_vec(0)).unwrap();
        let exp = compute_shadow_expires_at("2026-11-01T00:00:00Z").unwrap();
        for i in 0..SHADOW_MAX_ROWS_PER_NAMESPACE {
            let (hits, prom_mid): (i64, Option<String>) = if i % 2 == 0 {
                (2, None)
            } else {
                let uid = format!("PROV-PROT-{i:03}");
                let mid = format!("HITL-SHADOW-{i:012x}");
                insert_node(
                    &conn,
                    &NewNode {
                        uid: uid.clone(),
                        namespace: ns_prot.to_string(),
                        node_type: NodeType::Rule,
                        title: format!("Protected {i}"),
                        body: format!("Protected rule {i}."),
                        reversibility: Reversibility::TwoWayDoor,
                        epistemic_status: EpistemicStatus::Provisional,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::LocalOnly),
                        model_id: Some("m1".to_string()),
                        valid_from: "2026-11-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-11-01T00:00:00Z".to_string(),
                    },
                )
                .unwrap();
                crate::db::request_hitl_mutation_for_namespace_v5(
                    &conn,
                    &mid,
                    ns_prot,
                    &uid,
                    1,
                    HitlAction::PromoteTeachRule,
                    "shadow_buffer_corroboration",
                    "corroborated",
                    "2026-11-01T00:00:00Z",
                    None,
                    None,
                )
                .unwrap();
                (2, Some(mid))
            };
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, 0.50, ?5, 's0', 's1', ?6, ?7,
                           '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', ?8)",
                params![
                    format!("SHAD-PROT-{i:03}"),
                    ns_prot,
                    format!("hp-{i:03}"),
                    format!("Protected rule {i}."),
                    q8_32,
                    hits,
                    prom_mid,
                    exp
                ],
            )
            .expect("seed protected row");
        }
        let mut orth_32 = vec![0.0f32; 32];
        orth_32[29] = 1.0;
        let out_prot = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_prot,
                dedup_hash: "hp-newcomer",
                text: "Newcomer must not evict protected rows.",
                decision_score: 0.99,
                embedding_f32: &orth_32,
                session_id: "s-fresh",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T00:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("protected cap skip");
        assert_eq!(out_prot, ShadowUpsertOutcome::SkippedCapFull);
        assert_eq!(
            list_shadow_candidates(&conn, ns_prot, None, 300).unwrap().len(),
            SHADOW_MAX_ROWS_PER_NAMESPACE
        );

        // 3. 256-row cap newcomer-aware check: weakest unprotected row strictly ahead of newcomer
        //    skips insert without eviction; equal/weaker row is evicted cleanly.
        let ns_new = "ws:cap-newcomer";
        for i in 0..SHADOW_MAX_ROWS_PER_NAMESPACE {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, 0.90, ?5, ?6, ?6, 1, NULL,
                           '2026-11-05T12:00:00Z', '2026-11-05T12:00:00Z', '2026-11-19T12:00:00Z')",
                params![
                    format!("SHAD-NEW-{i:03}"),
                    ns_new,
                    format!("hn-{i:03}"),
                    format!("Unprotected rule {i}."),
                    q8_32,
                    format!("s-{}", i / 32),
                ],
            )
            .expect("seed unprotected row");
        }
        let skip_lower = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_new,
                dedup_hash: "hn-weaker-new",
                text: "Lower score newcomer.",
                decision_score: 0.70,
                embedding_f32: &orth_32,
                session_id: "s-fresh-9",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T12:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("skip weaker newcomer at 256 cap");
        assert_eq!(skip_lower, ShadowUpsertOutcome::SkippedCapFull);
        assert!(
            list_shadow_candidates(&conn, ns_new, None, 300)
                .unwrap()
                .iter()
                .all(|r| r.dedup_hash != "hn-weaker-new")
        );
        // Older-timestamp newcomer at 256 cap also skips without eviction even with higher score.
        let skip_older = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_new,
                dedup_hash: "hn-older-new",
                text: "Older timestamp newcomer.",
                decision_score: 0.99,
                embedding_f32: &orth_32,
                session_id: "s-fresh-9",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T11:59:59Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("skip older newcomer at 256 cap");
        assert_eq!(skip_older, ShadowUpsertOutcome::SkippedCapFull);

        // Equal-rank tie (same timestamp, same score 0.90) at 256 cap evicts weakest unprotected row.
        let evict_tie = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_new,
                dedup_hash: "hn-tie-new",
                text: "Equal-rank tie newcomer.",
                decision_score: 0.90,
                embedding_f32: &orth_32,
                session_id: "s-fresh-9",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T12:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("equal-rank tie evicts at 256 cap");
        assert!(matches!(evict_tie, ShadowUpsertOutcome::Inserted { .. }));
        let after_tie = list_shadow_candidates(&conn, ns_new, None, 300).unwrap();
        assert_eq!(after_tie.len(), SHADOW_MAX_ROWS_PER_NAMESPACE);
        assert!(after_tie.iter().all(|r| r.candidate_id != "SHAD-NEW-000"));
        assert!(after_tie.iter().any(|r| r.dedup_hash == "hn-tie-new"));

        // 3b. Mixed legacy non-canonical `.nnnnnnnnnZ` and space-separated timestamps sort identically
        //     to canonical `Z` rows (never falsely evicting a high-score legacy row or falsely skipping).
        let ns_legacy_ts = "ws:cap-legacy-ts";
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES
             ('SHAD-LEG-HI', ?1, 'hl-hi', 'Legacy high score.', 0.99, ?2, 's-leg', 's-leg', 1, NULL,
              '2026-11-01T10:00:00.900000000Z', '2026-11-01T10:00:00.900000000Z', '2026-11-15T10:00:00Z'),
             ('SHAD-LEG-SPACE', ?1, 'hl-space', 'Legacy space later.', 0.95, ?2, 's-leg', 's-leg', 1, NULL,
              '2026-11-01 23:00:00Z', '2026-11-01 23:00:00Z', '2026-11-15T23:00:00Z')",
            params![ns_legacy_ts, q8_32],
        )
        .expect("seed legacy timestamp rows");
        for i in 0..(SHADOW_MAX_UNCORROBORATED_PER_SESSION - 2) {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, 'Canonical weak row.', 0.50, ?4, 's-leg', 's-leg', 1, NULL,
                           '2026-11-01T10:00:00Z', '2026-11-01T10:00:00Z', '2026-11-15T10:00:00Z')",
                params![format!("SHAD-CAN-{i:02}"), ns_legacy_ts, format!("hc-{i:02}"), q8_32],
            )
            .expect("seed canonical weak rows");
        }
        let leg_evict = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_legacy_ts,
                dedup_hash: "hl-new",
                text: "Newcomer 0.80 must evict canonical 0.50, keeping legacy 0.99 and space-sep 23:00.",
                decision_score: 0.80,
                embedding_f32: &orth_32,
                session_id: "s-leg",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("canonical comparison evicts weakest 0.50 row");
        assert!(matches!(leg_evict, ShadowUpsertOutcome::Inserted { .. }));
        let leg_rows = list_shadow_candidates(&conn, ns_legacy_ts, None, 100).unwrap();
        assert_eq!(leg_rows.len(), SHADOW_MAX_UNCORROBORATED_PER_SESSION);
        assert!(
            leg_rows.iter().any(|r| r.candidate_id == "SHAD-LEG-HI"),
            "legacy 0.99 row must not be evicted ahead of 0.50 canonical rows"
        );
        assert!(
            leg_rows.iter().any(|r| r.candidate_id == "SHAD-LEG-SPACE"),
            "space-separated 23:00 row must not sort ahead of 10:00 rows"
        );
        assert!(
            leg_rows.iter().all(|r| r.candidate_id != "SHAD-CAN-00"),
            "weakest canonical 0.50 row SHAD-CAN-00 must be evicted"
        );

        // 3c. Combined legacy overflow (`own_count == 32` AND `active_count == 257` with 225
        //     protected foreign rows): evicts 2 weakest own rows to restore the 256 cap while
        //     keeping all 225 protected rows intact.
        let ns_combo = "ws:cap-combo-atomic";
        for i in 0..SHADOW_MAX_UNCORROBORATED_PER_SESSION {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, 'Own row.', 0.50, ?4, 's-own', 's-own', 1, NULL,
                           '2026-11-01T10:00:00Z', '2026-11-01T10:00:00Z', '2026-11-15T10:00:00Z')",
                params![format!("SHAD-COWN-{i:02}"), ns_combo, format!("co-{i:02}"), q8_32],
            )
            .unwrap();
        }
        for i in 0..225usize {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, 'Protected row.', 0.95, ?4, 's-other', 's-other2', 2, NULL,
                           '2026-11-01T10:00:00Z', '2026-11-01T10:00:00Z', '2026-11-15T10:00:00Z')",
                params![format!("SHAD-CPROT-{i:03}"), ns_combo, format!("cp-{i:03}"), q8_32],
            )
            .unwrap();
        }
        let combo_inserted = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_combo,
                dedup_hash: "co-new",
                text: "Overflow newcomer evicting 2 weakest own rows to restore 256 cap.",
                decision_score: 0.99,
                embedding_f32: &orth_32,
                session_id: "s-own",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("combined overflow cap check");
        assert!(matches!(combo_inserted, ShadowUpsertOutcome::Inserted { .. }));
        // 32 own + 225 protected = 257 -> evicting 2 weakest own rows leaves 255 -> inserting
        // newcomer restores exact 256-row cap with all 225 protected rows intact.
        let combo_after: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM shadow_rule_candidates WHERE namespace = ?1",
                params![ns_combo],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(combo_after, SHADOW_MAX_ROWS_PER_NAMESPACE as i64);

        // Now push protected rows to 256 alongside 32 own rows (288 total): 256 cap cannot evict
        // protected rows so it must return SkippedCapFull and delete ZERO own rows!
        let ns_combo_block = "ws:cap-combo-block";
        for i in 0..SHADOW_MAX_UNCORROBORATED_PER_SESSION {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, 'Own row.', 0.50, ?4, 's-own', 's-own', 1, NULL,
                           '2026-11-01T10:00:00Z', '2026-11-01T10:00:00Z', '2026-11-15T10:00:00Z')",
                params![format!("SHAD-CBOWN-{i:02}"), ns_combo_block, format!("cbo-{i:02}"), q8_32],
            )
            .unwrap();
        }
        for i in 0..SHADOW_MAX_ROWS_PER_NAMESPACE {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, 'Protected row.', 0.95, ?4, 's-other', 's-other2', 2, NULL,
                           '2026-11-01T10:00:00Z', '2026-11-01T10:00:00Z', '2026-11-15T10:00:00Z')",
                params![format!("SHAD-CBPROT-{i:03}"), ns_combo_block, format!("cbp-{i:03}"), q8_32],
            )
            .unwrap();
        }
        let blocked = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_combo_block,
                dedup_hash: "cbo-new",
                text: "Must skip cleanly without deleting own rows.",
                decision_score: 0.99,
                embedding_f32: &orth_32,
                session_id: "s-own",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T10:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("blocked combined overflow");
        assert_eq!(blocked, ShadowUpsertOutcome::SkippedCapFull);
        let own_still: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM shadow_rule_candidates WHERE namespace = ?1 AND first_session_id = 's-own'",
                params![ns_combo_block],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            own_still,
            SHADOW_MAX_UNCORROBORATED_PER_SESSION as i64,
            "SkippedCapFull must delete zero own rows when 256-row cap blocks insertion"
        );

        // 4. Q8 dimension-mismatch decode skip telemetry counts skipped rows accurately.
        let ns_q8 = "ws:q8-skips";
        let bad_q8 = encode_embedding_q8(&basis_vec(0)).unwrap(); // 32-dim Q8 blob
        for idx in 0..2usize {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, 0.85, ?5, 's0', 's0', 1, NULL,
                           '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z')",
                params![format!("SHAD-BADQ8-{idx}"), ns_q8, format!("hb-{idx}"), format!("Legacy {idx}"), bad_q8],
            )
            .expect("seed mismatched dim row");
        }
        let v64 = make_orth_vec(64, 3);
        let (out_q8, skips) = upsert_or_corroborate_shadow_candidate_with_stats(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_q8,
                dedup_hash: "h-64dim",
                text: "Fresh 64-dim candidate.",
                decision_score: 0.90,
                embedding_f32: &v64,
                session_id: "s1",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m-64",
                now_iso: "2026-11-02T00:00:00Z",
                source: None,
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("upsert with dim mismatch");
        assert!(matches!(out_q8, ShadowUpsertOutcome::Inserted { .. }));
        assert_eq!(skips, 2, "both 32-dim rows must be counted as Q8 decode skips");
    }

    #[test]
    fn unverified_insert_only_exact_verbatim_adoption_clamps_preupgrade_hit_count_and_variant_no_shadowing() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:provenance-adopt";
        let v1 = basis_vec(9);
        let v_near = perturbed_high_cos_vec(&v1);
        assert!(cosine_similarity(&v1, &v_near) >= 0.95);

        // 1. Unverified seed inserts at hit_count=1 using shared sentinel; repeated unverified
        // exact/verbatim hits never increment or promote.
        let seed = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-timeout-5s",
                text: "Always enforce a 5 s webhook timeout.",
                decision_score: 0.90,
                embedding_f32: &v1,
                session_id: "cli-ingest-text",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: Some("cli_text"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("seed unverified");
        let seed_cid = match seed {
            ShadowUpsertOutcome::Inserted { candidate_id } => candidate_id,
            other => panic!("expected Inserted, got {other:?}"),
        };
        let row = get_shadow_candidate_by_namespace_and_id(&conn, ns, &seed_cid)
            .unwrap()
            .unwrap();
        assert_eq!(row.first_session_id, UNVERIFIED_CLI_TEXT_SESSION_ID);
        assert_eq!(row.last_session_id, UNVERIFIED_CLI_TEXT_SESSION_ID);
        assert_eq!(row.hit_count, 1);

        let repeat_unverified = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-timeout-5000ms",
                text: "Always enforce a 5000 ms webhook timeout.",
                decision_score: 0.91,
                embedding_f32: &v_near,
                session_id: "default-session",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:05:00Z",
                source: Some("cli_text"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("verbatim repeat from unverified");
        assert!(matches!(
            repeat_unverified,
            ShadowUpsertOutcome::DuplicateSameSession { hit_count: 1, .. }
        ));
        assert!(crate::db::list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());

        // 2. Non-verbatim Variant from verified session A MUST NOT adopt the unverified seed;
        // instead it inserts as its own independent verified row `(A, A, 1)`.
        let var_verified = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-timeout-variant",
                text: "Never disable webhook timeout enforcement.",
                decision_score: 0.92,
                embedding_f32: &v_near,
                session_id: "vt:aaaaaaaaaaaaaaaaaaaaaaaa",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:10:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("verified variant against unverified seed");
        let var_cid = match var_verified {
            ShadowUpsertOutcome::Inserted { candidate_id } => candidate_id,
            other => panic!("expected independent Inserted for variant, got {other:?}"),
        };
        assert_ne!(var_cid, seed_cid);

        // 3. Simulate a pre-upgrade legacy unverified row carrying `hit_count = 3` and
        // `first_session_id = "default-session"`: first verified Exact/Verbatim hit MUST adopt it
        // and explicitly clamp `hit_count = 1` so two distinct verified sessions (`A`, `B`) are
        // still required to promote.
        conn.execute(
            "UPDATE shadow_rule_candidates
             SET first_session_id = 'default-session', last_session_id = 'cli-ingest-text', hit_count = 3
             WHERE candidate_id = ?1 AND namespace = ?2",
            params![&seed_cid, ns],
        )
        .unwrap();

        let adopted = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-timeout-5s",
                text: "Always enforce a 5 s webhook timeout.",
                decision_score: 0.92,
                embedding_f32: &v1,
                session_id: "vt:aaaaaaaaaaaaaaaaaaaaaaaa",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("first-verified adoption");
        assert!(matches!(
            adopted,
            ShadowUpsertOutcome::Corroborated {
                ref candidate_id,
                hit_count: 1,
                already_promoted_mutation_id: None,
                ..
            } if candidate_id == &seed_cid
        ));
        let adopted_row = get_shadow_candidate_by_namespace_and_id(&conn, ns, &seed_cid)
            .unwrap()
            .unwrap();
        assert_eq!(adopted_row.first_session_id, "vt:aaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(adopted_row.last_session_id, "vt:aaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(adopted_row.hit_count, 1);
        assert!(crate::db::list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());

        // Same verified session A repeating MUST suppress (`DuplicateSameSession`).
        let same_a = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-timeout-5s",
                text: "Always enforce a 5 s webhook timeout.",
                decision_score: 0.92,
                embedding_f32: &v1,
                session_id: "vt:aaaaaaaaaaaaaaaaaaaaaaaa",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T10:05:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("repeat verified session A");
        assert!(matches!(
            same_a,
            ShadowUpsertOutcome::DuplicateSameSession { hit_count: 1, .. }
        ));

        // Distinct verified session B promotes cleanly at hit_count = 2.
        let promoted = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-timeout-5s",
                text: "Always enforce a 5 s webhook timeout.",
                decision_score: 0.93,
                embedding_f32: &v1,
                session_id: "vt:bbbbbbbbbbbbbbbbbbbbbbbb",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-03T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("second distinct verified session promotes");
        assert!(matches!(
            promoted,
            ShadowUpsertOutcome::PromotedToHitl {
                ref candidate_id,
                hit_count: 2,
                ..
            } if candidate_id == &seed_cid
        ));

        // 4. Unverified Variant against an existing verified row inserts independently without
        // mutating or shadowing the verified row.
        let unverified_var = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-unverified-variant",
                text: "Prefer strict webhook timeout telemetry.",
                decision_score: 0.89,
                embedding_f32: &v_near,
                session_id: "unverified:cli-text",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-03T10:05:00Z",
                source: Some("cli_text"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .expect("unverified variant inserts independently");
        assert!(matches!(unverified_var, ShadowUpsertOutcome::Inserted { .. }));
        let var_row = get_shadow_candidate_by_namespace_and_id(&conn, ns, &var_cid)
            .unwrap()
            .unwrap();
        assert_eq!(var_row.hit_count, 1, "verified sibling row must remain untouched");
    }

    #[test]
    fn non_live_promoted_exact_row_recycles_cleanly_including_stale_pending_and_rejected() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:non-live-recycle";
        let v = basis_vec(14);
        let text = "Always verify webhook signatures before parsing JSON.";

        let ins = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-hmac",
                text,
                decision_score: 0.91,
                embedding_f32: &v,
                session_id: "vt:111111111111111111111111",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        let cid = match ins {
            ShadowUpsertOutcome::Inserted { candidate_id } => candidate_id,
            other => panic!("expected Inserted, got {other:?}"),
        };
        let prom = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-hmac",
                text,
                decision_score: 0.92,
                embedding_f32: &v,
                session_id: "vt:222222222222222222222222",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        let (node_uid, mid) = match prom {
            ShadowUpsertOutcome::PromotedToHitl {
                node_uid,
                mutation_id,
                ..
            } => (node_uid, mutation_id),
            other => panic!("expected PromotedToHitl, got {other:?}"),
        };
        assert!(is_shadow_promotion_live(&conn, ns, &mid).unwrap());

        // Archiving the PROVISIONAL node advances `rev_seq`, rendering the `PENDING` mutation
        // non-live (prevents stale-PENDING wedging).
        conn.execute(
            "UPDATE nodes SET stage_status = 'ARCHIVED', valid_from = '2026-11-03T10:00:00Z',
                              updated_at = '2026-11-03T10:00:00Z', change_reason = 'archived'
             WHERE namespace = ?1 AND uid = ?2",
            params![ns, &node_uid],
        )
        .unwrap();
        assert!(
            !is_shadow_promotion_live(&conn, ns, &mid).unwrap(),
            "stale-rev_seq PENDING mutation must be non-live after target archival"
        );

        // Revisiting exact `dedup_hash` from original session A recycles the row to hit_count = 1.
        let recycled = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-hmac",
                text,
                decision_score: 0.93,
                embedding_f32: &v,
                session_id: "vt:111111111111111111111111",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-04T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert_eq!(
            recycled,
            ShadowUpsertOutcome::Inserted {
                candidate_id: cid.clone()
            }
        );
        let row = get_shadow_candidate_by_namespace_and_id(&conn, ns, &cid)
            .unwrap()
            .unwrap();
        assert_eq!(row.hit_count, 1);
        assert_eq!(row.promoted_mutation_id, None);
        assert_eq!(row.first_session_id, "vt:111111111111111111111111");
        assert_eq!(row.last_session_id, "vt:111111111111111111111111");
    }

    #[test]
    fn verified_verbatim_outranks_exact_unverified_and_stale_exact_respects_quota_and_live_siblings() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:precedence-and-recycle-quota";
        let v1 = basis_vec(19);
        let v_near = perturbed_high_cos_vec(&v1);
        assert!(cosine_similarity(&v1, &v_near) >= 0.95);

        // 1. Seed a Tier-2 unverified row (`5 s`, `H1`) and a Tier-3 verified unpromoted `Verbatim`
        // sibling (`5000 ms`, `H2`, `first = S1`) directly to simulate pre-existing coexistence.
        let unv_q8 = encode_embedding_q8(&v1).unwrap();
        let ver_q8 = encode_embedding_q8(&v_near).unwrap();
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES
             ('SHAD-UNV-5S', ?1, 'h-5s', 'Always enforce a 5 s API timeout.', 0.90, ?2,
              'unverified:cli-text', 'unverified:cli-text', 1, NULL,
              '2026-11-01T10:00:00Z', '2026-11-01T10:00:00Z', '2026-11-15T10:00:00Z'),
             ('SHAD-VER-5000MS', ?1, 'h-5000ms', 'Always enforce a 5000 ms API timeout.', 0.91, ?3,
              'vt:aaaaaaaaaaaaaaaaaaaaaaaa', 'vt:aaaaaaaaaaaaaaaaaaaaaaaa', 1, NULL,
              '2026-11-01T10:05:00Z', '2026-11-01T10:05:00Z', '2026-11-15T10:05:00Z')",
            params![ns, unv_q8, ver_q8],
        )
        .unwrap();

        // Verified session B uttering exact `h-5s` MUST pick Tier-3 `SHAD-VER-5000MS` (corroborating
        // to promotion) instead of being shadowed by exact Tier-2 `SHAD-UNV-5S`.
        let out_tier3 = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-5s",
                text: "Always enforce a 5 s API timeout.",
                decision_score: 0.92,
                embedding_f32: &v1,
                session_id: "vt:bbbbbbbbbbbbbbbbbbbbbbbb",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(
            matches!(
                out_tier3,
                ShadowUpsertOutcome::PromotedToHitl {
                    ref candidate_id,
                    hit_count: 2,
                    ..
                } if candidate_id == "SHAD-VER-5000MS"
            ),
            "Tier-3 verified Verbatim sibling must outrank Tier-2 exact unverified seed: {out_tier3:?}"
        );

        // 2. Non-exact Verbatim adoption (`5000 ms` adopting unverified `5 s` in a clean namespace).
        let ns_ad = "ws:non-exact-verbatim-adopt";
        upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_ad,
                dedup_hash: "h-ad-5s",
                text: "Always keep cache TTL at 5 s.",
                decision_score: 0.90,
                embedding_f32: &v1,
                session_id: "unverified:cli-text",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: Some("cli_text"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        let adopt_non_exact = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_ad,
                dedup_hash: "h-ad-5000ms",
                text: "Always keep cache TTL at 5000 ms.",
                decision_score: 0.91,
                embedding_f32: &v_near,
                session_id: "vt:cccccccccccccccccccccccc",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(matches!(
            adopt_non_exact,
            ShadowUpsertOutcome::Corroborated {
                hit_count: 1,
                already_promoted_mutation_id: None,
                ..
            }
        ));

        // 3. Stale non-live exact row MUST NOT shadow a live unit-verbatim sibling, AND when
        // recycled on an unmatched insert MUST still enforce the 32-row per-session quota.
        let ns_st = "ws:stale-exact-live-sibling";
        let v_s1 = basis_vec(22);
        let v_s2 = perturbed_high_cos_vec(&v_s1);
        let q8_s1 = encode_embedding_q8(&v_s1).unwrap();
        let q8_s2 = encode_embedding_q8(&v_s2).unwrap();
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES
             ('SHAD-STALE-EXACT', ?1, 'h-st-5s', 'Always set retry delay to 5 s.', 0.90, ?2,
              'vt:111111111111111111111111', 'vt:222222222222222222222222', 2, 'HITL-MISSING-DEAD',
              '2026-11-01T10:00:00Z', '2026-11-01T10:00:00Z', '2026-11-15T10:00:00Z'),
             ('SHAD-LIVE-SIB', ?1, 'h-st-5000ms', 'Always set retry delay to 5000 ms.', 0.91, ?3,
              'vt:333333333333333333333333', 'vt:333333333333333333333333', 1, NULL,
              '2026-11-02T10:00:00Z', '2026-11-02T10:00:00Z', '2026-11-16T10:00:00Z')",
            params![ns_st, q8_s1, q8_s2],
        )
        .unwrap();
        let live_corrob = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_st,
                dedup_hash: "h-st-5s",
                text: "Always set retry delay to 5 s.",
                decision_score: 0.92,
                embedding_f32: &v_s1,
                session_id: "vt:444444444444444444444444",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-03T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(
            matches!(
                live_corrob,
                ShadowUpsertOutcome::PromotedToHitl {
                    ref candidate_id,
                    hit_count: 2,
                    ..
                } if candidate_id == "SHAD-LIVE-SIB"
            ),
            "non-live exact row must never shadow live cosine/verbatim corroboration: {live_corrob:?}"
        );

        // 4. Quota enforcement on recycling: fill unverified quota to 32 (mixing legacy
        // `'default-session'` and `'unverified:cli-text'`) with higher score at same timestamp,
        // then attempt to recycle a non-live exact row with a lower score -> must return SkippedCapFull.
        let ns_q = "ws:recycle-quota";
        let v_dead = basis_vec(29);
        let q8_dead = encode_embedding_q8(&v_dead).unwrap();
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES ('SHAD-DEAD-Q', ?1, 'h-dead-q', 'Dead candidate.', 0.90, ?2,
                       'vt:aaaaaaaaaaaaaaaaaaaaaaaa', 'vt:bbbbbbbbbbbbbbbbbbbbbbbb', 2, 'HITL-DEAD-Q',
                       '2026-11-01T10:00:00Z', '2026-11-01T10:00:00Z', '2026-11-15T10:00:00Z')",
            params![ns_q, q8_dead],
        )
        .unwrap();
        for idx in 0..SHADOW_MAX_UNCORROBORATED_PER_SESSION {
            let mut ov = vec![0.0f32; 32];
            ov[idx % 32] = if idx < 16 { 1.0 } else { -1.0 };
            let oq8 = encode_embedding_q8(&ov).unwrap();
            let sess = if idx == 0 {
                "default-session"
            } else {
                UNVERIFIED_CLI_TEXT_SESSION_ID
            };
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, 0.95, ?5, ?6, ?6, 1, NULL,
                           '2026-11-05T10:00:00Z', '2026-11-05T10:00:00Z', '2026-11-19T10:00:00Z')",
                params![
                    format!("SHAD-UNV-Q-{idx}"),
                    ns_q,
                    format!("h-unv-q-{idx}"),
                    format!("Unverified candidate {idx}."),
                    oq8,
                    sess
                ],
            )
            .unwrap();
        }
        let blocked_recycle = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_q,
                dedup_hash: "h-dead-q",
                text: "Dead candidate.",
                decision_score: 0.70,
                embedding_f32: &v_dead,
                session_id: "unverified:cli-text",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T10:00:00Z",
                source: Some("cli_text"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert_eq!(
            blocked_recycle,
            ShadowUpsertOutcome::SkippedCapFull,
            "recycling a non-live row must still enforce the 32-row per-session uncorroborated quota"
        );

        // 5. Leading/trailing control chars in raw `input.session_id` MUST classify as unverified
        // rather than being stripped by `.trim()` prior to validation.
        let ns_ctrl = "ws:ctrl-sid";
        let v_ctrl = basis_vec(30);
        let c1 = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_ctrl,
                dedup_hash: "h-ctrl-1",
                text: "Always validate raw session IDs.",
                decision_score: 0.9,
                embedding_f32: &v_ctrl,
                session_id: "conv-1\n",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T11:00:00Z",
                source: Some("eval"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(matches!(c1, ShadowUpsertOutcome::Inserted { .. }));
        let c2 = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_ctrl,
                dedup_hash: "h-ctrl-1",
                text: "Always validate raw session IDs.",
                decision_score: 0.9,
                embedding_f32: &v_ctrl,
                session_id: "\tconv-2\u{0085}",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T11:01:00Z",
                source: Some("eval"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(
            matches!(c2, ShadowUpsertOutcome::DuplicateSameSession { hit_count: 1, .. }),
            "raw control-char session IDs must stay unverified and never corroborate: {c2:?}"
        );

        // 6. Unverified `Verbatim` suppression against a live-promoted row MUST NOT be shadowed
        // by either (a) a coexisting unpromoted verified `Variant` row or (b) a higher-cosine
        // live-promoted `Variant` row.
        let ns_unv_live = "ws:unv-live-verbatim";
        let v_target = basis_vec(12);
        let mut v_live_verb = v_target.clone();
        v_live_verb[13] = 0.25; // cos ~ 0.97 with v_target
        l2_normalize_in_place(&mut v_live_verb);
        let mut v_unprom_var = v_target.clone();
        v_unprom_var[14] = 0.35; // cos ~ 0.94 with v_target
        l2_normalize_in_place(&mut v_unprom_var);
        let mut v_live_var = v_target.clone();
        v_live_var[15] = 0.10; // cos ~ 0.995 with v_target (higher cosine than v_live_verb!)
        l2_normalize_in_place(&mut v_live_var);

        let att = crate::db::nodes::ApprovalAttestation::TestSynthetic {
            reviewer_id: "test-reviewer".to_string(),
        };
        for uid in ["RULE-LIVE-VERB", "RULE-LIVE-VAR"] {
            crate::db::nodes::insert_node_attested(
                &conn,
                &crate::schema::NewNode {
                    uid: uid.to_string(),
                    namespace: ns_unv_live.to_string(),
                    node_type: crate::schema::NodeType::Rule,
                    title: uid.to_string(),
                    body: "Always enforce 5000 ms webhook timeouts.".to_string(),
                    reversibility: crate::schema::Reversibility::TwoWayDoor,
                    epistemic_status: crate::schema::EpistemicStatus::HumanVerified,
                    stage_status: crate::schema::StageStatus::Active,
                    sensitivity: Some(crate::schema::Sensitivity::LocalOnly),
                    model_id: Some("m1".to_string()),
                    valid_from: "2026-11-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES
             ('SHAD-LIVE-VERB', ?1, 'h-5000ms', 'Always enforce 5000 ms webhook timeouts.', 0.95, ?2,
              'vt:aaaaaaaaaaaaaaaaaaaaaaaa', 'vt:bbbbbbbbbbbbbbbbbbbbbbbb', 2, 'VERIFIED:RULE-LIVE-VERB',
              '2026-11-01T10:00:00Z', '2026-11-01T10:00:00Z', '2026-11-15T10:00:00Z'),
             ('SHAD-UNPROM-VAR', ?1, 'h-unprom-var', 'Never disable webhook timeout enforcement.', 0.90, ?3,
              'vt:cccccccccccccccccccccccc', 'vt:cccccccccccccccccccccccc', 1, NULL,
              '2026-11-01T10:01:00Z', '2026-11-01T10:01:00Z', '2026-11-15T10:01:00Z'),
             ('SHAD-LIVE-VAR', ?1, 'h-live-var', 'Always enforce strict 5 s webhook timeouts.', 0.95, ?4,
              'vt:dddddddddddddddddddddddd', 'vt:eeeeeeeeeeeeeeeeeeeeeeee', 2, 'VERIFIED:RULE-LIVE-VAR',
              '2026-11-01T10:02:00Z', '2026-11-01T10:02:00Z', '2026-11-15T10:02:00Z')",
            params![
                ns_unv_live,
                encode_embedding_q8(&v_live_verb).unwrap(),
                encode_embedding_q8(&v_unprom_var).unwrap(),
                encode_embedding_q8(&v_live_var).unwrap(),
            ],
        )
        .unwrap();

        let unv_verbatim = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_unv_live,
                dedup_hash: "h-5s",
                text: "Always enforce 5 s webhook timeouts.",
                decision_score: 0.92,
                embedding_f32: &v_target,
                session_id: "unverified:cli-text",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T12:00:00Z",
                source: Some("cli_text"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(
            matches!(
                unv_verbatim,
                ShadowUpsertOutcome::DuplicateSameSession { ref candidate_id, hit_count: 2, .. }
                    if candidate_id == "SHAD-LIVE-VERB"
            ),
            "unverified Verbatim hit must suppress against live-promoted Verbatim despite coexisting Variant rows: {unv_verbatim:?}"
        );

        // 7. First-verified adoption MUST enforce the adopting session's 32-row uncorroborated
        // quota so verified session A + `CliText` seeding cannot accumulate > 32 rows.
        let ns_aq = "ws:adopt-quota";
        let sess_a = "vt:111111111111111111111111";
        let sess_victim = "vt:222222222222222222222222";
        let v_victim = basis_vec(0);
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES ('SHAD-VICTIM', ?1, 'h-victim', 'Victim pending rule.', 0.70, ?2,
                       ?3, ?3, 1, NULL,
                       '2026-11-01T10:00:00Z', '2026-11-01T10:00:00Z', '2026-11-15T10:00:00Z')",
            params![ns_aq, encode_embedding_q8(&v_victim).unwrap(), sess_victim],
        )
        .unwrap();
        for idx in 0..SHADOW_MAX_UNCORROBORATED_PER_SESSION {
            let mut ov = vec![0.0f32; 32];
            ov[idx % 32] = if idx < 16 { 1.0 } else { -1.0 };
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, 0.90, ?5, ?6, ?6, 1, NULL,
                           '2026-11-05T10:00:00Z', '2026-11-05T10:00:00Z', '2026-11-19T10:00:00Z')",
                params![
                    format!("SHAD-A-{idx}"),
                    ns_aq,
                    format!("h-a-{idx}"),
                    format!("Session A rule {idx}."),
                    encode_embedding_q8(&ov).unwrap(),
                    sess_a
                ],
            )
            .unwrap();
        }
        let v_seed_weak = basis_vec(21);
        let v_seed_strong = basis_vec(22);
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES
             ('SHAD-SEED-WEAK', ?1, 'h-seed-weak', 'Weak unverified seed.', 0.70, ?2,
              'unverified:cli-text', 'unverified:cli-text', 1, NULL,
              '2026-11-05T10:00:00Z', '2026-11-05T10:00:00Z', '2026-11-19T10:00:00Z'),
             ('SHAD-SEED-STRONG', ?1, 'h-seed-strong', 'Strong unverified seed.', 0.95, ?3,
              'unverified:cli-text', 'unverified:cli-text', 1, NULL,
              '2026-11-05T10:00:00Z', '2026-11-05T10:00:00Z', '2026-11-19T10:00:00Z')",
            params![
                ns_aq,
                encode_embedding_q8(&v_seed_weak).unwrap(),
                encode_embedding_q8(&v_seed_strong).unwrap(),
            ],
        )
        .unwrap();

        // Same-timestamp lower-score adoption MUST be blocked by session A's 32-row quota.
        let blocked_adopt = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_aq,
                dedup_hash: "h-seed-weak",
                text: "Weak unverified seed.",
                decision_score: 0.70,
                embedding_f32: &v_seed_weak,
                session_id: sess_a,
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert_eq!(blocked_adopt, ShadowUpsertOutcome::SkippedCapFull);

        // Strictly stronger adoption evicts 1 of session A's own rows, keeping A strictly at 32
        // and leaving victim's row completely untouched.
        let ok_adopt = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_aq,
                dedup_hash: "h-seed-strong",
                text: "Strong unverified seed.",
                decision_score: 0.95,
                embedding_f32: &v_seed_strong,
                session_id: sess_a,
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(matches!(
            ok_adopt,
            ShadowUpsertOutcome::Corroborated { ref candidate_id, hit_count: 1, .. }
                if candidate_id == "SHAD-SEED-STRONG"
        ));
        let sess_a_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM shadow_rule_candidates
                 WHERE namespace = ?1 AND first_session_id = ?2",
                params![ns_aq, sess_a],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sess_a_count, SHADOW_MAX_UNCORROBORATED_PER_SESSION as i64);
        let victim_exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM shadow_rule_candidates
                 WHERE namespace = ?1 AND candidate_id = 'SHAD-VICTIM'",
                params![ns_aq],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(victim_exists, 1);
    }

    #[test]
    fn shadow_precision_zero_loss_variants_sibling_pending_non_live_cap_and_verified_backfill() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");

        // 1. Same-session `Variant` inserts independently rather than returning DuplicateSameSession,
        //    and does not shadow an eligible distinct-session `Variant` sibling.
        let ns_ss = "ws:same-sess-var";
        let v_base = basis_vec(2);
        let v_var = perturbed_high_cos_vec(&v_base);
        upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_ss,
                dedup_hash: "h-always",
                text: "Always enable mTLS on internal RPC.",
                decision_score: 0.90,
                embedding_f32: &v_base,
                session_id: "vt:aaaaaaaaaaaaaaaaaaaaaaaa",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        let ss_var = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_ss,
                dedup_hash: "h-never",
                text: "Never enable mTLS on internal RPC.",
                decision_score: 0.90,
                embedding_f32: &v_var,
                session_id: "vt:aaaaaaaaaaaaaaaaaaaaaaaa",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:05:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(
            matches!(ss_var, ShadowUpsertOutcome::Inserted { .. }),
            "same-session Variant self-correction must insert independently: {ss_var:?}"
        );
        assert_eq!(list_shadow_candidates(&conn, ns_ss, None, 10).unwrap().len(), 2);

        // 2. Post-promotion immutability & sibling `related_pending` (including conflicting-unit siblings).
        let ns_sib = "ws:sib-pending";
        let v_30 = basis_vec(6);
        let v_5 = perturbed_high_cos_vec(&v_30);
        let v_neg = perturbed_high_cos_vec(&v_30);
        upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_sib,
                dedup_hash: "h-30s",
                text: "Use 30s timeouts for webhook workers.",
                decision_score: 0.90,
                embedding_f32: &v_30,
                session_id: "vt:aaaaaaaaaaaaaaaaaaaaaaaa",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        let (uid_30s, mid_30s) = match upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_sib,
                dedup_hash: "h-30s",
                text: "Use 30s timeouts for webhook workers.",
                decision_score: 0.90,
                embedding_f32: &v_30,
                session_id: "vt:bbbbbbbbbbbbbbbbbbbbbbbb",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap()
        {
            ShadowUpsertOutcome::PromotedToHitl {
                node_uid,
                mutation_id,
                ..
            } => (node_uid, mutation_id),
            other => panic!("expected 30s PromotedToHitl, got {other:?}"),
        };
        let mut_30s_before = get_hitl_mutation_row(&conn, &mid_30s).unwrap().unwrap();

        // Subsequent Variant against live-promoted `30s` row MUST NOT mutate `mid_30s` and MUST
        // insert as its own independent sibling row.
        let post_prom_var = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_sib,
                dedup_hash: "h-neg-30s",
                text: "Never use 30s timeouts for webhook workers.",
                decision_score: 0.91,
                embedding_f32: &v_neg,
                session_id: "vt:cccccccccccccccccccccccc",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T11:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(
            matches!(post_prom_var, ShadowUpsertOutcome::Inserted { .. }),
            "post-promotion Variant must insert as independent sibling: {post_prom_var:?}"
        );
        let mut_30s_after = get_hitl_mutation_row(&conn, &mid_30s).unwrap().unwrap();
        assert_eq!(mut_30s_before.reason, mut_30s_after.reason);
        assert_eq!(
            mut_30s_before.related_candidates_json,
            mut_30s_after.related_candidates_json
        );

        // Corroborate conflicting-unit sibling `"5s"` across 2 distinct sessions -> promotes and
        // attaches `related_pending` linking `uid_30s` + `mid_30s`!
        let ins_5s = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_sib,
                dedup_hash: "h-5s",
                text: "Use 5s timeouts for webhook workers.",
                decision_score: 0.92,
                embedding_f32: &v_5,
                session_id: "vt:dddddddddddddddddddddddd",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T12:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(matches!(ins_5s, ShadowUpsertOutcome::Inserted { .. }));
        let mid_5s = match upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_sib,
                dedup_hash: "h-5s",
                text: "Use 5s timeouts for webhook workers.",
                decision_score: 0.92,
                embedding_f32: &v_5,
                session_id: "vt:eeeeeeeeeeeeeeeeeeeeeeee",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T13:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap()
        {
            ShadowUpsertOutcome::PromotedToHitl { mutation_id, .. } => mutation_id,
            other => panic!("expected 5s PromotedToHitl, got {other:?}"),
        };
        let row_5s = get_hitl_mutation_row(&conn, &mid_5s).unwrap().unwrap();
        let rel_5s: Vec<ShadowRelatedEvidence> =
            serde_json::from_str(row_5s.related_candidates_json.as_deref().unwrap()).unwrap();
        assert!(
            rel_5s.iter().any(|e| {
                e.kind.as_deref() == Some("related_pending")
                    && e.uid == uid_30s
                    && e.mutation_id.as_deref() == Some(mid_30s.as_str())
                    && e.title.contains("30s")
            }),
            "5s proposal must link live-PENDING conflicting-unit 30s sibling: {rel_5s:?}"
        );

        // 3. Zero-loss `Variant` on `AlreadyVerified` (without APPROVED mutation -> stamps
        //    `"VERIFIED:<node_uid>"` while keeping `matched.hit_count = 1`) and independent insert.
        let ns_ver = "ws:ver-backfill";
        let v_ver = basis_vec(10);
        let v_ver_var = perturbed_high_cos_vec(&v_ver);
        let hash_ver = "h-already-ver";
        let gen0_hex = deterministic_shadow_id(SHADOW_PROMOTE_DOMAIN, ns_ver, hash_ver);
        let gen0_uid = format!("PROV-SHADOW-{}", gen0_hex[..12].to_ascii_uppercase());
        let att = crate::db::nodes::ApprovalAttestation::TestSynthetic {
            reviewer_id: "lead".to_string(),
        };
        crate::db::nodes::insert_node_attested(
            &conn,
            &NewNode {
                uid: gen0_uid.clone(),
                namespace: ns_ver.to_string(),
                node_type: NodeType::Rule,
                title: "Pre-verified via decide".to_string(),
                body: "Always require signed commits.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: Some("m1".to_string()),
                valid_from: "2026-11-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-01T00:00:00Z".to_string(),
            },
            &att,
        )
        .unwrap();
        let orig_cid = match upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_ver,
                dedup_hash: hash_ver,
                text: "Always require signed commits.",
                decision_score: 0.90,
                embedding_f32: &v_ver,
                session_id: "vt:aaaaaaaaaaaaaaaaaaaaaaaa",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-01T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap()
        {
            ShadowUpsertOutcome::Inserted { candidate_id } => candidate_id,
            other => panic!("expected Inserted, got {other:?}"),
        };
        let var_after_ver = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_ver,
                dedup_hash: "h-already-ver-var",
                text: "Never require signed commits.",
                decision_score: 0.91,
                embedding_f32: &v_ver_var,
                session_id: "vt:bbbbbbbbbbbbbbbbbbbbbbbb",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-02T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(
            matches!(var_after_ver, ShadowUpsertOutcome::Inserted { .. }),
            "Variant hitting AlreadyVerified must fall through to independent insert: {var_after_ver:?}"
        );
        let orig_row = get_shadow_candidate_by_namespace_and_id(&conn, ns_ver, &orig_cid)
            .unwrap()
            .unwrap();
        assert_eq!(orig_row.hit_count, 1, "matched.hit_count must remain unchanged");
        assert_eq!(
            orig_row.promoted_mutation_id.as_deref(),
            Some(format!("VERIFIED:{gen0_uid}").as_str()),
            "AlreadyVerified without approved_mutation_id must backfill VERIFIED:<node_uid>"
        );

        // 4. `cap.rs` non-live eviction: 255 live protected rows + 1 newer/higher-score non-live
        //    promoted tombstone -> older/lower-score live newcomer evicts tombstone unconditionally.
        let ns_deadcap = "ws:cap-nonlive";
        let q8_32 = encode_embedding_q8(&basis_vec(0)).unwrap();
        for i in 0..(SHADOW_MAX_ROWS_PER_NAMESPACE - 1) {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, 'Live protected.', 0.80, ?4, 's1', 's2', 2, NULL,
                           '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-20T00:00:00Z')",
                params![format!("SHAD-LP-{i:03}"), ns_deadcap, format!("hlp-{i:03}"), &q8_32],
            )
            .unwrap();
        }
        // Seed a newer, higher-score, hit_count=2 non-live promoted tombstone (absent mutation target).
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES ('SHAD-TOMBSTONE', ?1, 'h-tomb', 'Dead tombstone.', 0.99, ?2,
                       's1', 's2', 2, 'HITL-MISSING-DEAD',
                       '2026-11-10T00:00:00Z', '2026-11-10T00:00:00Z', '2026-11-24T00:00:00Z')",
            params![ns_deadcap, &q8_32],
        )
        .unwrap();
        let mut orth_32 = vec![0.0f32; 32];
        orth_32[28] = 1.0;
        let evicted_tomb = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_deadcap,
                dedup_hash: "h-live-newcomer",
                text: "Older lower-score live newcomer.",
                decision_score: 0.50,
                embedding_f32: &orth_32,
                session_id: "vt:ffffffffffffffffffffffff",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T00:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(
            matches!(evicted_tomb, ShadowUpsertOutcome::Inserted { .. }),
            "non-live tombstone must be evicted unconditionally ahead of live newcomer: {evicted_tomb:?}"
        );
        assert!(
            get_shadow_candidate_by_namespace_and_id(&conn, ns_deadcap, "SHAD-TOMBSTONE")
                .unwrap()
                .is_none(),
            "dead tombstone must have been evicted"
        );

        // 5. Pre-upgrade unverified rows (`first_session_id = 'default-session'`, `hit_count = 2`,
        //    `promoted_mutation_id IS NULL`) MUST count toward the 32-row shared unverified quota
        //    AND remain evictable at the 256-row cap rather than gaining protection.
        let ns_leg_unv = "ws:cap-legacy-unv";
        for i in 0..SHADOW_MAX_UNCORROBORATED_PER_SESSION {
            let mut ov = vec![0.0f32; 32];
            ov[i % 32] = if i < 16 { 1.0 } else { -1.0 };
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, 0.95, ?5, 'default-session', 'default-session', 2, NULL,
                           '2026-11-05T10:00:00Z', '2026-11-05T10:00:00Z', '2026-11-19T10:00:00Z')",
                params![
                    format!("SHAD-LU-{i:02}"),
                    ns_leg_unv,
                    format!("hlu-{i:02}"),
                    format!("Legacy unverified {i}."),
                    encode_embedding_q8(&ov).unwrap(),
                ],
            )
            .unwrap();
        }
        let blocked_leg_unv = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_leg_unv,
                dedup_hash: "hlu-new-weaker",
                text: "Weaker CliText candidate must be blocked by legacy hit_count=2 quota.",
                decision_score: 0.50,
                embedding_f32: &orth_32,
                session_id: "unverified:cli-text",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T10:00:00Z",
                source: Some("cli_text"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert_eq!(
            blocked_leg_unv,
            ShadowUpsertOutcome::SkippedCapFull,
            "pre-upgrade hit_count>=2 unverified rows must count toward the 32-row shared unverified quota"
        );
    }
}
