//! Tier-2 `shadow_rule_candidates` corroboration buffer operations (`ADR-20261219-BF757B`,
//! `ADR-20261219-DF5688`, `ADR-20261224-EC704B`, `ADR-20261227-E037AA`).
//!
//! Enforces strict verified-namespace isolation (`security-stride #1`), `AC-06.1` subagent
//! quarantine (`is_subagent || origin_trace_id.is_some()` never inserts or increments `hit_count`),
//! `256` active rows/namespace cap, `14`-day TTL pruning with live-`PENDING` refresh, and strictly
//! buffer-only passive corroboration (`0` passive Tier-1 writes; explicit promotion occurs solely
//! via `cortex consolidate --stage-shadow` + `stage_shadow_promotion`).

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
pub use self::codec::{
    canonicalize_shadow_utc_iso, decode_embedding_q8, decode_embedding_q8_any_dim,
    encode_embedding_q8,
};
pub use self::cooldown::{
    PriorLifecycleVerdict, RecentRejectedProvisionalNode, RejectedBodyEmbeddingCache,
    SHADOW_RECENT_REJECTED_SCAN_LIMIT, SHADOW_REJECTION_COOLDOWN_DAYS,
    SHADOW_REJECTION_COOLDOWN_SECS, SemanticRejectedMatch, ShadowSemanticScanState,
    ShadowUpsertCheckedOutcome, UGateIngestGuard, deterministic_lifecycle_uids,
    is_shadow_cooldown_scan_deferred_error, list_recent_rejected_provisional_nodes,
    preview_shadow_promotion_candidate, resolve_prior_lifecycle_in_tx,
    scan_semantic_rejected_matches_out_of_lock,
};
pub use self::evidence::{
    MAX_RELATED_PENDING_SIBLINGS, MAX_SHADOW_VARIANT_SIBLINGS, StagedShadowEvidenceInput,
    build_staged_shadow_evidence_json,
};
use self::live::is_shadow_promotion_live_pending;
pub use self::live::{
    count_active_shadow_candidates, count_expired_shadow_candidates, is_shadow_promotion_live,
    prune_expired_shadow_candidates,
};
use self::matching::{MatchedShadowCandidate, ShadowMatchQuery, find_exact_or_cosine_match};
pub use self::matching::{
    ShadowCorroborationSummary, ShadowVariantSiblingRow, compute_shadow_corroboration_map,
};
pub use self::promote::stage_shadow_promotion;
use crate::db::migrations::msg_err_to_sqlite;
use crate::schema_v5::SHADOW_MAX_ROWS_PER_NAMESPACE;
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
    /// Optional ingestion provenance label retained for caller compatibility (passive Tier-2
    /// `ShadowStage` performs zero Tier-1 promotions per `ADR-20261227-E037AA`).
    pub source: Option<&'a str>,
    /// Retained for caller compatibility; explicit `cortex consolidate --stage-shadow` assembles
    /// governance review evidence (`ADR-20261227-E037AA`).
    pub related_verified: &'a [ShadowRelatedEvidence],
    /// Retained for caller compatibility; passive `ShadowStage` never promotes into Tier-1
    /// (`ADR-20261227-E037AA`).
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
    /// Corroborated in place from a distinct primary session (`hit_count` incremented on exact or
    /// verbatim match, or verified first-time adoption of an unverified row with `hit_count = 1`);
    /// stays in the Tier-2 buffer with zero passive Tier-1 promotion (`ADR-20261227-E037AA`).
    Corroborated {
        candidate_id: String,
        hit_count: i64,
        cosine: f32,
        already_promoted_mutation_id: Option<String>,
    },
    /// Distinct-verified-session non-verbatim (`Variant`) corroboration against an active
    /// unpromoted verified candidate (`primary_candidate_id`): stored incoming text as its own
    /// independent Tier-2 row (`variant_candidate_id`, `hit_count = 1`), refreshed the primary
    /// row's TTL without mutating its `hit_count` or text, and wrote zero Tier-1 mutations.
    CorroboratedVariant {
        primary_candidate_id: String,
        variant_candidate_id: String,
        cosine: f32,
    },
    /// Insert skipped without eviction because either the per-session uncorroborated quota (`32`),
    /// the per-block burst cap (`CorroborateExistingOnly`), or the namespace row cap (`256`) is
    /// full with protected or higher-ranked candidates.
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

/// List strictly active (`expires_at > now_iso`), unpromoted (`promoted_mutation_id IS NULL`)
/// shadow rule candidates scoped to verified `namespace`, filtering `promoted_mutation_id IS NULL`
/// directly in parameterized SQL so already-promoted rows never consume `limit`
/// (`ADR-20261226-DEAFC9` §3, `ADR-20261227-E037AA`).
pub fn list_unpromoted_shadow_candidates(
    conn: &Connection,
    namespace: &str,
    now_iso: &str,
    limit: usize,
) -> rusqlite::Result<Vec<ShadowCandidateRow>> {
    let ns = namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite(
            "NAMESPACE_BOLA_DENIED: list_unpromoted_shadow_candidates requires verified non-empty namespace",
        ));
    }
    if limit == 0 {
        return Ok(Vec::new());
    }
    let canon_ts = canonicalize_shadow_utc_iso(now_iso)?;
    let cap = limit.min(SHADOW_MAX_ROWS_PER_NAMESPACE) as i64;
    let mut stmt = conn.prepare(
        "SELECT candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                first_session_id, last_session_id, hit_count, promoted_mutation_id,
                created_at, updated_at, expires_at
         FROM shadow_rule_candidates
         WHERE namespace = ?1 AND expires_at > ?2 AND promoted_mutation_id IS NULL
         ORDER BY hit_count DESC, decision_score DESC, updated_at DESC, candidate_id ASC
         LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![ns, canon_ts, cap], map_shadow_row)?;
    rows.collect()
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
    /// Permit existing-row matching (`DuplicateSameSession`, `Exact`/`Verbatim` `Corroborated`,
    /// and in-place verified adoption), returning `SkippedCapFull` instead of inserting a new row,
    /// inserting a `CorroboratedVariant` sibling, or recycling a stale tombstone.
    CorroborateExistingOnly,
}

/// Buffer-only shadow corroboration entrypoint (`ADR-20261227-E037AA`); retains the
/// `ShadowSemanticScanState` parameter for source compatibility and always resolves cleanly to
/// `ShadowUpsertCheckedOutcome::Done` with zero Tier-1 writes.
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
    _scan_state: ShadowSemanticScanState<'_>,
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
        let mut variant_corroborated_primary: Option<(String, f32)> = None;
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
                        None,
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
                } else if is_exact_or_verbatim {
                    let new_hit_count = matched.hit_count.saturating_add(1);
                    let next_exp = match matched.promoted_mutation_id.as_deref() {
                        Some(existing_mid)
                            if !is_shadow_promotion_live_pending(conn, ns, existing_mid)? =>
                        {
                            &matched.expires_at
                        }
                        _ => &expires_at,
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
                } else {
                    // Distinct-verified-session `Variant` match against an active unpromoted
                    // verified row: preserve `matched` verbatim and insert incoming text as its
                    // own independent row below (guarding `matched` from self-eviction).
                    variant_corroborated_primary = Some((matched.candidate_id, cosine));
                }
            }
        }

        if matches!(insert_policy, ShadowInsertPolicy::CorroborateExistingOnly) {
            return Ok(ShadowUpsertCheckedOutcome::Done(
                ShadowUpsertOutcome::SkippedCapFull,
                q8_skips,
            ));
        }

        let protected_primary_id = variant_corroborated_primary
            .as_ref()
            .map(|(cid, _)| cid.as_str());
        if !enforce_namespace_row_cap(
            conn,
            ns,
            effective_session_id,
            &canon_now,
            input.decision_score,
            lookup.stale_exact_id.as_deref(),
            protected_primary_id,
        )? {
            return Ok(ShadowUpsertCheckedOutcome::Done(
                ShadowUpsertOutcome::SkippedCapFull,
                q8_skips,
            ));
        }
        let inserted_candidate_id = if let Some(stale_cid) = lookup.stale_exact_id {
            conn.execute(
                "UPDATE shadow_rule_candidates
                 SET text = ?3, decision_score = ?4, embedding_q8 = ?5,
                     first_session_id = ?6, last_session_id = ?6, hit_count = 1,
                     promoted_mutation_id = NULL, created_at = ?7, updated_at = ?7,
                     expires_at = ?8
                 WHERE candidate_id = ?1 AND namespace = ?2",
                params![
                    &stale_cid,
                    ns,
                    text,
                    input.decision_score,
                    &embedding_q8,
                    effective_session_id,
                    &canon_now,
                    &expires_at
                ],
            )?;
            stale_cid
        } else {
            let id_hex = deterministic_shadow_id("shadow-candidate-v1", ns, dedup_hash);
            let candidate_id = format!("SHAD-{}", &id_hex[..20]);
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1, NULL, ?8, ?8, ?9)",
                params![
                    &candidate_id,
                    ns,
                    dedup_hash,
                    text,
                    input.decision_score,
                    embedding_q8,
                    effective_session_id,
                    &canon_now,
                    &expires_at
                ],
            )?;
            candidate_id
        };
        if let Some((primary_candidate_id, var_cosine)) = variant_corroborated_primary {
            // Monotonically refresh primary row TTL strictly after variant insert succeeds without
            // mutating `hit_count`, `last_session_id`, or `text` (`ADR-20261227-E037AA`).
            conn.execute(
                "UPDATE shadow_rule_candidates
                 SET updated_at = CASE WHEN updated_at < ?3 THEN ?3 ELSE updated_at END,
                     expires_at = CASE WHEN expires_at < ?4 THEN ?4 ELSE expires_at END
                 WHERE candidate_id = ?1 AND namespace = ?2 AND promoted_mutation_id IS NULL",
                params![&primary_candidate_id, ns, &canon_now, &expires_at],
            )?;
            return Ok(ShadowUpsertCheckedOutcome::Done(
                ShadowUpsertOutcome::CorroboratedVariant {
                    primary_candidate_id,
                    variant_candidate_id: inserted_candidate_id,
                    cosine: var_cosine,
                },
                q8_skips,
            ));
        }
        Ok(ShadowUpsertCheckedOutcome::Done(
            ShadowUpsertOutcome::Inserted {
                candidate_id: inserted_candidate_id,
            },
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
        .expect("corroborate variant in tier-2 buffer");
        let var_cid = match out2 {
            ShadowUpsertOutcome::CorroboratedVariant {
                primary_candidate_id,
                variant_candidate_id,
                ..
            } => {
                assert_eq!(primary_candidate_id, cid);
                variant_candidate_id
            }
            other => panic!("expected CorroboratedVariant, got {other:?}"),
        };
        assert_ne!(var_cid, cid);
        assert!(crate::db::list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());
        let primary_after = get_shadow_candidate_by_namespace_and_id(&conn, "ws:team-a", &cid)
            .unwrap()
            .unwrap();
        assert_eq!(primary_after.hit_count, 1, "Variant must not silently mutate primary hit_count");
        assert_eq!(primary_after.updated_at, "2026-11-02T10:00:00Z", "primary TTL must refresh post-write");

        // Explicitly stage `cid` via `stage_shadow_promotion` (as `cortex consolidate --stage-shadow` does).
        let (node_uid, mutation_id) = match stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: "ws:team-a",
                dedup_hash: "hash-sql-1",
                text: "Always parameterize SQLite queries across auth boundaries.",
                model_id: "multilingual-e5-small-v1-candle-f16",
                actor: "cortex_consolidate_shadow",
                reason: "explicit stage",
                related_candidates_json: None,
                now_iso: "2026-11-02T10:05:00Z",
            },
        )
        .expect("explicit stage")
        {
            ShadowPromotionResult::Created { node_uid, mutation_id, .. } => (node_uid, mutation_id),
            other => panic!("expected Created, got {other:?}"),
        };
        conn.execute(
            "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3
             WHERE candidate_id = ?1 AND namespace = ?2",
            params![&cid, "ws:team-a", &mutation_id],
        )
        .unwrap();

        let node = get_node_by_namespace_and_uid(&conn, "ws:team-a", &node_uid).unwrap().unwrap();
        assert_eq!(node.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(node.sensitivity, Sensitivity::LocalOnly);
        let mut_row = get_hitl_mutation_row(&conn, &mutation_id).unwrap().unwrap();
        assert_eq!(mut_row.target_namespace, "ws:team-a");
        assert_eq!(mut_row.target_uid, node_uid);
        assert_eq!(mut_row.status, "PENDING");
        assert_eq!(mut_row.requested_action, "PROMOTE_TEACH_RULE");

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
            ShadowUpsertOutcome::Corroborated { hit_count: 2, already_promoted_mutation_id: Some(ref mid), .. }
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
    #[allow(clippy::cognitive_complexity)]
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

        // 1. Unit-equivalent restatement (`30s` vs `30000ms`) corroborates verbatim in Tier-2
        //    (`hit_count = 2`, 0 passive HITL); explicit `build_staged_shadow_evidence_json` +
        //    `stage_shadow_promotion` filters NaN/dups and caps verified/`constitutional` at 3.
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
        let corrob1 = upsert_or_corroborate_shadow_candidate(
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
        .expect("corroborate equiv");
        let cid1 = match corrob1 {
            ShadowUpsertOutcome::Corroborated {
                candidate_id,
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            } => candidate_id,
            other => panic!("expected buffer-only Corroborated hit_count=2, got {other:?}"),
        };
        let target1 = get_shadow_candidate_by_namespace_and_id(&conn, ns, &cid1)
            .unwrap()
            .unwrap();
        let rel1_json = build_staged_shadow_evidence_json(
            &conn,
            &StagedShadowEvidenceInput {
                namespace: ns,
                target: &target1,
                variant_siblings: &[],
                prior_lifecycle: None,
                adr_unit_conflicts: &[],
                related_verified: &evidence,
                canon_now: "2026-11-02T10:05:00Z",
            },
        )
        .unwrap();
        let mid1 = match stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns,
                dedup_hash: &target1.dedup_hash,
                text: &target1.text,
                model_id: "m1",
                actor: "cortex_consolidate_shadow",
                reason: "staged (verbatim=true, unit_conflict=false, constitutional_conflict=AX-001, source=auto_ingest_hook)",
                related_candidates_json: rel1_json.as_deref(),
                now_iso: "2026-11-02T10:05:00Z",
            },
        )
        .unwrap()
        {
            ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
            other => panic!("expected Created, got {other:?}"),
        };
        conn.execute(
            "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3
             WHERE candidate_id = ?1 AND namespace = ?2",
            params![&cid1, ns, &mid1],
        )
        .unwrap();
        let row1 = get_hitl_mutation_row(&conn, &mid1).unwrap().unwrap();
        assert!(row1.reason.contains("verbatim=true"), "{}", row1.reason);
        assert!(row1.reason.contains("unit_conflict=false"), "{}", row1.reason);
        assert!(row1.reason.contains("constitutional_conflict=AX-001"), "{}", row1.reason);
        assert!(row1.reason.contains("source=auto_ingest_hook"), "{}", row1.reason);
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
        //    corroboration); a distinct-session `Variant` returns `CorroboratedVariant` in Tier-2,
        //    and explicit `build_staged_shadow_evidence_json` + `stage_shadow_promotion` attaches
        //    BOTH `shadow_variant` (slot 0) and `prior_rejection` (slot 1), both exempt from the
        //    3-entry verified/constitutional cap, ahead of `[generation=1, prior=...]`.
        assert!(reject_hitl_mutation(&conn, &mid1, "2026-11-03T10:00:00Z", "rejected once").unwrap());
        let seed_cid2 = match upsert_or_corroborate_shadow_candidate(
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
        .expect("re-insert after rejection")
        {
            ShadowUpsertOutcome::Inserted { candidate_id } => candidate_id,
            other => panic!("expected Inserted, got {other:?}"),
        };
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
        let var_out = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns,
                dedup_hash: "h-variant-neg",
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
        .expect("variant corroborates in tier-2 buffer");
        assert!(
            matches!(
                var_out,
                ShadowUpsertOutcome::CorroboratedVariant {
                    ref primary_candidate_id,
                    ..
                } if primary_candidate_id == &seed_cid2
            ),
            "expected CorroboratedVariant against {seed_cid2}, got {var_out:?}"
        );

        let unpromoted =
            list_unpromoted_shadow_candidates(&conn, ns, "2026-11-21T12:00:00Z", 32).unwrap();
        let corrob_map = compute_shadow_corroboration_map(&unpromoted);
        let target2 = unpromoted.iter().find(|r| r.candidate_id == seed_cid2).unwrap();
        assert_eq!(corrob_map[&seed_cid2].effective_hits, 2);
        let prior_ev = match resolve_prior_lifecycle_in_tx(
            &conn,
            ns,
            &target2.dedup_hash,
            None,
            None,
            "2026-12-07T11:00:00Z",
        )
        .unwrap()
        {
            PriorLifecycleVerdict::PriorRejectionElapsed { evidence } => evidence,
            other => panic!("expected PriorRejectionElapsed, got {other:?}"),
        };
        let rel2_json = build_staged_shadow_evidence_json(
            &conn,
            &StagedShadowEvidenceInput {
                namespace: ns,
                target: target2,
                variant_siblings: &corrob_map[&seed_cid2].variant_siblings,
                prior_lifecycle: Some(&prior_ev),
                adr_unit_conflicts: &[],
                related_verified: &evidence,
                canon_now: "2026-11-21T12:00:00Z",
            },
        )
        .unwrap();
        let mid2 = match stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns,
                dedup_hash: &target2.dedup_hash,
                text: &target2.text,
                model_id: "m1",
                actor: "cortex_consolidate_shadow",
                reason: "staged (verbatim=false, unit_conflict=false, constitutional_conflict=AX-001, source=auto_ingest_hook)",
                related_candidates_json: rel2_json.as_deref(),
                now_iso: "2026-12-07T11:00:00Z",
            },
        )
        .unwrap()
        {
            ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
            other => panic!("expected Created gen 1, got {other:?}"),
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

        // 1. Buffer-only Variant against an unpromoted verified row never mutates `matched.hit_count`
        //    and returns `CorroboratedVariant` even if an external PENDING mutation exists.
        let _pre = stage_shadow_promotion(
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
        assert!(matches!(
            var_pend,
            ShadowUpsertOutcome::CorroboratedVariant { ref primary_candidate_id, .. }
            if primary_candidate_id == &seed_cid
        ));
        let seed_after = get_shadow_candidate_by_namespace_and_id(&conn, ns, &seed_cid)
            .unwrap()
            .unwrap();
        assert_eq!(seed_after.hit_count, 1, "Variant must not mutate matched hit_count");
        assert_eq!(seed_after.promoted_mutation_id, None);

        // 2. Variant + stale_exact_id recycling: when incoming Variant's own exact dedup_hash
        //    already exists as a non-live promoted tombstone, inserting the Variant recycles
        //    `stale_exact_id` in place without UNIQUE collision and returns `CorroboratedVariant`.
        let v3 = basis_vec(19);
        let mut v4 = v3.clone();
        v4[20] += 0.04;
        l2_normalize_in_place(&mut v4);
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
        let stale_var_cid = match upsert_or_corroborate_shadow_candidate(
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
        .unwrap()
        {
            ShadowUpsertOutcome::CorroboratedVariant {
                variant_candidate_id,
                ..
            } => variant_candidate_id,
            other => panic!("expected CorroboratedVariant, got {other:?}"),
        };
        let rej_mid = match stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns,
                dedup_hash: "h-ex-var-2",
                text: "Alternate exhausted shadow rule text.",
                model_id: "m1",
                actor: "cortex_consolidate_shadow",
                reason: "stage var",
                related_candidates_json: None,
                now_iso: "2026-11-22T00:00:00Z",
            },
        )
        .unwrap()
        {
            ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
            other => panic!("expected Created, got {other:?}"),
        };
        conn.execute(
            "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3
             WHERE candidate_id = ?1 AND namespace = ?2",
            params![&stale_var_cid, ns, &rej_mid],
        )
        .unwrap();
        assert!(reject_hitl_mutation(&conn, &rej_mid, "2026-11-22T01:00:00Z", "rej").unwrap());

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
        assert!(
            matches!(
                recycled,
                ShadowUpsertOutcome::CorroboratedVariant {
                    ref primary_candidate_id,
                    ref variant_candidate_id,
                    ..
                } if primary_candidate_id == &ex_seed && variant_candidate_id == &stale_var_cid
            ),
            "stale exact row must recycle cleanly in place on Variant fallthrough: {recycled:?}"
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
        .expect("second distinct verified session corroborates");
        assert!(matches!(
            promoted,
            ShadowUpsertOutcome::Corroborated {
                ref candidate_id,
                hit_count: 2,
                already_promoted_mutation_id: None,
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
        let corrob = upsert_or_corroborate_shadow_candidate(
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
        assert!(matches!(
            corrob,
            ShadowUpsertOutcome::Corroborated {
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            }
        ));
        let (node_uid, mid) = match stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns,
                dedup_hash: "h-hmac",
                text,
                model_id: "m1",
                actor: "cortex_consolidate_shadow",
                reason: "explicit stage",
                related_candidates_json: None,
                now_iso: "2026-11-02T10:05:00Z",
            },
        )
        .unwrap()
        {
            ShadowPromotionResult::Created {
                node_uid,
                mutation_id,
                ..
            } => (node_uid, mutation_id),
            other => panic!("expected Created, got {other:?}"),
        };
        conn.execute(
            "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3
             WHERE candidate_id = ?1 AND namespace = ?2",
            params![&cid, ns, &mid],
        )
        .unwrap();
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
                ShadowUpsertOutcome::Corroborated {
                    ref candidate_id,
                    hit_count: 2,
                    already_promoted_mutation_id: None,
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
                ShadowUpsertOutcome::Corroborated {
                    ref candidate_id,
                    hit_count: 2,
                    already_promoted_mutation_id: None,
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
        let cid_30s = match upsert_or_corroborate_shadow_candidate(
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
            ShadowUpsertOutcome::Corroborated {
                candidate_id,
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            } => candidate_id,
            other => panic!("expected 30s Corroborated, got {other:?}"),
        };
        let (uid_30s, mid_30s) = match stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns_sib,
                dedup_hash: "h-30s",
                text: "Use 30s timeouts for webhook workers.",
                model_id: "m1",
                actor: "cortex_consolidate_shadow",
                reason: "explicit stage 30s",
                related_candidates_json: None,
                now_iso: "2026-11-02T10:05:00Z",
            },
        )
        .unwrap()
        {
            ShadowPromotionResult::Created {
                node_uid,
                mutation_id,
                ..
            } => (node_uid, mutation_id),
            other => panic!("expected 30s Created, got {other:?}"),
        };
        conn.execute(
            "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3
             WHERE candidate_id = ?1 AND namespace = ?2",
            params![&cid_30s, ns_sib, &mid_30s],
        )
        .unwrap();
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

        // Corroborate conflicting-unit sibling `"5s"` across 2 distinct sessions, then explicitly
        // stage with `build_staged_shadow_evidence_json` -> links `related_pending` (`uid_30s` + `mid_30s`)!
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
        let cid_5s = match upsert_or_corroborate_shadow_candidate(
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
            ShadowUpsertOutcome::Corroborated {
                candidate_id,
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            } => candidate_id,
            other => panic!("expected 5s Corroborated, got {other:?}"),
        };
        let row_5s_cand = get_shadow_candidate_by_namespace_and_id(&conn, ns_sib, &cid_5s)
            .unwrap()
            .unwrap();
        let rel_5s_json = build_staged_shadow_evidence_json(
            &conn,
            &StagedShadowEvidenceInput {
                namespace: ns_sib,
                target: &row_5s_cand,
                variant_siblings: &[],
                prior_lifecycle: None,
                adr_unit_conflicts: &[],
                related_verified: &[],
                canon_now: "2026-11-02T13:05:00Z",
            },
        )
        .unwrap();
        let mid_5s = match stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns_sib,
                dedup_hash: "h-5s",
                text: "Use 5s timeouts for webhook workers.",
                model_id: "m1",
                actor: "cortex_consolidate_shadow",
                reason: "explicit stage 5s",
                related_candidates_json: rel_5s_json.as_deref(),
                now_iso: "2026-11-02T13:05:00Z",
            },
        )
        .unwrap()
        {
            ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
            other => panic!("expected 5s Created, got {other:?}"),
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

        // 3. Zero-loss `Variant` on an unpromoted row whose deterministic UID is `AlreadyVerified`:
        //    passive upsert stays buffer-only (`CorroboratedVariant`, `orig_row.hit_count == 1`),
        //    and explicit `stage_shadow_promotion` detects `AlreadyVerified` without creating a dup.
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
            matches!(
                var_after_ver,
                ShadowUpsertOutcome::CorroboratedVariant { ref primary_candidate_id, .. }
                if primary_candidate_id == &orig_cid
            ),
            "expected CorroboratedVariant against {orig_cid}, got {var_after_ver:?}"
        );
        let orig_row = get_shadow_candidate_by_namespace_and_id(&conn, ns_ver, &orig_cid)
            .unwrap()
            .unwrap();
        assert_eq!(orig_row.hit_count, 1, "matched.hit_count must remain unchanged");
        let explicit_ver = stage_shadow_promotion(
            &conn,
            &ShadowPromotionRequest {
                namespace: ns_ver,
                dedup_hash: hash_ver,
                text: "Always require signed commits.",
                model_id: "m1",
                actor: "cortex_consolidate_shadow",
                reason: "explicit stage",
                related_candidates_json: None,
                now_iso: "2026-11-02T10:05:00Z",
            },
        )
        .unwrap();
        assert_eq!(
            explicit_ver,
            ShadowPromotionResult::AlreadyVerified {
                node_uid: gen0_uid,
                approved_mutation_id: None,
            }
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

    #[test]
    fn buffer_only_corroboration_self_eviction_guard_ttl_refresh_policy_and_stale_recycle() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");

        // 1. At 256-row cap where `matched` is the oldest unprotected row and all other 255 rows
        //    are protected (`hit_count = 2` verified), a cross-session paraphrase MUST return
        //    `SkippedCapFull` WITHOUT self-evicting `matched` or mutating its TTL/metadata.
        let ns_all_prot = "ws:cap-self-evict-blocked";
        let mut target_vec = vec![0.0f32; 32];
        target_vec[0] = 1.0;
        let q8_target = encode_embedding_q8(&target_vec).unwrap();
        let mut orth_vec = vec![0.0f32; 32];
        orth_vec[1] = 1.0;
        let q8_orth = encode_embedding_q8(&orth_vec).unwrap();

        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES ('SHAD-MATCHED-OLD', ?1, 'h-matched', 'Always sign webhook payloads before dispatch.',
                       0.60, ?2, 'vt:111111111111111111111111', 'vt:111111111111111111111111', 1, NULL,
                       '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z')",
            params![ns_all_prot, &q8_target],
        )
        .unwrap();
        for i in 0..(SHADOW_MAX_ROWS_PER_NAMESPACE - 1) {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, 'Protected corroborated row.', 0.90, ?4,
                           'vt:222222222222222222222222', 'vt:333333333333333333333333', 2, NULL,
                           '2026-11-02T00:00:00Z', '2026-11-02T00:00:00Z', '2026-11-20T00:00:00Z')",
                params![format!("SHAD-PROT-{i:03}"), ns_all_prot, format!("hp-{i:03}"), &q8_orth],
            )
            .unwrap();
        }

        let blocked = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_all_prot,
                dedup_hash: "h-variant-blocked",
                text: "Verify HMAC signatures on every outbound webhook payload.",
                decision_score: 0.95,
                embedding_f32: &target_vec,
                session_id: "vt:444444444444444444444444",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T12:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert_eq!(blocked, ShadowUpsertOutcome::SkippedCapFull);
        let matched_still =
            get_shadow_candidate_by_namespace_and_id(&conn, ns_all_prot, "SHAD-MATCHED-OLD")
                .unwrap()
                .expect("matched primary row must never be self-evicted");
        assert_eq!(matched_still.updated_at, "2026-11-01T00:00:00Z");
        assert_eq!(matched_still.expires_at, "2026-11-15T00:00:00Z");
        assert_eq!(matched_still.hit_count, 1);
        assert!(crate::db::list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());

        // 2. Make ONE other row unprotected (newer than `matched`!) -> `matched` is still guarded
        //    from self-eviction, so the other unprotected row is evicted instead, variant inserts,
        //    and `matched.updated_at` / `matched.expires_at` refresh post-write without altering
        //    `hit_count`, `last_session_id`, or `text`.
        conn.execute(
            "UPDATE shadow_rule_candidates SET hit_count = 1, last_session_id = first_session_id,
                    decision_score = 0.70, updated_at = '2026-11-03T00:00:00Z'
             WHERE candidate_id = 'SHAD-PROT-000' AND namespace = ?1",
            params![ns_all_prot],
        )
        .unwrap();
        let allowed = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_all_prot,
                dedup_hash: "h-variant-ok",
                text: "Verify HMAC signatures on every outbound webhook payload.",
                decision_score: 0.95,
                embedding_f32: &target_vec,
                session_id: "vt:444444444444444444444444",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-05T12:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        let var_id = match allowed {
            ShadowUpsertOutcome::CorroboratedVariant {
                primary_candidate_id,
                variant_candidate_id,
                cosine,
            } => {
                assert_eq!(primary_candidate_id, "SHAD-MATCHED-OLD");
                assert!(cosine >= 0.99);
                variant_candidate_id
            }
            other => panic!("expected CorroboratedVariant, got {other:?}"),
        };
        assert!(
            get_shadow_candidate_by_namespace_and_id(&conn, ns_all_prot, "SHAD-PROT-000")
                .unwrap()
                .is_none(),
            "other unprotected row must be evicted instead of matched primary"
        );
        let matched_refreshed =
            get_shadow_candidate_by_namespace_and_id(&conn, ns_all_prot, "SHAD-MATCHED-OLD")
                .unwrap()
                .expect("matched primary remains present");
        assert_eq!(matched_refreshed.hit_count, 1);
        assert_eq!(matched_refreshed.last_session_id, "vt:111111111111111111111111");
        assert_eq!(matched_refreshed.text, "Always sign webhook payloads before dispatch.");
        assert_eq!(matched_refreshed.updated_at, "2026-11-05T12:00:00Z");
        assert_eq!(matched_refreshed.expires_at, "2026-11-19T12:00:00Z");
        assert!(
            get_shadow_candidate_by_namespace_and_id(&conn, ns_all_prot, &var_id)
                .unwrap()
                .is_some()
        );

        // 3. `ShadowInsertPolicy::CorroborateExistingOnly` returns `SkippedCapFull` on variant
        //    match without inserting a new row or refreshing `matched.expires_at`.
        let ns_pol = "ws:cap-policy-and-stale";
        let prim = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_pol,
                dedup_hash: "h-pol-1",
                text: "Always enforce read-only SQLite connections for audit tools.",
                decision_score: 0.90,
                embedding_f32: &target_vec,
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
        let prim_id = match prim {
            ShadowUpsertOutcome::Inserted { candidate_id } => candidate_id,
            other => panic!("expected Inserted, got {other:?}"),
        };
        let pol_out = match upsert_or_corroborate_shadow_candidate_checked_with_policy(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_pol,
                dedup_hash: "h-pol-variant-2",
                text: "Audit utilities must open SQLite strictly in read-only mode.",
                decision_score: 0.92,
                embedding_f32: &target_vec,
                session_id: "vt:bbbbbbbbbbbbbbbbbbbbbbbb",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-06T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
            ShadowSemanticScanState::DeterministicOnly,
            ShadowInsertPolicy::CorroborateExistingOnly,
        )
        .unwrap()
        {
            ShadowUpsertCheckedOutcome::Done(out, _) => out,
            other => panic!("expected Done, got {other:?}"),
        };
        assert_eq!(pol_out, ShadowUpsertOutcome::SkippedCapFull);
        assert_eq!(list_shadow_candidates(&conn, ns_pol, None, 10).unwrap().len(), 1);
        let prim_unchanged = get_shadow_candidate_by_namespace_and_id(&conn, ns_pol, &prim_id)
            .unwrap()
            .unwrap();
        assert_eq!(prim_unchanged.updated_at, "2026-11-01T10:00:00Z");

        // 4. Non-live promoted `stale_exact_id` recycle on `CorroboratedVariant`: a non-expired row
        //    sharing the incoming paraphrase's `dedup_hash` with a dead/missing `promoted_mutation_id`
        //    is overwritten in place cleanly while keeping & refreshing `matched`.
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES ('SHAD-STALE-EXACT', ?1, 'h-pol-variant-2', 'Old dead promoted text.', 0.50, ?2,
                       'vt:999999999999999999999999', 'vt:999999999999999999999999', 1, 'HITL-DEAD-TOMBSTONE',
                       '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-20T00:00:00Z')",
            params![ns_pol, &q8_orth],
        )
        .unwrap();
        let recycled = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: ns_pol,
                dedup_hash: "h-pol-variant-2",
                text: "Audit utilities must open SQLite strictly in read-only mode.",
                decision_score: 0.92,
                embedding_f32: &target_vec,
                session_id: "vt:bbbbbbbbbbbbbbbbbbbbbbbb",
                is_subagent: false,
                origin_trace_id: None,
                model_id: "m1",
                now_iso: "2026-11-06T10:00:00Z",
                source: Some("verified_transcript"),
                related_verified: &[],
                constitutional_conflict_uid: None,
            },
        )
        .unwrap();
        assert!(matches!(
            recycled,
            ShadowUpsertOutcome::CorroboratedVariant {
                ref primary_candidate_id,
                ref variant_candidate_id,
                ..
            } if primary_candidate_id == &prim_id && variant_candidate_id == "SHAD-STALE-EXACT"
        ));
        let recycled_row =
            get_shadow_candidate_by_namespace_and_id(&conn, ns_pol, "SHAD-STALE-EXACT")
                .unwrap()
                .unwrap();
        assert_eq!(recycled_row.text, "Audit utilities must open SQLite strictly in read-only mode.");
        assert_eq!(recycled_row.expires_at, "2026-11-20T10:00:00Z");
        let prim_refreshed2 = get_shadow_candidate_by_namespace_and_id(&conn, ns_pol, &prim_id)
            .unwrap()
            .unwrap();
        assert_eq!(prim_refreshed2.updated_at, "2026-11-06T10:00:00Z");
        assert!(crate::db::list_pending_hitl_mutations(&conn, 10).unwrap().is_empty());
    }

    #[test]
    fn compute_shadow_corroboration_map_and_list_unpromoted_edge_cases() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ws:corrob-map-edges";

        let mut v_a = vec![0.0f32; 32];
        v_a[0] = 1.0;
        let q8_a = encode_embedding_q8(&v_a).unwrap();
        let mut v_dim64 = vec![0.0f32; 64];
        v_dim64[0] = 1.0;
        let q8_dim64 = encode_embedding_q8(&v_dim64).unwrap();

        // 1. SQL-level `list_unpromoted_shadow_candidates` is NEVER truncated by 256 promoted rows.
        for i in 0..SHADOW_MAX_ROWS_PER_NAMESPACE {
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, ?3, 'Promoted row.', 0.99, ?4, 'vt:111111111111111111111111',
                           'vt:222222222222222222222222', 5, ?5,
                           '2026-11-01T00:00:00Z', '2026-11-05T00:00:00Z', '2026-11-20T00:00:00Z')",
                params![
                    format!("SHAD-PROM-{i:03}"),
                    ns,
                    format!("hprom-{i:03}"),
                    &q8_a,
                    format!("HITL-PROM-{i:03}")
                ],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES
             ('SHAD-UNP-1', ?1, 'hunp-1', 'Always require TLS 1.3 with 30s timeouts.', 0.70, ?2,
              'vt:aaaaaaaaaaaaaaaaaaaaaaaa', 'vt:aaaaaaaaaaaaaaaaaaaaaaaa', 1, NULL,
              '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-20T00:00:00Z'),
             ('SHAD-UNP-2', ?1, 'hunp-2', 'Enforce TLS 1.3 and 30s timeout bounds.', 0.71, ?2,
              'vt:bbbbbbbbbbbbbbbbbbbbbbbb', 'vt:cccccccccccccccccccccccc', 1, NULL,
              '2026-11-01T00:00:00Z', '2026-11-02T00:00:00Z', '2026-11-20T00:00:00Z')",
            params![ns, &q8_a],
        )
        .unwrap();
        let unpromoted = list_unpromoted_shadow_candidates(
            &conn,
            ns,
            "2026-11-06T00:00:00Z",
            SHADOW_MAX_ROWS_PER_NAMESPACE,
        )
        .unwrap();
        assert_eq!(unpromoted.len(), 2);

        // 2. Unit test `compute_shadow_corroboration_map` across all edge cases in one slice:
        let mk_row = |id: &str,
                      row_ns: &str,
                      hash: &str,
                      text: &str,
                      first_s: &str,
                      last_s: &str,
                      hits: i64,
                      q8: &[u8]| ShadowCandidateRow {
            candidate_id: id.to_string(),
            namespace: row_ns.to_string(),
            dedup_hash: hash.to_string(),
            text: text.to_string(),
            decision_score: 0.90,
            embedding_q8: q8.to_vec(),
            first_session_id: first_s.to_string(),
            last_session_id: last_s.to_string(),
            hit_count: hits,
            promoted_mutation_id: None,
            created_at: "2026-11-01T00:00:00Z".to_string(),
            updated_at: "2026-11-02T00:00:00Z".to_string(),
            expires_at: "2026-11-20T00:00:00Z".to_string(),
        };

        let s1 = "vt:111111111111111111111111";
        let s2 = "vt:222222222222222222222222";
        let s3 = "vt:333333333333333333333333";
        let rows = vec![
            // Primary in s1 (30s timeout)
            mk_row("R-PRIM", ns, "h-prim", "Always enforce 30s timeouts on RPC calls.", s1, s1, 1, &q8_a),
            // Same-session paraphrase in s1 -> must NOT corroborate R-PRIM
            mk_row("R-SAME-S1", ns, "h-same", "RPC calls must strictly apply 30s timeouts.", s1, s1, 1, &q8_a),
            // Two distinct paraphrases in the SAME second session s2 -> effective_hits == 2 (not 3!)
            mk_row("R-S2-A", ns, "h-s2a", "Enforce 30s timeout ceilings on every RPC.", s2, s2, 1, &q8_a),
            mk_row("R-S2-B", ns, "h-s2b", "Apply a 30s timeout limit to all RPC requests.", s2, s2, 1, &q8_a),
            // Unverified row -> must NEVER corroborate or be corroborated
            mk_row("R-UNVER", ns, "h-unv", "All RPC handlers need 30s timeouts.", "unverified:cli-text", "unverified:cli-text", 1, &q8_a),
            // Unit-conflicting row (5s vs 30s) in distinct session s3 -> must NEVER corroborate
            mk_row("R-UNIT-CONF", ns, "h-unit", "Always enforce 5s timeouts on RPC calls.", s3, s3, 1, &q8_a),
            // Cross-namespace row in distinct session s3 -> must NEVER corroborate
            mk_row("R-OTHER-NS", "ws:foreign", "h-other", "Foreign namespace 30s timeout rule.", s3, s3, 1, &q8_a),
            // Malformed Q8 (`X'00'`) and mismatched dim (64d vs 32d) -> skip cleanly
            mk_row("R-MALFORMED", ns, "h-mal", "Malformed blob 30s timeout rule.", s3, s3, 1, &[0u8]),
            mk_row("R-DIM64", ns, "h-dim64", "Dim mismatch 30s timeout rule.", s3, s3, 1, &q8_dim64),
        ];

        let map = compute_shadow_corroboration_map(&rows);
        let prim_sum = &map["R-PRIM"];
        assert_eq!(
            prim_sum.effective_hits, 2,
            "two paraphrases from the SAME session s2 must yield effective_hits=2, not 3: {prim_sum:?}"
        );
        let sib_ids: Vec<&str> = prim_sum
            .variant_siblings
            .iter()
            .map(|s| s.candidate_id.as_str())
            .collect();
        assert_eq!(sib_ids, vec!["R-S2-A", "R-S2-B"]);
        // Deterministic `first_session_id`-preferred BLAKE3 session tag (never raw session ID).
        assert_eq!(
            prim_sum.variant_siblings[0].session_tag,
            evidence::hash_shadow_variant_session_tag(s2)
        );
        assert!(!prim_sum.variant_siblings[0].session_tag.contains("222222"));

        // Unverified, unit-conflicting, foreign-namespace, malformed, and dim-mismatched rows stay at 1.
        for solo in ["R-UNVER", "R-UNIT-CONF", "R-OTHER-NS", "R-MALFORMED", "R-DIM64"] {
            assert_eq!(map[solo].effective_hits, 1, "{solo} must not corroborate");
            assert!(map[solo].variant_siblings.is_empty(), "{solo} must have 0 siblings");
        }

        // Verify `first_session_id`-preferred tag when `first_session_id != last_session_id`.
        let multi_rows = vec![
            mk_row("M-1", ns, "hm1", "Always pin Docker image digests in CI.", s1, s1, 1, &q8_a),
            mk_row("M-2", ns, "hm2", "Pin every CI container image by SHA digest.", s2, s3, 2, &q8_a),
        ];
        let multi_map = compute_shadow_corroboration_map(&multi_rows);
        assert_eq!(multi_map["M-1"].effective_hits, 3);
        assert_eq!(
            multi_map["M-1"].variant_siblings[0].session_tag,
            evidence::hash_shadow_variant_session_tag(s2),
            "session_tag must prefer first_session_id deterministically"
        );
    }

    #[test]
    fn semantic_rejection_scan_checks_units_per_candidate_index_without_cross_sibling_suppression() {
        use crate::tensor::{E5_HIDDEN_SIZE, Embedder, MODEL_ID_CANDLE_F16};

        struct UnitSibNeuralEmbedder;
        impl Embedder for UnitSibNeuralEmbedder {
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn model_id(&self) -> &str {
                MODEL_ID_CANDLE_F16
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
                v[0] = 1.0;
                v
            }
            fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
                self.embed_query(&format!("{title} {body}"))
            }
        }

        let rej = RecentRejectedProvisionalNode {
            uid: "PROV-REJ-16KB".to_string(),
            title: "Payload cap 16KB".to_string(),
            body: "Limit webhook request payloads to 16KB.".to_string(),
            mutation_id: "HITL-REJ-16KB".to_string(),
            reason: "too strict".to_string(),
            effective_resolved_at: "2026-11-10T00:00:00Z".to_string(),
        };
        let emb = UnitSibNeuralEmbedder;
        let v = emb.embed_query("payload");
        let cache = RejectedBodyEmbeddingCache::default();
        let guard = UGateIngestGuard::default();

        // Primary has no unit (conflicts with 16KB), variant 1 has 64KB (conflicts with 16KB),
        // variant 2 has 16KB (unit-compatible with rejected 16KB rule) -> MUST still match!
        let hits = scan_semantic_rejected_matches_out_of_lock(
            std::slice::from_ref(&rej),
            &[
                "Keep webhook request payloads bounded.",
                "Limit webhook request payloads to 64KB.",
                "Cap inbound webhook payloads at 16KB.",
            ],
            &[v.as_slice(), v.as_slice(), v.as_slice()],
            &emb,
            &cache,
            &guard,
        )
        .expect("scan succeeds");
        assert_eq!(hits.len(), 1, "unit-compatible sibling must not be suppressed: {hits:?}");
        assert_eq!(hits[0].node_uid, "PROV-REJ-16KB");

        // When ALL candidates conflict on units, zero matches are returned.
        let none = scan_semantic_rejected_matches_out_of_lock(
            &[rej],
            &[
                "Keep webhook request payloads bounded.",
                "Limit webhook request payloads to 64KB.",
            ],
            &[v.as_slice(), v.as_slice()],
            &emb,
            &cache,
            &guard,
        )
        .expect("scan succeeds");
        assert!(none.is_empty(), "all-conflicting candidates must yield 0 matches: {none:?}");
    }
}
