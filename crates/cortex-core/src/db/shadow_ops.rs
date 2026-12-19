//! Tier-2 `shadow_rule_candidates` corroboration buffer operations (`ADR-0009` §2).
//!
//! Enforces strict verified-namespace isolation (`security-stride #1`), `AC-06.1` subagent
//! quarantine (`is_subagent || origin_trace_id.is_some()` never inserts, increments `hit_count`,
//! or triggers promotion), `256` active rows/namespace cap, `14`-day TTL pruning, and atomic
//! cross-session corroboration (`cos >= 0.88`, `hit_count >= 2` -> `PROVISIONAL` + `local_only`
//! node + `PENDING` `PROMOTE_TEACH_RULE` mutation).

#![forbid(unsafe_code)]

use crate::db::migrations::msg_err_to_sqlite;
use crate::db::nodes::{
    get_hitl_mutation_row, get_node_by_namespace_and_uid, insert_node,
    request_hitl_mutation_for_namespace_v5_if_absent,
};
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeType, Reversibility, Sensitivity, StageStatus,
};
use crate::schema_v5::{
    SHADOW_CORROBORATION_COSINE_THRESHOLD, SHADOW_MAX_ROWS_PER_NAMESPACE,
    SHADOW_MAX_UNCORROBORATED_PER_SESSION, SHADOW_PROMOTE_HIT_THRESHOLD, SHADOW_TTL_DAYS,
};
use crate::tensor::{
    Q8_0_BLOCK_BYTES, Q8_0_BLOCK_ELEMS, cosine_similarity, dequantize_row_q8_0, quantize_row_q8_0,
};
use crate::ugate::units::{
    canonicalize_units_for_verbatim_eq, extract_canonical_unit_params, unit_params_conflict,
};
use crate::util::{
    format_utc_iso8601_from_unix_secs, parse_iso8601_unix_secs_and_nanos,
    truncate_utf8_word_boundary,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

const SHADOW_TTL_SECS: i64 = SHADOW_TTL_DAYS * 86_400;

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
/// for shadow-corroborated and conflict-escalated promotions (`ADR-0009` §3.1).
///
/// Keeps `RelatedRuleCandidate` source-compatible for existing callers while optionally tagging
/// non-`HUMAN_VERIFIED` evidence kinds (e.g., `"constitutional"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowRelatedEvidence {
    pub uid: String,
    pub title: String,
    pub cosine: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// Sanitize a single-token metadata flag value embedded inside a promotion `reason` string so
/// delimiters, key/value separators, control characters, and whitespace cannot corrupt framing.
pub(crate) fn sanitize_reason_flag_value(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| {
            !c.is_whitespace() && !c.is_control() && !matches!(c, ',' | ')' | ']' | ';' | '=')
        })
        .collect()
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

/// Encode an `f32` embedding (length > 0 and multiple of `32`) into `Q8_0` bytes.
pub fn encode_embedding_q8(vec: &[f32]) -> rusqlite::Result<Vec<u8>> {
    if vec.is_empty() || !vec.len().is_multiple_of(Q8_0_BLOCK_ELEMS) {
        return Err(msg_err_to_sqlite(format!(
            "INVALID_EMBEDDING_DIM: shadow embedding dim {} must be non-empty multiple of {Q8_0_BLOCK_ELEMS}",
            vec.len()
        )));
    }
    if vec.iter().any(|v| !v.is_finite()) {
        return Err(msg_err_to_sqlite("INVALID_EMBEDDING_VALUES: shadow embedding must contain only finite floats"));
    }
    let mut out = vec![0u8; (vec.len() / Q8_0_BLOCK_ELEMS) * Q8_0_BLOCK_BYTES];
    quantize_row_q8_0(vec, &mut out);
    Ok(out)
}

/// Decode a `Q8_0` byte blob back into `f32` of length `expected_dim`, returning `None` on mismatch.
pub fn decode_embedding_q8(blob: &[u8], expected_dim: usize) -> Option<Vec<f32>> {
    if expected_dim == 0 || !expected_dim.is_multiple_of(Q8_0_BLOCK_ELEMS) {
        return None;
    }
    if blob.len() != (expected_dim / Q8_0_BLOCK_ELEMS) * Q8_0_BLOCK_BYTES {
        return None;
    }
    let mut out = vec![0.0f32; expected_dim];
    dequantize_row_q8_0(blob, &mut out);
    Some(out)
}

/// Validate and canonicalize a UTC ISO-8601 timestamp into exact `YYYY-MM-DDTHH:MM:SSZ` format so
/// SQLite string TTL comparisons (`expires_at <= now_iso` / `expires_at > now_iso`) match exact UTC
/// second ordering. Accepts optional fractional seconds and `'T'` or `' '` date/time separators,
/// and rejects non-UTC offsets, non-existent calendar dates, and trailing garbage.
pub fn canonicalize_shadow_utc_iso(raw: &str) -> rusqlite::Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 19 || !trimmed.as_bytes()[0..4].iter().all(u8::is_ascii_digit) {
        return Err(msg_err_to_sqlite(format!(
            "INVALID_TIMESTAMP: invalid ISO-8601 UTC timestamp '{raw}'"
        )));
    }
    let (secs, _) = parse_iso8601_unix_secs_and_nanos(trimmed).ok_or_else(|| {
        msg_err_to_sqlite(format!(
            "INVALID_TIMESTAMP: invalid ISO-8601 UTC timestamp '{raw}'"
        ))
    })?;
    let tail = &trimmed[19..];
    let tz_part = if let Some(after_dot) = tail.strip_prefix('.') {
        let digit_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            return Err(msg_err_to_sqlite(format!(
                "INVALID_TIMESTAMP: empty fractional seconds in '{raw}'"
            )));
        }
        &after_dot[digit_len..]
    } else {
        tail
    };
    if !matches!(tz_part, "" | "Z" | "z") {
        return Err(msg_err_to_sqlite(format!(
            "INVALID_TIMESTAMP: non-UTC offset or trailing suffix '{tz_part}' in '{raw}'; supply UTC '...Z'"
        )));
    }
    let canonical = format_utc_iso8601_from_unix_secs(secs);
    if canonical.len() != 20
        || canonical.as_bytes().get(0..10) != trimmed.as_bytes().get(0..10)
        || canonical.as_bytes().get(11..19) != trimmed.as_bytes().get(11..19)
    {
        return Err(msg_err_to_sqlite(format!(
            "INVALID_TIMESTAMP: non-existent calendar date/time '{raw}'"
        )));
    }
    Ok(canonical)
}

fn compute_shadow_expires_at(canon_now_iso: &str) -> rusqlite::Result<String> {
    let (secs, _) = parse_iso8601_unix_secs_and_nanos(canon_now_iso).ok_or_else(|| {
        msg_err_to_sqlite(format!(
            "INVALID_TIMESTAMP: invalid ISO-8601 UTC timestamp '{canon_now_iso}'"
        ))
    })?;
    let exp_secs = secs
        .checked_add(SHADOW_TTL_SECS)
        .ok_or_else(|| msg_err_to_sqlite("INVALID_TIMESTAMP: shadow expires_at overflow"))?;
    let exp_iso = format_utc_iso8601_from_unix_secs(exp_secs);
    if exp_iso.len() != 20 || !exp_iso.as_bytes()[0..4].iter().all(u8::is_ascii_digit) {
        return Err(msg_err_to_sqlite(
            "INVALID_TIMESTAMP: shadow expires_at exceeds 4-digit UTC year 9999",
        ));
    }
    Ok(exp_iso)
}

pub(crate) fn deterministic_shadow_id(domain: &str, namespace: &str, dedup_hash: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(namespace.as_bytes());
    hasher.update(b"\0");
    hasher.update(dedup_hash.as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn find_pending_promote_mutation_for_node(
    conn: &Connection,
    namespace: &str,
    node_uid: &str,
    rev_seq: i64,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT mutation_id FROM pending_hitl_mutations
         WHERE target_namespace = ?1 AND target_uid = ?2 AND target_rev_seq = ?3
           AND requested_action = 'PROMOTE_TEACH_RULE' AND status = 'PENDING'
         ORDER BY created_at ASC, mutation_id ASC
         LIMIT 1",
        params![namespace, node_uid, rev_seq],
        |r| r.get(0),
    )
    .optional()
}

fn find_latest_promote_mutation_status(
    conn: &Connection,
    namespace: &str,
    node_uid: &str,
) -> rusqlite::Result<Option<(String, String)>> {
    conn.query_row(
        "SELECT mutation_id, status FROM pending_hitl_mutations
         WHERE target_namespace = ?1 AND target_uid = ?2
           AND requested_action = 'PROMOTE_TEACH_RULE'
         ORDER BY created_at DESC, mutation_id DESC
         LIMIT 1",
        params![namespace, node_uid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

fn find_approved_promote_mutation_id(
    conn: &Connection,
    namespace: &str,
    node_uid: &str,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT mutation_id FROM pending_hitl_mutations
         WHERE target_namespace = ?1 AND target_uid = ?2
           AND requested_action = 'PROMOTE_TEACH_RULE' AND status = 'APPROVED'
         ORDER BY created_at DESC, mutation_id DESC
         LIMIT 1",
        params![namespace, node_uid],
        |r| r.get(0),
    )
    .optional()
}

/// Idempotently stage a shadow candidate into Tier-1 `nodes` (`PROVISIONAL` + `local_only`) and
/// `pending_hitl_mutations` (`PENDING` `PROMOTE_TEACH_RULE`). Manages its own atomic write
/// envelope (`BEGIN IMMEDIATE` when autocommit, or a nested `SAVEPOINT` when called inside an
/// existing transaction).
///
/// Inspects existing node lifecycles across the legacy consolidate domain (generation 0) and
/// hashed generation slots (`shadow-promote-v1`, `shadow-promote-v1#g1..#g8`) while keeping the
/// `PROV-SHADOW-<12HEX>` / `HITL-SHADOW-<12hex>` ID format unchanged:
/// - Active `HUMAN_VERIFIED` or `CONSTITUTIONAL` -> `AlreadyVerified` (no-op).
/// - Active `PROVISIONAL` with a live `PENDING` mutation -> `ExistingPending` (reuses it).
/// - `DEPRECATED`, `ARCHIVED`, or rejected/expired `PROVISIONAL`, or a pre-existing colliding
///   `mutation_id` -> records same-namespace prior lifecycle metadata in the reason and advances
///   to the next generation instead of failing with a primary-key collision.
pub fn stage_shadow_promotion(
    conn: &Connection,
    req: &ShadowPromotionRequest<'_>,
) -> rusqlite::Result<ShadowPromotionResult> {
    let ns = req.namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite(
            "NAMESPACE_BOLA_DENIED: stage_shadow_promotion requires verified non-empty namespace",
        ));
    }
    let dedup_hash = req.dedup_hash.trim();
    let text = req.text.trim();
    if dedup_hash.is_empty() || text.is_empty() {
        return Err(msg_err_to_sqlite(
            "INVALID_SHADOW_CANDIDATE: stage_shadow_promotion requires non-empty dedup_hash and text",
        ));
    }
    let canon_now = canonicalize_shadow_utc_iso(req.now_iso)?;
    let use_savepoint = !conn.is_autocommit();
    conn.execute_batch(if use_savepoint {
        "SAVEPOINT cortex_shadow_stage_promote;"
    } else {
        "BEGIN IMMEDIATE;"
    })?;

    let tx_res = (|| -> rusqlite::Result<ShadowPromotionResult> {
        let mut prior_history: Vec<String> = Vec::new();

        // Check legacy consolidate UID family first so ingest and consolidate converge without duplicates.
        let legacy_hex = deterministic_shadow_id(SHADOW_CONSOLIDATE_LEGACY_DOMAIN, ns, dedup_hash);
        let legacy_uid = format!("PROV-SHADOW-{}", legacy_hex[..12].to_ascii_uppercase());
        if let Some(leg_node) = get_node_by_namespace_and_uid(conn, ns, &legacy_uid)? {
            if leg_node.stage_status == StageStatus::Active
                && leg_node.epistemic_status.is_recall_eligible()
            {
                let approved_mid = find_approved_promote_mutation_id(conn, ns, &leg_node.uid)?;
                return Ok(ShadowPromotionResult::AlreadyVerified {
                    node_uid: leg_node.uid,
                    approved_mutation_id: approved_mid,
                });
            }
            if leg_node.stage_status == StageStatus::Active
                && leg_node.epistemic_status == EpistemicStatus::Provisional
                && let Some(pending_mid) = find_pending_promote_mutation_for_node(
                    conn,
                    ns,
                    &leg_node.uid,
                    leg_node.rev_seq,
                )?
            {
                return Ok(ShadowPromotionResult::ExistingPending {
                    node_uid: leg_node.uid,
                    mutation_id: pending_mid,
                });
            }
            let label = match find_latest_promote_mutation_status(conn, ns, &leg_node.uid)? {
                Some((mid, st)) => {
                    format!("{}:{}/{mid}:{st}", leg_node.uid, leg_node.stage_status.as_str())
                }
                None => format!("{}:{}", leg_node.uid, leg_node.stage_status.as_str()),
            };
            prior_history.push(label);
        }

        for generation in 0..=MAX_SHADOW_GENERATIONS {
            let domain = if generation == 0 {
                SHADOW_PROMOTE_DOMAIN.to_string()
            } else {
                format!("{SHADOW_PROMOTE_DOMAIN}#g{generation}")
            };
            let hash_hex = deterministic_shadow_id(&domain, ns, dedup_hash);
            let short_hex = &hash_hex[..12];
            let node_uid = format!("PROV-SHADOW-{}", short_hex.to_ascii_uppercase());
            let mutation_id = format!("HITL-SHADOW-{short_hex}");

            if let Some(existing) = get_node_by_namespace_and_uid(conn, ns, &node_uid)? {
                if existing.stage_status == StageStatus::Active
                    && existing.epistemic_status.is_recall_eligible()
                {
                    let approved_mid = find_approved_promote_mutation_id(conn, ns, &existing.uid)?;
                    return Ok(ShadowPromotionResult::AlreadyVerified {
                        node_uid: existing.uid,
                        approved_mutation_id: approved_mid,
                    });
                }
                if existing.stage_status == StageStatus::Active
                    && existing.epistemic_status == EpistemicStatus::Provisional
                    && let Some(pending_mid) = find_pending_promote_mutation_for_node(
                        conn,
                        ns,
                        &existing.uid,
                        existing.rev_seq,
                    )?
                {
                    return Ok(ShadowPromotionResult::ExistingPending {
                        node_uid: existing.uid,
                        mutation_id: pending_mid,
                    });
                }
                let label = match find_latest_promote_mutation_status(conn, ns, &existing.uid)? {
                    Some((mid, st)) => {
                        format!("{}:{}/{mid}:{st}", existing.uid, existing.stage_status.as_str())
                    }
                    None => format!("{}:{}", existing.uid, existing.stage_status.as_str()),
                };
                prior_history.push(label);
                continue;
            }

            // Guard against any pre-existing mutation_id collision BEFORE inserting a new node so
            // we never leave an orphaned PROVISIONAL node behind. Only record same-namespace
            // metadata in `prior_history` to prevent cross-namespace BOLA disclosure.
            if let Some(existing_mut) = get_hitl_mutation_row(conn, &mutation_id)? {
                if existing_mut.target_namespace == ns {
                    prior_history.push(format!("{}:{}", existing_mut.mutation_id, existing_mut.status));
                }
                continue;
            }

            let effective_reason = if !prior_history.is_empty() {
                format!(
                    "{} [generation={generation}, prior={}]",
                    req.reason,
                    prior_history.join(",")
                )
            } else if generation > 0 {
                format!("{} [generation={generation}]", req.reason)
            } else {
                req.reason.to_string()
            };

            conn.execute_batch("SAVEPOINT cortex_shadow_gen_slot;")?;
            let slot_res = (|| -> rusqlite::Result<Option<ShadowPromotionResult>> {
                let rec = insert_node(
                    conn,
                    &NewNode {
                        uid: node_uid,
                        namespace: ns.to_string(),
                        node_type: NodeType::Rule,
                        title: truncate_utf8_word_boundary(text, 96),
                        body: text.to_string(),
                        reversibility: Reversibility::TwoWayDoor,
                        epistemic_status: EpistemicStatus::Provisional,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::LocalOnly),
                        model_id: Some(req.model_id.to_string()),
                        valid_from: canon_now.clone(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: canon_now.clone(),
                    },
                )?;
                let inserted = request_hitl_mutation_for_namespace_v5_if_absent(
                    conn,
                    &mutation_id,
                    ns,
                    &rec.uid,
                    rec.rev_seq,
                    HitlAction::PromoteTeachRule,
                    req.actor,
                    &effective_reason,
                    &canon_now,
                    None,
                    req.related_candidates_json,
                )?;
                if inserted {
                    Ok(Some(ShadowPromotionResult::Created {
                        node_uid: rec.uid,
                        mutation_id,
                        generation,
                    }))
                } else {
                    Ok(None)
                }
            })();
            match slot_res {
                Ok(Some(created)) => {
                    conn.execute_batch("RELEASE SAVEPOINT cortex_shadow_gen_slot;")?;
                    return Ok(created);
                }
                Ok(None) => {
                    conn.execute_batch(
                        "ROLLBACK TO SAVEPOINT cortex_shadow_gen_slot; RELEASE SAVEPOINT cortex_shadow_gen_slot;",
                    )?;
                }
                Err(err) => {
                    let _ = conn.execute_batch(
                        "ROLLBACK TO SAVEPOINT cortex_shadow_gen_slot; RELEASE SAVEPOINT cortex_shadow_gen_slot;",
                    );
                    return Err(err);
                }
            }
        }

        Ok(ShadowPromotionResult::Exhausted)
    })();

    let rollback_sql = if use_savepoint {
        "ROLLBACK TO SAVEPOINT cortex_shadow_stage_promote; RELEASE SAVEPOINT cortex_shadow_stage_promote;"
    } else {
        "ROLLBACK;"
    };
    match tx_res {
        Ok(res) => {
            let commit_sql = if use_savepoint {
                "RELEASE SAVEPOINT cortex_shadow_stage_promote;"
            } else {
                "COMMIT;"
            };
            if let Err(err) = conn.execute_batch(commit_sql) {
                let _ = conn.execute_batch(rollback_sql);
                return Err(err);
            }
            Ok(res)
        }
        Err(err) => {
            let _ = conn.execute_batch(rollback_sql);
            Err(err)
        }
    }
}

fn map_shadow_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ShadowCandidateRow> {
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

/// Delete expired rows (`expires_at <= now_iso`) from `shadow_rule_candidates`, optionally scoped
/// to a single verified `namespace`.
pub fn prune_expired_shadow_candidates(
    conn: &Connection,
    namespace: Option<&str>,
    now_iso: &str,
) -> rusqlite::Result<usize> {
    let canon_now = canonicalize_shadow_utc_iso(now_iso)?;
    match namespace {
        Some(ns) => conn.execute(
            "DELETE FROM shadow_rule_candidates WHERE namespace = ?1 AND expires_at <= ?2",
            params![ns, canon_now],
        ),
        None => conn.execute(
            "DELETE FROM shadow_rule_candidates WHERE expires_at <= ?1",
            params![canon_now],
        ),
    }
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

fn find_exact_or_cosine_match(
    conn: &Connection,
    namespace: &str,
    dedup_hash: &str,
    embedding_f32: &[f32],
    now_iso: &str,
) -> rusqlite::Result<(Option<(ShadowCandidateRow, f32)>, usize)> {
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
    if let Some(row) = exact {
        return Ok((Some((row, 1.0f32)), 0));
    }

    let active_rows = list_shadow_candidates(conn, namespace, Some(now_iso), SHADOW_MAX_ROWS_PER_NAMESPACE)?;
    let mut best: Option<(ShadowCandidateRow, f32)> = None;
    let mut q8_decode_skips = 0usize;
    for row in active_rows {
        let Some(decoded) = decode_embedding_q8(&row.embedding_q8, embedding_f32.len()) else {
            q8_decode_skips = q8_decode_skips.saturating_add(1);
            continue;
        };
        let cos = cosine_similarity(embedding_f32, &decoded);
        if cos >= SHADOW_CORROBORATION_COSINE_THRESHOLD
            && best.as_ref().is_none_or(|(_, prev)| cos > *prev)
        {
            best = Some((row, cos));
        }
    }
    Ok((best, q8_decode_skips))
}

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

struct CapRowMeta {
    candidate_id: String,
    first_session_id: String,
    hit_count: i64,
    has_promoted_mutation: bool,
    canon_updated_at: String,
    decision_score: f64,
}

impl CapRowMeta {
    #[inline]
    fn is_protected(&self) -> bool {
        self.hit_count >= SHADOW_PROMOTE_HIT_THRESHOLD || self.has_promoted_mutation
    }
}

/// Enforce the per-session uncorroborated quota (`32`) and namespace row cap (`256`) using a
/// single namespace scan and canonical UTC timestamp + normalized score ordering (immune to
/// legacy `.nnnnnnnnnZ` / space-separated ASCII collation drift).
///
/// Returns `Ok(true)` when room is available (evicting only after both caps validate: strictly
/// weaker own rows at the 32-row per-session quota, and unprotected non-strictly-higher-ranked
/// rows at the 256-row namespace cap), or `Ok(false)` when the insert must be skipped
/// (`ShadowUpsertOutcome::SkippedCapFull`) with zero rows deleted.
fn enforce_namespace_row_cap(
    conn: &Connection,
    namespace: &str,
    session_id: &str,
    canon_now: &str,
    decision_score: f64,
) -> rusqlite::Result<bool> {
    let new_score = normalize_score_for_cmp(decision_score);
    let mut stmt = conn.prepare(
        "SELECT candidate_id, first_session_id, hit_count,
                promoted_mutation_id IS NOT NULL, updated_at, decision_score
         FROM shadow_rule_candidates
         WHERE namespace = ?1",
    )?;
    let rows: Vec<CapRowMeta> = stmt
        .query_map(params![namespace], |r| {
            let updated_at: String = r.get(4)?;
            let score: f64 = r.get(5)?;
            Ok(CapRowMeta {
                candidate_id: r.get(0)?,
                first_session_id: r.get(1)?,
                hit_count: r.get(2)?,
                has_promoted_mutation: r.get(3)?,
                canon_updated_at: canonicalize_row_ts_for_cmp(&updated_at),
                decision_score: normalize_score_for_cmp(score),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(stmt);

    let mut evicted = vec![false; rows.len()];
    let mut evicted_count = 0usize;

    let mut own_indices: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r.first_session_id == session_id && r.hit_count == 1 && !r.has_promoted_mutation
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

    let remaining_after_own = rows.len().saturating_sub(evicted_count);
    if remaining_after_own >= SHADOW_MAX_ROWS_PER_NAMESPACE {
        let mut rem_indices: Vec<usize> = (0..rows.len()).filter(|&i| !evicted[i]).collect();
        rem_indices.sort_by(|&a, &b| {
            let (ra, rb) = (&rows[a], &rows[b]);
            ra.is_protected()
                .cmp(&rb.is_protected())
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
            if r.is_protected()
                || row_strictly_outranks_newcomer(
                    &r.canon_updated_at,
                    r.decision_score,
                    canon_now,
                    new_score,
                )
            {
                return Ok(false);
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
    let ns = input.namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite("NAMESPACE_BOLA_DENIED: shadow candidate requires verified non-empty namespace"));
    }
    let (dedup_hash, text, session_id) = (input.dedup_hash.trim(), input.text.trim(), input.session_id.trim());
    if dedup_hash.is_empty() || text.is_empty() || session_id.is_empty() || !input.decision_score.is_finite() {
        return Err(msg_err_to_sqlite("INVALID_SHADOW_CANDIDATE: non-empty dedup_hash/text/session_id and finite score required"));
    }
    if input.is_subagent || input.origin_trace_id.map(str::trim).filter(|s| !s.is_empty()).is_some() {
        return Ok((ShadowUpsertOutcome::SubagentQuarantined, 0));
    }

    let embedding_q8 = encode_embedding_q8(input.embedding_f32)?;
    let canon_now = canonicalize_shadow_utc_iso(input.now_iso)?;
    let expires_at = compute_shadow_expires_at(&canon_now)?;
    let use_savepoint = !conn.is_autocommit();
    conn.execute_batch(if use_savepoint { "SAVEPOINT cortex_shadow_upsert;" } else { "BEGIN IMMEDIATE;" })?;

    let tx_res = (|| -> rusqlite::Result<(ShadowUpsertOutcome, usize)> {
        let _ = prune_expired_shadow_candidates(conn, Some(ns), &canon_now)?;
        let (matched_opt, q8_skips) =
            find_exact_or_cosine_match(conn, ns, dedup_hash, input.embedding_f32, &canon_now)?;
        if let Some((matched, cosine)) = matched_opt {
            if matched.last_session_id == session_id {
                return Ok((
                    ShadowUpsertOutcome::DuplicateSameSession {
                        candidate_id: matched.candidate_id,
                        hit_count: matched.hit_count,
                        cosine,
                    },
                    q8_skips,
                ));
            }
            let new_hit_count = matched.hit_count.saturating_add(1);
            conn.execute(
                "UPDATE shadow_rule_candidates
                 SET hit_count = ?3, last_session_id = ?4, updated_at = ?5, expires_at = ?6
                 WHERE candidate_id = ?1 AND namespace = ?2",
                params![matched.candidate_id, ns, new_hit_count, session_id, &canon_now, &expires_at],
            )?;
            if new_hit_count >= SHADOW_PROMOTE_HIT_THRESHOLD && matched.promoted_mutation_id.is_none() {
                let matched_units = extract_canonical_unit_params(&matched.text);
                let incoming_units = extract_canonical_unit_params(text);
                let unit_conflict = unit_params_conflict(&matched_units, &incoming_units);
                let verbatim = !unit_conflict
                    && canonicalize_units_for_verbatim_eq(&matched.text)
                        == canonicalize_units_for_verbatim_eq(text);
                let source_clean = input
                    .source
                    .map(sanitize_reason_flag_value)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "shadow_corroboration".to_string());
                let const_flag = input
                    .constitutional_conflict_uid
                    .map(sanitize_reason_flag_value)
                    .filter(|s| !s.is_empty())
                    .map(|uid| format!(", constitutional_conflict={uid}"))
                    .unwrap_or_default();
                let reason = format!(
                    "Tier-2 shadow candidate corroborated across {new_hit_count} sessions (cos={cosine:.3}, verbatim={verbatim}, unit_conflict={unit_conflict}{const_flag}, source={source_clean}, candidate={})",
                    matched.candidate_id
                );
                let mut seen_rel_uids: std::collections::HashSet<&str> =
                    std::collections::HashSet::new();
                let related_filtered: Vec<&ShadowRelatedEvidence> = input
                    .related_verified
                    .iter()
                    .filter(|e| {
                        let uid = e.uid.trim();
                        e.cosine.is_finite() && !uid.is_empty() && seen_rel_uids.insert(uid)
                    })
                    .take(crate::schema_v5::MAX_RELATED_RULE_CANDIDATES)
                    .collect();
                let related_json = (!related_filtered.is_empty())
                    .then(|| serde_json::to_string(&related_filtered).ok())
                    .flatten();
                match stage_shadow_promotion(
                    conn,
                    &ShadowPromotionRequest {
                        namespace: ns,
                        dedup_hash: &matched.dedup_hash,
                        text: &matched.text,
                        model_id: input.model_id,
                        actor: "shadow_buffer_corroboration",
                        reason: &reason,
                        related_candidates_json: related_json.as_deref(),
                        now_iso: &canon_now,
                    },
                )? {
                    ShadowPromotionResult::Created {
                        node_uid,
                        mutation_id,
                        ..
                    } => {
                        conn.execute(
                            "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3, updated_at = ?4
                             WHERE candidate_id = ?1 AND namespace = ?2",
                            params![matched.candidate_id, ns, mutation_id, &canon_now],
                        )?;
                        return Ok((
                            ShadowUpsertOutcome::PromotedToHitl {
                                candidate_id: matched.candidate_id,
                                hit_count: new_hit_count,
                                cosine,
                                node_uid,
                                mutation_id,
                            },
                            q8_skips,
                        ));
                    }
                    ShadowPromotionResult::ExistingPending { mutation_id, .. } => {
                        conn.execute(
                            "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3, updated_at = ?4
                             WHERE candidate_id = ?1 AND namespace = ?2",
                            params![matched.candidate_id, ns, mutation_id, &canon_now],
                        )?;
                        return Ok((
                            ShadowUpsertOutcome::Corroborated {
                                candidate_id: matched.candidate_id,
                                hit_count: new_hit_count,
                                cosine,
                                already_promoted_mutation_id: Some(mutation_id),
                            },
                            q8_skips,
                        ));
                    }
                    ShadowPromotionResult::AlreadyVerified {
                        approved_mutation_id,
                        ..
                    } => {
                        if let Some(ref mid) = approved_mutation_id {
                            conn.execute(
                                "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3, updated_at = ?4
                                 WHERE candidate_id = ?1 AND namespace = ?2",
                                params![matched.candidate_id, ns, mid, &canon_now],
                            )?;
                        }
                        return Ok((
                            ShadowUpsertOutcome::Corroborated {
                                candidate_id: matched.candidate_id,
                                hit_count: new_hit_count,
                                cosine,
                                already_promoted_mutation_id: approved_mutation_id,
                            },
                            q8_skips,
                        ));
                    }
                    ShadowPromotionResult::Exhausted => {
                        return Ok((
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
            return Ok((
                ShadowUpsertOutcome::Corroborated {
                    candidate_id: matched.candidate_id,
                    hit_count: new_hit_count,
                    cosine,
                    already_promoted_mutation_id: matched.promoted_mutation_id,
                },
                q8_skips,
            ));
        }

        if !enforce_namespace_row_cap(conn, ns, session_id, &canon_now, input.decision_score)? {
            return Ok((ShadowUpsertOutcome::SkippedCapFull, q8_skips));
        }
        let id_hex = deterministic_shadow_id("shadow-candidate-v1", ns, dedup_hash);
        let candidate_id = format!("SHAD-{}", &id_hex[..20]);
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1, NULL, ?8, ?8, ?9)",
            params![candidate_id, ns, dedup_hash, text, input.decision_score, embedding_q8, session_id, &canon_now, &expires_at],
        )?;
        Ok((ShadowUpsertOutcome::Inserted { candidate_id }, q8_skips))
    })();

    let rollback_sql = if use_savepoint {
        "ROLLBACK TO SAVEPOINT cortex_shadow_upsert; RELEASE SAVEPOINT cortex_shadow_upsert;"
    } else {
        "ROLLBACK;"
    };
    match tx_res {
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
    use crate::db::{SqlitePool, get_hitl_mutation_row};
    use crate::tensor::l2_normalize_in_place;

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
                dedup_hash: "hash-sql-1-paraphrase",
                text: "Always bind SQLite parameters across auth boundaries.",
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
        .expect("same session");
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

        let out3 = upsert_or_corroborate_shadow_candidate(
            &conn,
            &ShadowUpsertInput {
                namespace: "ws:team-a",
                dedup_hash: "hash-sql-3",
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
        .expect("session 3");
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
            },
            ShadowRelatedEvidence {
                uid: "AX-001".to_string(),
                title: "Duplicate UID must be deduplicated".to_string(),
                cosine: 0.92,
                kind: Some("constitutional".to_string()),
            },
            ShadowRelatedEvidence {
                uid: "RULE-HV-1".to_string(),
                title: "Prefer TLS 1.3".to_string(),
                cosine: 0.86,
                kind: None,
            },
            ShadowRelatedEvidence {
                uid: "RULE-NAN".to_string(),
                title: "Must be filtered".to_string(),
                cosine: f32::NAN,
                kind: None,
            },
            ShadowRelatedEvidence {
                uid: "RULE-HV-2".to_string(),
                title: "Verify cert chains".to_string(),
                cosine: 0.82,
                kind: None,
            },
            ShadowRelatedEvidence {
                uid: "RULE-HV-OVERFLOW".to_string(),
                title: "Fourth unique entry must be capped".to_string(),
                cosine: 0.80,
                kind: None,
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

        // 2. Unit-conflicting corroboration after prior rejection places all flags BEFORE
        //    `[generation=..., prior=...]` so they remain inside 300-char truncated queue rows.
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
        let prom2 = upsert_or_corroborate_shadow_candidate(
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
        .expect("promote gen 1 with unit conflict");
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
            "unit_conflict=true",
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
    }

    #[test]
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

        // 2. 256-row cap with 256 protected (corroborated/promoted) rows -> SkippedCapFull, 0 evictions.
        let ns_prot = "ws:cap-protected";
        let q8_32 = encode_embedding_q8(&basis_vec(0)).unwrap();
        let exp = compute_shadow_expires_at("2026-11-01T00:00:00Z").unwrap();
        for i in 0..SHADOW_MAX_ROWS_PER_NAMESPACE {
            let (hits, prom_mid): (i64, Option<String>) = if i % 2 == 0 {
                (2, None)
            } else {
                (1, Some(format!("HITL-SHADOW-{i:012x}")))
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
}
