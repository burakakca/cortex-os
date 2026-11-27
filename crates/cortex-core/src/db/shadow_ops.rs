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
    get_node_by_namespace_and_uid, insert_node, request_hitl_mutation_for_namespace,
};
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeType, Reversibility, Sensitivity, StageStatus,
};
use crate::schema_v5::{
    SHADOW_CORROBORATION_COSINE_THRESHOLD, SHADOW_MAX_ROWS_PER_NAMESPACE,
    SHADOW_PROMOTE_HIT_THRESHOLD, SHADOW_TTL_DAYS,
};
use crate::tensor::{
    Q8_0_BLOCK_BYTES, Q8_0_BLOCK_ELEMS, cosine_similarity, dequantize_row_q8_0, quantize_row_q8_0,
};
use crate::util::{
    format_utc_iso8601_from_unix_secs, parse_iso8601_unix_secs_and_nanos,
    truncate_utf8_word_boundary,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

const SHADOW_TTL_SECS: i64 = SHADOW_TTL_DAYS * 86_400;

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

fn compute_shadow_expires_at(now_iso: &str) -> rusqlite::Result<String> {
    let (secs, _) = parse_iso8601_unix_secs_and_nanos(now_iso).ok_or_else(|| {
        msg_err_to_sqlite(format!("INVALID_TIMESTAMP: invalid ISO-8601 UTC timestamp '{now_iso}'"))
    })?;
    let exp_secs = secs
        .checked_add(SHADOW_TTL_SECS)
        .ok_or_else(|| msg_err_to_sqlite("INVALID_TIMESTAMP: shadow expires_at overflow"))?;
    Ok(format_utc_iso8601_from_unix_secs(exp_secs))
}

fn deterministic_shadow_id(domain: &str, namespace: &str, dedup_hash: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(namespace.as_bytes());
    hasher.update(b"\0");
    hasher.update(dedup_hash.as_bytes());
    hasher.finalize().to_hex().to_string()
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

/// Delete expired rows (`expires_at <= now_iso`) from `shadow_rule_candidates`, optionally scoped
/// to a single verified `namespace`.
pub fn prune_expired_shadow_candidates(
    conn: &Connection,
    namespace: Option<&str>,
    now_iso: &str,
) -> rusqlite::Result<usize> {
    match namespace {
        Some(ns) => conn.execute(
            "DELETE FROM shadow_rule_candidates WHERE namespace = ?1 AND expires_at <= ?2",
            params![ns, now_iso],
        ),
        None => conn.execute(
            "DELETE FROM shadow_rule_candidates WHERE expires_at <= ?1",
            params![now_iso],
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
        let mut stmt = conn.prepare(
            "SELECT candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                    first_session_id, last_session_id, hit_count, promoted_mutation_id,
                    created_at, updated_at, expires_at
             FROM shadow_rule_candidates
             WHERE namespace = ?1 AND expires_at > ?2
             ORDER BY hit_count DESC, decision_score DESC, updated_at DESC, candidate_id ASC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![ns, ts, cap], map_shadow_row)?;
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
) -> rusqlite::Result<Option<(ShadowCandidateRow, f32)>> {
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
        return Ok(Some((row, 1.0f32)));
    }

    let active_rows = list_shadow_candidates(conn, namespace, Some(now_iso), SHADOW_MAX_ROWS_PER_NAMESPACE)?;
    let mut best: Option<(ShadowCandidateRow, f32)> = None;
    for row in active_rows {
        let Some(decoded) = decode_embedding_q8(&row.embedding_q8, embedding_f32.len()) else {
            continue;
        };
        let cos = cosine_similarity(embedding_f32, &decoded);
        if cos >= SHADOW_CORROBORATION_COSINE_THRESHOLD
            && best.as_ref().is_none_or(|(_, prev)| cos > *prev)
        {
            best = Some((row, cos));
        }
    }
    Ok(best)
}

fn enforce_namespace_row_cap(conn: &Connection, namespace: &str) -> rusqlite::Result<()> {
    let active_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM shadow_rule_candidates WHERE namespace = ?1",
        params![namespace],
        |r| r.get(0),
    )?;
    let cap = SHADOW_MAX_ROWS_PER_NAMESPACE as i64;
    if active_count >= cap {
        conn.execute(
            "DELETE FROM shadow_rule_candidates
             WHERE candidate_id IN (
                 SELECT candidate_id FROM shadow_rule_candidates WHERE namespace = ?1
                 ORDER BY decision_score ASC, updated_at ASC, candidate_id ASC LIMIT ?2
             )",
            params![namespace, active_count - cap + 1],
        )?;
    }
    Ok(())
}

/// Atomically stage or corroborate a passive rule candidate inside `shadow_rule_candidates`
/// (`ADR-0009` §2, `AC-06.1` subagent quarantine, `256` rows/ns cap, `14`-day TTL).
pub fn upsert_or_corroborate_shadow_candidate(
    conn: &Connection,
    input: &ShadowUpsertInput<'_>,
) -> rusqlite::Result<ShadowUpsertOutcome> {
    let ns = input.namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite("NAMESPACE_BOLA_DENIED: shadow candidate requires verified non-empty namespace"));
    }
    let (dedup_hash, text, session_id) = (input.dedup_hash.trim(), input.text.trim(), input.session_id.trim());
    if dedup_hash.is_empty() || text.is_empty() || session_id.is_empty() || !input.decision_score.is_finite() {
        return Err(msg_err_to_sqlite("INVALID_SHADOW_CANDIDATE: non-empty dedup_hash/text/session_id and finite score required"));
    }
    if input.is_subagent || input.origin_trace_id.map(str::trim).filter(|s| !s.is_empty()).is_some() {
        return Ok(ShadowUpsertOutcome::SubagentQuarantined);
    }

    let embedding_q8 = encode_embedding_q8(input.embedding_f32)?;
    let expires_at = compute_shadow_expires_at(input.now_iso)?;
    let use_savepoint = !conn.is_autocommit();
    conn.execute_batch(if use_savepoint { "SAVEPOINT cortex_shadow_upsert;" } else { "BEGIN IMMEDIATE;" })?;

    let tx_res = (|| -> rusqlite::Result<ShadowUpsertOutcome> {
        let _ = prune_expired_shadow_candidates(conn, Some(ns), input.now_iso)?;
        if let Some((matched, cosine)) =
            find_exact_or_cosine_match(conn, ns, dedup_hash, input.embedding_f32, input.now_iso)?
        {
            if matched.last_session_id == session_id {
                return Ok(ShadowUpsertOutcome::DuplicateSameSession {
                    candidate_id: matched.candidate_id,
                    hit_count: matched.hit_count,
                    cosine,
                });
            }
            let new_hit_count = matched.hit_count.saturating_add(1);
            conn.execute(
                "UPDATE shadow_rule_candidates
                 SET hit_count = ?3, last_session_id = ?4, updated_at = ?5, expires_at = ?6
                 WHERE candidate_id = ?1 AND namespace = ?2",
                params![matched.candidate_id, ns, new_hit_count, session_id, input.now_iso, expires_at],
            )?;
            if new_hit_count >= SHADOW_PROMOTE_HIT_THRESHOLD && matched.promoted_mutation_id.is_none() {
                let hash_hex = deterministic_shadow_id("shadow-promote-v1", ns, &matched.dedup_hash);
                let short_hex = &hash_hex[..12];
                let node_uid = format!("PROV-SHADOW-{}", short_hex.to_ascii_uppercase());
                let mutation_id = format!("HITL-SHADOW-{short_hex}");
                let rec = match get_node_by_namespace_and_uid(conn, ns, &node_uid)? {
                    Some(existing) => existing,
                    None => insert_node(
                        conn,
                        &NewNode {
                            uid: node_uid,
                            namespace: ns.to_string(),
                            node_type: NodeType::Rule,
                            title: truncate_utf8_word_boundary(&matched.text, 96),
                            body: matched.text.clone(),
                            reversibility: Reversibility::TwoWayDoor,
                            epistemic_status: EpistemicStatus::Provisional,
                            stage_status: StageStatus::Active,
                            sensitivity: Some(Sensitivity::LocalOnly),
                            model_id: Some(input.model_id.to_string()),
                            valid_from: input.now_iso.to_string(),
                            origin_trace_id: None,
                            review_horizon_days: Some(180),
                            created_at: input.now_iso.to_string(),
                        },
                    )?,
                };
                let reason = format!(
                    "Tier-2 shadow candidate corroborated across {new_hit_count} sessions (cos={cosine:.3}, candidate={})",
                    matched.candidate_id
                );
                request_hitl_mutation_for_namespace(
                    conn, &mutation_id, ns, &rec.uid, rec.rev_seq,
                    HitlAction::PromoteTeachRule, "shadow_buffer_corroboration", &reason, input.now_iso,
                )?;
                conn.execute(
                    "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3, updated_at = ?4
                     WHERE candidate_id = ?1 AND namespace = ?2",
                    params![matched.candidate_id, ns, mutation_id, input.now_iso],
                )?;
                return Ok(ShadowUpsertOutcome::PromotedToHitl {
                    candidate_id: matched.candidate_id,
                    hit_count: new_hit_count,
                    cosine,
                    node_uid: rec.uid,
                    mutation_id,
                });
            }
            return Ok(ShadowUpsertOutcome::Corroborated {
                candidate_id: matched.candidate_id,
                hit_count: new_hit_count,
                cosine,
                already_promoted_mutation_id: matched.promoted_mutation_id,
            });
        }

        enforce_namespace_row_cap(conn, ns)?;
        let id_hex = deterministic_shadow_id("shadow-candidate-v1", ns, dedup_hash);
        let candidate_id = format!("SHAD-{}", &id_hex[..20]);
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                 candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                 first_session_id, last_session_id, hit_count, promoted_mutation_id,
                 created_at, updated_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1, NULL, ?8, ?8, ?9)",
            params![candidate_id, ns, dedup_hash, text, input.decision_score, embedding_q8, session_id, input.now_iso, expires_at],
        )?;
        Ok(ShadowUpsertOutcome::Inserted { candidate_id })
    })();

    match tx_res {
        Ok(outcome) => {
            conn.execute_batch(if use_savepoint { "RELEASE SAVEPOINT cortex_shadow_upsert;" } else { "COMMIT;" })?;
            Ok(outcome)
        }
        Err(err) => {
            let _ = conn.execute_batch(if use_savepoint {
                "ROLLBACK TO SAVEPOINT cortex_shadow_upsert; RELEASE SAVEPOINT cortex_shadow_upsert;"
            } else { "ROLLBACK;" });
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
            },
        )
        .expect("257th insert");
        assert!(matches!(out_cap, ShadowUpsertOutcome::Inserted { .. }));

        let remaining = list_shadow_candidates(&conn, "ws:cap", None, 300).unwrap();
        assert_eq!(remaining.len(), 256);
        assert!(remaining.iter().all(|r| r.candidate_id != "SHAD-CAP-007"));
        assert_eq!(list_shadow_candidates(&conn, "ws:ns-b", None, 10).unwrap().len(), 1);
    }
}
