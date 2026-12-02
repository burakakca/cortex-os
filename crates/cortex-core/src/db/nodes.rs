//! Typed `cortex_meta`, `nodes`, `pending_hitl_mutations`, and query-relevant revoked-decision
//! operations on `cortex.sqlite`.

#![forbid(unsafe_code)]

use crate::schema::{
    CortexMeta, EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility,
    Sensitivity, StageStatus,
};
use crate::tensor::active_quant_profile_id;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Default quota of revoked decisions recalled when backfilling (`D4` `<= 4` items).
pub const DEFAULT_REVOKED_DECISIONS_LIMIT: usize = 4;

/// Mandatory typed approval provenance required when inserting non-`PROVISIONAL` nodes into
/// `cortex.sqlite` (`ADR-0005` §2.3, `H13`). Eliminates auto-forged `hitl_approvals` rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalAttestation {
    Provisional,
    TtyPin {
        reviewer_id: String,
        pin_nonce_hash: String,
    },
    SshSig {
        reviewer_id: String,
        signature: String,
        namespace: String,
    },
    WebAuthn {
        reviewer_id: String,
        assertion_digest: String,
    },
    RelayQuorum {
        event_id: String,
        verified_signers: Vec<String>,
    },
    ConstitutionGenesis {
        constitution_blake3: String,
    },
    #[cfg(any(test, feature = "test-support"))]
    TestSynthetic {
        reviewer_id: String,
    },
}

pub(crate) fn attestation_err(msg: impl Into<String>) -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER),
        Some(msg.into()),
    )
}

fn validate_non_empty_attestation_field<'a>(
    field_name: &str,
    value: &'a str,
) -> rusqlite::Result<&'a str> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(attestation_err(format!(
            "APPROVAL_ATTESTATION_REQUIRED: `{field_name}` must be non-empty and contain zero NUL bytes"
        )));
    }
    Ok(trimmed)
}

pub(crate) fn resolve_attestation_approval_rows(
    epistemic: EpistemicStatus,
    attestation: &ApprovalAttestation,
) -> rusqlite::Result<Vec<(String, &'static str, String)>> {
    match (epistemic, attestation) {
        (EpistemicStatus::Provisional, _) => Ok(Vec::new()),
        (_, ApprovalAttestation::Provisional) => Err(attestation_err(format!(
            "APPROVAL_ATTESTATION_REQUIRED: inserting {} node requires non-Provisional ApprovalAttestation",
            epistemic.as_str()
        ))),
        (
            EpistemicStatus::HumanVerified,
            ApprovalAttestation::TtyPin {
                reviewer_id,
                pin_nonce_hash,
            },
        ) => {
            let reviewer = validate_non_empty_attestation_field("reviewer_id", reviewer_id)?;
            let digest = validate_non_empty_attestation_field("pin_nonce_hash", pin_nonce_hash)?;
            Ok(vec![(
                reviewer.to_string(),
                "tty_pin_verified",
                digest.to_string(),
            )])
        }
        (
            EpistemicStatus::HumanVerified,
            ApprovalAttestation::SshSig {
                reviewer_id,
                signature,
                namespace,
            },
        ) => {
            let reviewer = validate_non_empty_attestation_field("reviewer_id", reviewer_id)?;
            let sig = validate_non_empty_attestation_field("signature", signature)?;
            let _ns = validate_non_empty_attestation_field("namespace", namespace)?;
            Ok(vec![(
                reviewer.to_string(),
                "maintainer_sshsig",
                sig.to_string(),
            )])
        }
        (
            EpistemicStatus::HumanVerified,
            ApprovalAttestation::WebAuthn {
                reviewer_id,
                assertion_digest,
            },
        ) => {
            let reviewer = validate_non_empty_attestation_field("reviewer_id", reviewer_id)?;
            let digest =
                validate_non_empty_attestation_field("assertion_digest", assertion_digest)?;
            Ok(vec![(
                reviewer.to_string(),
                "webauthn_verified",
                digest.to_string(),
            )])
        }
        (
            EpistemicStatus::HumanVerified,
            ApprovalAttestation::RelayQuorum {
                event_id,
                verified_signers,
            },
        ) => {
            let ev_id = validate_non_empty_attestation_field("event_id", event_id)?;
            if verified_signers.is_empty() {
                return Err(attestation_err(
                    "APPROVAL_ATTESTATION_REQUIRED: RelayQuorum requires at least one verified signer",
                ));
            }
            let sig_ref = format!("relay_event:{ev_id}");
            let mut seen = HashSet::with_capacity(verified_signers.len());
            let mut rows = Vec::with_capacity(verified_signers.len());
            for raw_signer in verified_signers {
                let signer =
                    validate_non_empty_attestation_field("verified_signers[]", raw_signer)?;
                if seen.insert(signer.to_string()) {
                    rows.push((
                        signer.to_string(),
                        "relay_quorum_verified",
                        sig_ref.clone(),
                    ));
                }
            }
            Ok(rows)
        }
        (
            EpistemicStatus::Constitutional,
            ApprovalAttestation::ConstitutionGenesis {
                constitution_blake3,
            },
        ) => {
            let digest = validate_non_empty_attestation_field(
                "constitution_blake3",
                constitution_blake3,
            )?;
            Ok(vec![(
                "constitution_genesis".to_string(),
                "constitution_seed",
                digest.to_string(),
            )])
        }
        #[cfg(any(test, feature = "test-support"))]
        (ep, ApprovalAttestation::TestSynthetic { reviewer_id }) => {
            let reviewer = validate_non_empty_attestation_field("reviewer_id", reviewer_id)?;
            let channel = match ep {
                EpistemicStatus::Constitutional => "constitution_seed",
                EpistemicStatus::HumanVerified => "tty_pin_verified",
                EpistemicStatus::Provisional => unreachable!(),
            };
            Ok(vec![(
                reviewer.to_string(),
                channel,
                "test_synthetic".to_string(),
            )])
        }
        (ep, other) => Err(attestation_err(format!(
            "APPROVAL_ATTESTATION_REQUIRED: attestation variant {other:?} is not valid for epistemic_status={}",
            ep.as_str()
        ))),
    }
}

pub(crate) const NODE_SELECT_COLS: &str = "\
    rowid_id, uid, namespace, node_type, title, body, reversibility,
    epistemic_status, stage_status, sensitivity, model_id, rev_seq,
    wal_seq, valid_from, valid_until, origin_trace_id, review_horizon_days,
    change_reason, created_at, updated_at";

pub(crate) fn map_node_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NodeRecord> {
    let node_type_raw: String = row.get(3)?;
    let rev_raw: String = row.get(6)?;
    let ep_raw: String = row.get(7)?;
    let stage_raw: String = row.get(8)?;
    let sens_raw: String = row.get(9)?;

    let parse_err = |msg: String| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
        )
    };

    Ok(NodeRecord {
        rowid_id: row.get(0)?,
        uid: row.get(1)?,
        namespace: row.get(2)?,
        node_type: node_type_raw.parse::<NodeType>().map_err(parse_err)?,
        title: row.get(4)?,
        body: row.get(5)?,
        reversibility: rev_raw.parse::<Reversibility>().map_err(parse_err)?,
        epistemic_status: ep_raw.parse::<EpistemicStatus>().map_err(parse_err)?,
        stage_status: stage_raw.parse::<StageStatus>().map_err(parse_err)?,
        sensitivity: sens_raw.parse::<Sensitivity>().map_err(parse_err)?,
        model_id: row.get(10)?,
        rev_seq: row.get(11)?,
        wal_seq: row.get(12)?,
        valid_from: row.get(13)?,
        valid_until: row.get(14)?,
        origin_trace_id: row.get(15)?,
        review_horizon_days: row.get(16)?,
        change_reason: row.get(17)?,
        created_at: row.get(18)?,
        updated_at: row.get(19)?,
    })
}

pub fn read_cortex_meta(conn: &Connection) -> rusqlite::Result<CortexMeta> {
    conn.query_row(
        "SELECT schema_version, model_id, next_wal_seq, snapshot_epoch FROM cortex_meta WHERE id = 1",
        [],
        |r| {
            let next_wal: i64 = r.get(2)?;
            let epoch: i64 = r.get(3)?;
            Ok(CortexMeta {
                schema_version: r.get(0)?,
                model_id: r.get(1)?,
                next_wal_seq: next_wal.max(0) as u64,
                snapshot_epoch: epoch.max(0) as u64,
            })
        },
    )
}

pub fn set_snapshot_epoch(conn: &Connection, epoch: u64) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE cortex_meta SET snapshot_epoch = ?1 WHERE id = 1",
        params![epoch as i64],
    )?;
    Ok(())
}

/// Insert a `PROVISIONAL` node (or an `origin_trace_id`-quarantined node clamped to `PROVISIONAL`)
/// into `nodes` and return the stored `NodeRecord`.
///
/// Fails closed (`APPROVAL_ATTESTATION_REQUIRED`) for `HUMAN_VERIFIED` or `CONSTITUTIONAL` nodes
/// without explicit provenance; use [`insert_node_attested`] with a verified [`ApprovalAttestation`].
pub fn insert_node(conn: &Connection, raw_new_node: &NewNode) -> rusqlite::Result<NodeRecord> {
    insert_node_attested(conn, raw_new_node, &ApprovalAttestation::Provisional)
}

/// Insert a node into `nodes` with an explicit typed [`ApprovalAttestation`] (`ADR-0005` §2.3, `H13`).
/// When `new_node.sensitivity` is `None`, omits `sensitivity` from the `INSERT` so SQLite's
/// `DEFAULT 'local_only'` is exercised directly.
/// When `new_node.origin_trace_id` is non-empty (`AC-06.1`), clamps `epistemic_status = PROVISIONAL`
/// and `sensitivity = local_only` unconditionally (writing zero `hitl_approvals` rows).
pub fn insert_node_attested(
    conn: &Connection,
    raw_new_node: &NewNode,
    attestation: &ApprovalAttestation,
) -> rusqlite::Result<NodeRecord> {
    let clamped =
        crate::orchestrate_core::enforce_origin_trace_quarantine_on_node(raw_new_node.clone());
    let new_node = &clamped;
    let default_mid = active_quant_profile_id();
    let model_id: &str = new_node
        .model_id
        .as_deref()
        .unwrap_or(default_mid.as_ref());
    let horizon = new_node.review_horizon_days.unwrap_or(180);

    let approval_rows = if new_node.epistemic_status != EpistemicStatus::Provisional
        && new_node.origin_trace_id.is_none()
    {
        resolve_attestation_approval_rows(new_node.epistemic_status, attestation)?
    } else {
        Vec::new()
    };

    // Outermost callers MUST acquire a write lock upfront via `BEGIN IMMEDIATE` so `PRAGMA busy_timeout`
    // waits cleanly under WAL concurrency; an outermost `SAVEPOINT` starts a `DEFERRED` transaction
    // whose read-to-write upgrade (`SELECT` -> `INSERT`) fails immediately with `SQLITE_BUSY`.
    let use_savepoint = !conn.is_autocommit();
    conn.execute_batch(if use_savepoint { "SAVEPOINT cortex_insert_node;" } else { "BEGIN IMMEDIATE;" })?;
    let step_res = (|| -> rusqlite::Result<()> {
        if !approval_rows.is_empty() {
            let scoped_mut_id = format!("INSERT:{}:{}", new_node.namespace, new_node.uid);
            let other_ns_owns_uid: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM nodes WHERE uid = ?1 AND namespace != ?2)",
                params![new_node.uid, new_node.namespace],
                |r| r.get(0),
            )?;
            let legacy_mut_id = format!("INSERT:{}", new_node.uid);
            for (reviewer_id, channel, sig_digest) in &approval_rows {
                conn.execute(
                    "INSERT OR IGNORE INTO hitl_approvals (
                        mutation_id, reviewer_id, channel, signature, approved_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        scoped_mut_id,
                        reviewer_id,
                        channel,
                        sig_digest,
                        new_node.created_at
                    ],
                )?;
                if !other_ns_owns_uid {
                    conn.execute(
                        "INSERT OR IGNORE INTO hitl_approvals (
                            mutation_id, reviewer_id, channel, signature, approved_at
                        ) VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![
                            legacy_mut_id,
                            reviewer_id,
                            channel,
                            sig_digest,
                            new_node.created_at
                        ],
                    )?;
                }
            }
        }

        match new_node.sensitivity {
            None => {
                conn.execute(
                    "INSERT INTO nodes (
                        uid, namespace, node_type, title, body, reversibility,
                        epistemic_status, stage_status, model_id, valid_from,
                        origin_trace_id, review_horizon_days, created_at, updated_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)",
                    params![
                        new_node.uid,
                        new_node.namespace,
                        new_node.node_type.as_str(),
                        new_node.title,
                        new_node.body,
                        new_node.reversibility.as_str(),
                        new_node.epistemic_status.as_str(),
                        new_node.stage_status.as_str(),
                        model_id,
                        new_node.valid_from,
                        new_node.origin_trace_id,
                        horizon,
                        new_node.created_at,
                    ],
                )?;
            }
            Some(sens) => {
                conn.execute(
                    "INSERT INTO nodes (
                        uid, namespace, node_type, title, body, reversibility,
                        epistemic_status, stage_status, sensitivity, model_id, valid_from,
                        origin_trace_id, review_horizon_days, created_at, updated_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)",
                    params![
                        new_node.uid,
                        new_node.namespace,
                        new_node.node_type.as_str(),
                        new_node.title,
                        new_node.body,
                        new_node.reversibility.as_str(),
                        new_node.epistemic_status.as_str(),
                        new_node.stage_status.as_str(),
                        sens.as_str(),
                        model_id,
                        new_node.valid_from,
                        new_node.origin_trace_id,
                        horizon,
                        new_node.created_at,
                    ],
                )?;
            }
        }
        Ok(())
    })();

    match step_res {
        Ok(()) => {
            conn.execute_batch(if use_savepoint {
                "RELEASE SAVEPOINT cortex_insert_node;"
            } else {
                "COMMIT;"
            })?;
        }
        Err(err) => {
            let _ = conn.execute_batch(if use_savepoint {
                "ROLLBACK TO SAVEPOINT cortex_insert_node; RELEASE SAVEPOINT cortex_insert_node;"
            } else {
                "ROLLBACK;"
            });
            return Err(err);
        }
    }

    get_node_by_namespace_and_uid(conn, &new_node.namespace, &new_node.uid)?
        .ok_or(rusqlite::Error::QueryReturnedNoRows)
}

/// Look up a node strictly scoped by `(namespace, uid)` (`ADR-0005` §1, `C4`).
pub fn get_node_by_namespace_and_uid(
    conn: &Connection,
    namespace: &str,
    uid: &str,
) -> rusqlite::Result<Option<NodeRecord>> {
    let sql = format!("SELECT {NODE_SELECT_COLS} FROM nodes WHERE namespace = ?1 AND uid = ?2");
    conn.query_row(&sql, params![namespace, uid], map_node_row)
        .optional()
}

pub fn get_node_by_uid(conn: &Connection, uid: &str) -> rusqlite::Result<Option<NodeRecord>> {
    let sql = format!("SELECT {NODE_SELECT_COLS} FROM nodes WHERE uid = ?1 ORDER BY rowid_id ASC LIMIT 1");
    conn.query_row(&sql, params![uid], map_node_row).optional()
}

pub fn list_nodes_since_wal_seq(
    conn: &Connection,
    after_wal_seq: u64,
) -> rusqlite::Result<Vec<NodeRecord>> {
    let sql = format!(
        "SELECT {NODE_SELECT_COLS} FROM nodes WHERE wal_seq > ?1 ORDER BY wal_seq ASC, rowid_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![after_wal_seq as i64], map_node_row)?;
    rows.collect()
}

pub fn list_active_recall_nodes(conn: &Connection) -> rusqlite::Result<Vec<NodeRecord>> {
    let sql = format!(
        "SELECT {NODE_SELECT_COLS}
         FROM nodes
         WHERE stage_status = 'ACTIVE'
           AND epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
         ORDER BY rowid_id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], map_node_row)?;
    rows.collect()
}

pub fn list_revoked_decisions(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    limit: usize,
) -> rusqlite::Result<Vec<NodeRecord>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT {NODE_SELECT_COLS}
         FROM nodes
         WHERE namespace = ?1
           AND stage_status = 'DEPRECATED'
           AND epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
           AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
         ORDER BY wal_seq DESC
         LIMIT ?3"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![namespace, egress_mode, limit as i64], map_node_row)?;
    rows.collect()
}

/// Search `DEPRECATED` verified decisions matching `query` via `nodes_fts` first,
/// backfilling up to `limit` with the most recent `DEPRECATED` decisions (`wal_seq DESC`)
/// so older revoked decisions (`#9+`) remain recallable when relevant to the active prompt.
pub fn search_revoked_decisions_relevant(
    conn: &Connection,
    namespace: &str,
    query: &str,
    egress_mode: &str,
    limit: usize,
) -> rusqlite::Result<Vec<NodeRecord>> {
    if limit == 0 {
        return Ok(Vec::new());
    }

    let mut hits = Vec::with_capacity(limit);
    let mut seen_uids = HashSet::with_capacity(limit);

    if let Some(sanitized_match) = crate::retrieval::sanitize_fts5_query(query) {
        let sql = "SELECT
                n.rowid_id, n.uid, n.namespace, n.node_type, n.title, n.body,
                n.reversibility, n.epistemic_status, n.stage_status, n.sensitivity,
                n.model_id, n.rev_seq, n.wal_seq, n.valid_from, n.valid_until,
                n.origin_trace_id, n.review_horizon_days, n.change_reason,
                n.created_at, n.updated_at
            FROM nodes_fts f
            JOIN nodes n ON n.rowid_id = f.rowid
            WHERE f.nodes_fts MATCH ?2
              AND n.namespace = ?1
              AND n.stage_status = 'DEPRECATED'
              AND n.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
              AND (?3 = 'strictly_local' OR n.sensitivity != 'local_only')
            ORDER BY bm25(nodes_fts, 0.0, 0.0, 2.5, 1.0) ASC, n.wal_seq DESC
            LIMIT ?4";
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(
            params![namespace, sanitized_match, egress_mode, limit as i64],
            map_node_row,
        )?;
        for row in rows {
            let rec = row?;
            if seen_uids.insert(rec.uid.clone()) {
                hits.push(rec);
                if hits.len() >= limit {
                    return Ok(hits);
                }
            }
        }
    }

    if hits.len() < limit {
        let backfill_cap = limit.saturating_add(hits.len());
        let recent = list_revoked_decisions(conn, namespace, egress_mode, backfill_cap)?;
        for rec in recent {
            if seen_uids.insert(rec.uid.clone()) {
                hits.push(rec);
                if hits.len() >= limit {
                    break;
                }
            }
        }
    }

    Ok(hits)
}

/// Strictly relevance-gated lookup of `DEPRECATED` verified decisions via `nodes_fts`.
///
/// Unlike [`search_revoked_decisions_relevant`], this function NEVER backfills unrelated recent
/// revoked decisions when `query` is non-empty and matches zero rows (`Wave 1 / DF-A`). Falls back
/// to [`list_revoked_decisions`] strictly when `query.trim().is_empty()`.
pub fn search_revoked_decisions_strict(
    conn: &Connection,
    namespace: &str,
    query: &str,
    egress_mode: &str,
    limit: usize,
) -> rusqlite::Result<Vec<NodeRecord>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    if query.trim().is_empty() {
        return list_revoked_decisions(conn, namespace, egress_mode, limit);
    }

    let Some(sanitized_match) = crate::retrieval::sanitize_fts5_query(query) else {
        return Ok(Vec::new());
    };

    let sql = "SELECT
            n.rowid_id, n.uid, n.namespace, n.node_type, n.title, n.body,
            n.reversibility, n.epistemic_status, n.stage_status, n.sensitivity,
            n.model_id, n.rev_seq, n.wal_seq, n.valid_from, n.valid_until,
            n.origin_trace_id, n.review_horizon_days, n.change_reason,
            n.created_at, n.updated_at
        FROM nodes_fts f
        JOIN nodes n ON n.rowid_id = f.rowid
        WHERE f.nodes_fts MATCH ?2
          AND n.namespace = ?1
          AND n.stage_status = 'DEPRECATED'
          AND n.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
          AND (?3 = 'strictly_local' OR n.sensitivity != 'local_only')
        ORDER BY bm25(nodes_fts, 0.0, 0.0, 2.5, 1.0) ASC, n.wal_seq DESC
        LIMIT ?4";
    let mut stmt = conn.prepare(sql)?;
    let fetch_cap = limit.saturating_mul(3).max(limit) as i64;
    let rows = stmt.query_map(
        params![namespace, sanitized_match, egress_mode, fetch_cap],
        map_node_row,
    )?;
    // On multi-word prose queries (`>= 4` distinct `len >= 3` tokens), require either `>= 2`
    // distinct query tokens across `(title, body)` OR `>= 1` direct match in `rec.title` so a
    // single incidental body token (like the repo name `cortex` inside `.cortex-pack`) never drags
    // an unrelated deprecated ADR into every turn (`DF-I`), while title-relevant revoked decisions
    // (e.g. `"Dynamic SQL Builder"` on `"payment SQL ..."` ) remain reliably recalled.
    let mut query_tokens: Vec<String> = Vec::new();
    for raw in query.split(|c: char| !c.is_alphanumeric() && c != '_') {
        let low = raw.to_lowercase();
        if low.chars().count() >= 3 && !query_tokens.contains(&low) {
            query_tokens.push(low);
        }
    }
    let min_distinct_matches = if query_tokens.len() >= 4 { 2usize } else { 1usize };

    let mut hits = Vec::with_capacity(limit);
    let mut seen_uids = HashSet::with_capacity(limit);
    for row in rows {
        let rec = row?;
        if min_distinct_matches > 1 {
            let title_lower = rec.title.to_lowercase();
            let title_tokens: HashSet<&str> = title_lower
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .filter(|s| !s.is_empty())
                .collect();
            let title_matched = query_tokens
                .iter()
                .filter(|qt| title_tokens.contains(qt.as_str()))
                .count();
            if title_matched == 0 {
                let body_lower = rec.body.to_lowercase();
                let body_tokens: HashSet<&str> = body_lower
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|s| !s.is_empty())
                    .collect();
                let body_matched = query_tokens
                    .iter()
                    .filter(|qt| body_tokens.contains(qt.as_str()))
                    .count();
                if body_matched < min_distinct_matches {
                    continue;
                }
            }
        }
        if seen_uids.insert(rec.uid.clone()) {
            hits.push(rec);
            if hits.len() >= limit {
                break;
            }
        }
    }
    Ok(hits)
}

/// Record a namespace-scoped `PENDING` HITL mutation request with Schema v5 supersession and
/// related-candidate metadata in `pending_hitl_mutations` (`ADR-0009` §3).
#[allow(clippy::too_many_arguments)]
pub fn request_hitl_mutation_for_namespace_v5(
    conn: &Connection,
    mutation_id: &str,
    target_namespace: &str,
    target_uid: &str,
    target_rev_seq: i64,
    action: HitlAction,
    actor: &str,
    reason: &str,
    created_at: &str,
    supersedes_uid: Option<&str>,
    related_candidates_json: Option<&str>,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO pending_hitl_mutations (
            mutation_id, target_namespace, target_uid, target_rev_seq, requested_action,
            status, actor, reason, created_at, supersedes_uid, related_candidates_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, 'PENDING', ?6, ?7, ?8, ?9, ?10)",
        params![
            mutation_id, target_namespace, target_uid, target_rev_seq, action.as_str(),
            actor, reason, created_at, supersedes_uid, related_candidates_json,
        ],
    )?;
    Ok(())
}

/// Record a namespace-scoped `PENDING` HITL mutation request in `pending_hitl_mutations` (`C4`).
#[allow(clippy::too_many_arguments)]
pub fn request_hitl_mutation_for_namespace(
    conn: &Connection,
    mutation_id: &str,
    target_namespace: &str,
    target_uid: &str,
    target_rev_seq: i64,
    action: HitlAction,
    actor: &str,
    reason: &str,
    created_at: &str,
) -> rusqlite::Result<()> {
    request_hitl_mutation_for_namespace_v5(
        conn, mutation_id, target_namespace, target_uid, target_rev_seq, action, actor, reason,
        created_at, None, None,
    )
}

/// Check via indexed `(target_namespace, target_uid, status)` lookup whether a `PENDING` HITL
/// mutation already exists for `(target_namespace, target_uid, action)` with no row cap (`C4`).
pub fn has_pending_hitl_mutation_for_namespace(
    conn: &Connection,
    target_namespace: &str,
    target_uid: &str,
    action: HitlAction,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(
            SELECT 1
            FROM pending_hitl_mutations
            WHERE target_namespace = ?1
              AND target_uid = ?2
              AND status = 'PENDING'
              AND requested_action = ?3
        )",
        params![target_namespace, target_uid, action.as_str()],
        |r| r.get(0),
    )
}

/// Record a `PENDING` HITL mutation request in `pending_hitl_mutations`.
#[allow(clippy::too_many_arguments)]
pub fn request_hitl_mutation(
    conn: &Connection,
    mutation_id: &str,
    target_uid: &str,
    target_rev_seq: i64,
    action: HitlAction,
    actor: &str,
    reason: &str,
    created_at: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO pending_hitl_mutations (
            mutation_id, target_uid, target_rev_seq, requested_action,
            status, actor, reason, created_at
        ) VALUES (?1, ?2, ?3, ?4, 'PENDING', ?5, ?6, ?7)",
        params![
            mutation_id,
            target_uid,
            target_rev_seq,
            action.as_str(),
            actor,
            reason,
            created_at,
        ],
    )?;
    Ok(())
}

/// Approve an existing `PENDING` HITL mutation request.
pub fn approve_hitl_mutation(
    conn: &Connection,
    mutation_id: &str,
    resolved_at: &str,
) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE pending_hitl_mutations
         SET status = 'APPROVED', resolved_at = ?2
         WHERE mutation_id = ?1 AND status = 'PENDING'",
        params![mutation_id, resolved_at],
    )
}

pub fn has_approved_hitl_for_namespace_and_uid(conn: &Connection, namespace: &str, target_uid: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pending_hitl_mutations m JOIN nodes n ON n.namespace = m.target_namespace AND n.uid = m.target_uid AND n.rev_seq = m.target_rev_seq WHERE m.target_namespace = ?1 AND m.target_uid = ?2 AND m.status = 'APPROVED' AND m.requested_action = 'PROMOTE_TEACH_RULE' AND n.stage_status = 'ACTIVE')",
        params![namespace, target_uid],
        |r| r.get(0),
    )
}

pub fn has_approved_hitl_for_uid(conn: &Connection, target_uid: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pending_hitl_mutations m JOIN nodes n ON n.namespace = m.target_namespace AND n.uid = m.target_uid AND n.rev_seq = m.target_rev_seq WHERE m.target_uid = ?1 AND m.status = 'APPROVED' AND m.requested_action = 'PROMOTE_TEACH_RULE' AND n.stage_status = 'ACTIVE')",
        params![target_uid],
        |r| r.get(0),
    )
}

pub fn has_verified_hitl_lineage_for_namespace_and_uid(conn: &Connection, namespace: &str, target_uid: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM nodes n WHERE n.namespace = ?1 AND n.uid = ?2 AND n.epistemic_status = 'HUMAN_VERIFIED' AND n.stage_status = 'ACTIVE' AND (EXISTS (SELECT 1 FROM pending_hitl_mutations m WHERE m.target_namespace = n.namespace AND m.target_uid = n.uid AND m.status = 'APPROVED' AND m.requested_action IN ('PROMOTE_TEACH_RULE', 'MODIFY_CONSTITUTIONAL') AND m.target_rev_seq IN (n.rev_seq, n.rev_seq - 1)) OR EXISTS (SELECT 1 FROM hitl_approvals a WHERE (a.mutation_id = 'INSERT:' || n.namespace || ':' || n.uid OR (a.mutation_id = 'INSERT:' || n.uid AND (SELECT COUNT(*) FROM nodes x WHERE x.uid = n.uid) = 1)) AND a.channel IN ('tty_pin_verified','webauthn_verified','maintainer_sshsig','constitution_seed','relay_quorum_verified'))))",
        params![namespace, target_uid],
        |r| r.get(0),
    )
}

pub fn has_verified_hitl_lineage_for_uid(conn: &Connection, target_uid: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM nodes n WHERE n.uid = ?1 AND n.epistemic_status = 'HUMAN_VERIFIED' AND n.stage_status = 'ACTIVE' AND (EXISTS (SELECT 1 FROM pending_hitl_mutations m WHERE m.target_namespace = n.namespace AND m.target_uid = n.uid AND m.status = 'APPROVED' AND m.requested_action IN ('PROMOTE_TEACH_RULE', 'MODIFY_CONSTITUTIONAL') AND m.target_rev_seq IN (n.rev_seq, n.rev_seq - 1)) OR EXISTS (SELECT 1 FROM hitl_approvals a WHERE (a.mutation_id = 'INSERT:' || n.namespace || ':' || n.uid OR (a.mutation_id = 'INSERT:' || n.uid AND (SELECT COUNT(*) FROM nodes x WHERE x.uid = n.uid) = 1)) AND a.channel IN ('tty_pin_verified','webauthn_verified','maintainer_sshsig','constitution_seed','relay_quorum_verified'))))",
        params![target_uid],
        |r| r.get(0),
    )
}

pub fn get_hitl_mutation_target_uid(conn: &Connection, mutation_id: &str) -> rusqlite::Result<Option<(String, String)>> {
    conn.query_row(
        "SELECT target_uid, requested_action FROM pending_hitl_mutations WHERE mutation_id = ?1",
        params![mutation_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHitlMutationRow {
    pub mutation_id: String,
    pub target_namespace: String,
    pub target_uid: String,
    pub target_rev_seq: i64,
    pub requested_action: String,
    pub status: String,
    pub actor: String,
    pub reason: String,
    pub created_at: String,
    pub resolved_at: Option<String>,
    pub supersedes_uid: Option<String>,
    pub related_candidates_json: Option<String>,
}

fn map_pending_hitl_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PendingHitlMutationRow> {
    Ok(PendingHitlMutationRow {
        mutation_id: row.get(0)?,
        target_namespace: row.get(1)?,
        target_uid: row.get(2)?,
        target_rev_seq: row.get(3)?,
        requested_action: row.get(4)?,
        status: row.get(5)?,
        actor: row.get(6)?,
        reason: row.get(7)?,
        created_at: row.get(8)?,
        resolved_at: row.get(9)?,
        supersedes_uid: row.get(10)?,
        related_candidates_json: row.get(11)?,
    })
}

pub fn get_hitl_mutation_row(conn: &Connection, mutation_id: &str) -> rusqlite::Result<Option<PendingHitlMutationRow>> {
    conn.query_row(
        "SELECT mutation_id, target_namespace, target_uid, target_rev_seq, requested_action,
                status, actor, reason, created_at, resolved_at, supersedes_uid, related_candidates_json
         FROM pending_hitl_mutations WHERE mutation_id = ?1",
        params![mutation_id],
        map_pending_hitl_row,
    )
    .optional()
}

pub fn list_pending_hitl_mutations(conn: &Connection, limit: usize) -> rusqlite::Result<Vec<PendingHitlMutationRow>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT mutation_id, target_namespace, target_uid, target_rev_seq, requested_action,
                status, actor, reason, created_at, resolved_at, supersedes_uid, related_candidates_json
         FROM pending_hitl_mutations WHERE status = 'PENDING'
         ORDER BY created_at ASC, mutation_id ASC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit as i64], map_pending_hitl_row)?;
    rows.collect()
}

pub fn reject_hitl_mutation(conn: &Connection, mutation_id: &str, resolved_at: &str, reason: &str) -> rusqlite::Result<bool> {
    let updated = conn.execute(
        "UPDATE pending_hitl_mutations SET status = 'REJECTED', resolved_at = ?2, reason = ?3
         WHERE mutation_id = ?1 AND status = 'PENDING'",
        params![mutation_id, resolved_at, reason],
    )?;
    Ok(updated > 0)
}

fn resolve_unique_namespace_for_uid(conn: &Connection, uid: &str) -> rusqlite::Result<String> {
    let mut stmt = conn.prepare("SELECT namespace FROM nodes WHERE uid = ?1 ORDER BY rowid_id ASC LIMIT 2")?;
    let namespaces: Vec<String> = stmt.query_map(params![uid], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
    match namespaces.len() {
        0 => Err(rusqlite::Error::QueryReturnedNoRows),
        1 => Ok(namespaces.into_iter().next().unwrap()),
        _ => Err(attestation_err(format!("AMBIGUOUS_UID_NAMESPACE_REQUIRED: uid '{uid}' exists in multiple namespaces"))),
    }
}

/// Transition `(namespace, uid)` to `DEPRECATED` strictly scoped by `(namespace, uid)` (`C4`).
pub fn deprecate_node_in_namespace(
    conn: &Connection,
    namespace: &str,
    uid: &str,
    new_valid_from: &str,
    reason: &str,
) -> rusqlite::Result<NodeRecord> {
    let updated = conn.execute(
        "UPDATE nodes SET stage_status = 'DEPRECATED', valid_from = ?3, change_reason = ?4, updated_at = ?3
         WHERE namespace = ?1 AND uid = ?2",
        params![namespace, uid, new_valid_from, reason],
    )?;
    if updated == 0 {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    get_node_by_namespace_and_uid(conn, namespace, uid)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
}

pub fn deprecate_node(conn: &Connection, uid: &str, new_valid_from: &str, reason: &str) -> rusqlite::Result<NodeRecord> {
    let ns = resolve_unique_namespace_for_uid(conn, uid)?;
    deprecate_node_in_namespace(conn, &ns, uid, new_valid_from, reason)
}

/// Promote a `PROVISIONAL` node strictly scoped by `(namespace, uid)` to `HUMAN_VERIFIED` via
/// the unified atomic `db::promote_tx` contract (`ADR-0009` §3, `C4`).
pub fn promote_provisional_teach_rule_in_namespace(
    conn: &Connection,
    namespace: &str,
    uid: &str,
    new_valid_from: &str,
    reason: &str,
) -> rusqlite::Result<NodeRecord> {
    let mutation_id: Option<String> = conn
        .query_row(
            "SELECT m.mutation_id FROM nodes n
             JOIN pending_hitl_mutations m
               ON m.target_namespace = n.namespace AND m.target_uid = n.uid AND m.target_rev_seq = n.rev_seq
             WHERE n.namespace = ?1 AND n.uid = ?2 AND n.epistemic_status = 'PROVISIONAL'
               AND m.status = 'APPROVED' AND m.requested_action = 'PROMOTE_TEACH_RULE'
             ORDER BY m.resolved_at DESC, m.mutation_id DESC LIMIT 1",
            params![namespace, uid],
            |r| r.get(0),
        )
        .optional()?;
    let Some(mid) = mutation_id else {
        return Err(attestation_err("HITL_APPROVAL_REQUIRED: missing APPROVED PROMOTE_TEACH_RULE"));
    };
    let outcome = crate::db::promote_tx::promote_teach_rule_atomic(
        conn,
        &crate::db::promote_tx::PromoteTeachRuleRequest {
            namespace,
            mutation_id: &mid,
            supersedes_override: None,
            target_sensitivity: None,
            reason,
            now_iso: new_valid_from,
            attestation: None,
            allow_pre_approved: true,
        },
    )?;
    Ok(outcome.promoted_node)
}

pub fn promote_provisional_teach_rule(conn: &Connection, uid: &str, new_valid_from: &str, reason: &str) -> rusqlite::Result<NodeRecord> {
    let ns = resolve_unique_namespace_for_uid(conn, uid)?;
    promote_provisional_teach_rule_in_namespace(conn, &ns, uid, new_valid_from, reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{SqlitePool, list_hitl_approvals_for_mutation};

    #[test]
    fn recalls_old_revoked_decision_beyond_top_eight_via_fts_and_backfills() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("open cortex pool");
        let conn = pool.acquire().expect("conn");

        // Insert 12 deprecated decisions (`REV-01` is oldest #12; `REV-12` is newest #1).
        for idx in 1..=12 {
            let (title, body) = if idx == 1 {
                (
                    "Legacy Memcached Session Cluster",
                    "Deprecated memcached session ring due to split-brain eviction bugs.",
                )
            } else {
                ("Generic Deprecated Rule", "Superseded miscellaneous config note.")
            };
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: format!("REV-{idx:02}"),
                    namespace: "ns-team".to_string(),
                    node_type: NodeType::Decision,
                    title: title.to_string(),
                    body: body.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: format!("2026-01-{idx:02}T00:00:00Z"),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: format!("2026-01-{idx:02}T00:00:00Z"),
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "nodes-test".to_string(),
                },
            )
            .expect("insert deprecated");
        }
        drop(conn);

        let hits = pool
            .search_revoked_decisions_relevant("ns-team", "memcached split-brain", 4)
            .expect("relevant revoked search");
        assert_eq!(hits.len(), 4);
        assert_eq!(hits[0].uid, "REV-01", "oldest relevant revoked decision (#12) must surface first");
        assert_eq!(hits[1].uid, "REV-12");
        assert_eq!(hits[2].uid, "REV-11");
        assert_eq!(hits[3].uid, "REV-10");
    }

    #[test]
    fn hardened_hitl_triggers_block_raw_verified_insert_and_unapproved_mutations() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");

        // `#16`: Raw SQL `INSERT` of `CONSTITUTIONAL` or `HUMAN_VERIFIED` without `hitl_approvals` aborts.
        for ep in ["CONSTITUTIONAL", "HUMAN_VERIFIED"] {
            let err = conn
                .execute(
                    "INSERT INTO nodes (
                        uid, namespace, node_type, title, body, reversibility,
                        epistemic_status, stage_status, sensitivity, model_id,
                        valid_from, created_at, updated_at
                    ) VALUES (
                        ?1, 'ns', 'RULE', 'Raw', 'Bypass', 'one_way_door',
                        ?2, 'ACTIVE', 'public', 'm1',
                        '2026-11-18T00:00:00Z', '2026-11-18T00:00:00Z', '2026-11-18T00:00:00Z'
                    )",
                    params![format!("RAW-{ep}"), ep],
                )
                .unwrap_err()
                .to_string();
            assert!(err.contains("HITL_APPROVAL_REQUIRED"), "{ep}: {err}");
        }

        // Raw SQL `INSERT` of `PROVISIONAL` succeeds, but raw self-promotion to `HUMAN_VERIFIED` or
        // `CONSTITUTIONAL` without matching `APPROVED` mutation aborts with `HITL_APPROVAL_REQUIRED`.
        conn.execute(
            "INSERT INTO nodes (
                uid, namespace, node_type, title, body, reversibility,
                epistemic_status, stage_status, sensitivity, model_id,
                valid_from, created_at, updated_at
            ) VALUES (
                'RAW-PROV-1', 'ns', 'RULE', 'Prov', 'Body', 'two_way_door',
                'PROVISIONAL', 'ACTIVE', 'local_only', 'm1',
                '2026-11-18T00:00:00Z', '2026-11-18T00:00:00Z', '2026-11-18T00:00:00Z'
            )",
            [],
        )
        .expect("raw provisional insert allowed");

        let promo_err = conn
            .execute(
                "UPDATE nodes SET epistemic_status = 'HUMAN_VERIFIED', valid_from = '2026-11-18T00:01:00Z', updated_at = '2026-11-18T00:01:00Z' WHERE uid = 'RAW-PROV-1'",
                [],
            )
            .unwrap_err()
            .to_string();
        assert!(promo_err.contains("HITL_APPROVAL_REQUIRED"), "{promo_err}");

        // Even WITH `APPROVED PROMOTE_TEACH_RULE`, escalating `PROVISIONAL -> CONSTITUTIONAL` is blocked!
        request_hitl_mutation(
            &conn,
            "MUT-P1",
            "RAW-PROV-1",
            1,
            HitlAction::PromoteTeachRule,
            "lead",
            "promote to HV only",
            "2026-11-18T00:01:00Z",
        )
        .expect("req");
        approve_hitl_mutation(&conn, "MUT-P1", "2026-11-18T00:01:01Z").expect("app");

        let esc_err = conn
            .execute(
                "UPDATE nodes SET epistemic_status = 'CONSTITUTIONAL', valid_from = '2026-11-18T00:02:00Z', updated_at = '2026-11-18T00:02:00Z' WHERE uid = 'RAW-PROV-1'",
                [],
            )
            .unwrap_err()
            .to_string();
        assert!(esc_err.contains("HITL_APPROVAL_REQUIRED"), "{esc_err}");

        // Promoting `PROVISIONAL -> HUMAN_VERIFIED` succeeds and increments `rev_seq` via `trg_nodes_archive_revision`.
        let hv = promote_provisional_teach_rule(
            &conn,
            "RAW-PROV-1",
            "2026-11-18T00:02:00Z",
            "approved",
        )
        .expect("promote to HV");
        assert_eq!(hv.epistemic_status, EpistemicStatus::HumanVerified);
        assert_eq!(hv.rev_seq, 2);

        // `#16`: Guard `namespace`, `node_type`, `rev_seq` on `HUMAN_VERIFIED`.
        for sql in [
            "UPDATE nodes SET namespace = 'evil-ns', valid_from = '2026-11-18T00:03:00Z', updated_at = '2026-11-18T00:03:00Z' WHERE uid = 'RAW-PROV-1'",
            "UPDATE nodes SET node_type = 'AXIOM', valid_from = '2026-11-18T00:03:00Z', updated_at = '2026-11-18T00:03:00Z' WHERE uid = 'RAW-PROV-1'",
            "UPDATE nodes SET rev_seq = 1 WHERE uid = 'RAW-PROV-1'",
            "UPDATE nodes SET rev_seq = 99 WHERE uid = 'RAW-PROV-1'",
        ] {
            let err = conn.execute(sql, []).unwrap_err().to_string();
            assert!(err.contains("HITL_APPROVAL_REQUIRED"), "sql `{sql}`: {err}");
        }

        // Deprecate `ACTIVE -> DEPRECATED` with `APPROVED DEPRECATE`, then guard `DEPRECATED -> ARCHIVED`
        // and `ARCHIVED -> DEPRECATED` transitions.
        request_hitl_mutation(
            &conn,
            "MUT-DEP-HV",
            "RAW-PROV-1",
            hv.rev_seq,
            HitlAction::Deprecate,
            "lead",
            "deprecate",
            "2026-11-18T00:04:00Z",
        )
        .expect("req dep");
        approve_hitl_mutation(&conn, "MUT-DEP-HV", "2026-11-18T00:04:01Z").expect("app dep");
        let dep = deprecate_node(&conn, "RAW-PROV-1", "2026-11-18T00:04:02Z", "deprecated")
            .expect("deprecate");
        assert_eq!(dep.stage_status, StageStatus::Deprecated);
        assert_eq!(dep.rev_seq, 3);

        // `DEPRECATED -> ARCHIVED` without `APPROVED ARCHIVE` aborts.
        let arch_err = conn
            .execute(
                "UPDATE nodes SET stage_status = 'ARCHIVED', valid_from = '2026-11-18T00:05:00Z', updated_at = '2026-11-18T00:05:00Z' WHERE uid = 'RAW-PROV-1'",
                [],
            )
            .unwrap_err()
            .to_string();
        assert!(arch_err.contains("HITL_APPROVAL_REQUIRED"), "{arch_err}");

        request_hitl_mutation(
            &conn,
            "MUT-ARCH-HV",
            "RAW-PROV-1",
            dep.rev_seq,
            HitlAction::Archive,
            "lead",
            "archive",
            "2026-11-18T00:05:00Z",
        )
        .expect("req arch");
        approve_hitl_mutation(&conn, "MUT-ARCH-HV", "2026-11-18T00:05:01Z").expect("app arch");
        conn.execute(
            "UPDATE nodes SET stage_status = 'ARCHIVED', valid_from = '2026-11-18T00:05:02Z', updated_at = '2026-11-18T00:05:02Z' WHERE uid = 'RAW-PROV-1'",
            [],
        )
        .expect("archive succeeds with approval");

        // `ARCHIVED -> DEPRECATED` without `APPROVED DEPRECATE` aborts.
        let unarch_err = conn
            .execute(
                "UPDATE nodes SET stage_status = 'DEPRECATED', valid_from = '2026-11-18T00:06:00Z', updated_at = '2026-11-18T00:06:00Z' WHERE uid = 'RAW-PROV-1'",
                [],
            )
            .unwrap_err()
            .to_string();
        assert!(unarch_err.contains("HITL_APPROVAL_REQUIRED"), "{unarch_err}");
    }

    #[test]
    fn h13_insert_node_rejects_unattested_verified_and_records_real_typed_attestations() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");

        let make_node = |uid: &str, ep: EpistemicStatus, origin: Option<&str>| NewNode {
            uid: uid.to_string(),
            namespace: "ns-h13".to_string(),
            node_type: if ep == EpistemicStatus::Constitutional {
                NodeType::Axiom
            } else {
                NodeType::Decision
            },
            title: format!("Title {uid}"),
            body: format!("Body for {uid}"),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: ep,
            stage_status: StageStatus::Active,
            sensitivity: Some(Sensitivity::Shareable),
            model_id: Some("test-model".to_string()),
            valid_from: "2026-11-26T10:00:00Z".to_string(),
            origin_trace_id: origin.map(ToOwned::to_owned),
            review_horizon_days: Some(180),
            created_at: "2026-11-26T10:00:00Z".to_string(),
        };

        // 1. Plain `insert_node` MUST reject `HumanVerified` and `Constitutional` fail-closed
        //    with `APPROVAL_ATTESTATION_REQUIRED` and write ZERO rows to `nodes` or `hitl_approvals`.
        for (uid, ep) in [
            ("H13-UNATT-HV", EpistemicStatus::HumanVerified),
            ("H13-UNATT-CON", EpistemicStatus::Constitutional),
        ] {
            let err = insert_node(&conn, &make_node(uid, ep, None))
                .expect_err("unattested verified/constitutional insert_node must fail closed")
                .to_string();
            assert!(err.contains("APPROVAL_ATTESTATION_REQUIRED"), "{uid}: {err}");
            assert!(get_node_by_uid(&conn, uid).unwrap().is_none());
            assert!(
                list_hitl_approvals_for_mutation(&conn, &format!("INSERT:{uid}"))
                    .unwrap()
                    .is_empty()
            );
        }

        // 2. Plain `insert_node` accepts `Provisional` AND `origin_trace_id`-clamped nodes with 0 `hitl_approvals`.
        let prov = insert_node(&conn, &make_node("H13-PROV", EpistemicStatus::Provisional, None))
            .expect("provisional insert succeeds");
        assert_eq!(prov.epistemic_status, EpistemicStatus::Provisional);
        assert!(list_hitl_approvals_for_mutation(&conn, "INSERT:H13-PROV").unwrap().is_empty());

        let quarantined = insert_node(
            &conn,
            &make_node("H13-SUBAGENT", EpistemicStatus::HumanVerified, Some("trace-sub-1")),
        )
        .expect("origin_trace_id clamps to provisional before attestation check");
        assert_eq!(quarantined.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(quarantined.sensitivity, Sensitivity::LocalOnly);
        assert!(list_hitl_approvals_for_mutation(&conn, "INSERT:H13-SUBAGENT").unwrap().is_empty());

        // 3. Mismatched / malformed attestations MUST fail closed.
        let bad_cases = [
            (
                "H13-BAD-1",
                EpistemicStatus::Constitutional,
                ApprovalAttestation::TtyPin {
                    reviewer_id: "alice".into(),
                    pin_nonce_hash: "a".repeat(64),
                },
            ),
            (
                "H13-BAD-2",
                EpistemicStatus::HumanVerified,
                ApprovalAttestation::ConstitutionGenesis {
                    constitution_blake3: "b".repeat(64),
                },
            ),
            (
                "H13-BAD-3",
                EpistemicStatus::HumanVerified,
                ApprovalAttestation::RelayQuorum {
                    event_id: "evt-1".into(),
                    verified_signers: vec![],
                },
            ),
            (
                "H13-BAD-4",
                EpistemicStatus::HumanVerified,
                ApprovalAttestation::SshSig {
                    reviewer_id: "alice\0evil".into(),
                    signature: "sig".into(),
                    namespace: "cortex-adr-v1".into(),
                },
            ),
            (
                "H13-BAD-5",
                EpistemicStatus::HumanVerified,
                ApprovalAttestation::WebAuthn {
                    reviewer_id: "alice".into(),
                    assertion_digest: "   ".into(),
                },
            ),
        ];
        for (uid, ep, att) in bad_cases {
            let err = insert_node_attested(&conn, &make_node(uid, ep, None), &att)
                .expect_err("malformed or mismatched attestation must fail")
                .to_string();
            assert!(err.contains("APPROVAL_ATTESTATION_REQUIRED"), "{uid}: {err}");
            assert!(get_node_by_uid(&conn, uid).unwrap().is_none());
        }

        // 4. Every real typed attestation persists exact `channel`, `reviewer_id`, and `signature`
        //    with ZERO forged `'cortex_engine_verified'` / `'cortex_engine_seed'` rows!
        let valid_cases = [
            (
                "H13-TTY",
                EpistemicStatus::HumanVerified,
                ApprovalAttestation::TtyPin {
                    reviewer_id: "human_tty".into(),
                    pin_nonce_hash: "11".repeat(32),
                },
                vec![("human_tty", "tty_pin_verified", "11".repeat(32))],
            ),
            (
                "H13-SSH",
                EpistemicStatus::HumanVerified,
                ApprovalAttestation::SshSig {
                    reviewer_id: "alice-sec".into(),
                    signature: "-----BEGIN SSH SIGNATURE-----\nabc\n-----END SSH SIGNATURE-----".into(),
                    namespace: "cortex-adr-v1".into(),
                },
                vec![(
                    "alice-sec",
                    "maintainer_sshsig",
                    "-----BEGIN SSH SIGNATURE-----\nabc\n-----END SSH SIGNATURE-----".to_string(),
                )],
            ),
            (
                "H13-WA",
                EpistemicStatus::HumanVerified,
                ApprovalAttestation::WebAuthn {
                    reviewer_id: "bob-key".into(),
                    assertion_digest: "22".repeat(32),
                },
                vec![("bob-key", "webauthn_verified", "22".repeat(32))],
            ),
            (
                "H13-RLY",
                EpistemicStatus::HumanVerified,
                ApprovalAttestation::RelayQuorum {
                    event_id: "evt-quorum-77".into(),
                    verified_signers: vec!["alice-sec".into(), "bob-arch".into()],
                },
                vec![
                    ("alice-sec", "relay_quorum_verified", "relay_event:evt-quorum-77".to_string()),
                    ("bob-arch", "relay_quorum_verified", "relay_event:evt-quorum-77".to_string()),
                ],
            ),
            (
                "H13-GEN",
                EpistemicStatus::Constitutional,
                ApprovalAttestation::ConstitutionGenesis {
                    constitution_blake3: "33".repeat(32),
                },
                vec![("constitution_genesis", "constitution_seed", "33".repeat(32))],
            ),
        ];

        for (uid, ep, att, expected) in valid_cases {
            let rec = insert_node_attested(&conn, &make_node(uid, ep, None), &att)
                .unwrap_or_else(|e| panic!("attested insert `{uid}` failed: {e}"));
            assert_eq!(rec.epistemic_status, ep);
            let rows = list_hitl_approvals_for_mutation(&conn, &format!("INSERT:{uid}")).unwrap();
            assert_eq!(rows.len(), expected.len(), "row count for {uid}");
            for (row, (exp_rev, exp_ch, exp_sig)) in rows.iter().zip(expected.iter()) {
                assert_eq!(row.reviewer_id, *exp_rev);
                assert_eq!(row.channel, *exp_ch);
                assert_eq!(row.signature.as_deref(), Some(exp_sig.as_str()));
            }
        }

        let forged_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM hitl_approvals WHERE reviewer_id IN ('cortex_engine_verified', 'cortex_engine_seed')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(forged_count, 0, "no auto-forged hitl_approvals rows may exist");
    }
}
