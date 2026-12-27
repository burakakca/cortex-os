//! Promotion review evidence assembly (`shadow_variant`, `related_pending` sibling linking, and
//! governance-critical-first ordering) for explicit `cortex consolidate --stage-shadow` staging
//! (`ADR-20261219-DF5688` §1–§2, `ADR-20261225-7E6822`, `ADR-20261227-E037AA`).

#![forbid(unsafe_code)]

use super::matching::ShadowVariantSiblingRow;
use super::{
    ShadowCandidateRow, ShadowRelatedEvidence, decode_embedding_q8, decode_embedding_q8_any_dim,
};
use crate::schema_v5::{
    MAX_RELATED_RULE_CANDIDATES, SHADOW_CORROBORATION_COSINE_THRESHOLD,
    SHADOW_MAX_ROWS_PER_NAMESPACE,
};
use crate::tensor::cosine_similarity;
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};

/// Maximum live-`PENDING` sibling proposals attached as `kind: "related_pending"` evidence.
pub const MAX_RELATED_PENDING_SIBLINGS: usize = 3;
/// Maximum corroborating unpromoted variant siblings attached as `kind: "shadow_variant"` evidence
/// during explicit `--stage-shadow` staging (`ADR-20261227-E037AA`).
pub const MAX_SHADOW_VARIANT_SIBLINGS: usize = 4;

const SHADOW_VARIANT_SESSION_TAG_DOMAIN: &str = "shadow-variant-session-v1";

fn is_governance_critical_kind(kind: Option<&str>) -> bool {
    kind.map(str::trim).is_some_and(|k| {
        k.eq_ignore_ascii_case("shadow_variant")
            || k.eq_ignore_ascii_case("prior_rejection")
            || k.eq_ignore_ascii_case("prior_deprecation")
            || k.eq_ignore_ascii_case("adr_unit_conflict")
            || k.eq_ignore_ascii_case("related_pending")
    })
}

/// Compute the 12-hex domain-separated `BLAKE3` session tag embedded in
/// `SHADOW-VARIANT:<candidate_id>:<sess_tag>` without exposing raw session identifiers.
pub(crate) fn hash_shadow_variant_session_tag(effective_session_id: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SHADOW_VARIANT_SESSION_TAG_DOMAIN.as_bytes());
    hasher.update(b"\0");
    hasher.update(effective_session_id.as_bytes());
    let hex = hasher.finalize().to_hex();
    hex.as_str()[..12].to_string()
}

/// Scan same-namespace live-`PENDING` rows in `shadow_rule_candidates` (via stored `embedding_q8`
/// at `cos >= SHADOW_CORROBORATION_COSINE_THRESHOLD`, intentionally including conflicting-unit
/// siblings so simultaneously `PENDING` proposals such as `"5s timeout"` and `"30s timeout"`
/// cross-link clearly for human review) and return up to top-3 `kind: "related_pending"` entries.
fn find_related_pending_siblings(
    conn: &Connection,
    namespace: &str,
    exclude_candidate_id: &str,
    target_embedding_q8: &[u8],
    canon_now: &str,
) -> rusqlite::Result<Vec<ShadowRelatedEvidence>> {
    let Some(target_vec) = decode_embedding_q8_any_dim(target_embedding_q8) else {
        return Ok(Vec::new());
    };
    let mut stmt = conn.prepare(
        "SELECT s.embedding_q8, m.mutation_id, n.uid, n.title
         FROM shadow_rule_candidates s
         JOIN pending_hitl_mutations m
           ON m.target_namespace = s.namespace
          AND m.mutation_id = s.promoted_mutation_id
         JOIN nodes n
           ON n.namespace = m.target_namespace
          AND n.uid = m.target_uid
          AND n.rev_seq = m.target_rev_seq
         WHERE s.namespace = ?1
           AND s.candidate_id != ?2
           AND s.expires_at > ?3
           AND s.promoted_mutation_id IS NOT NULL
           AND m.status = 'PENDING'
           AND n.stage_status = 'ACTIVE'
           AND n.epistemic_status = 'PROVISIONAL'
         ORDER BY s.updated_at DESC, s.candidate_id ASC
         LIMIT ?4",
    )?;
    let rows = stmt.query_map(
        params![
            namespace,
            exclude_candidate_id,
            canon_now,
            SHADOW_MAX_ROWS_PER_NAMESPACE as i64
        ],
        |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        },
    )?;

    let mut best_by_uid: HashMap<String, (f32, String, String)> = HashMap::new();
    for row_res in rows {
        let (emb_q8, mutation_id, node_uid, node_title) = row_res?;
        let Some(decoded) = decode_embedding_q8(&emb_q8, target_vec.len()) else {
            continue;
        };
        let cos = cosine_similarity(&target_vec, &decoded);
        if !cos.is_finite() || cos < SHADOW_CORROBORATION_COSINE_THRESHOLD {
            continue;
        }
        let replace = match best_by_uid.get(&node_uid) {
            None => true,
            Some((prev_cos, prev_mid, _)) => {
                cos > *prev_cos || (cos == *prev_cos && mutation_id < *prev_mid)
            }
        };
        if replace {
            best_by_uid.insert(node_uid, (cos, mutation_id, node_title));
        }
    }

    let mut ranked: Vec<(String, f32, String, String)> = best_by_uid
        .into_iter()
        .map(|(uid, (cos, mid, title))| (uid, cos, mid, title))
        .collect();
    ranked.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.2.cmp(&b.2))
    });

    Ok(ranked
        .into_iter()
        .take(MAX_RELATED_PENDING_SIBLINGS)
        .map(|(node_uid, cos, mutation_id, node_title)| ShadowRelatedEvidence {
            uid: node_uid,
            title: node_title,
            cosine: cos,
            kind: Some("related_pending".to_string()),
            mutation_id: Some(mutation_id),
        })
        .collect())
}

/// Inputs for assembling cap-exempt governance-critical review evidence during explicit
/// `cortex consolidate --stage-shadow` staging (`ADR-20261227-E037AA`).
pub struct StagedShadowEvidenceInput<'a> {
    pub namespace: &'a str,
    pub target: &'a ShadowCandidateRow,
    pub variant_siblings: &'a [ShadowVariantSiblingRow],
    pub prior_lifecycle: Option<&'a ShadowRelatedEvidence>,
    pub adr_unit_conflicts: &'a [ShadowRelatedEvidence],
    pub related_verified: &'a [ShadowRelatedEvidence],
    pub canon_now: &'a str,
}

/// Assemble `pending_hitl_mutations.related_candidates_json` with strict governance-critical-first
/// ordering (`shadow_variant`, `prior_rejection`, `prior_deprecation`, `adr_unit_conflict`,
/// `related_pending`) so `MAX_RELATED_RULE_CANDIDATES` caps strictly verified/constitutional
/// neighbours and never evicts governance-critical review evidence (`ADR-20261225-7E6822`).
pub fn build_staged_shadow_evidence_json(
    conn: &Connection,
    req: &StagedShadowEvidenceInput<'_>,
) -> rusqlite::Result<Option<String>> {
    let StagedShadowEvidenceInput {
        namespace,
        target,
        variant_siblings,
        prior_lifecycle,
        adr_unit_conflicts,
        related_verified,
        canon_now,
    } = *req;
    let mut entries: Vec<ShadowRelatedEvidence> = Vec::new();
    let mut seen_uids: HashSet<String> = HashSet::new();

    // 1. Top `MAX_SHADOW_VARIANT_SIBLINGS` corroborating variant siblings with full untruncated text.
    for sib in variant_siblings.iter().take(MAX_SHADOW_VARIANT_SIBLINGS) {
        if !sib.cosine.is_finite() || sib.text.trim().is_empty() {
            continue;
        }
        let uid = format!("SHADOW-VARIANT:{}:{}", sib.candidate_id, sib.session_tag);
        if seen_uids.insert(uid.clone()) {
            entries.push(ShadowRelatedEvidence {
                uid,
                title: sib.text.clone(),
                cosine: sib.cosine,
                kind: Some("shadow_variant".to_string()),
                mutation_id: None,
            });
        }
    }

    // 2. Authoritative prior lifecycle evidence (`prior_rejection` or `prior_deprecation`).
    if let Some(ev) = prior_lifecycle {
        let uid = ev.uid.trim();
        if ev.cosine.is_finite() && !uid.is_empty() && seen_uids.insert(uid.to_string()) {
            entries.push(ev.clone());
        }
    }
    for target_kind in ["prior_rejection", "prior_deprecation"] {
        for e in related_verified {
            let uid = e.uid.trim();
            if e.cosine.is_finite()
                && !uid.is_empty()
                && e.kind
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|k| k.eq_ignore_ascii_case(target_kind))
                && seen_uids.insert(uid.to_string())
            {
                entries.push(e.clone());
            }
        }
    }

    // 3. Active Decision ADR physical-unit conflicts (`adr_unit_conflict`).
    for ev in adr_unit_conflicts {
        let uid = ev.uid.trim();
        if ev.cosine.is_finite() && !uid.is_empty() && seen_uids.insert(uid.to_string()) {
            entries.push(ev.clone());
        }
    }
    for e in related_verified {
        let uid = e.uid.trim();
        if e.cosine.is_finite()
            && !uid.is_empty()
            && e.kind
                .as_deref()
                .map(str::trim)
                .is_some_and(|k| k.eq_ignore_ascii_case("adr_unit_conflict"))
            && seen_uids.insert(uid.to_string())
        {
            entries.push(e.clone());
        }
    }

    // 4. Top-3 live-`PENDING` sibling shadow proposals (`related_pending`), including unit conflicts.
    let pending_siblings = find_related_pending_siblings(
        conn,
        namespace,
        &target.candidate_id,
        &target.embedding_q8,
        canon_now,
    )?;
    for sib in pending_siblings {
        if seen_uids.insert(sib.uid.clone()) {
            entries.push(sib);
        }
    }

    // 5. Verified & constitutional neighbours capped strictly at `MAX_RELATED_RULE_CANDIDATES`.
    let mut verified_count = 0usize;
    for e in related_verified {
        if verified_count >= MAX_RELATED_RULE_CANDIDATES {
            break;
        }
        if is_governance_critical_kind(e.kind.as_deref()) {
            continue;
        }
        let uid = e.uid.trim();
        if e.cosine.is_finite() && !uid.is_empty() && seen_uids.insert(uid.to_string()) {
            entries.push(e.clone());
            verified_count += 1;
        }
    }

    if entries.is_empty() {
        Ok(None)
    } else {
        Ok(serde_json::to_string(&entries).ok())
    }
}
