//! Promotion review evidence assembly (`shadow_variant`, `related_pending` sibling linking, and
//! governance-critical-first ordering) for `shadow_rule_candidates` (`ADR-20261219-DF5688` §1–§2).

#![forbid(unsafe_code)]

use super::{ShadowCandidateRow, ShadowRelatedEvidence, decode_embedding_q8};
use crate::schema_v5::{
    MAX_RELATED_RULE_CANDIDATES, SHADOW_CORROBORATION_COSINE_THRESHOLD,
    SHADOW_MAX_ROWS_PER_NAMESPACE,
};
use crate::tensor::cosine_similarity;
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};

/// Maximum live-`PENDING` sibling proposals attached as `kind: "related_pending"` evidence.
pub(super) const MAX_RELATED_PENDING_SIBLINGS: usize = 3;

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

/// Build the `kind: "shadow_variant"` evidence entry preserving the full untruncated incoming
/// `raw_display` utterance alongside a domain-separated truncated `BLAKE3` session tag
/// (`SHADOW-VARIANT:<candidate_id>:<sess_tag>`).
pub(super) fn build_shadow_variant_evidence(
    candidate_id: &str,
    effective_session_id: &str,
    incoming_text: &str,
    cosine: f32,
) -> ShadowRelatedEvidence {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SHADOW_VARIANT_SESSION_TAG_DOMAIN.as_bytes());
    hasher.update(b"\0");
    hasher.update(effective_session_id.as_bytes());
    let hex = hasher.finalize().to_hex();
    let sess_tag = &hex.as_str()[..12];
    ShadowRelatedEvidence {
        uid: format!("SHADOW-VARIANT:{candidate_id}:{sess_tag}"),
        title: incoming_text.to_string(),
        cosine,
        kind: Some("shadow_variant".to_string()),
        mutation_id: None,
    }
}

/// Scan same-namespace live-`PENDING` rows in `shadow_rule_candidates` (via stored `embedding_q8`
/// at `cos >= SHADOW_CORROBORATION_COSINE_THRESHOLD`, intentionally including conflicting-unit
/// siblings so simultaneously `PENDING` proposals such as `"5s timeout"` and `"30s timeout"`
/// cross-link clearly for human review) and return up to top-3 `kind: "related_pending"` entries.
pub(super) fn find_related_pending_siblings(
    conn: &Connection,
    namespace: &str,
    exclude_candidate_id: &str,
    matched_embedding_q8: &[u8],
    incoming_embedding_f32: &[f32],
    canon_now: &str,
) -> rusqlite::Result<Vec<ShadowRelatedEvidence>> {
    let matched_decoded = decode_embedding_q8(matched_embedding_q8, incoming_embedding_f32.len());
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
        let Some(decoded) = decode_embedding_q8(&emb_q8, incoming_embedding_f32.len()) else {
            continue;
        };
        let cos_inc = cosine_similarity(incoming_embedding_f32, &decoded);
        let cos = match matched_decoded.as_deref() {
            Some(m_vec) => cos_inc.max(cosine_similarity(m_vec, &decoded)),
            None => cos_inc,
        };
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

pub(super) struct ShadowEvidenceBuildInput<'a> {
    pub(super) namespace: &'a str,
    pub(super) matched: &'a ShadowCandidateRow,
    pub(super) effective_session_id: &'a str,
    pub(super) incoming_text: &'a str,
    pub(super) incoming_embedding_f32: &'a [f32],
    pub(super) cosine: f32,
    pub(super) is_verbatim: bool,
    pub(super) prior_lifecycle: Option<&'a ShadowRelatedEvidence>,
    pub(super) related_verified: &'a [ShadowRelatedEvidence],
    pub(super) canon_now: &'a str,
}

/// Assemble `pending_hitl_mutations.related_candidates_json` with strict governance-critical-first
/// ordering (`shadow_variant`, `prior_rejection`, `prior_deprecation`, `adr_unit_conflict`,
/// `related_pending`) so `MAX_RELATED_RULE_CANDIDATES` caps strictly verified/constitutional
/// neighbours and never evicts governance-critical review evidence.
pub(super) fn build_shadow_promotion_evidence_json(
    conn: &Connection,
    req: &ShadowEvidenceBuildInput<'_>,
) -> rusqlite::Result<Option<String>> {
    let ShadowEvidenceBuildInput {
        namespace,
        matched,
        effective_session_id,
        incoming_text,
        incoming_embedding_f32,
        cosine,
        is_verbatim,
        prior_lifecycle,
        related_verified,
        canon_now,
    } = *req;
    let mut entries: Vec<ShadowRelatedEvidence> = Vec::new();
    let mut seen_uids: HashSet<String> = HashSet::new();

    // 1. `shadow_variant` first whenever the corroborating utterance differs from `matched.text`.
    if !is_verbatim {
        let var_entry = build_shadow_variant_evidence(
            &matched.candidate_id,
            effective_session_id,
            incoming_text,
            cosine,
        );
        seen_uids.insert(var_entry.uid.clone());
        entries.push(var_entry);
    }

    // 2. Authoritative prior lifecycle evidence (`prior_rejection` or `prior_deprecation`),
    //    cap-exempt and placed immediately after `shadow_variant`.
    if let Some(ev) = prior_lifecycle {
        let uid = ev.uid.trim();
        if ev.cosine.is_finite() && !uid.is_empty() && seen_uids.insert(uid.to_string()) {
            entries.push(ev.clone());
        }
    }
    for target_kind in ["prior_rejection", "prior_deprecation", "adr_unit_conflict"] {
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

    // 3. Top-3 live-`PENDING` sibling shadow proposals (`related_pending`), including unit conflicts.
    let pending_siblings = find_related_pending_siblings(
        conn,
        namespace,
        &matched.candidate_id,
        &matched.embedding_q8,
        incoming_embedding_f32,
        canon_now,
    )?;
    for sib in pending_siblings {
        if seen_uids.insert(sib.uid.clone()) {
            entries.push(sib);
        }
    }

    // 4. Verified & constitutional neighbours capped strictly at `MAX_RELATED_RULE_CANDIDATES`.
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
