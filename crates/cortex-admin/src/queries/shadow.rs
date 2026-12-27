//! Read-only sanitized `shadow_rule_candidates` queries for `cortex-admin`
//! (`ADR-20261227-E037AA`).

#![forbid(unsafe_code)]

use super::{AdminReadStore, REDACTED_LOCAL_ONLY_BODY};
use crate::dto::AdminShadowCandidateItem;
use crate::queries::events::sqlite_table_exists;
use cortex_core::db::shadow_ops::{
    ShadowCandidateRow, canonicalize_shadow_utc_iso, compute_shadow_corroboration_map,
    list_unpromoted_shadow_candidates,
};
use cortex_core::is_unverified_shadow_session_id;
use cortex_core::schema_v5::SHADOW_MAX_ROWS_PER_NAMESPACE;
use cortex_core::util::truncate_utf8_word_boundary;
use rusqlite::{Connection, params};

const SHADOW_EXCERPT_MAX_CHARS: usize = 240;
const MAX_MULTI_NAMESPACE_SHADOW_GROUPS: i64 = 64;

fn project_namespace_shadow_items(
    rows: &[ShadowCandidateRow],
    redact_local_only: bool,
) -> Vec<AdminShadowCandidateItem> {
    let corrob_map = compute_shadow_corroboration_map(rows);
    rows.iter()
        .map(|row| {
            let verified = !is_unverified_shadow_session_id(&row.first_session_id);
            let effective_hits = corrob_map
                .get(&row.candidate_id)
                .map_or(row.hit_count, |s| s.effective_hits);
            let excerpt = if redact_local_only {
                REDACTED_LOCAL_ONLY_BODY.to_string()
            } else {
                truncate_utf8_word_boundary(&row.text, SHADOW_EXCERPT_MAX_CHARS)
            };
            AdminShadowCandidateItem {
                candidate_id: row.candidate_id.clone(),
                hit_count: effective_hits,
                verified,
                decision_score: (row.decision_score * 10_000.0).round() / 10_000.0,
                expires_at: row.expires_at.clone(),
                updated_at: row.updated_at.clone(),
                excerpt,
            }
        })
        .collect()
}

fn list_active_unpromoted_namespaces(
    conn: &Connection,
    canon_now: &str,
) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT namespace
         FROM shadow_rule_candidates
         WHERE expires_at > ?1 AND promoted_mutation_id IS NULL AND TRIM(namespace) != ''
         ORDER BY namespace ASC
         LIMIT ?2",
    )?;
    let rows = stmt
        .query_map(params![canon_now, MAX_MULTI_NAMESPACE_SHADOW_GROUPS], |r| {
            r.get(0)
        })?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    Ok(rows)
}

impl AdminReadStore {
    /// List active (`expires_at > now_iso`), unpromoted (`promoted_mutation_id IS NULL`) shadow
    /// rule candidates for `namespace`, computing same-namespace Q8 `effective_hits` over the full
    /// active unpromoted namespace slice (`<= 256`, grouped per namespace when `namespace` is
    /// `None`) before applying `limit`, and strictly omitting `first_session_id`,
    /// `last_session_id`, and `embedding_q8`. When `redact_local_only` is `true`, raw utterance
    /// excerpts are replaced with `[REDACTED: local_only]`.
    pub fn list_shadow_candidates_for_namespace(
        &self,
        namespace: Option<&str>,
        now_iso: &str,
        redact_local_only: bool,
        limit: usize,
    ) -> anyhow::Result<Vec<AdminShadowCandidateItem>> {
        let conn = self.cortex_conn();
        if !sqlite_table_exists(&conn, "shadow_rule_candidates")? {
            return Ok(Vec::new());
        }
        let canon_now = canonicalize_shadow_utc_iso(now_iso)
            .map_err(|e| anyhow::anyhow!("invalid shadow timestamp: {e}"))?;
        let ns_opt = namespace.map(str::trim).filter(|s| !s.is_empty());
        let cap = limit.clamp(1, SHADOW_MAX_ROWS_PER_NAMESPACE);

        let mut items = if let Some(ns) = ns_opt {
            let rows = list_unpromoted_shadow_candidates(
                &conn,
                ns,
                &canon_now,
                SHADOW_MAX_ROWS_PER_NAMESPACE,
            )?;
            project_namespace_shadow_items(&rows, redact_local_only)
        } else {
            let namespaces = list_active_unpromoted_namespaces(&conn, &canon_now)?;
            let mut combined = Vec::new();
            for ns in namespaces {
                let rows = list_unpromoted_shadow_candidates(
                    &conn,
                    &ns,
                    &canon_now,
                    SHADOW_MAX_ROWS_PER_NAMESPACE,
                )?;
                combined.extend(project_namespace_shadow_items(&rows, redact_local_only));
            }
            combined
        };

        items.sort_by(|a, b| {
            b.hit_count
                .cmp(&a.hit_count)
                .then_with(|| b.decision_score.total_cmp(&a.decision_score))
                .then_with(|| a.candidate_id.cmp(&b.candidate_id))
        });
        items.truncate(cap);
        Ok(items)
    }
}
