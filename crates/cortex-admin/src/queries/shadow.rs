//! Read-only sanitized `shadow_rule_candidates` queries for `cortex-admin`.

#![forbid(unsafe_code)]

use super::{AdminReadStore, REDACTED_LOCAL_ONLY_BODY};
use crate::dto::AdminShadowCandidateItem;
use crate::queries::events::sqlite_table_exists;
use cortex_core::db::shadow_ops::canonicalize_shadow_utc_iso;
use cortex_core::is_unverified_shadow_session_id;
use cortex_core::schema_v5::SHADOW_MAX_ROWS_PER_NAMESPACE;
use cortex_core::util::truncate_utf8_word_boundary;
use rusqlite::params;

const SHADOW_EXCERPT_MAX_CHARS: usize = 240;

impl AdminReadStore {
    /// List active (`expires_at > now_iso`), unpromoted (`promoted_mutation_id IS NULL`) shadow
    /// rule candidates for `namespace`, strictly omitting `first_session_id`, `last_session_id`,
    /// and `embedding_q8`. When `redact_local_only` is `true`, raw utterance excerpts are replaced
    /// with `[REDACTED: local_only]`.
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
        let cap = limit.clamp(1, SHADOW_MAX_ROWS_PER_NAMESPACE) as i64;

        let mut stmt = conn.prepare(
            "SELECT candidate_id, text, hit_count, decision_score, first_session_id,
                    expires_at, updated_at
             FROM shadow_rule_candidates
             WHERE (?1 IS NULL OR namespace = ?1)
               AND expires_at > ?2
               AND promoted_mutation_id IS NULL
             ORDER BY hit_count DESC, decision_score DESC, candidate_id ASC
             LIMIT ?3",
        )?;

        let rows = stmt
            .query_map(params![ns_opt, canon_now, cap], |r| {
                let candidate_id: String = r.get(0)?;
                let text: String = r.get(1)?;
                let hit_count: i64 = r.get(2)?;
                let decision_score: f64 = r.get(3)?;
                let first_session_id: String = r.get(4)?;
                let expires_at: String = r.get(5)?;
                let updated_at: String = r.get(6)?;
                let verified = !is_unverified_shadow_session_id(&first_session_id);
                let excerpt = if redact_local_only {
                    REDACTED_LOCAL_ONLY_BODY.to_string()
                } else {
                    truncate_utf8_word_boundary(&text, SHADOW_EXCERPT_MAX_CHARS)
                };
                Ok(AdminShadowCandidateItem {
                    candidate_id,
                    hit_count,
                    verified,
                    decision_score: (decision_score * 10_000.0).round() / 10_000.0,
                    expires_at,
                    updated_at,
                    excerpt,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}
