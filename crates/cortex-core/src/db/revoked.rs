//! Revoked (`DEPRECATED`) decision search, relevance gating, and `SUPERSEDES` lineage lookup
//! split from `db/nodes.rs` (`D4`, `Wave 1 / DF-A`, `P1.2`).

#![forbid(unsafe_code)]

use super::nodes::{NODE_SELECT_COLS, map_node_row};
use crate::schema::NodeRecord;
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};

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

struct RevokedQueryToken {
    low: String,
    is_direct_code: bool,
    is_acronym: bool,
    is_3char_acronym: bool,
}

fn extract_revoked_query_tokens(query: &str) -> Vec<RevokedQueryToken> {
    let mut all_tokens: Vec<RevokedQueryToken> = Vec::new();
    let mut low_buf = String::with_capacity(64);
    for raw in query.split(|c: char| !c.is_alphanumeric() && c != '_') {
        let char_len = raw.chars().count();
        if char_len < 3 {
            continue;
        }
        let upper = raw.to_ascii_uppercase();
        if matches!(upper.as_str(), "AND" | "OR" | "NOT" | "NEAR") {
            continue;
        }
        let is_direct_code = raw.contains('_')
            || (raw.chars().any(|c| c.is_ascii_digit())
                && raw.chars().any(|c| c.is_ascii_alphabetic()))
            || (raw.chars().any(char::is_lowercase)
                && raw.chars().skip(1).any(char::is_uppercase));
        let is_acronym = (3..=6).contains(&char_len)
            && raw.chars().any(|c| c.is_ascii_uppercase())
            && raw
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
        let is_3char_acronym = char_len == 3 && is_acronym;
        crate::retrieval::fts_filter::lower_token_into(raw, &mut low_buf);
        if let Some(existing) = all_tokens.iter_mut().find(|t| t.low == low_buf) {
            existing.is_direct_code |= is_direct_code;
            existing.is_acronym |= is_acronym;
            existing.is_3char_acronym |= is_3char_acronym;
        } else {
            all_tokens.push(RevokedQueryToken {
                low: low_buf.clone(),
                is_direct_code,
                is_acronym,
                is_3char_acronym,
            });
        }
    }
    all_tokens
}

fn load_active_corpus_df_for_tokens<'a>(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    eval_tokens: &[&'a RevokedQueryToken],
) -> rusqlite::Result<(usize, HashMap<&'a str, usize>)> {
    let want: HashSet<&'a str> = eval_tokens.iter().map(|t| t.low.as_str()).collect();
    let mut df: HashMap<&'a str, usize> = HashMap::with_capacity(want.len());
    let mut stmt = conn.prepare(
        "SELECT title, body
         FROM nodes
         WHERE namespace = ?1
           AND stage_status = 'ACTIVE'
           AND epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
           AND (?2 = 'strictly_local' OR sensitivity != 'local_only')",
    )?;
    let mut rows = stmt.query(params![namespace, egress_mode])?;
    let mut total_docs = 0usize;
    let mut seen_in_doc: HashSet<&'a str> = HashSet::with_capacity(want.len());
    let mut lower_buf = String::with_capacity(64);
    while let Some(row) = rows.next()? {
        total_docs += 1;
        seen_in_doc.clear();
        let title = row.get_ref(0)?.as_str().unwrap_or("");
        let body = row.get_ref(1)?.as_str().unwrap_or("");
        for text in [title, body] {
            for tok in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
                if tok.len() < 3 || tok.chars().count() < 3 {
                    continue;
                }
                crate::retrieval::fts_filter::lower_token_into(tok, &mut lower_buf);
                if let Some(&qt) = want.get(lower_buf.as_str())
                    && seen_in_doc.insert(qt)
                    && seen_in_doc.len() == want.len()
                {
                    break;
                }
            }
            if seen_in_doc.len() == want.len() {
                break;
            }
        }
        for &qt in &seen_in_doc {
            *df.entry(qt).or_insert(0) += 1;
        }
    }
    Ok((total_docs, df))
}

/// Collect which query tokens from `want` appear in `text` (splitting BEFORE Unicode-aware
/// lowercasing so Turkish `'İ'` (`U+0130`) never splits on combining `U+0307`, zero per-token
/// heap allocations).
fn collect_matched_revoked_tokens<'a>(
    text: &str,
    want: &HashSet<&'a str>,
    buf: &mut String,
    out: &mut HashSet<&'a str>,
) {
    out.clear();
    if want.is_empty() {
        return;
    }
    for tok in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if tok.len() < 3 || tok.chars().count() < 3 {
            continue;
        }
        crate::retrieval::fts_filter::lower_token_into(tok, buf);
        if let Some(&qt) = want.get(buf.as_str())
            && out.insert(qt)
            && out.len() == want.len()
        {
            break;
        }
    }
}

/// Strictly relevance-gated lookup of `DEPRECATED` verified decisions via `nodes_fts`.
/// Never backfills unrelated decisions on non-empty queries; on workspaces with `>= 6` active
/// verified nodes, applies language-agnostic (`ADR-0008`) corpus-IDF specificity gating.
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
    let fetch_cap = limit
        .saturating_mul(3)
        .max(limit)
        .min(i64::MAX as usize) as i64;
    let rows = stmt.query_map(
        params![namespace, sanitized_match, egress_mode, fetch_cap],
        map_node_row,
    )?;

    let mut candidates = Vec::new();
    let mut seen_uids = HashSet::new();
    for row in rows {
        let rec = row?;
        if seen_uids.insert(rec.uid.clone()) {
            candidates.push(rec);
        }
    }
    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    let all_tokens = extract_revoked_query_tokens(query);
    let strong_tokens: Vec<&RevokedQueryToken> = all_tokens
        .iter()
        .filter(|t| t.low.chars().count() >= 4 || t.is_3char_acronym || t.is_direct_code)
        .collect();
    // Ignore lowercase 3-char filler tokens (`for`, `and`, `the`, `bir`) when >= 2 stronger
    // tokens exist, while preserving ALL_CAPS technical acronyms (`SQL`, `JWT`, `TLS`, `RCU`).
    let eval_tokens: Vec<&RevokedQueryToken> = if strong_tokens.len() >= 2 {
        strong_tokens
    } else {
        all_tokens.iter().collect()
    };
    let min_distinct_matches = if all_tokens.len() >= 4 { 2usize } else { 1usize };

    let needs_non_uid_gate = candidates
        .iter()
        .any(|r| !crate::retrieval::fts_filter::query_explicitly_mentions_uid(query, &r.uid));
    let (total_docs, active_df) = if needs_non_uid_gate && !eval_tokens.is_empty() {
        load_active_corpus_df_for_tokens(conn, namespace, egress_mode, &eval_tokens)?
    } else {
        (0, HashMap::new())
    };

    const REVOKED_RARE_MIN_IDF: f64 = 0.48;
    let disc_eval: Vec<(&RevokedQueryToken, usize, f64)> = if total_docs >= 6 {
        eval_tokens
            .iter()
            .filter_map(|&qt| {
                let doc_freq = active_df.get(qt.low.as_str()).copied().unwrap_or(0);
                let char_len = qt.low.chars().count();
                let rare_enough = if qt.is_direct_code || char_len >= 6 {
                    doc_freq * 5 <= total_docs * 2
                } else {
                    doc_freq * 10 <= total_docs * 3
                };
                let len_ok = char_len >= 4
                    || qt.is_direct_code
                    || (char_len == 3 && qt.is_acronym && doc_freq * 4 <= total_docs);
                if rare_enough && len_ok {
                    Some((
                        qt,
                        doc_freq,
                        crate::retrieval::fts_filter::normalized_corpus_idf(doc_freq, total_docs),
                    ))
                } else {
                    None
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let total_disc_idf_sum: f64 = disc_eval.iter().map(|(_, _, idf)| *idf).sum();
    let has_active_or_code_disc = disc_eval.iter().any(|(qt, df, _)| *df > 0 || qt.is_direct_code);
    let eval_want: HashSet<&str> = eval_tokens.iter().map(|qt| qt.low.as_str()).collect();
    let mut tok_buf = String::with_capacity(64);
    let mut title_matched_set: HashSet<&str> = HashSet::with_capacity(eval_want.len());
    let mut body_matched_set: HashSet<&str> = HashSet::with_capacity(eval_want.len());

    let mut ranked: Vec<(bool, f64, usize, NodeRecord)> = Vec::with_capacity(candidates.len());
    for (orig_idx, rec) in candidates.into_iter().enumerate() {
        let explicit_uid =
            crate::retrieval::fts_filter::query_explicitly_mentions_uid(query, &rec.uid);
        if explicit_uid {
            ranked.push((true, f64::MAX, orig_idx, rec));
            continue;
        }
        // Reject all-short (`<= 2`-char) queries like `"is it ok"` on non-UID hits.
        if eval_tokens.is_empty() {
            continue;
        }
        collect_matched_revoked_tokens(&rec.title, &eval_want, &mut tok_buf, &mut title_matched_set);
        collect_matched_revoked_tokens(&rec.body, &eval_want, &mut tok_buf, &mut body_matched_set);

        let title_matched_all = title_matched_set.len();
        let matched_all = eval_tokens
            .iter()
            .filter(|qt| {
                title_matched_set.contains(qt.low.as_str())
                    || body_matched_set.contains(qt.low.as_str())
            })
            .count();

        if total_docs < 6 {
            if matched_all == 0
                || (min_distinct_matches > 1
                    && title_matched_all == 0
                    && matched_all < min_distinct_matches)
            {
                continue;
            }
            ranked.push((false, 0.0, orig_idx, rec));
            continue;
        }

        let mut disc_matched = 0usize;
        let mut disc_title_matched = 0usize;
        let mut disc_rare_code_or_acronym = 0usize;
        let mut has_long_ultra_rare_title = false;
        let mut has_ultra_rare_direct_code = false;
        let mut matched_disc_idf_sum = 0.0f64;
        let mut max_matched_disc_idf = 0.0f64;
        for &(qt, doc_freq, idf) in &disc_eval {
            let in_title = title_matched_set.contains(qt.low.as_str());
            let in_body = body_matched_set.contains(qt.low.as_str());
            if in_title || in_body {
                disc_matched += 1;
                if in_title {
                    disc_title_matched += 1;
                    if qt.low.chars().count() >= 7 && doc_freq * 5 <= total_docs {
                        has_long_ultra_rare_title = true;
                    }
                }
                if (qt.is_direct_code || qt.is_acronym) && idf >= REVOKED_RARE_MIN_IDF {
                    disc_rare_code_or_acronym += 1;
                }
                if qt.is_direct_code && doc_freq * 10 <= total_docs {
                    has_ultra_rare_direct_code = true;
                }
                matched_disc_idf_sum += idf;
                if idf > max_matched_disc_idf {
                    max_matched_disc_idf = idf;
                }
            }
        }
        if disc_matched == 0 {
            // Homogeneous-corpus fallback: requires zero active-present discriminative query
            // terms plus a long/code match, majority coverage, and strong title alignment.
            let has_long_or_code_match = eval_tokens.iter().any(|qt| {
                (qt.low.chars().count() >= 7 || qt.is_direct_code)
                    && (title_matched_set.contains(qt.low.as_str())
                        || body_matched_set.contains(qt.low.as_str()))
            });
            let homogeneous_match = !has_active_or_code_disc
                && has_long_or_code_match
                && matched_all >= 2
                && matched_all * 2 >= eval_tokens.len()
                && (title_matched_all >= 2
                    || (title_matched_all >= 1 && matched_all == eval_tokens.len()));
            if !homogeneous_match {
                continue;
            }
            ranked.push((false, matched_all as f64 * 0.1, orig_idx, rec));
            continue;
        }
        let matched_idf_ratio = if total_disc_idf_sum > 0.0 {
            matched_disc_idf_sum / total_disc_idf_sum
        } else {
            0.0
        };
        let pass = if eval_tokens.len() >= 4 {
            (disc_matched >= 2
                && (matched_idf_ratio >= 0.25
                    || disc_title_matched >= 1
                    || disc_rare_code_or_acronym >= 1))
                || (disc_title_matched >= 1 && disc_rare_code_or_acronym >= 1)
                || has_long_ultra_rare_title
                || has_ultra_rare_direct_code
                || (eval_tokens.len() <= 5
                    && disc_title_matched >= 1
                    && max_matched_disc_idf >= 0.65)
        } else {
            disc_matched >= 2
                || disc_title_matched >= 1
                || disc_rare_code_or_acronym >= 1
                || (max_matched_disc_idf >= REVOKED_RARE_MIN_IDF
                    && (eval_tokens.len() <= 2 || matched_idf_ratio >= 0.25))
        };
        if !pass {
            continue;
        }
        ranked.push((false, matched_disc_idf_sum, orig_idx, rec));
    }

    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    Ok(ranked.into_iter().take(limit).map(|(_, _, _, rec)| rec).collect())
}

/// Resolve `dst_uid -> src_uid` (`SUPERSEDES`) replacement UIDs for revoked decisions within
/// `namespace` using strictly static SQL (`security-stride #3`, `P1.2`).
pub fn resolve_superseded_by_map(
    conn: &Connection,
    namespace: &str,
    revoked_uids: &[String],
) -> rusqlite::Result<HashMap<String, String>> {
    if revoked_uids.is_empty() {
        return Ok(HashMap::new());
    }
    let want: HashSet<&str> = revoked_uids.iter().map(String::as_str).collect();
    let mut stmt = conn.prepare(
        "SELECT e.dst_uid, e.src_uid
         FROM edges e
         JOIN nodes s ON s.namespace = e.namespace AND s.uid = e.src_uid
         WHERE e.namespace = ?1
           AND e.relation = 'SUPERSEDES'
           AND e.stage_status = 'ACTIVE'
           AND s.stage_status = 'ACTIVE'
         ORDER BY e.wal_seq DESC, e.edge_id DESC",
    )?;
    let mut map: HashMap<String, String> = HashMap::new();
    let rows = stmt.query_map(params![namespace], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (dst_uid, src_uid) = row?;
        if want.contains(dst_uid.as_str()) {
            map.entry(dst_uid).or_insert(src_uid);
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SqlitePool;
    use crate::schema::{EpistemicStatus, NodeType, Reversibility, Sensitivity, StageStatus};

    fn seed_node(
        conn: &Connection,
        ns: &str,
        uid: &str,
        title: &str,
        body: &str,
        stage: StageStatus,
    ) {
        let att = crate::db::ApprovalAttestation::TestSynthetic {
            reviewer_id: "fix4d-test".to_string(),
        };
        crate::db::insert_node_attested(
            conn,
            &crate::schema::NewNode {
                uid: uid.to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Decision,
                title: title.to_string(),
                body: body.to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: stage,
                sensitivity: Some(Sensitivity::Public),
                model_id: Some("test".to_string()),
                valid_from: "2026-12-11T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-11T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("insert node");
    }

    #[test]
    fn fix4d_revoked_strict_rejects_probe_p2_ubiquitous_collision_and_keeps_relevant_queries() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("in-memory sqlite");
        let conn = pool.acquire().expect("conn");
        let ns = "ns-fix4d";

        // Seed 10 active verified ADRs where `enforcement` (8/10 = 80%) and `lock` (7/10 = 70%)
        // are ubiquitous workspace terms, mirroring the live 27-ADR corpus.
        for i in 1..=10usize {
            let body = if i <= 7 {
                format!("Workspace governance enforcement under policy.lock.json lock control {i}.")
            } else if i == 8 {
                "Strict governance enforcement plane without lockfile.".to_string()
            } else {
                "Isolated SRT network egress DOC-07 drift-lock bump static vs dynamic allowlist.".to_string()
            };
            seed_node(
                &conn,
                ns,
                &format!("ADR-{i:04}"),
                &format!("Workspace ADR {i}"),
                &body,
                StageStatus::Active,
            );
        }

        // Seed the exact DEC-49AF277CBD37 revoked draft shape.
        seed_node(
            &conn,
            ns,
            "DEC-49AF277CBD37",
            "ADR-0003 Multi-developer governance enforcement, personal ZPD separation, and live context wiring",
            "Strict Enforcement Plane (L1-L4) vs non-authoritative Cognitive Plane (L5 /profile.yaml without guardian_watch), policy.lock.json v1.1 sealing maintainers.toml and .cortex-pack with 9/9 PolicyControls enforced fail-closed across serve/ci-check.",
            StageStatus::Deprecated,
        );

        // Unrelated SRT egress query must NOT admit DEC-49AF277CBD37 via ubiquitous `enforcement`+`lock`.
        let p2 = search_revoked_decisions_strict(
            &conn,
            ns,
            "SRT egress DOC-07 drift-lock bump static vs dynamic enforcement planes",
            "cloud_llm",
            8,
        )
        .expect("egress revoked search");
        assert!(
            p2.is_empty(),
            "unrelated SRT egress query must not surface revoked draft on ubiquitous enforcement+lock: {p2:?}"
        );

        // Genuine ZPD / PolicyControls query MUST still surface DEC-49AF277CBD37.
        let relevant = search_revoked_decisions_strict(
            &conn,
            ns,
            "personal ZPD separation guardian_watch PolicyControls",
            "cloud_llm",
            8,
        )
        .expect("relevant");
        assert_eq!(
            relevant.iter().map(|r| r.uid.as_str()).collect::<Vec<_>>(),
            vec!["DEC-49AF277CBD37"]
        );

        // Explicit UID citation always surfaces DEC-49AF277CBD37.
        let explicit = search_revoked_decisions_strict(
            &conn,
            ns,
            "check DEC-49AF277CBD37 supersession",
            "cloud_llm",
            8,
        )
        .expect("explicit");
        assert_eq!(
            explicit.iter().map(|r| r.uid.as_str()).collect::<Vec<_>>(),
            vec!["DEC-49AF277CBD37"]
        );

        // Active discriminative term (`SRT`, df=2/10) missing from candidate must block homogeneous fallback.
        let p2_variant = search_revoked_decisions_strict(
            &conn,
            ns,
            "SRT governance enforcement lock",
            "cloud_llm",
            8,
        )
        .expect("p2 variant");
        assert!(
            p2_variant.is_empty(),
            "homogeneous fallback must not admit DEC-49AF277CBD37 when active disc term SRT misses: {p2_variant:?}"
        );

        // Generic 2-word ubiquitous query lacking any `>= 7`-char or direct-code term must fail fallback.
        let short_ubiq =
            search_revoked_decisions_strict(&conn, ns, "policy lock", "cloud_llm", 8)
                .expect("short ubiq");
        assert!(short_ubiq.is_empty(), "policy lock must not pass: {short_ubiq:?}");

        // 3-token query matching only a single mediocre 30–40%-DF body word must be rejected.
        for i in 1..=3usize {
            seed_node(
                &conn,
                ns,
                &format!("ADR-SERVE-{i}"),
                &format!("Serve Note {i}"),
                "Standard serve daemon check.",
                StageStatus::Active,
            );
        }
        let weak_3tok = search_revoked_decisions_strict(
            &conn,
            ns,
            "optimize postgres serve",
            "cloud_llm",
            8,
        )
        .expect("weak 3tok");
        assert!(
            weak_3tok.is_empty(),
            "3-token query matching only mediocre body word `serve` must be rejected: {weak_3tok:?}"
        );

        // Long query with a single `df == 0` long title word (`memcached`) must still match.
        seed_node(
            &conn,
            ns,
            "DEC-MEMCACHED",
            "Legacy Memcached Distributed Session Ring",
            "Deprecated due to split-brain eviction.",
            StageStatus::Deprecated,
        );
        let long_title_q = search_revoked_decisions_strict(
            &conn,
            ns,
            "Can we please deploy a memcached server in production today?",
            "cloud_llm",
            8,
        )
        .expect("long title query");
        assert_eq!(
            long_title_q.iter().map(|r| r.uid.as_str()).collect::<Vec<_>>(),
            vec!["DEC-MEMCACHED"]
        );

        // Turkish `İ` (`U+0130`) must never shatter on combining `U+0307`.
        seed_node(
            &conn,
            ns,
            "DEC-TR-IPTAL",
            "İptal İzolasyon Politikası",
            "Eski izolasyon katmanı kaldırıldı.",
            StageStatus::Deprecated,
        );
        let tr_exact = search_revoked_decisions_strict(
            &conn,
            ns,
            "İptal İzolasyon Politikası",
            "cloud_llm",
            8,
        )
        .expect("turkish exact");
        assert_eq!(
            tr_exact.iter().map(|r| r.uid.as_str()).collect::<Vec<_>>(),
            vec!["DEC-TR-IPTAL"]
        );

        // Unseen direct-code symbol (`df == 0`) paired with ubiquitous title words must fail fallback.
        let unseen_code = search_revoked_decisions_strict(
            &conn,
            ns,
            "custom_egress_hook governance enforcement lock",
            "cloud_llm",
            8,
        )
        .expect("unseen code");
        assert!(
            unseen_code.is_empty(),
            "unseen direct-code query must not pass homogeneous fallback: {unseen_code:?}"
        );

        // All-short (`<= 2`-char) query must return empty on non-UID hits.
        let tiny = search_revoked_decisions_strict(&conn, ns, "is it ok", "cloud_llm", 8)
            .expect("tiny query");
        assert!(tiny.is_empty(), "all-short query must return empty: {tiny:?}");
    }

    #[test]
    fn fix4d_small_corpus_preserves_single_acronym_title_match() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("in-memory sqlite");
        let conn = pool.acquire().expect("conn");
        let ns = "ns-small";
        for i in 1..=4usize {
            seed_node(
                &conn,
                ns,
                &format!("AX-{i:03}"),
                &format!("Axiom {i}"),
                "General principle.",
                StageStatus::Active,
            );
        }
        seed_node(
            &conn,
            ns,
            "DEC-REVOKED-01",
            "Dynamic SQL Builder in Billing",
            "Avoid dynamic string concatenation.",
            StageStatus::Deprecated,
        );
        let hits = search_revoked_decisions_strict(
            &conn,
            ns,
            "payment SQL bound parameters webhook idempotency",
            "cloud_llm",
            8,
        )
        .expect("small corpus");
        assert_eq!(
            hits.iter().map(|r| r.uid.as_str()).collect::<Vec<_>>(),
            vec!["DEC-REVOKED-01"]
        );

        // Small corpus (`< 6`) must reject unrelated FTS hits matching only 1-2 char words.
        seed_node(
            &conn,
            ns,
            "DEC-REVOKED-02",
            "Legacy Cache Policy",
            "It is enabled in production.",
            StageStatus::Deprecated,
        );
        let short_collision =
            search_revoked_decisions_strict(&conn, ns, "is it postgres", "cloud_llm", 8)
                .expect("short collision");
        assert!(
            short_collision.is_empty(),
            "small corpus must not admit zero-eval-token-match hits: {short_collision:?}"
        );
    }

    #[test]
    fn unique_body_code_symbol_and_acronym_camelcase_pass_revoked_gate() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("in-memory sqlite");
        let conn = pool.acquire().expect("conn");
        let ns = "ns-unique-code";
        for i in 1..=8usize {
            seed_node(
                &conn,
                ns,
                &format!("ADR-{i:04}"),
                &format!("Workspace Governance {i}"),
                "Standard enforcement rules for workspace security and policy locks.",
                StageStatus::Active,
            );
        }
        seed_node(
            &conn,
            ns,
            "DEC-LEGACY-GW",
            "Deprecated Personal Plane Architecture",
            "Legacy /profile.yaml included guardian_watch and HTTPServer hooks.",
            StageStatus::Deprecated,
        );

        // Single unique (`df == 0`) body code symbol on a >= 4-token natural prompt must pass.
        let gw_hits = search_revoked_decisions_strict(
            &conn,
            ns,
            "Should we enable guardian_watch for our team rules?",
            "cloud_llm",
            8,
        )
        .expect("guardian_watch");
        assert_eq!(
            gw_hits.iter().map(|r| r.uid.as_str()).collect::<Vec<_>>(),
            vec!["DEC-LEGACY-GW"]
        );

        // Acronym-prefixed CamelCase (`HTTPServer`) is recognized as direct-code without Vec alloc.
        let http_hits = search_revoked_decisions_strict(
            &conn,
            ns,
            "Should our team reuse HTTPServer inside the service?",
            "cloud_llm",
            8,
        )
        .expect("HTTPServer");
        assert_eq!(
            http_hits.iter().map(|r| r.uid.as_str()).collect::<Vec<_>>(),
            vec!["DEC-LEGACY-GW"]
        );
    }
}
