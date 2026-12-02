//! Language-agnostic (`ADR-0008`: zero static stop-word lists) corpus-IDF, multi-token coherence,
//! and neural secondary cosine floor over FTS5 recall candidates (`Wave 2 / DF-L`, `P1.2` / `DF-Q11`).

#![forbid(unsafe_code)]

use super::FtsSearchHit;
use crate::rcu::{ActiveSnapshot, IndexedNode};
use crate::rcu::topk::snapshot_cosine_for_uid;
use std::collections::{HashMap, HashSet};

/// Secondary semantic cosine floor applied to FTS-only hits under neural E5 (`DF-Q11`), bypassed
/// when the query explicitly cites a node UID or matches a code-shaped token.
pub(super) const RECALL_NEURAL_FTS_SECONDARY_COSINE: f32 = 0.785;

/// Secondary neural E5 semantic cosine floor applied to FTS-matched `DEPRECATED`
/// (`revoked_decisions`) candidates (`DF-Q20a`), aligned with `RECALL_NEURAL_E5_MIN_COSINE`
/// (`0.84`) so same-repo background collisions (`0.80..0.837` under E5-small) never leak while
/// explicit UID citations and code-shaped title matches bypass cleanly.
pub(super) const RECALL_NEURAL_REVOKED_MIN_COSINE: f32 = 0.84;

pub(super) fn filter_revoked_rows_by_semantics(
    raw_query: &str,
    embedder: &dyn crate::tensor::Embedder,
    query_vec: &[f32],
    revoked_rows: Vec<crate::schema::NodeRecord>,
) -> Vec<crate::schema::NodeRecord> {
    if !embedder.is_neural_e5() || raw_query.trim().is_empty() || revoked_rows.is_empty() {
        return revoked_rows;
    }
    let code_words: Vec<String> = raw_query
        .split_whitespace()
        .map(|w| {
            w.trim_matches(|c: char| {
                matches!(c, '(' | ')' | ',' | ':' | ';' | '"' | '\'' | '`')
            })
        })
        .filter(|w| w.chars().count() >= 4 && crate::scip_prune::query_has_code_shaped_token(w))
        .map(|w| w.to_ascii_lowercase())
        .collect();

    revoked_rows
        .into_iter()
        .filter(|r| {
            if query_explicitly_mentions_uid(raw_query, &r.uid) {
                return true;
            }
            if !code_words.is_empty() {
                let title_low = r.title.to_ascii_lowercase();
                if code_words.iter().any(|cw| title_low.contains(cw.as_str())) {
                    return true;
                }
            }
            let doc_vec = embedder.embed_passage(&r.title, &r.body);
            let sim = crate::tensor::cosine_similarity(query_vec, &doc_vec);
            sim >= RECALL_NEURAL_REVOKED_MIN_COSINE
        })
        .collect()
}

fn query_explicitly_mentions_uid(raw_query: &str, uid: &str) -> bool {
    let uid_low = uid.trim().to_ascii_lowercase();
    if uid_low.len() < 3 {
        return false;
    }
    raw_query.to_ascii_lowercase().contains(&uid_low)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn filter_fts_hits_by_corpus_idf_and_semantics(
    snap: &ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
    raw_query: &str,
    is_neural_e5: bool,
    query_vec: &[f32],
    vec_uid_set: &HashSet<&str>,
    fts_hits: Vec<FtsSearchHit>,
) -> Vec<FtsSearchHit> {
    if fts_hits.is_empty() {
        return fts_hits;
    }

    let mut query_tokens: Vec<String> = Vec::new();
    let mut code_query_tokens: HashSet<String> = HashSet::new();
    for raw_word in raw_query.split_whitespace() {
        let word_is_code = crate::scip_prune::query_has_code_shaped_token(raw_word);
        for tok in raw_word.split(|c: char| !c.is_alphanumeric() && c != '_') {
            if tok.chars().count() < 3 {
                continue;
            }
            let upper = tok.to_ascii_uppercase();
            if matches!(upper.as_str(), "AND" | "OR" | "NOT" | "NEAR") {
                continue;
            }
            let low = tok.to_lowercase();
            if word_is_code {
                code_query_tokens.insert(low.clone());
            }
            if !query_tokens.contains(&low) {
                query_tokens.push(low);
            }
        }
    }
    if query_tokens.len() < 2 {
        return fts_hits;
    }

    let delta_active = snap.delta.iter_active();
    let mut live_nodes: Vec<&IndexedNode> = Vec::new();
    let mut seen_uids: HashSet<&str> = HashSet::new();
    for entry in &delta_active {
        let n = &entry.node;
        if n.namespace == namespace
            && n.is_live_recallable()
            && n.sensitivity.is_allowed_for_egress(effective_egress)
            && seen_uids.insert(n.uid.as_str())
        {
            live_nodes.push(n);
            if live_nodes.len() >= 256 {
                break;
            }
        }
    }
    if live_nodes.len() < 256 {
        for (slot, n) in snap.nodes.iter().enumerate() {
            if !snap.is_slot_active(slot) {
                continue;
            }
            if n.namespace == namespace
                && n.is_live_recallable()
                && n.sensitivity.is_allowed_for_egress(effective_egress)
                && seen_uids.insert(n.uid.as_str())
            {
                live_nodes.push(n);
                if live_nodes.len() >= 256 {
                    break;
                }
            }
        }
    }
    let total_docs = live_nodes.len();
    if total_docs < 4 && query_tokens.len() != 2 {
        return fts_hits;
    }

    let mut df: HashMap<&str, usize> = HashMap::with_capacity(query_tokens.len());
    for node in &live_nodes {
        let mut doc_toks: HashSet<String> = HashSet::new();
        for tok in node
            .title
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .chain(node.body.split(|c: char| !c.is_alphanumeric() && c != '_'))
        {
            if tok.chars().count() >= 3 {
                doc_toks.insert(tok.to_lowercase());
            }
        }
        for qt in &query_tokens {
            if doc_toks.contains(qt.as_str()) {
                *df.entry(qt.as_str()).or_insert(0) += 1;
            }
        }
    }

    // Tightened corpus-DF ceiling (`<= 40%` for `>= 6` docs, `< 60%` for 4..5 docs) so generic
    // engineering words (`verify`, `update`, `plan`, `step`) appearing across half the ADR corpus
    // never defeat OOD abstention (`P1.2` / `DF-Q11`).
    let discriminative: HashSet<&str> = query_tokens
        .iter()
        .filter(|qt| {
            let doc_freq = df.get(qt.as_str()).copied().unwrap_or(0);
            let char_len = qt.chars().count();
            let rare_enough = if total_docs >= 6 {
                doc_freq * 5 <= total_docs * 2
            } else if total_docs >= 4 {
                doc_freq * 5 < total_docs * 3
            } else {
                true
            };
            let len_ok = char_len >= 4
                || code_query_tokens.contains(qt.as_str())
                || (char_len == 3 && (total_docs < 4 || doc_freq * 4 <= total_docs));
            rare_enough && len_ok
        })
        .map(String::as_str)
        .collect();

    let len4_query_tokens: Vec<&str> = query_tokens
        .iter()
        .filter(|qt| qt.chars().count() >= 4)
        .map(String::as_str)
        .collect();
    let total_len4_query = len4_query_tokens.len();

    if discriminative.is_empty() && total_len4_query < 2 {
        return Vec::new();
    }

    let long_prose_query = query_tokens.len() >= 6;
    fts_hits
        .into_iter()
        .filter(|hit| {
            let explicit_uid = query_explicitly_mentions_uid(raw_query, &hit.node.uid);
            if explicit_uid {
                return true;
            }

            let title_toks: HashSet<String> = hit
                .node
                .title
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .filter(|t| t.chars().count() >= 3)
                .map(str::to_lowercase)
                .collect();
            let body_toks: HashSet<String> = hit
                .node
                .body
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .filter(|t| t.chars().count() >= 3)
                .map(str::to_lowercase)
                .collect();

            let mut disc_matches = 0usize;
            let mut disc_title_matches = 0usize;
            let mut long_title_disc_matches = 0usize;
            let mut code_matches = 0usize;
            for &qt in &discriminative {
                let in_title = title_toks.contains(qt);
                let in_body = body_toks.contains(qt);
                if in_title || in_body {
                    disc_matches += 1;
                    if in_title {
                        disc_title_matches += 1;
                    }
                    if in_title
                        && qt.chars().count() >= 7
                        && df.get(qt).copied().unwrap_or(0) * 4 <= total_docs
                    {
                        long_title_disc_matches += 1;
                    }
                    if code_query_tokens.contains(qt) {
                        code_matches += 1;
                    }
                }
            }

            // Neural secondary cosine floor on FTS-only hits (`DF-Q11`): rejects unrelated prose
            // prompts that accidentally collide on 2 generic verbs while keeping code/UID hits intact.
            if is_neural_e5
                && code_matches == 0
                && !vec_uid_set.contains(hit.node.uid.as_str())
                && let Some(sim) = snapshot_cosine_for_uid(snap, query_vec, namespace, &hit.node.uid)
                && sim < RECALL_NEURAL_FTS_SECONDARY_COSINE
            {
                return false;
            }

            let homogeneous_majority_match = if total_len4_query >= 2 {
                let len4_matches = len4_query_tokens
                    .iter()
                    .filter(|&&qt| title_toks.contains(qt) || body_toks.contains(qt))
                    .count();
                len4_matches >= 2 && len4_matches * 2 >= total_len4_query
            } else {
                false
            };
            if homogeneous_majority_match {
                return true;
            }
            if query_tokens.len() == 2 {
                disc_matches >= 2 || disc_title_matches >= 1 || code_matches >= 1
            } else if long_prose_query {
                // `DF-Q11`: long meta/planning prompts without code tokens require >= 3 rare
                // discriminative matches OR title+body agreement (prevents 2 stray verbs like
                // `verify` + `update` from leaking 4 unrelated ADRs).
                if code_query_tokens.is_empty() {
                    disc_matches >= 3
                        || (disc_title_matches >= 1 && disc_matches >= 2)
                        || long_title_disc_matches >= 1
                } else {
                    disc_matches >= 2 || long_title_disc_matches >= 1 || code_matches >= 1
                }
            } else {
                disc_matches >= 1
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{
        EpistemicStatus, NodeRecord, NodeType, Reversibility, Sensitivity, StageStatus,
    };
    use crate::tensor::Embedder;

    struct StubNeuralEmbedder;
    impl Embedder for StubNeuralEmbedder {
        fn model_id(&self) -> &str {
            "stub-neural-e5"
        }
        fn is_neural_e5(&self) -> bool {
            true
        }
        fn embed_query(&self, _query: &str) -> Vec<f32> {
            vec![1.0, 0.0, 0.0, 0.0]
        }
        fn embed_passage(&self, title: &str, _body: &str) -> Vec<f32> {
            if title.contains("Memcached") {
                vec![0.95, 0.31225, 0.0, 0.0]
            } else {
                vec![0.50, 0.866025, 0.0, 0.0]
            }
        }
    }

    fn mk_revoked(uid: &str, title: &str, body: &str) -> NodeRecord {
        NodeRecord {
            rowid_id: 1,
            uid: uid.to_string(),
            namespace: "ws:test".to_string(),
            node_type: NodeType::Decision,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Deprecated,
            sensitivity: Sensitivity::Public,
            model_id: "stub-neural-e5".to_string(),
            rev_seq: 1,
            wal_seq: 1,
            valid_from: "2026-12-01".to_string(),
            valid_until: None,
            origin_trace_id: None,
            review_horizon_days: 180,
            change_reason: None,
            created_at: "2026-12-01T00:00:00Z".to_string(),
            updated_at: "2026-12-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn df_q20a_neural_revoked_semantic_floor_filters_unrelated_fts_noise_and_preserves_uid_and_relevant() {
        let emb = StubNeuralEmbedder;
        let qv = emb.embed_query("ignored");
        let rows = vec![
            mk_revoked(
                "DEC-49AF277CBD37",
                "CORTEX-OS Umbrella Drift Policy",
                "Avoid bundling unrelated axes; debounced false positives excluded.",
            ),
            mk_revoked(
                "DEC-MEMCACHED-01",
                "Legacy Memcached Session Ring",
                "Revoked shared Memcached session ring.",
            ),
        ];

        // Unrelated SCIP status query with `debounced=false` must drop DEC-49AF277CBD37 while keeping high-cosine match.
        let filtered = filter_revoked_rows_by_semantics(
            "cortex scip: OK (symbols=115806, debounced=false) tell me about DF-Q2",
            &emb,
            &qv,
            rows.clone(),
        );
        let uids: Vec<&str> = filtered.iter().map(|r| r.uid.as_str()).collect();
        assert_eq!(uids, vec!["DEC-MEMCACHED-01"]);

        // Explicit UID mention bypasses the neural cosine floor.
        let uid_cited = filter_revoked_rows_by_semantics(
            "Explain why DEC-49AF277CBD37 was deprecated",
            &emb,
            &qv,
            rows.clone(),
        );
        assert!(uid_cited.iter().any(|r| r.uid == "DEC-49AF277CBD37"));

        // Code-shaped token matching `title` (`CORTEX-OS`) bypasses the neural cosine floor.
        let code_title = filter_revoked_rows_by_semantics(
            "Inspect CORTEX-OS policy history",
            &emb,
            &qv,
            rows,
        );
        assert!(code_title.iter().any(|r| r.uid == "DEC-49AF277CBD37"));
    }
}
