//! Normative lexical piercing rescue (`Step 4`), review-horizon evaluation, and U-Gate v2
//! chatter-only SCIP skip helpers split from `retrieval.rs`.

#![forbid(unsafe_code)]

use super::RecallNodeHit;
use crate::rcu::ActiveSnapshot;
use crate::tensor::Embedder;
use std::collections::{HashMap, HashSet};

/// Return `(anchor_iso, anchored_to_last_reviewed)` using exact UTC civil-day arithmetic
/// (`max(valid_from, last_reviewed_at)`), ignoring untrusted future `last_reviewed_at` values
/// more than 1 day ahead of `now_iso_opt`.
pub fn effective_review_anchor_iso<'a>(
    valid_from: &'a str,
    last_reviewed_at: Option<&'a str>,
    now_iso_opt: Option<&str>,
) -> (&'a str, bool) {
    let valid_days = crate::util::parse_iso_epoch_days(valid_from);
    let today_days = now_iso_opt.and_then(crate::util::parse_iso_epoch_days);
    if let Some(lr) = last_reviewed_at
        && let Some(lr_d) = crate::util::parse_iso_epoch_days(lr)
    {
        if today_days.is_some_and(|td| lr_d > td.saturating_add(1)) {
            return (valid_from, false);
        }
        if valid_days.is_none_or(|vd| lr_d >= vd) {
            return (lr, true);
        }
    }
    (valid_from, false)
}

/// Evaluate whether `horizon_days` has elapsed since `max(valid_from, last_reviewed_at)` using
/// exact UTC civil-day arithmetic (`>=` boundary).
pub fn is_review_horizon_due_with_last_reviewed(
    valid_from: &str,
    last_reviewed_at: Option<&str>,
    horizon_days: i64,
    now_iso_opt: Option<&str>,
) -> bool {
    if horizon_days <= 0 {
        return false;
    }
    let Some(now_iso) = now_iso_opt else {
        return false;
    };
    let (anchor_iso, _) = effective_review_anchor_iso(valid_from, last_reviewed_at, now_iso_opt);
    let (Some(start_d), Some(now_d)) = (
        crate::util::parse_iso_epoch_days(anchor_iso),
        crate::util::parse_iso_epoch_days(now_iso),
    ) else {
        return false;
    };
    now_d.saturating_sub(start_d) >= horizon_days
}

/// Minimum `IntentClass::ChatterAck` softmax probability required to skip SCIP code-symbol
/// lookup on pure conversational turns (`ADR-0008` U-Gate v2).
pub(crate) const SCIP_CHATTER_PROB_FLOOR: f32 = 0.50;
/// Minimum probability margin between `ChatterAck` and the strongest non-chatter class required
/// to skip SCIP code-symbol lookup (`QuestionExplain` and `EphemeralTaskDebug` are never muted).
pub(crate) const SCIP_CHATTER_MARGIN_FLOOR: f32 = 0.20;

/// Returns `true` when `recall_context` should skip `cortex_code.sqlite` SCIP symbol lookup
/// because the prompt is confident pure conversational chatter (`ADR-0008` U-Gate v2
/// `IntentClass::ChatterAck`).
///
/// Strictly fails open (returns `false`, preserving SCIP lookup) unless ALL hold:
/// 1. `embedder.is_neural_e5()` is `true` (`ADR-0008` §3 — never score deterministic/pread vectors),
/// 2. `active_paths` has no non-empty path focus,
/// 3. `!query_has_code_shaped_token(raw_query)` (any `_`, `::`, `/`, digits, dotted path, or `CamelCase`),
/// 4. `query_vec` is a valid finite 384-dim E5 vector,
/// 5. `head.score(query_vec)` classifies `IntentClass::ChatterAck` with confident probability & margin.
pub(crate) fn should_skip_scip_for_chatter_with_head(
    embedder: &dyn Embedder,
    head: &crate::ugate::DecisionHead,
    raw_query: &str,
    query_vec: &[f32],
    active_paths: &[String],
) -> bool {
    if !embedder.is_neural_e5()
        || crate::path_globs::has_meaningful_active_paths(active_paths)
        || crate::scip_prune::query_has_code_shaped_token(raw_query)
        || query_vec.len() != crate::ugate::DECISION_HEAD_INPUT_DIM
        || query_vec.iter().any(|v| !v.is_finite())
    {
        return false;
    }
    let score = head.score(query_vec);
    let chatter_prob = score.probs[crate::ugate::IntentClass::ChatterAck as usize];
    let best_non_chatter = score.probs[crate::ugate::IntentClass::StandingRule as usize]
        .max(score.probs[crate::ugate::IntentClass::QuestionExplain as usize])
        .max(score.probs[crate::ugate::IntentClass::EphemeralTaskDebug as usize]);
    score.best_class == crate::ugate::IntentClass::ChatterAck
        && chatter_prob >= SCIP_CHATTER_PROB_FLOOR
        && (chatter_prob - best_non_chatter) >= SCIP_CHATTER_MARGIN_FLOOR
}

/// Evaluate [`should_skip_scip_for_chatter_with_head`] against an explicit [`DecisionHead`] when
/// provided, falling back to [`crate::ugate::DecisionHead::v2_calibrated_mlp`] for free-function
/// retrieval callers.
pub(super) fn should_skip_scip_for_chatter_opt(
    embedder: &dyn Embedder,
    head_opt: Option<&crate::ugate::DecisionHead>,
    raw_query: &str,
    query_vec: &[f32],
    active_paths: &[String],
) -> bool {
    if !embedder.is_neural_e5() {
        return false;
    }
    match head_opt {
        Some(head) => {
            should_skip_scip_for_chatter_with_head(embedder, head, raw_query, query_vec, active_paths)
        }
        None => {
            let head = crate::ugate::DecisionHead::v2_calibrated_mlp();
            should_skip_scip_for_chatter_with_head(embedder, &head, raw_query, query_vec, active_paths)
        }
    }
}

pub(super) struct NormativeRescueCorpusCtx {
    pub(super) per_clause_word_groups: Vec<Vec<Vec<(String, bool, bool)>>>,
    pub(super) corpus_df: HashMap<String, usize>,
    pub(super) heading_df: HashMap<String, usize>,
    pub(super) total_docs: usize,
}

/// Lazily compute workspace-corpus normative document frequency (`corpus_df` over `title + ### +
/// ## Decision`, and `heading_df` over `title + ###` headings) across the union of per-clause
/// word token groups strictly over live recallable nodes (`ADR-20261223-DC0E2E`: zero static
/// stop-words).
pub(super) fn build_normative_rescue_corpus_df_for_clauses(
    snap: &ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
    clauses: &[&str],
) -> NormativeRescueCorpusCtx {
    let per_clause_word_groups: Vec<Vec<Vec<(String, bool, bool)>>> = clauses
        .iter()
        .map(|clause| crate::bpe_budget::extract_query_word_token_groups(clause))
        .collect();
    let query_tok_set: HashSet<&str> = per_clause_word_groups
        .iter()
        .flat_map(|groups| groups.iter())
        .flat_map(|g| g.iter().map(|(t, _, _)| t.as_str()))
        .collect();
    if query_tok_set.is_empty() {
        return NormativeRescueCorpusCtx {
            per_clause_word_groups,
            corpus_df: HashMap::new(),
            heading_df: HashMap::new(),
            total_docs: 0,
        };
    }

    let live_nodes = super::collect_live_namespace_nodes(snap, namespace, effective_egress);

    let total_docs = live_nodes.len();
    let mut corpus_df: HashMap<String, usize> = HashMap::with_capacity(query_tok_set.len());
    let mut heading_df: HashMap<String, usize> = HashMap::with_capacity(query_tok_set.len());
    let mut present: HashSet<&str> = HashSet::with_capacity(query_tok_set.len());
    let mut heading_buf = String::new();
    let mut combined = String::new();
    for n in &live_nodes {
        let (sec_headings, norm_body) =
            crate::bpe_budget::extract_normative_decision_headings_and_body(&n.body);
        heading_buf.clear();
        heading_buf.push_str(&n.title);
        if !sec_headings.is_empty() {
            heading_buf.push(' ');
            heading_buf.push_str(&sec_headings);
        }
        crate::bpe_budget::collect_present_query_tokens(&heading_buf, &query_tok_set, &mut present);
        for &qt in &present {
            *heading_df.entry(qt.to_string()).or_insert(0) += 1;
        }
        combined.clear();
        combined.push_str(&heading_buf);
        if !norm_body.is_empty() {
            combined.push(' ');
            combined.push_str(&norm_body);
        }
        crate::bpe_budget::collect_present_query_tokens(&combined, &query_tok_set, &mut present);
        for &qt in &present {
            *corpus_df.entry(qt.to_string()).or_insert(0) += 1;
        }
    }
    NormativeRescueCorpusCtx {
        per_clause_word_groups,
        corpus_df,
        heading_df,
        total_docs,
    }
}

#[cfg(test)]
pub(super) fn build_normative_rescue_corpus_df(
    snap: &ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
    raw_query: &str,
) -> NormativeRescueCorpusCtx {
    build_normative_rescue_corpus_df_for_clauses(snap, namespace, effective_egress, &[raw_query])
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct NormativePiercingMatch {
    pub(super) matched_words: usize,
    pub(super) matched_code: usize,
    pub(super) matched_ultra_rare_code: usize,
    pub(super) matched_heading: usize,
    pub(super) matched_rare_heading: usize,
    pub(super) matched_moderate_code: usize,
}

fn insert_credited_token_and_parts(tok: &str, credited: &mut HashSet<String>) {
    credited.insert(tok.to_string());
    if let Some(stripped_dot) = tok.strip_prefix('.')
        && !stripped_dot.is_empty()
    {
        credited.insert(stripped_dot.to_string());
    }
    if let Some(flag) = tok.strip_prefix("--")
        && !flag.is_empty()
    {
        credited.insert(flag.replace('-', "_"));
    }
    for seg in tok.split(['/', ':', '.']) {
        if seg.is_empty() {
            continue;
        }
        let canon = seg.replace('-', "_");
        credited.insert(canon.clone());
        for part in canon.split('_') {
            if part.chars().count() >= 3 {
                credited.insert(part.to_string());
            }
        }
    }
}

/// Count normative lexical piercing evidence between `raw_query`'s deduplicated word token groups
/// and `hit`'s strictly normative `(title + ### headings + ## Decision)` text (excluding
/// `path_globs:`, `Scope boundary:`, and `## Context` cross-references) (`Step 4`).
pub(super) fn count_normative_piercing_matches(
    hit: &RecallNodeHit,
    word_groups: &[Vec<(String, bool, bool)>],
    corpus_df: &HashMap<String, usize>,
    heading_df: &HashMap<String, usize>,
    total_docs: usize,
) -> NormativePiercingMatch {
    let (sec_headings, norm_body) =
        crate::bpe_budget::extract_normative_decision_headings_and_body(&hit.body);
    let heading_text = if sec_headings.is_empty() {
        hit.title.clone()
    } else {
        format!("{} {sec_headings}", hit.title)
    };
    let heading_toks = crate::bpe_budget::extract_distill_tokens_with_flags(&heading_text);
    let mut hit_toks = crate::bpe_budget::extract_distill_tokens_with_flags(&norm_body);
    for (tok, (is_code, is_acr)) in &heading_toks {
        hit_toks
            .entry(tok.clone())
            .and_modify(|(prev_code, prev_acr)| {
                *prev_code |= *is_code;
                *prev_acr |= *is_acr;
            })
            .or_insert((*is_code, *is_acr));
    }
    if hit_toks.is_empty() {
        return NormativePiercingMatch::default();
    }

    let mut out = NormativePiercingMatch::default();
    let mut credited_tokens: HashSet<String> = HashSet::new();
    for group in word_groups {
        // Strict total order key so selection is 100% deterministic across runs (`Blocking #1`):
        // `(is_code && in_heading, is_code, in_heading, is_rare_heading, tok.len(), Reverse(tok))`.
        let mut best_rare: Option<(&str, bool, bool, bool)> = None;
        let mut best_moderate_code: Option<(&str, bool)> = None;
        for (tok, q_is_code, q_is_acr) in group {
            let Some(&(hit_is_code, hit_is_acr)) = hit_toks.get(tok.as_str()) else {
                continue;
            };
            if credited_tokens.contains(tok.as_str()) {
                continue;
            }
            let is_code = *q_is_code || hit_is_code;
            let is_acronym = *q_is_acr || hit_is_acr;
            let doc_freq = corpus_df.get(tok.as_str()).copied().unwrap_or(0);
            // A token present in every live workspace ADR has zero discriminative power.
            if total_docs >= 2 && doc_freq >= total_docs {
                continue;
            }
            let char_len = tok.chars().count();
            let in_heading = heading_toks.contains_key(tok.as_str());
            let h_df = heading_df.get(tok.as_str()).copied().unwrap_or(0);
            let is_rare_heading = in_heading
                && total_docs >= 4
                && char_len >= 3
                && h_df <= 2
                && h_df * 10 <= total_docs * 2
                && (is_code || is_acronym || char_len >= 5)
                && doc_freq * 10 <= total_docs * 4;
            let rare_enough = is_rare_heading
                || if is_code {
                    if total_docs <= 1 {
                        true
                    } else if total_docs < 4 {
                        doc_freq <= 1
                    } else {
                        doc_freq * 10 <= total_docs * 4
                    }
                } else if char_len >= 4 {
                    if total_docs <= 1 {
                        true
                    } else if total_docs < 4 {
                        doc_freq <= 1
                    } else {
                        doc_freq * 10 <= total_docs * 3
                    }
                } else if char_len == 3 && is_acronym {
                    // Only ALL-CAPS technical acronyms (`FFI`, `SQL`, `JWT`, `UDS`) qualify at len 3.
                    if total_docs <= 1 {
                        true
                    } else if total_docs < 4 {
                        doc_freq <= 1
                    } else {
                        doc_freq * 5 <= total_docs
                    }
                } else {
                    false
                };
            if rare_enough {
                let cand_key = (
                    is_code && in_heading,
                    is_code,
                    in_heading,
                    is_rare_heading,
                    tok.len(),
                    std::cmp::Reverse(tok.as_str()),
                );
                let replace = best_rare.is_none_or(|(b_tok, b_code, b_heading, b_rare_h)| {
                    let best_key = (
                        b_code && b_heading,
                        b_code,
                        b_heading,
                        b_rare_h,
                        b_tok.len(),
                        std::cmp::Reverse(b_tok),
                    );
                    cand_key > best_key
                });
                if replace {
                    best_rare = Some((tok.as_str(), is_code, in_heading, is_rare_heading));
                }
            } else if is_code
                && total_docs >= 4
                && doc_freq < total_docs
                && doc_freq * 100 <= total_docs * 85
            {
                // Workspace-common code identifier (e.g. `cortex_core`, `O_NOFOLLOW` across ~75%
                // of monorepo ADRs; hyphenated-only prose stays non-code): never sufficient on its
                // own; only pairs with an independent `is_rare_heading` topic token from a distinct
                // word group.
                let cand_key = (in_heading, tok.len(), std::cmp::Reverse(tok.as_str()));
                let replace = best_moderate_code.is_none_or(|(b_tok, b_heading)| {
                    cand_key > (b_heading, b_tok.len(), std::cmp::Reverse(b_tok))
                });
                if replace {
                    best_moderate_code = Some((tok.as_str(), in_heading));
                }
            }
        }
        if let Some((tok, is_code, in_heading, is_rare_heading)) = best_rare {
            let tok_df = corpus_df.get(tok).copied().unwrap_or(0);
            insert_credited_token_and_parts(tok, &mut credited_tokens);
            out.matched_words += 1;
            if is_code {
                out.matched_code += 1;
                let is_ultra_rare = total_docs >= 4
                    && tok.chars().count() >= 5
                    && tok_df >= 1
                    && if total_docs >= 6 {
                        super::fts_tokens::is_ultra_rare_df(tok_df, total_docs)
                    } else {
                        tok_df == 1
                    };
                if is_ultra_rare {
                    out.matched_ultra_rare_code += 1;
                }
            }
            if in_heading {
                out.matched_heading += 1;
            }
            if is_rare_heading {
                out.matched_rare_heading += 1;
            }
        } else if let Some((tok, _)) = best_moderate_code {
            insert_credited_token_and_parts(tok, &mut credited_tokens);
            out.matched_moderate_code += 1;
        }
    }
    out
}

/// Per-clause lexical and semantic evidence used to evaluate out-of-scope normative piercing
/// without cross-clause word stitching or cosine bleed.
pub(super) struct ClauseScopeEvidence<'a> {
    pub(super) query: &'a str,
    pub(super) query_vec: &'a [f32],
    pub(super) vec_ranked_set: &'a HashSet<&'a str>,
    pub(super) fts_ranked_set: &'a HashSet<&'a str>,
}

fn clause_pierces_excluded_hit(
    hit: &RecallNodeHit,
    ev: &ClauseScopeEvidence<'_>,
    word_groups: &[Vec<(String, bool, bool)>],
    ctx: &NormativeRescueCorpusCtx,
    snap: &ActiveSnapshot,
    namespace: &str,
    is_neural: bool,
) -> bool {
    const RECALL_NEURAL_EXCLUDED_FTS_RESCUE_COSINE: f32 = 0.825;
    if !ev.fts_ranked_set.contains(hit.uid.as_str()) {
        return false;
    }
    let in_vec = ev.vec_ranked_set.contains(hit.uid.as_str());
    let m = count_normative_piercing_matches(
        hit,
        word_groups,
        &ctx.corpus_df,
        &ctx.heading_df,
        ctx.total_docs,
    );
    // Ultra-rare exact code identifiers in a document's normative decision body bypass the neural
    // cosine floor and single-group guard because long ADR clauses past the 512-token passage
    // encoder window are invisible to neural embeddings.
    if m.matched_ultra_rare_code >= 1 {
        return true;
    }
    if !in_vec
        && is_neural
        && crate::rcu::topk::snapshot_cosine_for_uid(snap, ev.query_vec, namespace, &hit.uid)
            .is_none_or(|sim| !sim.is_finite() || sim < RECALL_NEURAL_EXCLUDED_FTS_RESCUE_COSINE)
    {
        return false;
    }
    if word_groups.len() < 2 {
        return false;
    }
    if ctx.total_docs < 4 {
        (m.matched_code >= 1 || m.matched_heading >= 1) && m.matched_words >= 2
    } else if in_vec {
        m.matched_words >= 2 || (m.matched_rare_heading >= 1 && m.matched_moderate_code >= 1)
    } else {
        ((m.matched_code >= 1 || m.matched_heading >= 1) && m.matched_words >= 2)
            || m.matched_words >= 3
            || (m.matched_rare_heading >= 1 && m.matched_moderate_code >= 1)
    }
}

/// Apply either strict `path_globs` filtering + per-clause normative piercing rescue
/// (`StrictFilter`) or non-destructive `1.25x` boosting (`BoostOnly`) to fused recall candidates,
/// returning `(hit, strict_tier)` (`0 = Matched` / non-strict, `1 = RescueExplicitUid`,
/// `2 = Unscoped` or `RescuePierced`).
#[allow(clippy::too_many_arguments)]
pub(super) fn scope_recall_candidates(
    candidates: Vec<RecallNodeHit>,
    active_paths: &[String],
    path_scope_mode: crate::path_globs::PathGlobScopeMode,
    snap: &ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
    raw_query: &str,
    is_neural: bool,
    clause_evidences: &[ClauseScopeEvidence<'_>],
) -> Vec<(RecallNodeHit, u8)> {
    if path_scope_mode == crate::path_globs::PathGlobScopeMode::BoostOnly {
        return crate::path_globs::apply_path_globs_boost_only_with_excludes(
            candidates,
            active_paths,
            |hit| snap.exclude_path_globs_for(namespace, &hit.uid),
        )
        .into_iter()
        .map(|hit| (hit, 0u8))
        .collect();
    }
    let mut rescue_corpus_ctx: Option<NormativeRescueCorpusCtx> = None;
    let clause_texts: Vec<&str> = clause_evidences.iter().map(|ev| ev.query).collect();
    crate::path_globs::apply_path_globs_filter_and_boost_with_excludes_rescue_and_tiers(
        candidates,
        active_paths,
        crate::path_globs::MAX_RESCUED_EXCLUDED_HITS,
        |hit| snap.exclude_path_globs_for(namespace, &hit.uid),
        |hit, explicitly_excluded| {
            if super::fts_filter::query_explicitly_mentions_uid(raw_query, &hit.uid) {
                return crate::path_globs::ExcludedRescueDecision::RescueExplicitUid;
            }
            if explicitly_excluded {
                return crate::path_globs::ExcludedRescueDecision::Exclude;
            }
            if !clause_evidences
                .iter()
                .any(|ev| ev.fts_ranked_set.contains(hit.uid.as_str()))
            {
                return crate::path_globs::ExcludedRescueDecision::Exclude;
            }
            let ctx = rescue_corpus_ctx.get_or_insert_with(|| {
                build_normative_rescue_corpus_df_for_clauses(
                    snap,
                    namespace,
                    effective_egress,
                    &clause_texts,
                )
            });
            for (idx, ev) in clause_evidences.iter().enumerate() {
                if let Some(word_groups) = ctx.per_clause_word_groups.get(idx)
                    && clause_pierces_excluded_hit(
                        hit,
                        ev,
                        word_groups,
                        ctx,
                        snap,
                        namespace,
                        is_neural,
                    )
                {
                    return crate::path_globs::ExcludedRescueDecision::RescuePierced;
                }
            }
            crate::path_globs::ExcludedRescueDecision::Exclude
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_flag_canonicalization_prevents_double_counting_with_snake_case_identifier() {
        let mut credited = HashSet::new();
        insert_credited_token_and_parts("--accept-local", &mut credited);
        assert!(credited.contains("--accept-local"));
        assert!(credited.contains("accept_local"));
        assert!(credited.contains("accept"));
        assert!(credited.contains("local"));
    }
}
