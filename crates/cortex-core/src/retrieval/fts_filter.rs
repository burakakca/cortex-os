//! Language-agnostic (`ADR-0008`: zero static stop-word lists) corpus-IDF, multi-token coherence,
//! and neural secondary cosine floor over FTS5 recall candidates (`Wave 2 / DF-L`, `P1.2` / `DF-Q11`).

#![forbid(unsafe_code)]

use super::FtsSearchHit;
use super::fts_conjunction::{
    CorpusConjunctionState, apply_multi_subtoken_competition, build_corpus_conjunction_state,
    evaluate_selective_code_conjunction, for_each_non_steelman_line,
};
use super::fts_match::{
    FtsQueryMatcher, PrecomputedActiveCorpusDf, collect_query_raw_tokens, is_informative_sibling_df,
};
use crate::rcu::ActiveSnapshot;
use crate::rcu::topk::snapshot_cosine_for_uid;
use std::collections::{HashMap, HashSet};

/// Secondary semantic cosine floor applied to FTS-only hits under neural E5, bypassed when the
/// query explicitly cites a node UID or matches a rare directly code-shaped token.
pub(super) const RECALL_NEURAL_FTS_SECONDARY_COSINE: f32 = 0.835;

/// Lower sanity cosine floor for FTS-only hits under neural E5 carrying strong multi-token
/// lexical evidence (an ultra-rare same-line pair, multi-token discriminative primary title match,
/// or ultra-rare dominant heading match) on workspaces with `>= 6` live nodes.
pub(super) const RECALL_NEURAL_FTS_STRONG_LEXICAL_FLOOR: f32 = 0.805;

/// Minimum positive margin above the workspace lower-median cosine required when admitting a
/// strong-lexical FTS-only hit below [`RECALL_NEURAL_FTS_SECONDARY_COSINE`].
pub(super) const RECALL_NEURAL_FTS_STRONG_LEXICAL_MEDIAN_MARGIN: f32 = 0.015;

/// Secondary neural E5 semantic cosine floor applied to FTS-matched `DEPRECATED`
/// (`revoked_decisions`) candidates (`DF-Q20a`), aligned with `RECALL_NEURAL_E5_MIN_COSINE`
/// (`0.84`) so same-repo background collisions (`0.80..0.837` under E5-small) never leak while
/// explicit UID citations and code-shaped title matches bypass cleanly.
pub(super) const RECALL_NEURAL_REVOKED_MIN_COSINE: f32 = 0.84;

pub(crate) use super::fts_tokens::{normalized_corpus_idf, query_explicitly_mentions_uid};
#[cfg(test)]
use super::fts_tokens::{lower_token_into, title_contains_code_token_on_boundaries};
use super::fts_tokens::{
    for_each_fts_token, is_bare_all_caps_acronym, is_rare_df, is_revoked_title_bypass_code_word,
    is_ultra_rare_df, title_contains_code_token_on_boundaries_cased,
};

pub(super) fn filter_revoked_rows_by_semantics(
    raw_query: &str,
    embedder: &dyn crate::tensor::Embedder,
    query_vec: &[f32],
    revoked_rows: Vec<crate::schema::NodeRecord>,
    cache: Option<&super::QueryLruCache>,
) -> Vec<crate::schema::NodeRecord> {
    if !embedder.is_neural_e5() || raw_query.trim().is_empty() || revoked_rows.is_empty() {
        return revoked_rows;
    }
    let mut alpha_words = 0usize;
    let mut all_upper_words = 0usize;
    for w in raw_query.split_whitespace() {
        let mut has_alpha = false;
        let mut all_upper = true;
        for c in w.chars() {
            if c.is_alphabetic() {
                has_alpha = true;
                if !c.is_uppercase() {
                    all_upper = false;
                }
            }
        }
        if has_alpha {
            alpha_words += 1;
            if all_upper {
                all_upper_words += 1;
            }
        }
    }
    let all_caps_query = (alpha_words >= 2 && all_upper_words == alpha_words)
        || (alpha_words >= 3 && all_upper_words * 2 >= alpha_words);

    let code_words: Vec<(String, bool)> = raw_query
        .split_whitespace()
        .map(|w| {
            w.trim_start_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '{' | '}' | '*' | ',' | ':' | ';' | '"' | '\'' | '`'
                        | '!' | '?'
                )
            })
            .trim_end_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '{' | '}' | '*' | ',' | ':' | ';' | '"' | '\'' | '`'
                        | '!' | '?' | '.'
                )
            })
        })
        .filter_map(|w| {
            if !is_revoked_title_bypass_code_word(w) {
                return None;
            }
            if is_bare_all_caps_acronym(w) {
                if all_caps_query {
                    return None;
                }
                return Some((w.to_string(), true));
            }
            Some((crate::util::normalize_unicode_lower(w), false))
        })
        .collect();

    revoked_rows
        .into_iter()
        .filter(|r| {
            if query_explicitly_mentions_uid(raw_query, &r.uid) {
                return true;
            }
            if !code_words.is_empty()
                && code_words.iter().any(|(cw, case_sensitive)| {
                    title_contains_code_token_on_boundaries_cased(&r.title, cw, *case_sensitive)
                })
            {
                return true;
            }
            let sim = if let Some(lru) = cache {
                let doc_vec = lru.get_or_embed_revoked_passage(r, embedder, query_vec.len());
                crate::tensor::cosine_similarity(query_vec, &doc_vec)
            } else {
                let doc_vec = crate::bpe_budget::embed_node_passage(
                    embedder,
                    r.node_type,
                    &r.title,
                    &r.body,
                );
                crate::tensor::cosine_similarity(query_vec, &doc_vec)
            };
            sim >= RECALL_NEURAL_REVOKED_MIN_COSINE
        })
        .collect()
}

pub(super) struct ScoredFtsHit {
    pub(super) hit: FtsSearchHit,
    pub(super) is_strong: bool,
    pub(super) explicit_uid: bool,
    pub(super) homogeneous_majority: bool,
    pub(super) selective_code_conjunction: bool,
    pub(super) ultra_rare_same_line_pair: bool,
    pub(super) sole_synthetic_sub: Option<usize>,
    pub(super) compound_sibling_matches: Vec<usize>,
    pub(super) dominated_single_sub: bool,
    pub(super) rare_code_matches: usize,
    pub(super) normative_rare_code_count: usize,
    pub(super) disc_title_matches: usize,
    pub(super) dominant_heading_disc_matches: usize,
    pub(super) disc_matches: usize,
    pub(super) has_ultra_rare_disc_match: bool,
    pub(super) disc_idf_score: f64,
    pub(super) weighted_idf_score: f64,
}

pub(super) struct FtsStage1Input<'a> {
    pub(super) snap: &'a ActiveSnapshot,
    pub(super) namespace: &'a str,
    pub(super) effective_egress: &'a str,
    pub(super) raw_query: &'a str,
    pub(super) is_neural_e5: bool,
    pub(super) query_vec: &'a [f32],
    pub(super) vec_bg_median: Option<f32>,
}

pub(super) enum FtsStage1Payload {
    EarlyPassthrough {
        hits: Vec<(FtsSearchHit, bool)>,
        normative_rare_code_counts: HashMap<String, usize>,
    },
    Scored {
        scored: Vec<ScoredFtsHit>,
        total_docs: usize,
    },
}

pub(super) struct FtsStage1Output {
    pub(super) payload: FtsStage1Payload,
    pub(super) active_corpus_df: Option<PrecomputedActiveCorpusDf>,
}

impl FtsStage1Output {
    #[inline]
    fn empty(active_corpus_df: Option<PrecomputedActiveCorpusDf>) -> Self {
        Self {
            payload: FtsStage1Payload::EarlyPassthrough {
                hits: Vec::new(),
                normative_rare_code_counts: HashMap::new(),
            },
            active_corpus_df,
        }
    }

    fn early_passthrough(
        hits: Vec<FtsSearchHit>,
        raw_query: &str,
        single_code_strong: bool,
        normative_rare_code_counts: HashMap<String, usize>,
        active_corpus_df: Option<PrecomputedActiveCorpusDf>,
    ) -> Self {
        let tagged = hits
            .into_iter()
            .map(|hit| {
                let is_strong = single_code_strong
                    || query_explicitly_mentions_uid(raw_query, &hit.node.uid);
                (hit, is_strong)
            })
            .collect();
        Self {
            payload: FtsStage1Payload::EarlyPassthrough {
                hits: tagged,
                normative_rare_code_counts,
            },
            active_corpus_df,
        }
    }

    pub(super) fn strong_uid_set(&self) -> HashSet<&str> {
        match &self.payload {
            FtsStage1Payload::EarlyPassthrough { hits, .. } => hits
                .iter()
                .filter(|(_, is_strong)| *is_strong)
                .map(|(h, _)| h.node.uid.as_str())
                .collect(),
            FtsStage1Payload::Scored { scored, .. } => scored
                .iter()
                .filter(|s| s.is_strong)
                .map(|s| s.hit.node.uid.as_str())
                .collect(),
        }
    }
}

pub(super) struct FtsFilterOutput {
    pub(super) hits: Vec<FtsSearchHit>,
    pub(super) normative_rare_code_counts: HashMap<String, usize>,
}

#[inline]
fn is_ultra_rare_code_exact_df(exact_df: usize, total_docs: usize) -> bool {
    total_docs >= 4
        && exact_df >= 1
        && if total_docs >= 6 {
            is_ultra_rare_df(exact_df, total_docs)
        } else {
            exact_df == 1
        }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn filter_fts_hits_by_corpus_idf_and_semantics(
    snap: &ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
    raw_query: &str,
    is_neural_e5: bool,
    query_vec: &[f32],
    vec_bg_median: Option<f32>,
    surviving_vec_uids: &HashSet<&str>,
    fts_hits: Vec<FtsSearchHit>,
) -> Vec<FtsSearchHit> {
    let stage1 = classify_fts_hits_stage1(
        FtsStage1Input {
            snap,
            namespace,
            effective_egress,
            raw_query,
            is_neural_e5,
            query_vec,
            vec_bg_median,
        },
        fts_hits,
    );
    finalize_fts_hits_stage3(stage1, is_neural_e5, surviving_vec_uids).hits
}

fn compute_single_token_rare_code_counts(
    matcher: &FtsQueryMatcher,
    conj_state: &CorpusConjunctionState,
    total_docs: usize,
    fts_hits: &[FtsSearchHit],
) -> HashMap<String, usize> {
    let mut normative_rare_code_counts = HashMap::new();
    let entry = &matcher.entries()[0];
    if !entry.is_code || !is_ultra_rare_code_exact_df(conj_state.exact_df[0], total_docs) {
        return normative_rare_code_counts;
    }
    let mut tok_buf = String::with_capacity(64);
    let mut fold_buf = String::with_capacity(64);
    for hit in fts_hits {
        let mut in_title = false;
        let mut in_decision_exact = false;
        let mut in_body_exact = false;
        let mut has_decision_section = false;
        for_each_fts_token(&hit.node.title, false, &mut tok_buf, |tok, _, _, _| {
            matcher.for_each_match(tok, &mut fold_buf, |_, is_exact| {
                in_title |= is_exact;
                true
            })
        });
        for_each_non_steelman_line(&hit.node.body, |line, _, _, in_decision| {
            has_decision_section |= in_decision;
            for_each_fts_token(line, false, &mut tok_buf, |tok, _, _, _| {
                matcher.for_each_match(tok, &mut fold_buf, |_, is_exact| {
                    if is_exact {
                        in_body_exact = true;
                        in_decision_exact |= in_decision;
                    }
                    true
                })
            });
        });
        if in_title || if has_decision_section { in_decision_exact } else { in_body_exact } {
            normative_rare_code_counts.insert(hit.node.uid.clone(), 1);
        }
    }
    normative_rare_code_counts
}

struct QueryDiscriminativeProfile {
    discriminative: Vec<bool>,
    has_any_disc: bool,
    len4_indices: Vec<usize>,
    ultra_rare_long: Vec<bool>,
    ultra_rare_long_count: usize,
}

fn build_query_discriminative_profile(
    matcher: &FtsQueryMatcher,
    df: &[usize],
    parent_df: &[usize],
    total_docs: usize,
) -> QueryDiscriminativeProfile {
    let entries = matcher.entries();
    let num_tokens = entries.len();
    let mut discriminative = vec![false; num_tokens];
    let mut has_any_disc = false;
    let mut len4_indices = Vec::with_capacity(num_tokens);
    let mut ultra_rare_long = vec![false; num_tokens];
    let mut ultra_rare_long_count = 0usize;
    for (idx, entry) in entries.iter().enumerate() {
        if matcher.is_suppressed_by_seen_parent(idx, parent_df) {
            continue;
        }
        let doc_freq = df[idx];
        let char_len = entry.char_len;
        if char_len >= 4 {
            len4_indices.push(idx);
        }
        if doc_freq == 0 {
            continue;
        }
        let rare_enough = if total_docs >= 6 {
            if entry.is_code || char_len >= 6 {
                doc_freq * 5 <= total_docs * 2
            } else {
                doc_freq * 10 <= total_docs * 3
            }
        } else if total_docs >= 4 {
            doc_freq * 5 < total_docs * 3
        } else {
            true
        };
        let len_ok = char_len >= 4
            || entry.is_code
            || (char_len == 3 && entry.is_acronym && (total_docs < 4 || doc_freq * 4 <= total_docs))
            || (entry.is_pure_num && total_docs >= 6 && doc_freq * 5 <= total_docs);
        if rare_enough && len_ok {
            discriminative[idx] = true;
            has_any_disc = true;
            if total_docs >= 6 && char_len >= 7 && doc_freq * 5 <= total_docs {
                ultra_rare_long[idx] = true;
                ultra_rare_long_count += 1;
            }
        }
    }
    QueryDiscriminativeProfile {
        discriminative,
        has_any_disc,
        len4_indices,
        ultra_rare_long,
        ultra_rare_long_count,
    }
}

struct HitScanScratch {
    title_matched: Vec<bool>,
    h3_matched: Vec<bool>,
    decision_exact_matched: Vec<bool>,
    body_matched: Vec<usize>,
    exact_matched: Vec<bool>,
    line_ultra_rare: HashSet<usize>,
    tok_buf: String,
    fold_buf: String,
}

impl HitScanScratch {
    fn new(num_tokens: usize, ultra_rare_long_count: usize) -> Self {
        Self {
            title_matched: vec![false; num_tokens],
            h3_matched: vec![false; num_tokens],
            decision_exact_matched: vec![false; num_tokens],
            body_matched: vec![0; num_tokens],
            exact_matched: vec![false; num_tokens],
            line_ultra_rare: HashSet::with_capacity(ultra_rare_long_count),
            tok_buf: String::with_capacity(64),
            fold_buf: String::with_capacity(64),
        }
    }

    fn scan_hit(
        &mut self,
        hit: &FtsSearchHit,
        matcher: &FtsQueryMatcher,
        profile: &QueryDiscriminativeProfile,
    ) -> (bool, bool) {
        self.title_matched.fill(false);
        self.h3_matched.fill(false);
        self.decision_exact_matched.fill(false);
        self.body_matched.fill(0);
        self.exact_matched.fill(false);
        for_each_fts_token(&hit.node.title, false, &mut self.tok_buf, |tok, _, _, _| {
            matcher.for_each_match(tok, &mut self.fold_buf, |idx, is_exact| {
                self.title_matched[idx] = true;
                self.exact_matched[idx] |= is_exact;
                true
            })
        });
        let mut has_decision_section = false;
        let mut ultra_rare_same_line_pair = false;
        for_each_non_steelman_line(&hit.node.body, |line, in_fence, is_decision_h3, in_decision| {
            has_decision_section |= in_decision;
            let trimmed = line.trim();
            let check_same_line_ultra_rare = !ultra_rare_same_line_pair
                && profile.ultra_rare_long_count >= 2
                && !in_fence
                && !trimmed.starts_with('|')
                && !trimmed.starts_with("path_globs:")
                && !trimmed.starts_with("risk_tags:")
                && (in_decision || !trimmed.contains("Scope boundary:"));
            if check_same_line_ultra_rare {
                self.line_ultra_rare.clear();
            }
            for_each_fts_token(line, false, &mut self.tok_buf, |tok, _, _, _| {
                let mut best_exact: Option<usize> = None;
                let mut best_morph: Option<usize> = None;
                matcher.for_each_match(tok, &mut self.fold_buf, |idx, is_exact| {
                    self.body_matched[idx] += 1;
                    if is_exact {
                        self.exact_matched[idx] = true;
                        self.decision_exact_matched[idx] |= in_decision;
                        if best_exact.is_none() {
                            best_exact = Some(idx);
                        }
                    } else if best_morph.is_none() {
                        best_morph = Some(idx);
                    }
                    self.h3_matched[idx] |= is_decision_h3;
                    true
                });
                if check_same_line_ultra_rare
                    && let Some(best_idx) = best_exact.or(best_morph)
                    && profile.ultra_rare_long[best_idx]
                {
                    self.line_ultra_rare.insert(best_idx);
                    if self.line_ultra_rare.len() >= 2 {
                        ultra_rare_same_line_pair = true;
                    }
                }
                true
            });
        });
        (has_decision_section, ultra_rare_same_line_pair)
    }
}

struct HitFeatureTally {
    disc_matches: usize,
    disc_title_matches: usize,
    specific_title_disc_matches: usize,
    has_rare_specific_title: bool,
    dominant_heading_disc_matches: usize,
    has_ultra_rare_dominant_heading: bool,
    long_title_disc_matches: usize,
    rare_code_matches: usize,
    normative_rare_code_count: usize,
    matched_active_non_steelman: bool,
    has_rare_disc_match: bool,
    has_ultra_rare_disc_match: bool,
    weighted_idf_score: f64,
    matched_direct_strong: bool,
    compound_sibling_matches: Vec<usize>,
}

fn tally_hit_token_features(
    matcher: &FtsQueryMatcher,
    conj_state: &CorpusConjunctionState,
    profile: &QueryDiscriminativeProfile,
    scratch: &HitScanScratch,
    total_docs: usize,
    has_decision_section: bool,
    track_compound_dominance: bool,
) -> HitFeatureTally {
    let df = &conj_state.df;
    let parent_df = &conj_state.non_steelman_df;
    let mut t = HitFeatureTally {
        disc_matches: 0,
        disc_title_matches: 0,
        specific_title_disc_matches: 0,
        has_rare_specific_title: false,
        dominant_heading_disc_matches: 0,
        has_ultra_rare_dominant_heading: false,
        long_title_disc_matches: 0,
        rare_code_matches: 0,
        normative_rare_code_count: 0,
        matched_active_non_steelman: false,
        has_rare_disc_match: false,
        has_ultra_rare_disc_match: false,
        weighted_idf_score: 0.0,
        matched_direct_strong: false,
        compound_sibling_matches: Vec::new(),
    };
    for (idx, entry) in matcher.entries().iter().enumerate() {
        let in_primary_title = scratch.title_matched[idx];
        let in_any_heading = in_primary_title || scratch.h3_matched[idx];
        let body_tf = scratch.body_matched[idx];
        let suppressed_sub = matcher.is_suppressed_by_seen_parent(idx, parent_df);
        if !suppressed_sub && (in_any_heading || body_tf > 0) {
            t.matched_active_non_steelman = true;
            if entry.is_code
                && !matcher.is_synthetic_subtoken(idx)
                && scratch.exact_matched[idx]
                && is_ultra_rare_code_exact_df(conj_state.exact_df[idx], total_docs)
                && (in_primary_title
                    || if has_decision_section {
                        scratch.decision_exact_matched[idx]
                    } else {
                        body_tf > 0
                    })
            {
                t.normative_rare_code_count += 1;
            }
        }
        if track_compound_dominance
            && (in_any_heading || body_tf > 0)
            && !suppressed_sub
            && (scratch.exact_matched[idx] || is_rare_df(df[idx], total_docs))
        {
            let has_unseen_origin = matcher.has_unseen_compound_origin(idx, parent_df);
            if !matcher.is_synthetic_subtoken(idx)
                && !has_unseen_origin
                && (profile.discriminative[idx]
                    || (entry.is_code && is_informative_sibling_df(entry, df[idx], total_docs)))
            {
                t.matched_direct_strong = true;
            }
            if has_unseen_origin && is_informative_sibling_df(entry, df[idx], total_docs) {
                t.compound_sibling_matches.push(idx);
            }
        }
        if !profile.discriminative[idx] || (!in_any_heading && body_tf == 0) {
            continue;
        }
        let tok_df = df[idx];
        let morph_allowed = scratch.exact_matched[idx]
            || if total_docs >= 6 {
                is_rare_df(tok_df, total_docs)
            } else {
                tok_df <= 1
            };
        if !morph_allowed {
            continue;
        }
        let tok_len = entry.char_len;
        let is_short_pure_num = entry.is_pure_num && tok_len < 4;
        let is_specific = tok_len >= 5 || entry.is_code || entry.is_acronym;
        let tok_norm_idf = normalized_corpus_idf(tok_df, total_docs);
        let is_rare_code = entry.is_code
            && (total_docs < 4
                || (total_docs < 6 && tok_df <= 1)
                || (total_docs >= 6 && is_rare_df(tok_df, total_docs)));
        t.disc_matches += 1;
        if !is_short_pure_num {
            t.has_rare_disc_match |= is_rare_df(tok_df, total_docs);
            t.has_ultra_rare_disc_match |= is_ultra_rare_df(tok_df, total_docs);
        }
        if in_primary_title && !is_short_pure_num {
            t.disc_title_matches += 1;
            if is_specific {
                t.specific_title_disc_matches += 1;
                t.has_rare_specific_title |= is_rare_df(tok_df, total_docs);
            }
            if tok_len >= 7 && tok_df * 4 <= total_docs {
                t.long_title_disc_matches += 1;
            }
        }
        let is_dominant_heading = in_any_heading
            && is_specific
            && (body_tf >= 10 || (is_ultra_rare_df(tok_df, total_docs) && body_tf >= 6));
        if is_dominant_heading {
            t.dominant_heading_disc_matches += 1;
            t.has_ultra_rare_dominant_heading |= is_ultra_rare_df(tok_df, total_docs);
        }
        if is_rare_code {
            t.rare_code_matches += 1;
        }
        let base_mult = if in_primary_title {
            1.50
        } else if is_dominant_heading {
            1.25
        } else {
            1.0
        };
        let role_mult = if is_rare_code { base_mult * 1.35 } else { base_mult };
        let tf_factor = 1.0 + 0.20 * (body_tf.clamp(1, 16) as f64).ln();
        t.weighted_idf_score += tok_norm_idf * role_mult * tf_factor;
    }
    t
}

struct MultiTokenHitCtx<'a> {
    input: &'a FtsStage1Input<'a>,
    matcher: &'a FtsQueryMatcher,
    conj_state: &'a CorpusConjunctionState,
    profile: &'a QueryDiscriminativeProfile,
    total_docs: usize,
    active_num_tokens: usize,
    single_active_parent_mode: bool,
    single_active_parent_is_code: bool,
    long_prose_query: bool,
    track_compound_dominance: bool,
}

fn check_homogeneous_majority_match(
    ctx: &MultiTokenHitCtx<'_>,
    scratch: &HitScanScratch,
) -> bool {
    let total_len4_query = ctx.profile.len4_indices.len();
    if ctx.profile.has_any_disc || ctx.conj_state.has_unseen_code_token || total_len4_query < 2 {
        return false;
    }
    let entries = ctx.matcher.entries();
    let len4_matches = ctx
        .profile
        .len4_indices
        .iter()
        .filter(|&&idx| {
            scratch.exact_matched[idx]
                && (scratch.title_matched[idx] || scratch.body_matched[idx] > 0)
        })
        .count();
    let len4_title_matches = ctx
        .profile
        .len4_indices
        .iter()
        .filter(|&&idx| scratch.exact_matched[idx] && scratch.title_matched[idx])
        .count();
    let has_long_or_code_match = ctx.profile.len4_indices.iter().any(|&idx| {
        scratch.exact_matched[idx]
            && (entries[idx].char_len >= 7 || entries[idx].is_code)
            && (scratch.title_matched[idx] || scratch.body_matched[idx] > 0)
    });
    len4_matches >= 2
        && len4_matches * 2 >= total_len4_query
        && has_long_or_code_match
        && (len4_title_matches >= 2
            || (len4_title_matches >= 1 && len4_matches == total_len4_query))
}

struct HitEvalFlags {
    explicit_uid: bool,
    homogeneous_majority_match: bool,
    selective_code_conjunction: bool,
    ultra_rare_same_line_pair: bool,
    sole_synthetic_sub: Option<usize>,
}

fn evaluate_multi_token_admission_and_strength(
    ctx: &MultiTokenHitCtx<'_>,
    scratch: &HitScanScratch,
    tally: &HitFeatureTally,
    flags: &HitEvalFlags,
) -> Option<bool> {
    let matched_len4 = if ctx.total_docs < 4 {
        ctx.profile
            .len4_indices
            .iter()
            .filter(|&&idx| {
                (scratch.exact_matched[idx] || ctx.conj_state.df[idx] <= 1)
                    && (scratch.title_matched[idx]
                        || scratch.h3_matched[idx]
                        || scratch.body_matched[idx] > 0)
            })
            .count()
    } else {
        0
    };
    let admitted = if flags.explicit_uid
        || flags.homogeneous_majority_match
        || flags.selective_code_conjunction
    {
        true
    } else if ctx.single_active_parent_mode {
        tally.matched_active_non_steelman
    } else if ctx.active_num_tokens == 2 {
        tally.disc_matches >= 2 || tally.disc_title_matches >= 1 || tally.rare_code_matches >= 1
    } else if ctx.long_prose_query {
        tally.rare_code_matches >= 1
            || (tally.disc_matches >= 3
                && (ctx.total_docs < 6 || tally.has_rare_disc_match || tally.disc_matches >= 4))
            || (tally.specific_title_disc_matches >= 1 && tally.disc_matches >= 2)
            || tally.dominant_heading_disc_matches >= 1
            || tally.long_title_disc_matches >= 1
            || flags.ultra_rare_same_line_pair
    } else if ctx.total_docs < 4 {
        tally.rare_code_matches >= 1 || tally.disc_title_matches >= 1 || matched_len4 >= 2
    } else if ctx.total_docs >= 6 {
        tally.rare_code_matches >= 1
            || tally.disc_title_matches >= 1
            || tally.disc_matches >= 2
            || (tally.disc_matches >= 1 && tally.has_rare_disc_match)
    } else {
        tally.disc_matches >= 1
    };
    if !admitted {
        return None;
    }

    let is_strong = flags.explicit_uid
        || tally.rare_code_matches > 0
        || flags.selective_code_conjunction
        || flags.homogeneous_majority_match
        || flags.ultra_rare_same_line_pair
        || tally.has_ultra_rare_dominant_heading
        || tally.compound_sibling_matches.len() >= 2
        || (flags.sole_synthetic_sub.is_some() && tally.has_ultra_rare_disc_match)
        || tally.disc_matches >= 2
        || (ctx.total_docs < 4 && matched_len4 >= 2)
        || (ctx.single_active_parent_mode
            && ctx.single_active_parent_is_code
            && tally.matched_active_non_steelman);
    Some(is_strong)
}

fn passes_strong_neural_secondary_cosine(
    ctx: &MultiTokenHitCtx<'_>,
    tally: &HitFeatureTally,
    flags: &HitEvalFlags,
    sim_opt: Option<f32>,
) -> bool {
    if !ctx.input.is_neural_e5 || flags.explicit_uid || tally.rare_code_matches > 0 {
        return true;
    }
    let Some(sim) = sim_opt else {
        return true;
    };
    if sim >= RECALL_NEURAL_FTS_SECONDARY_COSINE {
        return true;
    }
    let has_strong_lexical_rescue = ctx.total_docs >= 6
        && (flags.ultra_rare_same_line_pair
            || (tally.specific_title_disc_matches >= 2 && tally.has_rare_specific_title)
            || tally.has_ultra_rare_dominant_heading
            || flags.selective_code_conjunction);
    has_strong_lexical_rescue
        && sim >= RECALL_NEURAL_FTS_STRONG_LEXICAL_FLOOR
        && ctx.input.vec_bg_median.is_some_and(|med| {
            med.is_finite() && (sim - med) >= RECALL_NEURAL_FTS_STRONG_LEXICAL_MEDIAN_MARGIN
        })
}

fn score_and_classify_multi_token_hit(
    ctx: &MultiTokenHitCtx<'_>,
    scratch: &mut HitScanScratch,
    hit: FtsSearchHit,
) -> Option<ScoredFtsHit> {
    let input = ctx.input;
    let explicit_uid = query_explicitly_mentions_uid(input.raw_query, &hit.node.uid);
    let (has_decision_section, ultra_rare_same_line_pair) =
        scratch.scan_hit(&hit, ctx.matcher, ctx.profile);
    let mut tally = tally_hit_token_features(
        ctx.matcher,
        ctx.conj_state,
        ctx.profile,
        scratch,
        ctx.total_docs,
        has_decision_section,
        ctx.track_compound_dominance,
    );

    let sim_opt = if input.is_neural_e5 {
        snapshot_cosine_for_uid(input.snap, input.query_vec, input.namespace, &hit.node.uid)
    } else {
        None
    };
    let (selective_code_conjunction, conj_bonus_idf) = evaluate_selective_code_conjunction(
        ctx.conj_state,
        ctx.matcher,
        &ctx.profile.discriminative,
        &scratch.title_matched,
        &scratch.h3_matched,
        &scratch.body_matched,
        &scratch.exact_matched,
        ctx.total_docs,
        input.is_neural_e5,
        explicit_uid,
        tally.rare_code_matches,
        sim_opt,
        input.vec_bg_median,
    );
    let sole_synthetic_sub = if ctx.track_compound_dominance
        && !explicit_uid
        && !tally.matched_direct_strong
        && tally.compound_sibling_matches.len() == 1
        && ctx.matcher.is_synthetic_subtoken(tally.compound_sibling_matches[0])
    {
        Some(tally.compound_sibling_matches[0])
    } else {
        None
    };
    let disc_idf_score = tally.weighted_idf_score;
    if selective_code_conjunction {
        tally.weighted_idf_score += conj_bonus_idf;
    }

    let homogeneous_majority_match = check_homogeneous_majority_match(ctx, scratch);
    let flags = HitEvalFlags {
        explicit_uid,
        homogeneous_majority_match,
        selective_code_conjunction,
        ultra_rare_same_line_pair,
        sole_synthetic_sub,
    };
    let is_strong = evaluate_multi_token_admission_and_strength(ctx, scratch, &tally, &flags)?;

    // Apply the secondary neural cosine floor strictly to Strong hits in Stage 1; WeakProse hits
    // defer neural semantic gating uniformly to Stage 3 (surviving Stage-2 vector candidates).
    if is_strong && !passes_strong_neural_secondary_cosine(ctx, &tally, &flags, sim_opt) {
        return None;
    }

    Some(ScoredFtsHit {
        hit,
        is_strong,
        explicit_uid,
        homogeneous_majority: homogeneous_majority_match,
        selective_code_conjunction,
        ultra_rare_same_line_pair,
        sole_synthetic_sub,
        compound_sibling_matches: tally.compound_sibling_matches,
        dominated_single_sub: false,
        rare_code_matches: tally.rare_code_matches,
        normative_rare_code_count: tally.normative_rare_code_count,
        disc_title_matches: tally.disc_title_matches,
        dominant_heading_disc_matches: tally.dominant_heading_disc_matches,
        disc_matches: tally.disc_matches,
        has_ultra_rare_disc_match: tally.has_ultra_rare_disc_match,
        disc_idf_score,
        weighted_idf_score: tally.weighted_idf_score,
    })
}

#[inline]
fn passes_relative_idf_tail_floor(s: &ScoredFtsHit, floor: f64) -> bool {
    s.explicit_uid
        || s.homogeneous_majority
        || s.selective_code_conjunction
        || s.ultra_rare_same_line_pair
        || s.rare_code_matches > 0
        || s.disc_title_matches > 0
        || s.dominant_heading_disc_matches > 0
        || (s.has_ultra_rare_disc_match && s.disc_matches >= 2)
        || s.weighted_idf_score >= floor
}

/// Prune low-IDF `Strong` tail hits against `Strong`-only maxima before exporting Stage 1's
/// `strong_uid_set()` into Stage 2. Runs strictly *after* [`apply_multi_subtoken_competition`] so
/// dominated single-subtoken decoys are already dropped or `0.40x`-demoted; because adding
/// surviving `WeakProse` hits in Stage 3 can only increase or preserve the maxima, any `Strong`
/// hit below the `Strong`-only floor is guaranteed to fail Stage 3 tail pruning and must not
/// falsely corroborate Stage-2 vector candidates.
fn prune_tail_strong_candidates_stage1(scored: &mut Vec<ScoredFtsHit>, total_docs: usize) {
    if total_docs < 6 {
        return;
    }
    let strong_count = scored.iter().filter(|s| s.is_strong).count();
    if strong_count < 2 {
        return;
    }
    let best_idf_score = scored
        .iter()
        .filter(|s| s.is_strong)
        .map(|s| s.disc_idf_score)
        .fold(0.0f64, f64::max);
    let best_rare_code = scored
        .iter()
        .filter(|s| s.is_strong)
        .map(|s| s.rare_code_matches)
        .max()
        .unwrap_or(0);
    if best_idf_score >= 1.50 || best_rare_code > 0 {
        let floor = (best_idf_score * 0.35).min(1.60);
        scored.retain(|s| !s.is_strong || passes_relative_idf_tail_floor(s, floor));
    }
}

/// Stage 1 of the acyclic FTS/vector recall flow: classifies lexical candidates into `Strong`
/// vs. `WeakProse` using lock-free snapshot DF statistics and `vec_bg_median` only (zero
/// dependency on `filter_vector_candidates`), while exporting `active_corpus_df` for revoked
/// lookup inside the same SQLite pool borrow.
pub(super) fn classify_fts_hits_stage1(
    input: FtsStage1Input<'_>,
    fts_hits: Vec<FtsSearchHit>,
) -> FtsStage1Output {
    if fts_hits.is_empty() {
        return FtsStage1Output::empty(None);
    }

    let mut raw_tokens = collect_query_raw_tokens(input.raw_query, false);
    if raw_tokens.is_empty() {
        return FtsStage1Output::early_passthrough(
            fts_hits,
            input.raw_query,
            false,
            HashMap::new(),
            None,
        );
    }

    let live_nodes =
        super::collect_live_namespace_nodes(input.snap, input.namespace, input.effective_egress);
    let total_docs = live_nodes.len();
    if total_docs < 6 {
        raw_tokens.retain(|rt| !(rt.is_pure_num && rt.raw_lower.chars().count() < 4));
    }
    let matcher = FtsQueryMatcher::from_raw_tokens(raw_tokens);
    let num_tokens = matcher.len();
    if num_tokens == 0 {
        return FtsStage1Output::early_passthrough(
            fts_hits,
            input.raw_query,
            false,
            HashMap::new(),
            None,
        );
    }

    let conj_state = build_corpus_conjunction_state(&live_nodes, &matcher);
    let df = &conj_state.df;
    let parent_df = &conj_state.non_steelman_df;
    let active_corpus_df = Some(PrecomputedActiveCorpusDf::from_snapshot_matcher_df(
        input.snap,
        input.namespace,
        super::normalize_retrieval_egress(input.effective_egress),
        total_docs,
        &matcher,
        df,
    ));

    if num_tokens < 2 {
        let single_is_code = matcher.entries()[0].is_code;
        let normative_rare_code_counts =
            compute_single_token_rare_code_counts(&matcher, &conj_state, total_docs, &fts_hits);
        return FtsStage1Output::early_passthrough(
            fts_hits,
            input.raw_query,
            single_is_code,
            normative_rare_code_counts,
            active_corpus_df,
        );
    }

    let active_num_tokens = matcher.active_len(parent_df);
    if active_num_tokens == 0 {
        return FtsStage1Output::early_passthrough(
            fts_hits,
            input.raw_query,
            false,
            HashMap::new(),
            active_corpus_df,
        );
    }
    let single_active_parent_mode = active_num_tokens == 1 && num_tokens > active_num_tokens;
    let single_active_parent_is_code = single_active_parent_mode
        && matcher.entries().iter().enumerate().any(|(idx, entry)| {
            !matcher.is_suppressed_by_seen_parent(idx, parent_df)
                && !matcher.is_synthetic_subtoken(idx)
                && entry.is_code
        });

    let profile = build_query_discriminative_profile(&matcher, df, parent_df, total_docs);
    if !single_active_parent_mode
        && !profile.has_any_disc
        && profile.len4_indices.len() < 2
        && !conj_state.can_form_conjunction
        && !fts_hits
            .iter()
            .any(|h| query_explicitly_mentions_uid(input.raw_query, &h.node.uid))
    {
        return FtsStage1Output::empty(active_corpus_df);
    }

    let ctx = MultiTokenHitCtx {
        input: &input,
        matcher: &matcher,
        conj_state: &conj_state,
        profile: &profile,
        total_docs,
        active_num_tokens,
        single_active_parent_mode,
        single_active_parent_is_code,
        long_prose_query: active_num_tokens >= 6,
        track_compound_dominance: total_docs >= 6 && matcher.has_unseen_compound_parent(parent_df),
    };
    let mut scratch = HitScanScratch::new(num_tokens, profile.ultra_rare_long_count);
    let mut scored = Vec::with_capacity(fts_hits.len());
    for hit in fts_hits {
        if let Some(entry) = score_and_classify_multi_token_hit(&ctx, &mut scratch, hit) {
            scored.push(entry);
        }
    }
    // Run per-parent sub-token dominance before Stage-1 tail pruning and `strong_uid_set()` export:
    // every dominating peer matches >= 2 compound siblings (`is_strong == true`), so WeakProse
    // survival in Stage 3 cannot add or remove dominating peers.
    if total_docs >= 6 && scored.len() >= 2 {
        apply_multi_subtoken_competition(&mut scored, &matcher, parent_df);
    }
    prune_tail_strong_candidates_stage1(&mut scored, total_docs);
    FtsStage1Output {
        payload: FtsStage1Payload::Scored { scored, total_docs },
        active_corpus_df,
    }
}

fn prune_and_rank_scored_fts_hits(
    mut scored: Vec<ScoredFtsHit>,
    total_docs: usize,
) -> FtsFilterOutput {
    // Relative-to-top-hit corpus-IDF tail pruning and blended IDF/BM25 re-ranking — executed
    // strictly after rejected WeakProse hits are dropped (per-parent sub-token competition already
    // completed monotonically in Stage 1).
    if total_docs >= 6 && scored.len() >= 2 {
        let best_idf_score = scored
            .iter()
            .map(|s| s.disc_idf_score)
            .fold(0.0f64, f64::max);
        let best_rare_code = scored
            .iter()
            .map(|s| s.rare_code_matches)
            .max()
            .unwrap_or(0);
        if best_idf_score >= 1.50 || best_rare_code > 0 {
            let floor = (best_idf_score * 0.35).min(1.60);
            scored.retain(|s| passes_relative_idf_tail_floor(s, floor));
        }
        let best_idf = scored
            .iter()
            .map(|s| s.weighted_idf_score)
            .fold(0.0f64, f64::max);
        let best_neg_bm25 = scored
            .iter()
            .map(|s| (-s.hit.bm25_score).max(0.0))
            .fold(0.0f64, f64::max);
        let blended = |s: &ScoredFtsHit| -> f64 {
            let idf_rel = if best_idf > 1e-9 {
                s.weighted_idf_score / best_idf
            } else {
                0.0
            };
            let bm25_rel = if best_neg_bm25 > 1e-9 {
                (-s.hit.bm25_score).max(0.0) / best_neg_bm25
            } else {
                0.0
            };
            0.75 * idf_rel + 0.25 * bm25_rel
        };
        scored.sort_by(|a, b| {
            b.explicit_uid
                .cmp(&a.explicit_uid)
                .then_with(|| a.dominated_single_sub.cmp(&b.dominated_single_sub))
                .then_with(|| blended(b).total_cmp(&blended(a)))
                .then_with(|| a.hit.bm25_score.total_cmp(&b.hit.bm25_score))
                .then_with(|| {
                    crate::util::parse_canonical_utc_sort_key(&b.hit.node.valid_from)
                        .cmp(&crate::util::parse_canonical_utc_sort_key(&a.hit.node.valid_from))
                })
                .then_with(|| b.hit.node.wal_seq.cmp(&a.hit.node.wal_seq))
                .then_with(|| a.hit.node.uid.cmp(&b.hit.node.uid))
        });
    }

    let mut normative_rare_code_counts = HashMap::new();
    let mut hits = Vec::with_capacity(scored.len());
    for s in scored {
        if s.normative_rare_code_count > 0 {
            normative_rare_code_counts.insert(s.hit.node.uid.clone(), s.normative_rare_code_count);
        }
        hits.push(s.hit);
    }
    FtsFilterOutput {
        hits,
        normative_rare_code_counts,
    }
}

/// Stage 3 of the acyclic FTS/vector recall flow: strictly under `is_neural_e5 == true`, drops
/// `WeakProse` hits that did not survive Stage-2 vector filtering (`surviving_vec_uids`), then
/// runs relative-IDF tail pruning and blended re-ranking over surviving scored hits (per-parent
/// sub-token competition already completed monotonically in Stage 1). Deterministic
/// (`!is_neural_e5`) mode retains `WeakProse` hits unchanged.
pub(super) fn finalize_fts_hits_stage3(
    stage1: FtsStage1Output,
    is_neural_e5: bool,
    surviving_vec_uids: &HashSet<&str>,
) -> FtsFilterOutput {
    match stage1.payload {
        FtsStage1Payload::EarlyPassthrough {
            mut hits,
            mut normative_rare_code_counts,
        } => {
            if is_neural_e5 {
                hits.retain(|(hit, is_strong)| {
                    *is_strong || surviving_vec_uids.contains(hit.node.uid.as_str())
                });
            }
            let surviving_uids: HashSet<String> =
                hits.iter().map(|(h, _)| h.node.uid.clone()).collect();
            normative_rare_code_counts.retain(|uid, _| surviving_uids.contains(uid));
            FtsFilterOutput {
                hits: hits.into_iter().map(|(h, _)| h).collect(),
                normative_rare_code_counts,
            }
        }
        FtsStage1Payload::Scored {
            mut scored,
            total_docs,
        } => {
            if is_neural_e5 {
                scored.retain(|s| {
                    s.is_strong || surviving_vec_uids.contains(s.hit.node.uid.as_str())
                });
            }
            prune_and_rank_scored_fts_hits(scored, total_docs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rcu::IndexedNode;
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
    fn df_q20a_neural_revoked_semantic_floor_filters_unrelated_fts_noise_and_preserves_uid_and_relevant()
     {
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
            None,
        );
        let uids: Vec<&str> = filtered.iter().map(|r| r.uid.as_str()).collect();
        assert_eq!(uids, vec!["DEC-MEMCACHED-01"]);

        // Explicit UID mention bypasses the neural cosine floor.
        let uid_cited = filter_revoked_rows_by_semantics(
            "Explain why DEC-49AF277CBD37 was deprecated",
            &emb,
            &qv,
            rows.clone(),
            None,
        );
        assert!(uid_cited.iter().any(|r| r.uid == "DEC-49AF277CBD37"));

        // Code-shaped token matching `title` (`CORTEX-OS`) bypasses the neural cosine floor.
        let code_title = filter_revoked_rows_by_semantics(
            "Inspect CORTEX-OS policy history",
            &emb,
            &qv,
            rows,
            None,
        );
        assert!(code_title.iter().any(|r| r.uid == "DEC-49AF277CBD37"));
    }

    #[test]
    fn step2_revoked_embedding_cache_eliminates_repeat_embeds_and_isolates_tenant_model_and_body_mutations()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingNeuralEmbedder {
            model: &'static str,
            passage_calls: AtomicUsize,
        }
        impl Embedder for CountingNeuralEmbedder {
            fn model_id(&self) -> &str {
                self.model
            }
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                vec![1.0, 0.0, 0.0, 0.0]
            }
            fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
                self.passage_calls.fetch_add(1, Ordering::Relaxed);
                if title.contains("Memcached") || body.contains("mutated-match") {
                    vec![0.95, 0.31225, 0.0, 0.0]
                } else {
                    vec![0.50, 0.866025, 0.0, 0.0]
                }
            }
        }

        let cache = super::super::QueryLruCache::new(32);
        let emb_v1 = CountingNeuralEmbedder {
            model: "e5-v1",
            passage_calls: AtomicUsize::new(0),
        };
        let qv = emb_v1.embed_query("q");
        let r1 = mk_revoked("DEC-REV-1", "Umbrella Policy", "First body");
        let r2 = mk_revoked("DEC-REV-2", "Legacy Memcached Ring", "Second body");

        // 1. Cold pass embeds both revoked rows (2 calls).
        let out1 = filter_revoked_rows_by_semantics(
            "first unrelated prompt",
            &emb_v1,
            &qv,
            vec![r1.clone(), r2.clone()],
            Some(&cache),
        );
        assert_eq!(out1.len(), 1);
        assert_eq!(emb_v1.passage_calls.load(Ordering::Relaxed), 2);

        // 2. Different query with same revoked rows hits cache (0 new passage embeds!).
        let out2 = filter_revoked_rows_by_semantics(
            "second completely different prompt",
            &emb_v1,
            &qv,
            vec![r1.clone(), r2.clone()],
            Some(&cache),
        );
        assert_eq!(out2.len(), 1);
        assert_eq!(emb_v1.passage_calls.load(Ordering::Relaxed), 2);

        // 3. Raw SQL body mutation with unchanged rev_seq/wal_seq invalidates via content_hash!
        let mut r1_mut = r1.clone();
        r1_mut.body = "mutated-match body".to_string();
        let out3 = filter_revoked_rows_by_semantics(
            "third prompt",
            &emb_v1,
            &qv,
            vec![r1_mut],
            Some(&cache),
        );
        assert_eq!(out3.len(), 1, "mutated body must re-embed and match");
        assert_eq!(emb_v1.passage_calls.load(Ordering::Relaxed), 3);

        // 4. Different namespace isolates cache entries cleanly.
        let mut r1_other_ns = r1.clone();
        r1_other_ns.namespace = "ws:other".to_string();
        let _ = filter_revoked_rows_by_semantics(
            "fourth prompt",
            &emb_v1,
            &qv,
            vec![r1_other_ns],
            Some(&cache),
        );
        assert_eq!(emb_v1.passage_calls.load(Ordering::Relaxed), 4);

        // 5. Different model_id isolates cache entries cleanly.
        let emb_v2 = CountingNeuralEmbedder {
            model: "e5-v2",
            passage_calls: AtomicUsize::new(0),
        };
        let _ = filter_revoked_rows_by_semantics(
            "fifth prompt",
            &emb_v2,
            &qv,
            vec![r1.clone()],
            Some(&cache),
        );
        assert_eq!(emb_v2.passage_calls.load(Ordering::Relaxed), 1);

        // 6. Length-prefixed content hash distinguishes NUL-shifted title/body splits.
        let mut r_nul_a = r1.clone();
        r_nul_a.title = "a\0b".to_string();
        r_nul_a.body = "c".to_string();
        let mut r_nul_b = r1;
        r_nul_b.title = "a".to_string();
        r_nul_b.body = "b\0c".to_string();
        let _ = filter_revoked_rows_by_semantics(
            "nul split a",
            &emb_v2,
            &qv,
            vec![r_nul_a, r_nul_b],
            Some(&cache),
        );
        assert_eq!(
            emb_v2.passage_calls.load(Ordering::Relaxed),
            3,
            "length-prefixed content hash must not collide on embedded NUL boundaries"
        );

        // 7. Greek Final_Sigma (`Σ -> ς`) lowercasing parity with `str::to_lowercase()`.
        let mut buf = String::new();
        lower_token_into("ΛΟΓΟΣ", &mut buf);
        assert_eq!(buf, "ΛΟΓΟΣ".to_lowercase());
        assert_eq!(buf, "λογος");
    }

    fn mk_indexed_node(rowid_id: i64, uid: &str, ns: &str, title: &str, body: &str) -> IndexedNode {
        IndexedNode {
            rowid_id,
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Rule,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Public,
            model_id: "stub-neural-e5".to_string(),
            wal_seq: rowid_id.max(1) as u64,
            valid_from: "2026-12-01".to_string(),
            review_horizon_days: 180,
        }
    }

    fn unit_vec_with_cos(cos: f32) -> Vec<f32> {
        let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
        v[0] = cos;
        v[1] = (1.0f32 - cos * cos).max(0.0).sqrt();
        v
    }

    #[test]
    fn df314_23_cold_start_1_to_3_docs_blocks_ood_and_enforces_neural_floor_while_keeping_valid_recall()
     {
        use crate::rcu::RcuIndex;

        let ns = "ws:df314-23-cold";
        let qv = unit_vec_with_cos(1.0);
        let empty_vec_uids: HashSet<&str> = HashSet::new();

        let seed_nodes = [
            (
                "RULE-MIGRATE",
                "Database Migration Safety",
                "Never drop columns without a verified rollback script or calling run_migration_raw safely.",
                0.72f32, // below 0.835 neural secondary floor
            ),
            (
                "RULE-TLS-PIN",
                "Mutual TLS Pinning",
                "Verify certificate rotation windows before accepting upstream traffic.",
                0.91f32, // above 0.835 neural secondary floor
            ),
            (
                "RULE-QUEUE-CAP",
                "Bounded Worker Queue",
                "Cap background job queues to avoid memory exhaustion during traffic spikes.",
                0.70f32,
            ),
        ];

        for doc_count in 1..=3usize {
            let rcu = RcuIndex::new("stub-neural-e5");
            for (idx, (uid, title, body, cos)) in seed_nodes.iter().take(doc_count).enumerate() {
                let node = mk_indexed_node((idx + 1) as i64, uid, ns, title, body);
                rcu.upsert_node(None, node, unit_vec_with_cos(*cos), "2026-12-06T00:00:00Z")
                    .expect("upsert cold-start node");
            }
            let snap = rcu.load_snapshot();
            let migrate_hit = FtsSearchHit {
                node: mk_indexed_node(1, seed_nodes[0].0, ns, seed_nodes[0].1, seed_nodes[0].2),
                bm25_score: -1.5,
            };

            // 1. Cold-start 3-, 4-, 5-, and 6-word OOD prompts with single-word OR body hit (`script`)
            //    MUST abstain even under non-neural deterministic mode (`DF-314-23`, zero static lexicons).
            for ood_prompt in [
                "check script output",
                "please review script formatting",
                "help debug this bash script",
                "can you help debug this random bash script today",
            ] {
                let kept = filter_fts_hits_by_corpus_idf_and_semantics(
                    &snap,
                    ns,
                    "cloud_llm",
                    ood_prompt,
                    false,
                    &qv,
                    None,
                    &empty_vec_uids,
                    vec![migrate_hit.clone()],
                );
                assert!(
                    kept.is_empty(),
                    "doc_count={doc_count}: single-word OR OOD prompt `{ood_prompt}` must abstain, got {:?}",
                    kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
                );
            }

            // 2. Valid non-neural cold-start recalls survive via explicit UID, code token, title match,
            //    or >= 2 distinct >= 4-char body tokens.
            for valid_prompt in [
                "explain RULE-MIGRATE rationale",
                "calling run_migration_raw directly",
                "check migration guidelines",
                "verify rollback script columns",
            ] {
                let kept = filter_fts_hits_by_corpus_idf_and_semantics(
                    &snap,
                    ns,
                    "cloud_llm",
                    valid_prompt,
                    false,
                    &qv,
                    None,
                    &empty_vec_uids,
                    vec![migrate_hit.clone()],
                );
                assert_eq!(
                    kept.len(),
                    1,
                    "doc_count={doc_count}: valid recall `{valid_prompt}` must survive"
                );
            }

            // 3. Under neural E5 (`is_neural_e5 == true`), cold-start < 4 docs ALWAYS enforces the
            //    0.835 secondary cosine floor on FTS-only hits (even with title / >=2-token overlap),
            //    while explicit UID and code tokens still bypass cleanly.
            let neural_blocked = filter_fts_hits_by_corpus_idf_and_semantics(
                &snap,
                ns,
                "cloud_llm",
                "verify rollback script columns",
                true,
                &qv,
                None,
                &empty_vec_uids,
                vec![migrate_hit.clone()],
            );
            assert!(
                neural_blocked.is_empty(),
                "doc_count={doc_count}: neural secondary cosine floor (0.835) must reject 0.72 FTS-only hit"
            );

            let neural_uid_bypass = filter_fts_hits_by_corpus_idf_and_semantics(
                &snap,
                ns,
                "cloud_llm",
                "explain RULE-MIGRATE details",
                true,
                &qv,
                None,
                &empty_vec_uids,
                vec![migrate_hit.clone()],
            );
            assert_eq!(neural_uid_bypass.len(), 1);

            let neural_code_bypass = filter_fts_hits_by_corpus_idf_and_semantics(
                &snap,
                ns,
                "cloud_llm",
                "inspect run_migration_raw helper",
                true,
                &qv,
                None,
                &empty_vec_uids,
                vec![migrate_hit],
            );
            assert_eq!(neural_code_bypass.len(), 1);

            if doc_count >= 2 {
                let tls_hit = FtsSearchHit {
                    node: mk_indexed_node(2, seed_nodes[1].0, ns, seed_nodes[1].1, seed_nodes[1].2),
                    bm25_score: -1.2,
                };
                let neural_high_cos = filter_fts_hits_by_corpus_idf_and_semantics(
                    &snap,
                    ns,
                    "cloud_llm",
                    "certificate rotation windows",
                    true,
                    &qv,
                    None,
                    &empty_vec_uids,
                    vec![tls_hit],
                );
                assert_eq!(
                    neural_high_cos.len(),
                    1,
                    "doc_count={doc_count}: high-cosine (0.91 >= 0.835) FTS hit must survive"
                );
            }
        }
    }

    #[test]
    fn df314_23_full_live_namespace_df_aggregates_deterministically_beyond_256_docs() {
        use crate::rcu::RcuIndex;

        let ns = "ws:df314-23-full-df";
        let rcu = RcuIndex::new("stub-neural-e5");
        let unit = unit_vec_with_cos(0.95);

        // Seed 270 live nodes (> legacy 256-doc cap). Place `"workflow"` in 102 of the first 256
        // docs (102/256 = 39.84% <= 40% ceiling) PLUS all 14 remaining docs 256..270 (total
        // 116/270 = 42.96% > 40% ceiling). Full-namespace DF must classify `"workflow"` as
        // non-discriminative deterministically instead of truncating at 256.
        let mut target_node = None;
        for i in 0..270usize {
            let has_workflow = !(102..256).contains(&i);
            let body = if has_workflow {
                format!("Standard workflow checklist item {i} for workspace verification.")
            } else {
                format!("Isolated storage invariant {i} for schema integrity.")
            };
            let node = mk_indexed_node(
                (i + 1) as i64,
                &format!("NODE-{i:03}"),
                ns,
                &format!("Policy Entry {i}"),
                &body,
            );
            if i == 0 {
                target_node = Some(node.clone());
            }
            rcu.upsert_node(None, node, unit.clone(), "2026-12-06T00:00:00Z")
                .expect("upsert node");
        }
        rcu.compact(None).expect("compact 270 nodes");
        let snap = rcu.load_snapshot();

        // 1. FTS filter sees full 270-doc DF: `"workflow"` (116/270 = 42.96% > 40%) is rejected.
        let hit = FtsSearchHit {
            node: target_node.expect("target node"),
            bm25_score: -1.0,
        };
        let empty_vec_uids: HashSet<&str> = HashSet::new();
        let filtered = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "workflow random unmatched",
            false,
            &unit,
            None,
            &empty_vec_uids,
            vec![hit],
        );
        assert!(
            filtered.is_empty(),
            "DF-314-23: full-corpus DF (116/270 > 40%) must filter ubiquitous token beyond 256 docs"
        );

        // 2. Normative rescue corpus DF also counts all 270 live nodes deterministically.
        let ctx = super::super::normative_rescue::build_normative_rescue_corpus_df(
            &snap,
            ns,
            "cloud_llm",
            "workflow checklist",
        );
        assert_eq!(ctx.total_docs, 270);
        assert_eq!(ctx.corpus_df.get("workflow").copied(), Some(116));
    }

    #[test]
    fn fix4b_semi_ubiquitous_code_token_cannot_bypass_long_prose_or_neural_floor_and_idf_reranks() {
        let rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        let ns = "ns-fix4b";
        let unit = unit_vec_with_cos(1.0);
        let low_sim_vec = unit_vec_with_cos(0.0);
        let high_sim_vec = unit_vec_with_cos(0.92);
        let mut nodes = Vec::new();
        // 20 live nodes:
        // - NODE-000: primary target matching title (`Constitution Hot Sync Digest Rollout Gate`)
        //   + rare code `sync_workspace_constitution_with_digest` -> high weighted_idf_score > 5.0
        //   so uncapped `best * 0.35 > 1.75` and capped `floor = 1.60` are genuinely exercised!
        // - NODE-001..005: 5 other nodes (total 6/20 = 30%, norm_idf = 0.385 < 0.48) with POLICY_TAMPER_DETECTED.
        // - NODE-006: mediocre body-only tail hub matching `rollout` (df=4/20 -> 0.506 >= 0.45) +
        //   `constitution` (df=6/20 -> 0.385) + `digests` (df=6/20 -> 0.385): `hit_max_idf = 0.506 >= 0.45`,
        //   so it PASSES long_prose_query admission (`weighted_idf_score = 1.276`), enters `scored`,
        //   and is genuinely pruned strictly by the relative tail-pruning block (`1.276 < floor = 1.60`)!
        // - NODE-007: secondary legitimate ADR matching title `Rollout` + `digests` (survives via
        //   title match, given better simulated BM25 `-4.5` to verify IDF re-ranking behind NODE-000).
        // - NODE-008: stealth multi-ADR body match (`Turkish` + `English` on the exact same line,
        //   df = 1/20 -> `ultra_rare_same_line_pair = true`, `weighted_idf_score = 1.734`) that MUST
        //   survive even when NODE-000 scores `> 5.5` (where uncapped `best * 0.35 > 1.92 > 1.734`).
        for i in 0..20usize {
            let (title, body, emb) = match i {
                0 => (
                    "Constitution Hot Sync Digest Rollout Gate".to_string(),
                    "Runs sync_workspace_constitution_with_digest and verifies POLICY_TAMPER_DETECTED on mismatch. Handles constitution digests rollout gate.".to_string(),
                    unit.clone(),
                ),
                1..=5 => (
                    format!("Unrelated Governance Control {i}"),
                    format!("Mentions POLICY_TAMPER_DETECTED once alongside generic policy check {i}."),
                    low_sim_vec.clone(),
                ),
                6 => (
                    "Broad Workspace Hub".to_string(),
                    "Mentions constitution digests rollout in passing without rare identifiers.".to_string(),
                    high_sim_vec.clone(),
                ),
                7 => (
                    "Rollout Digest Verification".to_string(),
                    "Verifies constitution rollout digests deterministically.".to_string(),
                    high_sim_vec.clone(),
                ),
                8 => (
                    "Multilingual Extraction Architecture".to_string(),
                    "Applies universal structural prefiltering across Turkish and English prose without lexicons.".to_string(),
                    high_sim_vec.clone(),
                ),
                9 => (
                    "Background Notes 9".to_string(),
                    "Reference notes on constitution digests rollout 9.".to_string(),
                    low_sim_vec.clone(),
                ),
                10..=11 => (
                    format!("Background Notes {i}"),
                    format!("Reference notes on constitution digests {i}."),
                    low_sim_vec.clone(),
                ),
                _ => (
                    format!("Storage Invariant {i}"),
                    format!("Isolated persistence guarantee {i}."),
                    low_sim_vec.clone(),
                ),
            };
            let node = mk_indexed_node((i + 1) as i64, &format!("NODE-{i:03}"), ns, &title, &body);
            nodes.push(node.clone());
            rcu.upsert_node(None, node, emb, "2026-12-11T00:00:00Z")
                .expect("upsert");
        }
        rcu.compact(None).expect("compact");
        let snap = rcu.load_snapshot();

        let query = "investigate constitution digests rollout gate sync_workspace_constitution_with_digest POLICY_TAMPER_DETECTED";
        let empty_vec_uids: HashSet<&str> = HashSet::new();

        // Sanity proof: NODE-006 passes admission on its own (enters `scored` at ~1.28), proving
        // its removal below happens strictly inside the relative tail-pruning block!
        let solo_tail = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            query,
            true,
            &unit,
            None,
            &empty_vec_uids,
            vec![FtsSearchHit {
                node: nodes[6].clone(),
                bm25_score: -4.0,
            }],
        );
        assert_eq!(
            solo_tail.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["NODE-006"],
            "NODE-006 must pass admission on its own so the combined run truly exercises tail-pruning"
        );

        let fts_hits = vec![
            FtsSearchHit {
                node: nodes[1].clone(),
                bm25_score: -5.0,
            },
            FtsSearchHit {
                node: nodes[7].clone(),
                bm25_score: -4.5,
            },
            FtsSearchHit {
                node: nodes[6].clone(),
                bm25_score: -4.0,
            },
            FtsSearchHit {
                node: nodes[0].clone(),
                bm25_score: -1.0,
            },
        ];
        let kept_neural = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            query,
            true,
            &unit,
            None,
            &empty_vec_uids,
            fts_hits.clone(),
        );
        assert_eq!(
            kept_neural.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["NODE-000", "NODE-007"],
            "NODE-001 & tail-noise NODE-006 must be pruned and NODE-000 must IDF-outrank NODE-007 despite worse BM25"
        );

        let kept_det = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            query,
            false,
            &unit,
            None,
            &empty_vec_uids,
            fts_hits,
        );
        assert_eq!(
            kept_det.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["NODE-000", "NODE-007"],
            "deterministic mode must also prune NODE-001/NODE-006 and IDF-rerank NODE-000 ahead of NODE-007"
        );

        // 2. Multi-ADR stealth query: NODE-000 scores > 5.5 (uncapped `best * 0.35 > 1.92 > 1.734`),
        //    proving the `1.60` floor cap + `ultra_rare_same_line_pair` guard genuinely save NODE-008!
        let dual_query = "constitution hot sync digest digests rollout gate sync_workspace_constitution_with_digest Turkish English";
        let dual_hits = vec![
            FtsSearchHit {
                node: nodes[0].clone(),
                bm25_score: -6.0,
            },
            FtsSearchHit {
                node: nodes[8].clone(),
                bm25_score: -2.0,
            },
        ];
        let kept_dual = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            dual_query,
            true,
            &unit,
            None,
            &empty_vec_uids,
            dual_hits,
        );
        assert_eq!(
            kept_dual.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["NODE-000", "NODE-008"],
            "secondary stealth ADR (ultra_rare_same_line_pair) must survive tail-pruning against >5.5 top hit"
        );
    }

    #[test]
    fn fix4d_revoked_title_bypass_rejects_hyphenated_prose_and_keeps_allcaps_code() {
        for rejected in [
            "multi-developer",
            "Multi-Developer",
            "Read-Only",
            "Drift-Lock",
            "Fail-Closed",
            "e.g.",
            "i.e.",
            "U.S.",
            "0.84",
            "2026.12",
            "read/write",
            "and/or",
        ] {
            assert!(
                !is_revoked_title_bypass_code_word(rejected),
                "`{rejected}` must NOT qualify as revoked title-bypass code word"
            );
        }
        for rejected in [
            "____",
            "::::",
            "....",
            ".123",
            ".e.g",
        ] {
            assert!(
                !is_revoked_title_bypass_code_word(rejected),
                "`{rejected}` must NOT qualify as revoked title-bypass code word"
            );
        }
        for accepted in [
            "CORTEX-OS",
            "DOC-07",
            ".env",
            ".gitignore",
            ".env.local",
            "my-app.c",
            "policy.lock.json",
            "serve.rs",
            "v1.1",
            "PolicyControls",
            "guardian_watch",
            "crates/cortex-cli/src/serve.rs",
        ] {
            assert!(
                is_revoked_title_bypass_code_word(accepted),
                "`{accepted}` MUST qualify as revoked title-bypass code word"
            );
        }
        assert!(!title_contains_code_token_on_boundaries(
            "Verify policy.lock.json controls",
            "lock.json"
        ));
        assert!(!title_contains_code_token_on_boundaries(
            "Verify libc::getuid guard",
            "libc"
        ));
        assert!(title_contains_code_token_on_boundaries(
            "Verify policy.lock.json controls",
            "policy.lock.json"
        ));
        // Heading `:` and sentence-ending `.` must be valid right boundaries.
        assert!(title_contains_code_token_on_boundaries(
            "ADR-0003: Enforcement vs. Personal ZPD",
            "adr-0003"
        ));
        assert!(title_contains_code_token_on_boundaries(
            "PolicyControls: Governance Enforcement",
            "policycontrols"
        ));
        assert!(title_contains_code_token_on_boundaries(
            "Legacy policy.lock.json.",
            "policy.lock.json"
        ));

        let embedder = StubNeuralEmbedder;
        let qv = embedder.embed_query("query");
        let revoked = vec![NodeRecord {
            rowid_id: 1,
            uid: "DEC-HYPHEN".to_string(),
            namespace: "ns".to_string(),
            node_type: NodeType::Decision,
            title: "Multi-developer PolicyControls: governance enforcement".to_string(),
            body: "Unrelated legacy draft.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Deprecated,
            sensitivity: Sensitivity::Public,
            model_id: "stub-neural-e5".to_string(),
            rev_seq: 1,
            wal_seq: 1,
            valid_from: "2026-01-01T00:00:00Z".to_string(),
            valid_until: None,
            origin_trace_id: None,
            review_horizon_days: 90,
            change_reason: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        }];
        for prose_q in [
            "check multi-developer workflow",
            "Check Multi-Developer workflow",
        ] {
            let kept = filter_revoked_rows_by_semantics(
                prose_q,
                &embedder,
                &qv,
                revoked.clone(),
                None,
            );
            assert!(
                kept.is_empty(),
                "hyphenated prose `{prose_q}` must not bypass revoked neural cosine floor"
            );
        }
        // Trailing `?`, sentence-ending `` `PolicyControls`. ``, and `(PolicyControls).` must match.
        for code_q in [
            "Did we deprecate PolicyControls?",
            "Did we deprecate `PolicyControls`.",
            "See (PolicyControls).",
        ] {
            let kept_code = filter_revoked_rows_by_semantics(
                code_q,
                &embedder,
                &qv,
                revoked.clone(),
                None,
            );
            assert_eq!(kept_code.len(), 1, "code query `{code_q}` must match title");
        }

        // Mixed Greek Final_Sigma + Turkish dotted capital İ lowers cleanly without stray U+0307.
        let mut lbuf = String::new();
        lower_token_into("İstanbul", &mut lbuf);
        assert_eq!(lbuf, "istanbul");
        lower_token_into("ΛΟΓΟΣ_İPTAL", &mut lbuf);
        assert_eq!(lbuf, "λογος_iptal");

        // Dotfile `.env` triggers revoked-title bypass under neural E5.
        let mut dotfile_revoked = revoked.clone();
        dotfile_revoked[0].title = "Block .env reads in sandbox".to_string();
        assert_eq!(
            filter_revoked_rows_by_semantics(
                "Can agents read .env files?",
                &embedder,
                &qv,
                dotfile_revoked,
                None,
            )
            .len(),
            1
        );

        // Explicit UID citation still computes weighted_idf_score so weak collateral FTS noise is pruned.
        let mut nodes = Vec::new();
        for i in 0..8usize {
            let (uid, title, body) = match i {
                0 => (
                    "ADR-0006",
                    "StatelessZeroDb runtime isolation",
                    "Enforce StatelessZeroDb neural isolation and quarantine policy checks.",
                ),
                1 => (
                    "ADR-COLLATERAL",
                    "Unrelated Billing Architecture",
                    "General billing policy checks with one mention of quarantine.",
                ),
                _ => (
                    "ADR-FILLER",
                    "Workspace Policy Standard",
                    "Routine workspace policy checks for governance compliance.",
                ),
            };
            let uid_s = if i >= 2 { format!("ADR-FILLER-{i}") } else { uid.to_string() };
            nodes.push(IndexedNode {
                rowid_id: (i + 1) as i64,
                uid: uid_s,
                namespace: "ns".to_string(),
                node_type: NodeType::Decision,
                title: title.to_string(),
                body: body.to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Sensitivity::Public,
                model_id: "det".to_string(),
                wal_seq: (i + 1) as u64,
                valid_from: "2026-01-01T00:00:00Z".to_string(),
                review_horizon_days: 180,
            });
        }
        let rcu = crate::rcu::RcuIndex::new("det");
        for n in &nodes {
            rcu.upsert_node(None, n.clone(), vec![0.0; 384], "2026-01-01T00:00:00Z")
                .expect("upsert");
        }
        rcu.compact(None).expect("compact");
        let snap = rcu.load_snapshot();
        let mk_fts = |n: &IndexedNode, bm25: f64| FtsSearchHit {
            node: n.clone(),
            bm25_score: bm25,
        };
        let raw_hits = vec![mk_fts(&nodes[0], -5.0), mk_fts(&nodes[1], -1.0)];
        let pruned = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            "ns",
            "cloud_llm",
            "How does ADR-0006 enforce StatelessZeroDb neural isolation quarantine?",
            false,
            &[0.0; 384],
            None,
            &HashSet::new(),
            raw_hits,
        );
        assert_eq!(
            pruned.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-0006"],
            "explicit UID hit must still anchor tail-pruning against weak collateral body noise"
        );
    }

    #[test]
    fn fts_dotfile_numeric_df_ratio_blend_and_acronym_bypass_invariants() {
        // 1. Scale-invariant DF ratio helpers hold consistently across small and large corpora.
        assert!(is_rare_df(1, 6));
        assert!(!is_rare_df(2, 6));
        assert!(is_rare_df(5, 20));
        assert!(!is_rare_df(6, 20));
        assert!(is_rare_df(250, 1000));
        assert!(!is_rare_df(251, 1000));
        assert!(is_ultra_rare_df(1, 6));
        assert!(is_ultra_rare_df(1, 9));
        assert!(!is_ultra_rare_df(2, 9));
        assert!(is_ultra_rare_df(100, 1000));
        assert!(!is_ultra_rare_df(101, 1000));

        // 2. Shared FTS tokenizer preserves dotfiles (`.env`, `.ssh`, `.gemini`) and 2..=4-digit
        //    numeric codes (`78`, `404`), while keeping plain digits non-code.
        let mut q_toks: Vec<(String, bool, bool)> = Vec::new();
        let mut lbuf = String::new();
        for_each_fts_token(
            "Block .env ~/.ssh ~/.gemini **/.env.* exit 78 status 404",
            true,
            &mut lbuf,
            |t, c, _a, n| {
                q_toks.push((t.to_string(), c, n));
                true
            },
        );
        for dot in [".env", ".ssh", ".gemini"] {
            assert!(
                q_toks.iter().any(|(t, c, n)| t == dot && *c && !*n),
                "dotfile `{dot}` must tokenize as code: {q_toks:?}"
            );
        }
        for num in ["78", "404"] {
            assert!(
                q_toks.iter().any(|(t, c, n)| t == num && !*c && *n),
                "numeric `{num}` must tokenize as non-code numeric: {q_toks:?}"
            );
        }

        // 3. `is_revoked_title_bypass_code_word` accepts acronyms + acronym-CamelCase, rejects prose.
        for accepted in [
            "JWT", "TLS", "SQL", "KMS", "ZPD", "RCU", "SCIP",
            "HTTPServer", "SQLite", "SCIPRunner", "OAuth", "TLSConfig", "JWTToken",
            ".env", "run_migration",
        ] {
            assert!(
                is_revoked_title_bypass_code_word(accepted),
                "expected `{accepted}` accepted by revoked code-word gate"
            );
        }
        for rejected in ["ADRs", "Multi-Developer", "e.g.", "read/write", "policy", "Exit", "78"] {
            assert!(
                !is_revoked_title_bypass_code_word(rejected),
                "expected `{rejected}` rejected by revoked code-word gate"
            );
        }

        // 4. Shouting all-caps queries suppress bare-acronym revoked bypass while normal queries pass.
        let embedder = StubNeuralEmbedder;
        let qv = embedder.embed_query("query");
        let mut jwt_revoked = mk_revoked(
            "DEC-JWT-01",
            "Legacy JWT Cookie Signing",
            "Replaced by rotating Ed25519 tokens.",
        );
        assert_eq!(
            filter_revoked_rows_by_semantics(
                "Can we issue JWT tokens for sessions?",
                &embedder,
                &qv,
                vec![jwt_revoked.clone()],
                None,
            )
            .len(),
            1,
            "normal mixed-case prompt with JWT must pass revoked title bypass"
        );
        assert!(
            filter_revoked_rows_by_semantics(
                "WHY DOES JWT FAIL HERE NOW",
                &embedder,
                &qv,
                vec![jwt_revoked.clone()],
                None,
            )
            .is_empty(),
            "all-caps shouting query must suppress pure-ALL-CAPS acronym bypass"
        );
        // Acronym-CamelCase (`JWTToken`) still passes even when query has uppercase emphasis.
        jwt_revoked.title = "Legacy JWTToken Validator".to_string();
        assert_eq!(
            filter_revoked_rows_by_semantics(
                "Check JWTToken behavior",
                &embedder,
                &qv,
                vec![jwt_revoked],
                None,
            )
            .len(),
            1
        );

        // 5. Numeric-only match (`78`) never solo-admits an FTS hit or bypasses neural 0.835 floor,
        //    while IDF+BM25 blend ranks stronger BM25 above tied IDF and title+rare-code stacks.
        let ns = "ns-blend";
        let rcu = crate::rcu::RcuIndex::new("neural-e5");
        let low_cos = unit_vec_with_cos(0.70);
        let high_cos = unit_vec_with_cos(0.92);
        let query_vec = unit_vec_with_cos(1.0);
        let seed = [
            (
                "ADR-EXIT",
                "Exit Status 78 Contract",
                "Return code 78 when workspace tamper checks trigger.",
                &low_cos,
            ),
            (
                "ADR-BM25-A",
                "Cache Invalidation Policy",
                "General overview mentioning quarantine once in passing.",
                &high_cos,
            ),
            (
                "ADR-BM25-B",
                "Quarantine Recovery Guide",
                "Quarantine isolation and quarantine replay rules for shard recovery.",
                &high_cos,
            ),
            (
                "ADR-TITLE-CODE",
                "Enforce run_seatbelt_guard checks",
                "Require run_seatbelt_guard before invoking child indexers.",
                &high_cos,
            ),
            (
                "ADR-BODY-CODE",
                "General Indexer Notes",
                "Mentions run_seatbelt_guard inside appendix details.",
                &high_cos,
            ),
        ];
        let mut indexed = Vec::new();
        for (i, (uid, title, body, vec_ref)) in seed.iter().enumerate() {
            let n = mk_indexed_node((i + 1) as i64, uid, ns, title, body);
            rcu.upsert_node(None, n.clone(), (*vec_ref).clone(), "2026-01-01T00:00:00Z")
                .expect("upsert");
            indexed.push(n);
        }
        for i in 0..10usize {
            let n = mk_indexed_node(
                (i + 20) as i64,
                &format!("ADR-PAD-{i:02}"),
                ns,
                &format!("Workspace Standard {i}"),
                "Routine governance compliance across active repositories.",
            );
            rcu.upsert_node(None, n, low_cos.clone(), "2026-01-01T00:00:00Z")
                .expect("upsert pad");
        }
        rcu.compact(None).expect("compact");
        let snap = rcu.load_snapshot();

        // Numeric-only (`78`) must not solo-admit or bypass neural cosine floor.
        let num_only = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "random question about 78",
            true,
            &query_vec,
            None,
            &HashSet::new(),
            vec![FtsSearchHit {
                node: indexed[0].clone(),
                bm25_score: -3.0,
            }],
        );
        assert!(num_only.is_empty(), "pure numeric token must not solo-admit OOD hit");

        // Blended IDF+BM25 ranks stronger BM25 (`ADR-BM25-B`) ahead of weaker (`ADR-BM25-A`).
        let blended = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "quarantine recovery",
            true,
            &query_vec,
            None,
            &HashSet::new(),
            vec![
                FtsSearchHit {
                    node: indexed[1].clone(),
                    bm25_score: -1.0,
                },
                FtsSearchHit {
                    node: indexed[2].clone(),
                    bm25_score: -6.0,
                },
            ],
        );
        assert_eq!(blended.first().map(|h| h.node.uid.as_str()), Some("ADR-BM25-B"));

        // Primary title + rare code stacks above body-only rare code even at equal BM25.
        let stacked = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "check run_seatbelt_guard",
            true,
            &query_vec,
            None,
            &HashSet::new(),
            vec![
                FtsSearchHit {
                    node: indexed[4].clone(),
                    bm25_score: -2.0,
                },
                FtsSearchHit {
                    node: indexed[3].clone(),
                    bm25_score: -2.0,
                },
            ],
        );
        assert_eq!(stacked.first().map(|h| h.node.uid.as_str()), Some("ADR-TITLE-CODE"));

        // 6. Chained method/index calls (`pool.acquire().expect()`, `items[0].clone()`) are NOT
        //    misclassified as dotfiles; plain tokens survive query tokenization.
        let mut chain_toks: Vec<(String, bool)> = Vec::new();
        for_each_fts_token(
            "pool.acquire().expect() items[0].clone() read .env",
            true,
            &mut lbuf,
            |t, c, _a, _n| {
                chain_toks.push((t.to_string(), c));
                true
            },
        );
        assert!(chain_toks.iter().any(|(t, c)| t == "expect" && !*c), "chain_toks={chain_toks:?}");
        assert!(chain_toks.iter().any(|(t, c)| t == "clone" && !*c), "chain_toks={chain_toks:?}");
        assert!(chain_toks.iter().any(|(t, c)| t == ".env" && *c), "chain_toks={chain_toks:?}");

        // 7. Emphasized RFC-2119 uppercase words (`MUST`, `NEVER`) and 2-word all-caps prompts
        //    (`STOP NOW`) must NOT bypass the 0.84 semantic floor against lowercase/Title-Case
        //    revoked titles.
        let rfc_revoked = vec![
            mk_revoked("DEC-RFC-1", "Never allow shared sessions", "Old session note."),
            mk_revoked("DEC-RFC-2", "All handlers must validate headers", "Old header note."),
        ];
        assert!(
            filter_revoked_rows_by_semantics(
                "Handlers MUST reject tokens and NEVER skip checks",
                &embedder,
                &qv,
                rfc_revoked.clone(),
                None,
            )
            .is_empty(),
            "uppercase prose emphasis must not case-insensitively bypass semantic floor"
        );
        let stop_revoked = vec![mk_revoked("DEC-STOP", "STOP command deprecation", "Old note.")];
        assert!(
            filter_revoked_rows_by_semantics("STOP NOW", &embedder, &qv, stop_revoked, None)
                .is_empty(),
            "2-word all-caps prompt must suppress bare-acronym bypass"
        );

        // 8. Small corpus (`total_docs < 6`): `"exit 78"` preserves body-only recall.
        let rcu_small = crate::rcu::RcuIndex::new("det");
        let n_exit = mk_indexed_node(
            1,
            "ADR-SMALL-EXIT",
            "ns-small",
            "Tamper Guard Contract",
            "Returns exit status 78 whenever policy tamper checks fire.",
        );
        rcu_small
            .upsert_node(None, n_exit.clone(), vec![0.0; 384], "2026-01-01T00:00:00Z")
            .expect("upsert");
        for i in 2..=3i64 {
            rcu_small
                .upsert_node(
                    None,
                    mk_indexed_node(i, &format!("ADR-S-{i}"), "ns-small", "Other Rule", "Unrelated body."),
                    vec![0.0; 384],
                    "2026-01-01T00:00:00Z",
                )
                .expect("upsert");
        }
        rcu_small.compact(None).expect("compact");
        let small_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &rcu_small.load_snapshot(),
            "ns-small",
            "cloud_llm",
            "exit 78",
            false,
            &[0.0; 384],
            None,
            &HashSet::new(),
            vec![FtsSearchHit {
                node: n_exit,
                bm25_score: -2.0,
            }],
        );
        assert_eq!(small_kept.len(), 1, "2-digit numeric must not regress body-only recall when N < 6");
    }

    #[test]
    fn strong_lexical_neural_rescue_enforces_median_margin_and_sanity_floor() {
        let ns = "ns-stealth-floor";
        let rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        let qv = unit_vec_with_cos(1.0);
        let stealth_node = mk_indexed_node(
            1,
            "ADR-0008",
            ns,
            "Language-agnostic U-Gate v2 and decision head",
            "## Context\n\nHand-maintained Turkish and English trigger lexicons drifted rapidly.\n\n## Decision\n\n1. Ban static natural-language trigger or stop-word lexicons.",
        );
        let title_node = mk_indexed_node(
            2,
            "ADR-TITLE-PAIR",
            ns,
            "PostgreSQL Advisory Webhook Ledger",
            "## Decision\n\nUse transactional locks for billing reconciliation.",
        );
        let dominant_h3_node = mk_indexed_node(
            3,
            "ADR-DOMINANT-H3",
            ns,
            "Six-harness verified Stop-hook transcript synchronization",
            "## Decision\n\n### 3. Format-Aware Watermarking\n\nWatermarking uses byte-offset watermarks and message-index watermarks. Watermarks reset cleanly; watermarking tracks watermarks across watermarks without dropping watermarks or watermarking turns; transcript watermarks and watermarks stay atomic.",
        );
        rcu.upsert_node(None, stealth_node.clone(), unit_vec_with_cos(0.8286), "2026-12-06T00:00:00Z")
            .expect("upsert stealth");
        rcu.upsert_node(None, title_node.clone(), unit_vec_with_cos(0.818), "2026-12-06T00:00:00Z")
            .expect("upsert title");
        rcu.upsert_node(None, dominant_h3_node.clone(), unit_vec_with_cos(0.820), "2026-12-06T00:00:00Z")
            .expect("upsert dom h3");
        for i in 4..=8i64 {
            rcu.upsert_node(
                None,
                mk_indexed_node(i, &format!("ADR-BG-{i}"), ns, "Background Standard", "Routine workspace checks."),
                unit_vec_with_cos(0.76),
                "2026-12-06T00:00:00Z",
            )
            .expect("upsert bg");
        }
        rcu.compact(None).expect("compact");
        let snap = rcu.load_snapshot();
        let empty: HashSet<&str> = HashSet::new();

        // 1. Ultra-rare same-line pair at 0.8286 passes when clearly above corpus median (0.77).
        let stealth_q = "add a small list of common English and Turkish filler words to quickly filter out casual greetings";
        let rescued = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            stealth_q,
            true,
            &qv,
            Some(0.77),
            &empty,
            vec![FtsSearchHit { node: stealth_node.clone(), bm25_score: -3.0 }],
        );
        assert_eq!(rescued.len(), 1, "ultra_rare_same_line_pair above median margin must rescue");

        // 2. Same hit rejected when below median margin (0.8286 - 0.820 = 0.0086 < 0.015).
        let blocked_margin = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            stealth_q,
            true,
            &qv,
            Some(0.820),
            &empty,
            vec![FtsSearchHit { node: stealth_node.clone(), bm25_score: -3.0 }],
        );
        assert!(blocked_margin.is_empty(), "hit without median margin must stay blocked");

        // 3. Multi-token discriminative primary title match rescues at 0.818 vs median 0.77.
        let title_rescued = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "how does postgresql advisory ledger work across invoices",
            true,
            &qv,
            Some(0.77),
            &empty,
            vec![FtsSearchHit { node: title_node.clone(), bm25_score: -2.5 }],
        );
        assert_eq!(title_rescued.len(), 1);

        // 4. Ultra-rare dominant H3 heading rescues at 0.820 vs median 0.77.
        let h3_rescued = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "p6_03_live_uds_hook_gemini_before_and_after_agent_session_json_watermarks_and_egress_wall watermark failed",
            true,
            &qv,
            Some(0.77),
            &empty,
            vec![FtsSearchHit { node: dominant_h3_node, bm25_score: -2.5 }],
        );
        assert_eq!(h3_rescued.len(), 1);

        // 5. Singular + plural query ("watermark watermarks") must not fabricate a same-line pair
        //    from a single occurrence on a low-tf body line.
        let single_occ = mk_indexed_node(
            99,
            "ADR-SINGLE-OCC",
            ns,
            "Unrelated Policy",
            "Mentions watermarking once in passing.",
        );
        rcu.upsert_node(None, single_occ.clone(), unit_vec_with_cos(0.820), "2026-12-06T00:00:00Z")
            .expect("upsert single");
        // 6. Below 0.805 floor (0.79) must stay blocked even with ultra_rare_same_line_pair.
        let below_floor_node = mk_indexed_node(
            100,
            "ADR-LOW-FLOOR",
            ns,
            "Low Floor Node",
            "Combines Turkish and English stopword rules on one line.",
        );
        rcu.upsert_node(
            None,
            below_floor_node.clone(),
            unit_vec_with_cos(0.790),
            "2026-12-06T00:00:00Z",
        )
        .expect("upsert below floor");
        // 7. Single-title token or decoupled high-DF heading + unrelated rare body token must NOT
        //    qualify for strong-lexical rescue.
        let decoupled_heading = mk_indexed_node(
            101,
            "ADR-DECOUPLED",
            ns,
            "Standard Policy",
            "### Standard Policy\n\nstandard standard standard standard standard standard standard standard standard standard.\nMentions rarestem once.",
        );
        rcu.upsert_node(
            None,
            decoupled_heading.clone(),
            unit_vec_with_cos(0.820),
            "2026-12-06T00:00:00Z",
        )
        .expect("upsert decoupled");
        let snap2 = rcu.load_snapshot();

        // Fail-closed when `vec_bg_median` is `None` (IVF) or non-finite (`NEG_INFINITY`).
        for bad_med in [None, Some(f32::NEG_INFINITY), Some(f32::NAN)] {
            let blocked_med = filter_fts_hits_by_corpus_idf_and_semantics(
                &snap2,
                ns,
                "cloud_llm",
                stealth_q,
                true,
                &qv,
                bad_med,
                &empty,
                vec![FtsSearchHit { node: stealth_node.clone(), bm25_score: -3.0 }],
            );
            assert!(
                blocked_med.is_empty(),
                "strong-lexical rescue must fail closed for vec_bg_median={bad_med:?}"
            );
        }

        let blocked_floor = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap2,
            ns,
            "cloud_llm",
            stealth_q,
            true,
            &qv,
            Some(0.70),
            &empty,
            vec![FtsSearchHit { node: below_floor_node, bm25_score: -3.0 }],
        );
        assert!(blocked_floor.is_empty(), "sim=0.79 < 0.805 must stay blocked");

        let blocked_single_title = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap2,
            ns,
            "cloud_llm",
            "tell me about postgresql architecture across billing",
            true,
            &qv,
            Some(0.77),
            &empty,
            vec![FtsSearchHit { node: title_node.clone(), bm25_score: -2.5 }],
        );
        assert!(
            blocked_single_title.is_empty(),
            "single specific title token (1 < 2) must not trigger strong-lexical rescue"
        );

        let blocked_decoupled = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap2,
            ns,
            "cloud_llm",
            "check standard policy rarestem guidance today",
            true,
            &qv,
            Some(0.77),
            &empty,
            vec![FtsSearchHit { node: decoupled_heading, bm25_score: -2.5 }],
        );
        assert!(
            blocked_decoupled.is_empty(),
            "non-ultra-rare heading + unrelated ultra-rare body token must not rescue"
        );

        let no_fake_pair = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap2,
            ns,
            "cloud_llm",
            "random unrelated words checking watermark watermarks formatting today",
            true,
            &qv,
            Some(0.77),
            &empty,
            vec![FtsSearchHit { node: single_occ, bm25_score: -1.0 }],
        );
        assert!(
            no_fake_pair.is_empty(),
            "singular+plural query must not fabricate ultra_rare_same_line_pair from one word"
        );

        // Cold-start `< 6` docs must never engage strong-lexical rescue.
        let small_rcu = crate::rcu::RcuIndex::new("multilingual-e5-small-v1-candle-f16");
        for i in 1..=3usize {
            let n = mk_indexed_node(
                i as i64,
                &format!("ADR-S{i}"),
                "ns-small",
                &format!("Small Node {i}"),
                "General baseline.",
            );
            small_rcu
                .upsert_node(None, n, unit_vec_with_cos(0.77), "2026-12-06T00:00:00Z")
                .expect("small upsert");
        }
        let small_target = mk_indexed_node(
            4,
            "ADR-SMALL-RESCUE",
            "ns-small",
            "PostgreSQL Advisory Ledger",
            "Strict advisory locks.",
        );
        small_rcu
            .upsert_node(None, small_target.clone(), unit_vec_with_cos(0.818), "2026-12-06T00:00:00Z")
            .expect("small target");
        small_rcu.compact(None).expect("compact small");
        let small_snap = small_rcu.load_snapshot();
        let blocked_small = filter_fts_hits_by_corpus_idf_and_semantics(
            &small_snap,
            "ns-small",
            "cloud_llm",
            "how does postgresql advisory ledger work",
            true,
            &qv,
            Some(0.77),
            &empty,
            vec![FtsSearchHit { node: small_target, bm25_score: -3.0 }],
        );
        assert!(
            blocked_small.is_empty(),
            "total_docs < 6 must never engage strong-lexical rescue"
        );

        // Homogeneous high-DF fallback must reject purely morphological matches (`formatting`/`compiler`).
        let homo_rcu = crate::rcu::RcuIndex::new("det");
        for i in 1..=6usize {
            let n = mk_indexed_node(
                i as i64,
                &format!("ADR-H{i}"),
                "ns-homo",
                "Format Compile Guide",
                "Always format and compile code cleanly.",
            );
            homo_rcu
                .upsert_node(None, n, vec![0.0; crate::tensor::E5_HIDDEN_SIZE], "2026-12-06T00:00:00Z")
                .expect("homo upsert");
        }
        homo_rcu.compact(None).expect("compact homo");
        let homo_snap = homo_rcu.load_snapshot();
        let homo_node = homo_snap.nodes[0].clone();
        let homo_hits = filter_fts_hits_by_corpus_idf_and_semantics(
            &homo_snap,
            "ns-homo",
            "cloud_llm",
            "formatting compiler",
            false,
            &[0.0; crate::tensor::E5_HIDDEN_SIZE],
            None,
            &empty,
            vec![FtsSearchHit { node: homo_node, bm25_score: -1.0 }],
        );
        assert!(
            homo_hits.is_empty(),
            "homogeneous fallback must require exact matches, rejecting high-DF morph collisions"
        );
    }

    #[test]
    fn cargo_test_failure_prompt_ranks_adr0016_first_and_diacritics_match_end_to_end() {
        use crate::db::{ApprovalAttestation, SqlitePool, insert_node_attested};
        use crate::schema::NewNode;

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ns-e2e-fts";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "test".to_string(),
        };
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("repo root");
        let adr_files = [
            ("ADR-0016", "docs/adr/ADR-0016-six-harness-verified-stop-transcript-sync.md"),
            ("ADR-0018", "docs/adr/ADR-0018-managed-lock-profile-and-customization-lifecycle.md"),
            ("ADR-0026", "docs/adr/ADR-0026-curated-per-runner-srt-egress-allowlist.md"),
            ("ADR-0005", "docs/adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md"),
            ("ADR-0006", "docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md"),
            ("ADR-0008", "docs/adr/ADR-0008-language-agnostic-ugate-e5-decision-head.md"),
            ("ADR-0009", "docs/adr/ADR-0009-schema-v5-shadow-buffer-and-atomic-supersedes.md"),
            ("ADR-0013", "docs/adr/ADR-0013-governed-scip-egress-sensitivity.md"),
        ];
        let rcu = crate::rcu::RcuIndex::new("det");
        for (uid, rel) in adr_files {
            let raw = std::fs::read_to_string(repo_root.join(rel)).expect("read adr");
            let title = raw
                .lines()
                .find_map(|l| l.strip_prefix("title:"))
                .map(|t| t.trim().trim_matches('"').to_string())
                .unwrap_or_else(|| uid.to_string());
            let rec = insert_node_attested(
                &conn,
                &NewNode {
                    uid: uid.to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: title.clone(),
                    body: raw.clone(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some("det".to_string()),
                    valid_from: "2026-12-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert adr");
            rcu.upsert_node(
                None,
                IndexedNode {
                    rowid_id: rec.rowid_id,
                    uid: rec.uid,
                    namespace: rec.namespace,
                    node_type: rec.node_type,
                    title: rec.title,
                    body: rec.body,
                    reversibility: rec.reversibility,
                    epistemic_status: rec.epistemic_status,
                    stage_status: rec.stage_status,
                    sensitivity: rec.sensitivity,
                    model_id: rec.model_id,
                    wal_seq: rec.wal_seq.max(0) as u64,
                    valid_from: rec.valid_from,
                    review_horizon_days: rec.review_horizon_days,
                },
                vec![0.0; crate::tensor::E5_HIDDEN_SIZE],
                "2026-12-01T00:00:00Z",
            )
            .expect("upsert rcu");
        }
        // Seed a multilingual diacritic ADR to verify ASCII-query FTS5 + Rust filter parity.
        let tr_rec = insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-TR-SEC".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Decision,
                title: "Güvensiz Şifre ve Önbellek Düğüm İzolasyonu".to_string(),
                body: "Yazılım içinde şifre düğümleri şifreli önbellek katmanında tutulur.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Public),
                model_id: Some("det".to_string()),
                valid_from: "2026-12-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-01T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("insert tr");
        rcu.upsert_node(
            None,
            IndexedNode {
                rowid_id: tr_rec.rowid_id,
                uid: tr_rec.uid,
                namespace: tr_rec.namespace,
                node_type: tr_rec.node_type,
                title: tr_rec.title,
                body: tr_rec.body,
                reversibility: tr_rec.reversibility,
                epistemic_status: tr_rec.epistemic_status,
                stage_status: tr_rec.stage_status,
                sensitivity: tr_rec.sensitivity,
                model_id: tr_rec.model_id,
                wal_seq: tr_rec.wal_seq.max(0) as u64,
                valid_from: tr_rec.valid_from,
                review_horizon_days: tr_rec.review_horizon_days,
            },
            vec![0.0; crate::tensor::E5_HIDDEN_SIZE],
            "2026-12-01T00:00:00Z",
        )
        .expect("upsert tr");
        rcu.compact(None).expect("compact");
        let snap = rcu.load_snapshot();

        // 1. Raw `cargo test` failure prompt must rank ADR-0016 #1 ahead of ADR-0026 / ADR-0018.
        let fail_prompt = "test p6_03_live_uds_hook_gemini_before_and_after_agent_session_json_watermarks_and_egress_wall ... FAILED\nthread panicked at crates/cortex-cli/tests/ep07_gemini_cli_and_md_prose_integration.rs:674: watermark must equal messages.len() == 2";
        let raw_hits = super::super::fts5_joined_search(&conn, ns, fail_prompt, "cloud_llm", 16)
            .expect("fts5 search");
        let kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            fail_prompt,
            false,
            &[0.0; crate::tensor::E5_HIDDEN_SIZE],
            None,
            &HashSet::new(),
            raw_hits,
        );
        assert_eq!(
            kept.first().map(|h| h.node.uid.as_str()),
            Some("ADR-0016"),
            "raw cargo test failure prompt must rank ADR-0016 #1, got {:?}",
            kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
        );

        // 2. ASCII query against Turkish diacritic ADR passes both FTS5 and Rust IDF filter.
        let tr_q = "guvensiz sifre icinde dugum onbellek yazilim";
        let tr_raw = super::super::fts5_joined_search(&conn, ns, tr_q, "cloud_llm", 16)
            .expect("tr fts5");
        let tr_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            tr_q,
            false,
            &[0.0; crate::tensor::E5_HIDDEN_SIZE],
            None,
            &HashSet::new(),
            tr_raw,
        );
        assert_eq!(
            tr_kept.first().map(|h| h.node.uid.as_str()),
            Some("ADR-TR-SEC"),
            "ASCII Turkish query must recall ADR-TR-SEC"
        );

        // 2b. Turkish dotless-`ı` query (`yazılım`) matches ASCII-spelled docs (`yazilim`) in FTS5.
        let ascii_rec = insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-TR-ASCII-DOC".to_string(),
                namespace: ns.to_string(),
                node_type: NodeType::Decision,
                title: "Yazilim Kurallari".to_string(),
                body: "Tum yazilim paketleri denetlenir.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Public),
                model_id: Some("det".to_string()),
                valid_from: "2026-12-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-01T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("insert ascii doc");
        let dotless_hits = super::super::fts5_joined_search(&conn, ns, "yazılım", "cloud_llm", 16)
            .expect("dotless fts5");
        assert!(
            dotless_hits.iter().any(|h| h.node.uid == ascii_rec.uid),
            "Turkish dotless-ı query `yazılım` must also retrieve ASCII `yazilim` doc in FTS5"
        );

        // 3. Oversized stack trace stays bounded cleanly in sanitize_fts5_query and executes safely.
        let giant_log: String = (0..200)
            .map(|i| format!("frame_alpha_beta_gamma_{i} token{i} extra_long_symbol_name_{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let sanitized = super::super::sanitize_fts5_query(&giant_log).expect("sanitized");
        let term_count = sanitized.split(" OR ").count();
        assert!(
            term_count <= 64,
            "sanitize_fts5_query must cap FTS5 OR terms at 64, got {term_count}"
        );
        assert!(
            super::super::fts5_joined_search(&conn, ns, &giant_log, "cloud_llm", 8).is_ok(),
            "capped FTS5 query must execute cleanly"
        );
    }

    #[test]
    fn zero_df_unseen_tokens_preserve_homogeneous_fallback_and_moderate_code_conjunction() {
        let ns = "ws:payments-platform";
        // Build a 10-ADR user-project corpus where `pg_pool` (60% DF), `stripe_webhook` (50% DF),
        // and `idempotency` (50% DF) are all repo-common (> 40% DF), yet only ADR-PAY-01 combines
        // `pg_pool` + `stripe_webhook` + `idempotency`.
        let mut nodes = Vec::new();
        let make_emb = |sim_x: f32| {
            let sim_y = (1.0 - sim_x * sim_x).max(0.0).sqrt();
            let mut emb = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
            emb[0] = sim_x;
            emb[1] = sim_y;
            emb
        };
        let make_node = |idx: i64, uid: &str, title: &str, body: &str| IndexedNode {
            rowid_id: idx,
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Public,
            model_id: "stub-neural-e5".to_string(),
            wal_seq: idx as u64,
            valid_from: "2026-12-01".to_string(),
            review_horizon_days: 180,
        };
        let rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        let pay_node = make_node(
            1,
            "ADR-PAY-01",
            "Payment Ledger Invariants",
            "Use pg_pool transactions with stripe_webhook verification and idempotency keys.",
        );
        rcu.upsert_node(None, pay_node.clone(), make_emb(0.82), "2026-12-01T00:00:00Z")
            .unwrap();
        nodes.push(pay_node);
        for i in 2..=6 {
            let n = make_node(
                i,
                &format!("ADR-DB-0{i}"),
                &format!("Database Pool Policy {i}"),
                "Configure pg_pool timeouts and read-replica routing for background jobs.",
            );
            rcu.upsert_node(None, n.clone(), make_emb(0.78), "2026-12-01T00:00:00Z")
                .unwrap();
            nodes.push(n);
        }
        for i in 7..=10 {
            let n = make_node(
                i,
                &format!("ADR-HOOK-{i}"),
                &format!("Webhook Delivery Retry {i}"),
                "Handle stripe_webhook retries with idempotency ledger dedup.",
            );
            rcu.upsert_node(None, n.clone(), make_emb(0.78), "2026-12-01T00:00:00Z")
                .unwrap();
            nodes.push(n);
        }
        let snap = rcu.load_snapshot();
        let mut qv = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
        qv[0] = 1.0;
        let bg_median = Some(0.78f32);
        let raw_hits: Vec<FtsSearchHit> = nodes
            .iter()
            .map(|n| FtsSearchHit {
                node: n.clone(),
                bm25_score: -1.0,
            })
            .collect();

        // 1. Cross-lingual query with unseen Turkish prose (`df == 0`) + two moderate-DF repo code
        //    tokens (`pg_pool` 60% DF, `stripe_webhook` 50% DF) must recall ADR-PAY-01 cleanly.
        let tr_q = "pg_pool ve stripe_webhook kontrolü nasıl çalışır";
        let tr_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            tr_q,
            true,
            &qv,
            bg_median,
            &HashSet::new(),
            raw_hits.clone(),
        );
        assert_eq!(
            tr_kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-PAY-01"],
            "multi-code conjunction must isolate ADR-PAY-01 despite unseen Turkish words"
        );

        // 2. Single moderate-DF code token paired with unseen OOD words must NOT admit.
        let single_code_q = "React useEffect hydration mismatch pg_pool";
        let single_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            single_code_q,
            true,
            &qv,
            bg_median,
            &HashSet::new(),
            raw_hits.clone(),
        );
        assert!(
            single_kept.is_empty(),
            "single high-DF code token with OOD prose must abstain, got {:?}",
            single_kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
        );

        // 3. Moderate-DF code conjunction with sub-floor neural cosine (`0.79 < 0.805`) must fail
        //    closed under neural E5 (never bypass semantic sanity gating).
        let low_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for n in &nodes {
            low_rcu
                .upsert_node(None, n.clone(), make_emb(0.79), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let low_snap = low_rcu.load_snapshot();
        let low_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &low_snap,
            ns,
            "cloud_llm",
            tr_q,
            true,
            &qv,
            Some(0.76),
            &HashSet::new(),
            raw_hits.clone(),
        );
        assert!(
            low_kept.is_empty(),
            "sub-0.805 neural cosine must still reject moderate-code conjunction"
        );

        // 4. OOD query with two generic prose words and four unseen words must NOT trigger
        //    homogeneous_majority_match (`total_len4_query` still counts unseen >=4-char words).
        let ood_q = "React useEffect hydration mismatch webhook ledger";
        let ood_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            ood_q,
            true,
            &qv,
            bg_median,
            &HashSet::new(),
            raw_hits.clone(),
        );
        assert!(
            ood_kept.is_empty(),
            "OOD prose with 2 high-DF words must abstain, got {:?}",
            ood_kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
        );

        // 5. Monotonicity: pairing a moderate-DF code token (`pg_pool` 60%) with a RARER
        //    discriminative domain token (`transactions` 10% DF) or rarer code token must STILL
        //    admit under neural `0.82 < 0.835` and `long_prose_query`.
        let mono_q = "pg_pool ve transactions kontrolü nasıl çalışır";
        let mono_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            mono_q,
            true,
            &qv,
            bg_median,
            &HashSet::new(),
            raw_hits.clone(),
        );
        assert_eq!(
            mono_kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-PAY-01"],
            "rarer discriminative domain token paired with moderate-DF code must stay monotonic"
        );

        // 6. Non-selective joint co-occurrence (`> 30%` joint DF: `stripe_webhook` + `idempotency`
        //    co-occur in 5/10 = 50% of docs) must NOT trigger selective_code_conjunction even
        //    offline (`is_neural_e5 == false`), and same-concept pairs (`stripe_webhook webhook`)
        //    must never fabricate a 2-token conjunction.
        let non_selective_q = "stripe_webhook ve idempotency kontrolü nasıl çalışır";
        let non_selective_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            non_selective_q,
            false,
            &qv,
            bg_median,
            &HashSet::new(),
            raw_hits.clone(),
        );
        assert!(
            non_selective_kept.is_empty(),
            "50% joint-DF pair must not bypass selective <=30% conjunction gate: {:?}",
            non_selective_kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
        );
        // Under neural `sim = 0.82 < 0.835` (where ADR-PAY-01 has `stripe_webhook` + `webhook` in
        // body only), same-concept compound+segment and CamelCase+plural pairs must NOT fabricate
        // a selective_code_conjunction rescue.
        let mut sc_nodes = nodes.clone();
        for n in &mut sc_nodes[..5] {
            n.body.push_str(" WebSocket");
        }
        sc_nodes[0].body.push_str(" webhook websockets");
        let sc_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for (idx, n) in sc_nodes.iter().enumerate() {
            let sim_x = if idx == 0 { 0.82 } else { 0.78 };
            sc_rcu
                .upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let sc_snap = sc_rcu.load_snapshot();
        let sc_hits: Vec<FtsSearchHit> = sc_nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.0 })
            .collect();
        for same_concept_q in [
            "stripe_webhook webhook kontrolü nasıl çalışır",
            "WebSocket websockets kontrolü nasıl çalışır",
        ] {
            let same_concept_kept = filter_fts_hits_by_corpus_idf_and_semantics(
                &sc_snap,
                ns,
                "cloud_llm",
                same_concept_q,
                true,
                &qv,
                bg_median,
                &HashSet::new(),
                sc_hits.clone(),
            );
            assert!(
                same_concept_kept.is_empty(),
                "same-concept pair `{same_concept_q}` must not fabricate a conjunction: {:?}",
                same_concept_kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
            );
        }

        // 7. Short 3-char code token (`k8s`) + discriminative >=6-char domain token (`transactions`)
        //    must not be dropped by the early-return guard.
        let short_code_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        let mut short_nodes = nodes.clone();
        for (idx, n) in short_nodes.iter_mut().enumerate() {
            if idx < 6 {
                n.body.push_str(" k8s cluster");
            }
            let sim_x = if idx == 0 { 0.82 } else { 0.78 };
            short_code_rcu
                .upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let short_snap = short_code_rcu.load_snapshot();
        let short_hits: Vec<FtsSearchHit> = short_nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.0 })
            .collect();
        let short_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &short_snap,
            ns,
            "cloud_llm",
            "k8s transactions",
            true,
            &qv,
            bg_median,
            &HashSet::new(),
            short_hits,
        );
        assert_eq!(
            short_kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-PAY-01"],
            "3-char code token + discriminative domain token must not hit early return"
        );

        // 8. Ranking monotonicity: superset matching `{pg_pool, stripe_webhook, transactions}` must
        //    strictly outrank subset matching only `{pg_pool, stripe_webhook}` (no 4.5x inversion),
        //    and unseen wrong-stack code tokens (`MySQL`) must block `homogeneous_majority_match`.
        let sup_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        let mut sup_nodes = nodes.clone();
        sup_nodes[1].body = "Use pg_pool with stripe_webhook delivery.".to_string(); // subset
        for (idx, n) in sup_nodes.iter().enumerate() {
            let sim_x = if idx <= 1 { 0.85 } else { 0.78 };
            sup_rcu
                .upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let sup_snap = sup_rcu.load_snapshot();
        let sup_hits: Vec<FtsSearchHit> = sup_nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.0 })
            .collect();
        let sup_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &sup_snap,
            ns,
            "cloud_llm",
            "pg_pool stripe_webhook transactions",
            true,
            &qv,
            bg_median,
            &HashSet::new(),
            sup_hits,
        );
        assert_eq!(
            sup_kept.first().map(|h| h.node.uid.as_str()),
            Some("ADR-PAY-01"),
            "superset doc matching discriminative token must rank ahead of subset doc"
        );

        // Wrong-stack unseen CamelCase code token (`MySQL`) + common title words must abstain.
        let wrong_stack = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "MySQL database pool policy",
            false,
            &qv,
            bg_median,
            &HashSet::new(),
            raw_hits,
        );
        assert!(
            wrong_stack.is_empty(),
            "unseen wrong-stack code token must block homogeneous_majority_match: {:?}",
            wrong_stack.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
        );
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn compound_snake_case_single_synthetic_subtoken_does_not_hijack_short_doc_bm25() {
        let ns = "ws:commerce-api";
        let make_emb = |sim_x: f32| {
            let sim_y = (1.0 - sim_x * sim_x).max(0.0).sqrt();
            let mut emb = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
            emb[0] = sim_x;
            emb[1] = sim_y;
            emb
        };
        let make_node = |idx: i64, uid: &str, title: &str, body: &str| IndexedNode {
            rowid_id: idx,
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Public,
            model_id: "stub-neural-e5".to_string(),
            wal_seq: idx as u64,
            valid_from: "2026-12-01".to_string(),
            review_horizon_days: 180,
        };
        let rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        let mut nodes = Vec::new();
        // Short unrelated summary matching ONLY one rare synthetic sub-token (`refund` or `stripe`
        // — here `stripe` appears in 2/10 docs = 20% DF, while `refund` appears in 6/10 = 60% DF).
        let decoy = make_node(
            1,
            "DEC-SHORT-DECOY",
            "Legacy Billing Export",
            "Export stripe CSV files nightly.",
        );
        // Full target ADR matching BOTH `stripe` AND `refund` (plus `process`).
        let target = make_node(
            2,
            "ADR-REFUND-01",
            "Idempotent Payment Reconciliation",
            "Always execute stripe refund ledger mutations inside serializable transactions during process execution.",
        );
        // Legitimate ADR matching a single corpus-present sub-token (`waterfill`, unique 1/10 DF)
        // when the other segments of `render_waterfill_slots` are absent from the corpus.
        let single_sub_target = make_node(
            3,
            "ADR-BUDGET-01",
            "Context Envelope Budgeting",
            "Allocate clause quotas using max-min waterfill fairness across active records.",
        );
        for (n, sim_x) in [(&decoy, 0.85f32), (&target, 0.85), (&single_sub_target, 0.85)] {
            rcu.upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
            nodes.push(n.clone());
        }
        for i in 4..=10 {
            let body = if i <= 6 {
                "Log refund status and process queue retries cleanly."
            } else if i == 7 {
                "Coordinate process worker lifecycles cleanly."
            } else {
                "Enforce TLS certificate rotation across ingress gateways."
            };
            let n = make_node(
                i,
                &format!("ADR-FILLER-{i}"),
                &format!("Order Processing Policy {i}"),
                body,
            );
            rcu.upsert_node(None, n.clone(), make_emb(0.76), "2026-12-01T00:00:00Z")
                .unwrap();
            nodes.push(n);
        }
        let snap = rcu.load_snapshot();
        let mut qv = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
        qv[0] = 1.0;

        // Give the short decoy a much stronger SQLite BM25 score (`-6.0` vs `-1.2`) to mirror
        // short-document BM25 length normalization.
        let hits: Vec<FtsSearchHit> = nodes
            .iter()
            .map(|n| FtsSearchHit {
                node: n.clone(),
                bm25_score: if n.uid == "DEC-SHORT-DECOY" { -6.0 } else { -1.2 },
            })
            .collect();

        // 1. Unseen 3-segment `process_stripe_refund`: decoy matches only `stripe` (1/3 seen
        //    sub-tokens, body-only) while target matches `process` + `stripe` + `refund` -> target
        //    must rank #1 even when decoy has 5x stronger BM25 and vector membership.
        let mut vec_set = HashSet::new();
        vec_set.insert("DEC-SHORT-DECOY");
        vec_set.insert("ADR-REFUND-01");
        let kept_with_vec = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "process_stripe_refund",
            true,
            &qv,
            Some(0.76),
            &vec_set,
            hits.clone(),
        );
        assert_eq!(
            kept_with_vec.first().map(|h| h.node.uid.as_str()),
            Some("ADR-REFUND-01"),
            "multi-subtoken target must outrank short-doc single-subtoken decoy: {:?}",
            kept_with_vec.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
        );

        // Without vector confirmation, body-only single-subtoken decoy is dropped completely.
        let kept_no_vec = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "process_stripe_refund",
            false,
            &qv,
            Some(0.76),
            &HashSet::new(),
            hits.clone(),
        );
        assert_eq!(
            kept_no_vec.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-REFUND-01"],
            "single-subtoken body-only decoy must be rejected without vector/title confirmation"
        );

        // 2. When only ONE sub-token of an unseen compound identifier exists in the corpus
        //    (`waterfill` in `render_waterfill_slots`), the single-subtoken guard must NOT drop it.
        let single_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "render_waterfill_slots",
            false,
            &qv,
            Some(0.76),
            &HashSet::new(),
            hits.clone(),
        );
        assert_eq!(
            single_kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-BUDGET-01"],
            "sole corpus-present sub-token of unseen compound identifier must still be recalled"
        );

        // 3. Standalone segment override (`process_stripe_refund refund`) and stop-word prefix
        //    (`the process_stripe_refund`) must still drop body-only decoy and rank target #1.
        let mut sw_nodes = nodes.clone();
        for n in &mut sw_nodes {
            n.body.insert_str(0, "the ");
        }
        let sw_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for (idx, n) in sw_nodes.iter().enumerate() {
            let sim_x = if idx < 3 { 0.85 } else { 0.76 };
            sw_rcu
                .upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let sw_snap = sw_rcu.load_snapshot();
        let sw_hits: Vec<FtsSearchHit> = sw_nodes
            .into_iter()
            .map(|node| {
                let bm25 = if node.uid == "DEC-SHORT-DECOY" { -6.0 } else { -1.2 };
                FtsSearchHit { node, bm25_score: bm25 }
            })
            .collect();
        for q in ["process_stripe_refund refund", "the process_stripe_refund"] {
            let kept = filter_fts_hits_by_corpus_idf_and_semantics(
                &sw_snap,
                ns,
                "cloud_llm",
                q,
                true,
                &qv,
                Some(0.76),
                &vec_set,
                sw_hits.clone(),
            );
            assert_eq!(
                kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
                vec!["ADR-REFUND-01"],
                "query `{q}` must drop body-only decoy even with vec membership and strong BM25"
            );
        }

        // 4. Per-parent dominance safety: legitimate sole target `ADR-BUDGET-01` (`waterfill`)
        //    must NEVER be dropped or demoted by (a) an unrelated filler matching disjoint
        //    sub-tokens `{render, slots}`, (b) a prose wrapper (`render_waterfill_slots policy`),
        //    or (c) an explicit UID peer (`DEC-9 render_waterfill_slots`), and with a title
        //    match must also outrank disjoint peers on `explain render_waterfill_slots policy`.
        let mut rw_nodes = nodes.clone();
        rw_nodes[3].body = "Render preview templates into layout slots with policy checks.".to_string();
        rw_nodes[4].body = "Render preview templates with policy checks.".to_string();
        for n in &mut rw_nodes[5..10] {
            n.body.push_str(" Layout slots policy active.");
        }
        rw_nodes[9].uid = "DEC-9".to_string();
        rw_nodes[0].body.push_str(" policy.");
        rw_nodes[1].body.push_str(" policy.");
        let rw_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for (idx, n) in rw_nodes.iter().enumerate() {
            let sim_x = if idx == 2 || idx == 3 || idx == 9 { 0.85 } else { 0.76 };
            rw_rcu
                .upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let rw_snap = rw_rcu.load_snapshot();
        let rw_hits: Vec<FtsSearchHit> = rw_nodes
            .iter()
            .cloned()
            .map(|node| FtsSearchHit { node, bm25_score: -1.5 })
            .collect();
        for q in [
            "render_waterfill_slots",
            "render_waterfill_slots policy",
            "DEC-9 render_waterfill_slots",
        ] {
            let rw_kept = filter_fts_hits_by_corpus_idf_and_semantics(
                &rw_snap,
                ns,
                "cloud_llm",
                q,
                true,
                &qv,
                Some(0.76),
                &HashSet::new(),
                rw_hits.clone(),
            );
            assert!(
                rw_kept.iter().any(|h| h.node.uid == "ADR-BUDGET-01"),
                "query `{q}` must preserve ADR-BUDGET-01 against disjoint/UID peers: {:?}",
                rw_kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
            );
        }
        // Even with `"Waterfill"` in title under `explain render_waterfill_slots policy`,
        // ADR-BUDGET-01 must outrank unrelated body-only disjoint peer ADR-FILLER-4.
        let mut rwt_nodes = rw_nodes;
        rwt_nodes[2].title = "Waterfill Context Envelope Budgeting".to_string();
        let rwt_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for (idx, n) in rwt_nodes.iter().enumerate() {
            let sim_x = if idx == 2 || idx == 3 { 0.85 } else { 0.76 };
            rwt_rcu
                .upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let rwt_snap = rwt_rcu.load_snapshot();
        let rwt_hits: Vec<FtsSearchHit> = rwt_nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.5 })
            .collect();
        let rwt_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &rwt_snap,
            ns,
            "cloud_llm",
            "explain render_waterfill_slots policy",
            true,
            &qv,
            Some(0.76),
            &HashSet::new(),
            rwt_hits,
        );
        assert_eq!(
            rwt_kept.first().map(|h| h.node.uid.as_str()),
            Some("ADR-BUDGET-01"),
            "title-matched ADR-BUDGET-01 must rank #1 over disjoint peer on long query: {:?}",
            rwt_kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
        );

        // 5. High-DF glue segments (`with` at 50% DF for 4-char, `handle` at 70% DF for 6-char)
        //    must not let a decoy matching `glue + stripe` drop/demote a target matching `stripe`.
        let mut gl_nodes = Vec::new();
        let gl_target = make_node(1, "ADR-STRIPE-CORE", "Stripe Gateway", "Verify stripe signatures.");
        let gl_decoy = make_node(2, "DEC-WITH-NOISE", "CSV Helper", "Export CSV with handle stripe columns.");
        gl_nodes.push(gl_target);
        gl_nodes.push(gl_decoy);
        for i in 3..=10 {
            let body = if i <= 6 {
                "Run background tasks with handle structured logs."
            } else if i <= 8 {
                "Run background tasks handle retries."
            } else {
                "Rotate signing keys quarterly."
            };
            gl_nodes.push(make_node(i, &format!("ADR-OPS-{i}"), &format!("Ops Policy {i}"), body));
        }
        let gl_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for n in &gl_nodes {
            gl_rcu
                .upsert_node(None, n.clone(), make_emb(0.85), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let gl_snap = gl_rcu.load_snapshot();
        let gl_hits: Vec<FtsSearchHit> = gl_nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.5 })
            .collect();
        for q in ["with_stripe_nonexistent", "handle_stripe_nonexistent"] {
            let gl_kept = filter_fts_hits_by_corpus_idf_and_semantics(
                &gl_snap,
                ns,
                "cloud_llm",
                q,
                false,
                &qv,
                Some(0.76),
                &HashSet::new(),
                gl_hits.clone(),
            );
            assert!(
                gl_kept.iter().any(|h| h.node.uid == "ADR-STRIPE-CORE"),
                "high-DF glue segment in `{q}` must not drop target matching `stripe`: {:?}",
                gl_kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
            );
        }

        // 6. 20-doc fixture where decoy has `is_ultra_rare_df` (`2/20 = 10%`), `body_tf = 15`,
        //    `bm25 = -6.0`, `in_vec = true`, AND `policy` is in 16/20 (80% DF), while target's
        //    second sub-token `refund` has 10/20 = 50% DF (non-discriminative `> 40%`, informative
        //    sibling `<= 50%`): body-only decoy is dropped even on `"process_stripe_refund policy"`,
        //    and title-matched decoy STILL loses rank #1 to multi-subtoken `ADR-REFUND-01`.
        let mut nodes20 = Vec::new();
        let stripe_repeat = "stripe ".repeat(15);
        let body_decoy = make_node(1, "DEC-BODY-DECOY", "Nightly Billing Export", &format!("Export {stripe_repeat}CSV policy nightly."));
        let title_decoy = make_node(2, "DEC-TITLE-DECOY", "Stripe Export Format", &format!("Format {stripe_repeat}CSV policy columns."));
        let target20 = make_node(3, "ADR-REFUND-01", "Payment Reconciliation", "Handle stripe refund ledger policy updates.");
        nodes20.push(body_decoy);
        nodes20.push(title_decoy);
        nodes20.push(target20);
        for i in 4..=20 {
            let body = if i <= 12 {
                "Track refund ledger audit policy checkpoints."
            } else if i <= 16 {
                "Enforce TLS rotation policy across ingress proxies."
            } else {
                "Enforce TLS rotation across ingress proxies."
            };
            nodes20.push(make_node(i, &format!("ADR-GEN-{i}"), &format!("Service Policy {i}"), body));
        }
        // Test body-only decoy first (remove title_decoy so `stripe` DF = 2/20 = 10% ultra-rare).
        let mut nodes_body = nodes20.clone();
        nodes_body[1].title = "Unrelated Export".to_string();
        nodes_body[1].body = "Archive CSV policy files quarterly.".to_string();
        for n in &mut nodes_body {
            n.body.push_str(" TypeScript");
        }
        // Also seed a seen compound parent `verify_ledger_policy` (`df = 2/20`) whose standalone
        // segment `ledger` has `df = 10/20 = 50%` (non-discriminative, informative sibling).
        nodes_body[0].body.push_str(" ledger");
        nodes_body[3].body.push_str(" verify_ledger_policy");
        nodes_body[4].body = "Track refund audit policy checkpoints verify_ledger_policy TypeScript.".to_string();
        let rcu_body = crate::rcu::RcuIndex::new("stub-neural-e5");
        for n in &nodes_body {
            rcu_body
                .upsert_node(None, n.clone(), make_emb(0.85), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let snap_body = rcu_body.load_snapshot();
        let hits_body: Vec<FtsSearchHit> = nodes_body
            .into_iter()
            .map(|node| {
                let bm25 = if node.uid == "DEC-BODY-DECOY" { -6.0 } else { -1.2 };
                FtsSearchHit { node, bm25_score: bm25 }
            })
            .collect();
        let mut vec20 = HashSet::new();
        vec20.insert("DEC-BODY-DECOY");
        vec20.insert("DEC-TITLE-DECOY");
        vec20.insert("ADR-REFUND-01");
        for q in [
            "process_stripe_refund",
            "process_stripe_refund policy",
            "TypeScript process_stripe_refund",
        ] {
            let kept_body20 = filter_fts_hits_by_corpus_idf_and_semantics(
                &snap_body,
                ns,
                "cloud_llm",
                q,
                true,
                &qv,
                Some(0.76),
                &vec20,
                hits_body.clone(),
            );
            assert_eq!(
                kept_body20.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
                vec!["ADR-REFUND-01"],
                "20-doc ultra-rare body-only decoy must be dropped for `{q}`"
            );
        }
        let seen_parent_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap_body,
            ns,
            "cloud_llm",
            "verify_ledger_policy ledger get_stripe_refund",
            true,
            &qv,
            Some(0.76),
            &vec20,
            hits_body,
        );
        assert!(
            seen_parent_kept.iter().any(|h| h.node.uid == "ADR-REFUND-01")
                && !seen_parent_kept.iter().any(|h| h.node.uid == "DEC-BODY-DECOY"),
            "standalone segment of seen compound parent must not shield body-only decoy of unseen parent: {:?}",
            seen_parent_kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
        );

        // Now test title-matched decoy (`stripe` DF = 2/20 = 10% ultra-rare, title + body_tf=15 + bm25=-6.0).
        let mut nodes_title = nodes20;
        nodes_title[0].body = "Archive CSV files quarterly.".to_string();
        let rcu_title = crate::rcu::RcuIndex::new("stub-neural-e5");
        for n in &nodes_title {
            rcu_title
                .upsert_node(None, n.clone(), make_emb(0.85), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let snap_title = rcu_title.load_snapshot();
        let hits_title: Vec<FtsSearchHit> = nodes_title
            .into_iter()
            .map(|node| {
                let bm25 = if node.uid == "DEC-TITLE-DECOY" { -6.0 } else { -1.2 };
                FtsSearchHit { node, bm25_score: bm25 }
            })
            .collect();
        let kept_title20 = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap_title,
            ns,
            "cloud_llm",
            "process_stripe_refund",
            true,
            &qv,
            Some(0.76),
            &vec20,
            hits_title,
        );
        assert_eq!(
            kept_title20.first().map(|h| h.node.uid.as_str()),
            Some("ADR-REFUND-01"),
            "multi-subtoken target must outrank title-matched single-subtoken decoy with 15x TF & -6.0 BM25: {:?}",
            kept_title20.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
        );
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn selective_conjunction_order_independence_neural_symmetry_steelman_and_bitmask_headroom() {
        let ns = "ws:service-mesh";
        let make_emb = |sim_x: f32| {
            let sim_y = (1.0 - sim_x * sim_x).max(0.0).sqrt();
            let mut emb = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
            emb[0] = sim_x;
            emb[1] = sim_y;
            emb
        };
        let make_node = |idx: i64, uid: &str, title: &str, body: &str| IndexedNode {
            rowid_id: idx,
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Public,
            model_id: "stub-neural-e5".to_string(),
            wal_seq: idx as u64,
            valid_from: "2026-12-01".to_string(),
            review_horizon_days: 180,
        };
        let mut qv = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
        qv[0] = 1.0;

        // 1. Order-independent superset monotonicity: `gRPC` (60% DF), `grpc_server` (50% DF),
        //    `grpc_client` (50% DF); only ADR-GRPC-FULL has all three, while ADR-GRPC-PARTIAL has
        //    `gRPC` + `grpc_server` (same-concept only).
        let mut grpc_nodes = Vec::new();
        grpc_nodes.push(make_node(
            1,
            "ADR-GRPC-FULL",
            "Mesh Transport Routing",
            "## Decision\nBridge gRPC calls between grpc_server and grpc_client with transactions.",
        ));
        grpc_nodes.push(make_node(
            2,
            "ADR-GRPC-PARTIAL",
            "Server Listener Setup",
            "## Decision\nConfigure gRPC listener inside grpc_server pool.",
        ));
        for i in 3..=5 {
            grpc_nodes.push(make_node(
                i,
                &format!("ADR-SRV-{i}"),
                &format!("Service Node {i}"),
                "## Decision\nTune gRPC timeouts for grpc_server.\n## Steelman Coverage\nCross-check grpc_client failover.",
            ));
        }
        for i in 6..=9 {
            grpc_nodes.push(make_node(
                i,
                &format!("ADR-CLI-{i}"),
                &format!("Client Node {i}"),
                "## Decision\nTune grpc_client retries.\n## Steelman Coverage\nCompare gRPC and grpc_server load.",
            ));
        }
        grpc_nodes.push(make_node(
            10,
            "ADR-EDGE-10",
            "Edge Gateway",
            "## Decision\nEnable gRPC keepalives on ingress.",
        ));
        let grpc_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for (idx, n) in grpc_nodes.iter().enumerate() {
            let sim_x = if idx == 0 { 0.82 } else { 0.78 };
            grpc_rcu
                .upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let grpc_snap = grpc_rcu.load_snapshot();
        let grpc_hits: Vec<FtsSearchHit> = grpc_nodes
            .iter()
            .map(|n| FtsSearchHit { node: n.clone(), bm25_score: -1.0 })
            .collect();

        for q in [
            "gRPC grpc_server grpc_client",
            "grpc_server gRPC grpc_client",
            "grpc_client grpc_server gRPC",
            "gRPC grpc_server transactions",
            "transactions gRPC grpc_server",
        ] {
            let kept = filter_fts_hits_by_corpus_idf_and_semantics(
                &grpc_snap,
                ns,
                "cloud_llm",
                q,
                true,
                &qv,
                Some(0.78),
                &HashSet::new(),
                grpc_hits.clone(),
            );
            assert_eq!(
                kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
                vec!["ADR-GRPC-FULL"],
                "order-independent selective conjunction failed for `{q}` (and steelman cross-refs must not inflate joint_df)"
            );
        }

        // 2. Symmetric neural sanity check: flat-median hub (`0.838` vs `0.835`) rejected for BOTH
        //    `in_vec = true` and `in_vec = false`, while high-cosine (`0.91`) on focused/IVF
        //    workspaces (`vec_bg_median = Some(0.90)` or `None`) is admitted.
        let hub_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for n in &grpc_nodes {
            hub_rcu
                .upsert_node(None, n.clone(), make_emb(0.838), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let hub_snap = hub_rcu.load_snapshot();
        let mut in_vec_full = HashSet::new();
        in_vec_full.insert("ADR-GRPC-FULL");
        for vec_set in [HashSet::new(), in_vec_full.clone()] {
            let kept = filter_fts_hits_by_corpus_idf_and_semantics(
                &hub_snap,
                ns,
                "cloud_llm",
                "gRPC grpc_server grpc_client",
                true,
                &qv,
                Some(0.835),
                &vec_set,
                grpc_hits.clone(),
            );
            assert!(
                kept.is_empty(),
                "flat-median hub (0.838 vs 0.835) must be rejected symmetrically regardless of in_vec: {:?}",
                kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
            );
        }
        let hi_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for (idx, n) in grpc_nodes.iter().enumerate() {
            let sim_x = if idx == 0 { 0.91 } else { 0.89 };
            hi_rcu
                .upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let hi_snap = hi_rcu.load_snapshot();
        for med in [Some(0.90), None] {
            let kept = filter_fts_hits_by_corpus_idf_and_semantics(
                &hi_snap,
                ns,
                "cloud_llm",
                "gRPC grpc_server grpc_client",
                true,
                &qv,
                med,
                &in_vec_full,
                grpc_hits.clone(),
            );
            assert_eq!(
                kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
                vec!["ADR-GRPC-FULL"],
                "high-cosine (>= 0.89) conjunction must survive focused/IVF workspace median={med:?}"
            );
        }

        // 3. Bitmask headroom: >64 direct unseen/ubiquitous >=6-char tokens BEFORE the matching
        //    identifiers must NOT starve the 256-bit conjunction mask, AND IVF (`vec_bg_median ==
        //    None`) at `sim = 0.87` (>= 0.85) admits while `sim = 0.82` (< 0.85) fails closed.
        let direct_prefix = (0..80)
            .map(|i| format!("unseentoken{i:03}xyz"))
            .collect::<Vec<_>>()
            .join(" ");
        let long_stack_q = format!("{direct_prefix} gRPC grpc_server grpc_client");
        let stack_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &grpc_snap,
            ns,
            "cloud_llm",
            &long_stack_q,
            true,
            &qv,
            Some(0.78),
            &HashSet::new(),
            grpc_hits.clone(),
        );
        assert_eq!(
            stack_kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-GRPC-FULL"],
            ">64 direct prefix tokens must not starve 256-bit conjunction mask slots"
        );
        let ivf_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for (idx, n) in grpc_nodes.iter().enumerate() {
            let sim_x = if idx == 0 { 0.87 } else { 0.78 };
            ivf_rcu
                .upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let ivf_snap = ivf_rcu.load_snapshot();
        let ivf_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &ivf_snap,
            ns,
            "cloud_llm",
            "gRPC grpc_server grpc_client",
            true,
            &qv,
            None,
            &HashSet::new(),
            grpc_hits.clone(),
        );
        assert_eq!(
            ivf_kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-GRPC-FULL"],
            "IVF (`vec_bg_median = None`) conjunction at 0.87 >= 0.85 must admit"
        );
        let ivf_low = filter_fts_hits_by_corpus_idf_and_semantics(
            &grpc_snap,
            ns,
            "cloud_llm",
            "gRPC grpc_server grpc_client",
            true,
            &qv,
            None,
            &HashSet::new(),
            grpc_hits.clone(),
        );
        assert!(
            ivf_low.is_empty(),
            "IVF (`vec_bg_median = None`) conjunction at 0.82 < 0.85 must fail closed"
        );

        // 3b. Flat-median hub with `disc_matches == 1` (40%-DF non-rare domain word) must STILL be
        //     rejected symmetrically for BOTH `in_vec = true` and `in_vec = false` (`long_prose_query`
        //     and 2-token query).
        let mut flat_disc_nodes = grpc_nodes.clone();
        for n in &mut flat_disc_nodes[1..4] {
            n.body.push_str(" transactions");
        }
        let flat_disc_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for n in &flat_disc_nodes {
            flat_disc_rcu
                .upsert_node(None, n.clone(), make_emb(0.838), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let flat_disc_snap = flat_disc_rcu.load_snapshot();
        let flat_disc_hits: Vec<FtsSearchHit> = flat_disc_nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.0 })
            .collect();
        for vec_set in [HashSet::new(), in_vec_full.clone()] {
            for q in [
                "gRPC ve transactions kontrolü nasıl çalışır",
                "gRPC transactions",
            ] {
                let kept = filter_fts_hits_by_corpus_idf_and_semantics(
                    &flat_disc_snap,
                    ns,
                    "cloud_llm",
                    q,
                    true,
                    &qv,
                    Some(0.835),
                    &vec_set,
                    flat_disc_hits.clone(),
                );
                assert!(
                    kept.is_empty(),
                    "flat-median hub with 40%-DF `transactions` must not bypass neural sanity check for `{q}`: {:?}",
                    kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
                );
            }
        }

        // 3c. Morphological plural monotonicity (`service` exact in 2/10 + `services` in 6/10 = 80%
        //     true non-steelman DF) AND CamelCase same-concept symmetry (`gRPC GrpcServer`,
        //     `StripeWebhook webhook` must abstain while `GrpcServer GrpcClient` admits).
        let mut morph_nodes = Vec::new();
        for i in 1..=10 {
            let body = match i {
                1 => "Use pg_pool with service mesh gRPC GrpcServer GrpcClient StripeWebhook webhook.",
                2 => "Configure service discovery gRPC GrpcServer StripeWebhook.",
                3..=5 => "Manage services with pg_pool gRPC GrpcServer StripeWebhook.",
                6..=8 => "Manage services with GrpcClient StripeWebhook.",
                9 => "Tune pg_pool gRPC timeouts.",
                _ => "Configure ingress keepalives.",
            };
            morph_nodes.push(make_node(i, &format!("ADR-MP-{i}"), &format!("Mesh Rule {i}"), body));
        }
        let morph_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for (idx, n) in morph_nodes.iter().enumerate() {
            let sim_x = if idx == 0 { 0.82 } else { 0.78 };
            morph_rcu
                .upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let morph_snap = morph_rcu.load_snapshot();
        let morph_hits: Vec<FtsSearchHit> = morph_nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.0 })
            .collect();
        for q in [
            "pg_pool service",
            "pg_pool service services",
            "gRPC GrpcServer kontrolü nasıl çalışır",
            "StripeWebhook webhook kontrolü nasıl çalışır",
        ] {
            let kept = filter_fts_hits_by_corpus_idf_and_semantics(
                &morph_snap,
                ns,
                "cloud_llm",
                q,
                true,
                &qv,
                Some(0.78),
                &HashSet::new(),
                morph_hits.clone(),
            );
            assert!(
                kept.is_empty(),
                "morphological-high-DF or CamelCase same-concept query `{q}` must abstain: {:?}",
                kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
            );
        }
        let camel_pair = filter_fts_hits_by_corpus_idf_and_semantics(
            &morph_snap,
            ns,
            "cloud_llm",
            "GrpcServer GrpcClient kontrolü nasıl çalışır",
            true,
            &qv,
            Some(0.78),
            &HashSet::new(),
            morph_hits,
        );
        assert_eq!(
            camel_pair.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-MP-1"],
            "distinct CamelCase pair `GrpcServer GrpcClient` must form a selective conjunction"
        );

        // 4. Homogeneous corpus: unseen decomposed `snake_case` (`execute_hybrid_recall`) and
        //    digit-prefixed (`500ms`) tokens must NOT suppress `homogeneous_majority_match`, AND
        //    a flat-median conjunction must NOT short-circuit `homogeneous_majority_match`.
        let mut homo_nodes = Vec::new();
        for i in 1..=6 {
            let title = if i == 1 {
                "Hybrid Recall Engine Policy"
            } else {
                "Service Runtime Policy"
            };
            let body = if i == 1 {
                "Execute hybrid recall with pg_pool and grpc_client under latency budget."
            } else {
                "Execute hybrid recall across service nodes."
            };
            homo_nodes.push(make_node(i, &format!("ADR-HOMO-{i}"), title, body));
        }
        let homo_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for n in &homo_nodes {
            homo_rcu
                .upsert_node(None, n.clone(), make_emb(0.85), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let homo_snap = homo_rcu.load_snapshot();
        let homo_hits: Vec<FtsSearchHit> = homo_nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.0 })
            .collect();
        let homo_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &homo_snap,
            ns,
            "cloud_llm",
            "execute_hybrid_recall 500ms",
            false,
            &qv,
            Some(0.84),
            &HashSet::new(),
            homo_hits.clone(),
        );
        assert_eq!(
            homo_kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-HOMO-1"],
            "decomposed compound snake_case and digit-prefixed tokens must not block homogeneous_majority_match"
        );
        // Flat-median `in_vec` doc whose title satisfies `homogeneous_majority_match` (all len4
        // tokens in title/body) must NOT be killed early by conjunction sanity failure.
        let mut homo2_nodes = Vec::new();
        for i in 1..=6 {
            let title = if i == 1 {
                "pg_pool grpc_client Routing"
            } else {
                "Storage Routing"
            };
            let body = if i == 1 {
                "pg_pool and grpc_client routing policy."
            } else if i <= 4 {
                "pg_pool routing policy."
            } else {
                "grpc_client routing policy."
            };
            homo2_nodes.push(make_node(i, &format!("ADR-HM2-{i}"), title, body));
        }
        let hm2_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for n in &homo2_nodes {
            hm2_rcu
                .upsert_node(None, n.clone(), make_emb(0.85), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let hm2_snap = hm2_rcu.load_snapshot();
        let hm2_hits: Vec<FtsSearchHit> = homo2_nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.0 })
            .collect();
        let mut hm2_vec = HashSet::new();
        hm2_vec.insert("ADR-HM2-1");
        let hm2_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &hm2_snap,
            ns,
            "cloud_llm",
            "pg_pool grpc_client",
            true,
            &qv,
            Some(0.84),
            &hm2_vec,
            hm2_hits,
        );
        assert_eq!(
            hm2_kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-HM2-1"],
            "conjunction sanity rejection must never short-circuit homogeneous_majority_match"
        );

        // 5. Explicit UID citation (`DEC-49AF277CBD37 why`) where the UID is absent from title/body
        //    (so every UID token has `df == 0`) must NEVER be dropped by the early-return guard.
        let mut uid_nodes = Vec::new();
        uid_nodes.push(make_node(
            1,
            "DEC-49AF277CBD37",
            "Umbrella Drift Policy",
            "Why we avoid bundling unrelated axes.",
        ));
        for i in 2..=10 {
            uid_nodes.push(make_node(
                i,
                &format!("ADR-UID-{i}"),
                &format!("Routine Policy {i}"),
                if i <= 3 {
                    "Why routine checks run."
                } else {
                    "Standard runtime invariants."
                },
            ));
        }
        let uid_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for n in &uid_nodes {
            uid_rcu
                .upsert_node(None, n.clone(), make_emb(0.78), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let uid_snap = uid_rcu.load_snapshot();
        let uid_hits: Vec<FtsSearchHit> = uid_nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.0 })
            .collect();
        let uid_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &uid_snap,
            ns,
            "cloud_llm",
            "DEC-49AF277CBD37 why",
            true,
            &qv,
            Some(0.78),
            &HashSet::new(),
            uid_hits,
        );
        assert_eq!(
            uid_kept.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["DEC-49AF277CBD37"],
            "explicit UID citation with df==0 tokens must never be dropped by early return"
        );

        // 6. Relative-to-top-hit tail pruning must preserve a `selective_code_conjunction` hit
        //    even when a competing peer hits `disc_idf_score >= 1.50` via a rare title+body prose
        //    word (`reconciliation`), while the higher-IDF peer still ranks ahead monotonically.
        let mut tp_nodes = grpc_nodes.clone();
        tp_nodes[9].title = "Reconciliation Ledger Policy".to_string();
        tp_nodes[9].body =
            "Enforce reconciliation across reconciliation checkpoints: reconciliation audit reconciliation reconciliation reconciliation.".to_string();
        let tp_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for (idx, n) in tp_nodes.iter().enumerate() {
            let sim_x = if idx == 0 || idx == 9 { 0.85 } else { 0.78 };
            tp_rcu
                .upsert_node(None, n.clone(), make_emb(sim_x), "2026-12-01T00:00:00Z")
                .unwrap();
        }
        let tp_snap = tp_rcu.load_snapshot();
        let tp_hits: Vec<FtsSearchHit> = tp_nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.0 })
            .collect();
        let tp_kept = filter_fts_hits_by_corpus_idf_and_semantics(
            &tp_snap,
            ns,
            "cloud_llm",
            "How does grpc_server interact with grpc_client during reconciliation?",
            true,
            &qv,
            Some(0.78),
            &HashSet::new(),
            tp_hits,
        );
        let tp_uids: Vec<&str> = tp_kept.iter().map(|h| h.node.uid.as_str()).collect();
        assert!(
            tp_uids.contains(&"ADR-GRPC-FULL") && tp_uids.contains(&"ADR-EDGE-10"),
            "tail pruning must preserve selective_code_conjunction hit alongside disc_idf>=1.50 peer: {tp_uids:?}"
        );
    }

    #[test]
    fn non_decision_scope_boundary_excluded_before_df_while_in_decision_clause_preserved() {
        let ns = "ns:fts-hygiene";
        let make_node = |id: i64, uid: &str, title: &str, body: &str| IndexedNode {
            rowid_id: id,
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Public,
            model_id: "det".to_string(),
            wal_seq: id as u64,
            valid_from: "2026-12-26T00:00:00Z".to_string(),
            review_horizon_days: 180,
        };

        let mut nodes = Vec::new();
        // Owner ADR with localized `## Karar` heading and an in-decision "Scope Boundary" clause.
        nodes.push(make_node(
            1,
            "ADR-OWNER-01",
            "Daemon Credential Isolation",
            concat!(
                "- **Scope boundary:** Does NOT alter frontend CSS bundles.\n",
                "## Karar\n",
                "1. Enforce strict `oauth_token_vault` file locking.\n",
                "2. **Credential Hygiene & Scope Boundary Preserved:** Never leak `vault_seal_nonce` across forks.\n",
            ),
        ));
        // 7 unrelated ADRs mentioning `oauth_token_vault` and `vault_seal_nonce` ONLY inside
        // multi-line non-decision `Scope boundary:` / `Verification contract:` boilerplate blocks.
        for i in 2..=8 {
            nodes.push(make_node(
                i,
                &format!("ADR-NOISE-0{i}"),
                &format!("Unrelated Layout Policy {i}"),
                concat!(
                    "- **Scope boundary:** Out of scope for this document:\n",
                    "  `oauth_token_vault` rotation and `vault_seal_nonce` custody.\n",
                    "- **Verification contract:** Checked outside `oauth_token_vault`.\n",
                    "## Decision\n",
                    "Keep markdown headings concise.\n",
                ),
            ));
        }

        let rcu = crate::rcu::RcuIndex::new("det");
        for n in &nodes {
            rcu.upsert_node(None, n.clone(), vec![0.0; 4], "2026-12-26T00:00:00Z")
                .unwrap();
        }
        let snap = rcu.load_snapshot();
        let all_hits: Vec<FtsSearchHit> = nodes
            .into_iter()
            .map(|node| FtsSearchHit { node, bm25_score: -1.0 })
            .collect();

        let mut stage1 = classify_fts_hits_stage1(
            FtsStage1Input {
                snap: &snap,
                namespace: ns,
                effective_egress: "cloud_llm",
                raw_query: "How are oauth_token_vault and vault_seal_nonce protected?",
                is_neural_e5: false,
                query_vec: &[0.0; 4],
                vec_bg_median: None,
            },
            all_hits,
        );
        let pre = stage1
            .active_corpus_df
            .take()
            .expect("precomputed active DF");
        let out = finalize_fts_hits_stage3(stage1, false, &HashSet::new());
        let kept_uids: Vec<&str> = out.hits.iter().map(|h| h.node.uid.as_str()).collect();
        assert_eq!(
            kept_uids,
            vec!["ADR-OWNER-01"],
            "non-decision Scope boundary/Verification contract boilerplate must be excluded before DF while in-decision clause survives"
        );
        let eval = FtsQueryMatcher::from_raw_tokens(collect_query_raw_tokens(
            "oauth_token_vault vault_seal_nonce",
            true,
        ));
        let (total_docs, df) = pre
            .resolve_for_matcher(&snap, ns, "cloud_llm", &eval)
            .expect("resolve precomputed DF");
        assert_eq!(total_docs, 8);
        let direct_dfs: Vec<(&str, usize)> = eval
            .entries()
            .iter()
            .enumerate()
            .filter(|(idx, _)| !eval.is_synthetic_subtoken(*idx))
            .map(|(idx, e)| (e.folded.as_str(), df[idx]))
            .collect();
        assert_eq!(
            direct_dfs,
            vec![("oauth_token_vault", 1), ("vault_seal_nonce", 1)],
            "DF of oauth_token_vault and vault_seal_nonce must be 1 (only ADR-OWNER-01), not 8"
        );
    }

    #[test]
    fn acyclic_two_stage_fts_closes_weak_prose_passthroughs_under_neural_while_preserving_det() {
        let ns = "ws:acyclic-stage";
        let qv = unit_vec_with_cos(1.0);
        let rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        let nodes = [
            mk_indexed_node(1, "ADR-01", ns, "O_NOFOLLOW File Safety", "Always pass O_NOFOLLOW on opens."),
            mk_indexed_node(2, "ADR-02", ns, "Calendar Formatting", "Format UTC calendar timestamps consistently."),
            mk_indexed_node(3, "ADR-03", ns, "Worker Backpressure", "Use bounded worker channels everywhere."),
            mk_indexed_node(4, "ADR-04", ns, "TLS Rotation", "Rotate TLS certificates on schedule."),
            mk_indexed_node(5, "ADR-05", ns, "SQLite WAL Mode", "Keep WAL busy timeouts explicit."),
            mk_indexed_node(6, "ADR-06", ns, "Audit Ledger Hash", "Chain BLAKE3 audit ledger records."),
            mk_indexed_node(7, "ADR-07", ns, "Grant Scope Rules", "Bind workspace grants to session."),
            mk_indexed_node(8, "ADR-08", ns, "Portal Export", "Render static ADR portal safely."),
        ];
        for (idx, n) in nodes.iter().enumerate() {
            let cos = if idx == 1 { 0.82 } else { 0.75 };
            rcu.upsert_node(None, n.clone(), unit_vec_with_cos(cos), "2026-12-27T00:00:00Z")
                .unwrap();
        }
        let snap = rcu.load_snapshot();
        let hit1 = FtsSearchHit { node: nodes[0].clone(), bm25_score: -5.0 };
        let hit2 = FtsSearchHit { node: nodes[1].clone(), bm25_score: -4.0 };
        let empty = HashSet::new();

        // 1. `raw_tokens.is_empty()` (`"ok"`, `"no, go on"`): WeakProse under neural (dropped when
        //    absent from surviving_vec_uids), preserved under deterministic mode.
        for short_ack in ["ok", "no, go on"] {
            let s1 = classify_fts_hits_stage1(
                FtsStage1Input {
                    snap: &snap,
                    namespace: ns,
                    effective_egress: "cloud_llm",
                    raw_query: short_ack,
                    is_neural_e5: true,
                    query_vec: &qv,
                    vec_bg_median: Some(0.75),
                },
                vec![hit1.clone(), hit2.clone()],
            );
            assert!(s1.strong_uid_set().is_empty());
            assert!(finalize_fts_hits_stage3(s1, true, &empty).hits.is_empty());

            let det_kept = filter_fts_hits_by_corpus_idf_and_semantics(
                &snap, ns, "cloud_llm", short_ack, false, &qv, None, &empty, vec![hit1.clone()],
            );
            assert_eq!(det_kept.len(), 1);
        }

        // 2. Single-token non-code (`"calendar"`) -> WeakProse under neural unless vec survives;
        //    single-token code (`"O_NOFOLLOW"`) -> Strong under neural even with empty vec set.
        let s1_prose = classify_fts_hits_stage1(
            FtsStage1Input {
                snap: &snap,
                namespace: ns,
                effective_egress: "cloud_llm",
                raw_query: "calendar",
                is_neural_e5: true,
                query_vec: &qv,
                vec_bg_median: Some(0.75),
            },
            vec![hit2.clone()],
        );
        assert!(s1_prose.strong_uid_set().is_empty());
        assert!(finalize_fts_hits_stage3(s1_prose, true, &empty).hits.is_empty());

        let s1_prose_surv = classify_fts_hits_stage1(
            FtsStage1Input {
                snap: &snap,
                namespace: ns,
                effective_egress: "cloud_llm",
                raw_query: "calendar",
                is_neural_e5: true,
                query_vec: &qv,
                vec_bg_median: Some(0.75),
            },
            vec![hit2.clone()],
        );
        let surv_adr2 = HashSet::from(["ADR-02"]);
        assert_eq!(finalize_fts_hits_stage3(s1_prose_surv, true, &surv_adr2).hits.len(), 1);

        let s1_code = classify_fts_hits_stage1(
            FtsStage1Input {
                snap: &snap,
                namespace: ns,
                effective_egress: "cloud_llm",
                raw_query: "O_NOFOLLOW",
                is_neural_e5: true,
                query_vec: &qv,
                vec_bg_median: Some(0.75),
            },
            vec![hit1.clone()],
        );
        assert!(s1_code.strong_uid_set().contains("ADR-01"));
        assert_eq!(finalize_fts_hits_stage3(s1_code, true, &empty).hits.len(), 1);

        // 3. Multi-token single-hit title match (`disc_title_matches == 1 && disc_matches == 1`)
        //    is WeakProse: does not enter strong_uid_set, dropped in Stage 3 without vec survival,
        //    kept when surviving_vec_uids includes it or under deterministic mode.
        let s1_title = classify_fts_hits_stage1(
            FtsStage1Input {
                snap: &snap,
                namespace: ns,
                effective_egress: "cloud_llm",
                raw_query: "check calendar today",
                is_neural_e5: true,
                query_vec: &qv,
                vec_bg_median: Some(0.75),
            },
            vec![hit2.clone()],
        );
        assert!(s1_title.strong_uid_set().is_empty());
        assert!(finalize_fts_hits_stage3(s1_title, true, &empty).hits.is_empty());

        let s1_title_vec = classify_fts_hits_stage1(
            FtsStage1Input {
                snap: &snap,
                namespace: ns,
                effective_egress: "cloud_llm",
                raw_query: "check calendar today",
                is_neural_e5: true,
                query_vec: &qv,
                vec_bg_median: Some(0.75),
            },
            vec![hit2.clone()],
        );
        assert_eq!(finalize_fts_hits_stage3(s1_title_vec, true, &surv_adr2).hits.len(), 1);

        let det_title = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap, ns, "cloud_llm", "check calendar today", false, &qv, None, &empty, vec![hit2],
        );
        assert_eq!(det_title.len(), 1);

        // 4. Small-corpus (< 6 docs) explicit UID (`"ADR-01"`) stays Strong even when short numeric
        //    subtoken `"01"` is dropped leaving single token `"adr"`.
        let small_rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        for n in nodes.iter().take(2) {
            small_rcu
                .upsert_node(None, n.clone(), unit_vec_with_cos(0.70), "2026-12-27T00:00:00Z")
                .unwrap();
        }
        let small_snap = small_rcu.load_snapshot();
        let s1_uid = classify_fts_hits_stage1(
            FtsStage1Input {
                snap: &small_snap,
                namespace: ns,
                effective_egress: "cloud_llm",
                raw_query: "ADR-01",
                is_neural_e5: true,
                query_vec: &qv,
                vec_bg_median: None,
            },
            vec![hit1],
        );
        assert!(s1_uid.strong_uid_set().contains("ADR-01"));
        assert_eq!(finalize_fts_hits_stage3(s1_uid, true, &empty).hits.len(), 1);
    }

    #[test]
    fn stage1_compound_subtoken_competition_drops_body_decoys_and_demotes_title_before_tail_prune()
    {
        let ns = "ws:stage1-comp";
        let qv = unit_vec_with_cos(1.0);
        let rcu = crate::rcu::RcuIndex::new("stub-neural-e5");

        let dom = mk_indexed_node(
            1,
            "ADR-DOM",
            ns,
            "Settlement Policy",
            "Reconcile stripe and refund ledger entries atomically.",
        );
        let body_decoy = mk_indexed_node(
            2,
            "DEC-BODY-DECOY",
            ns,
            "General Operations",
            "Legacy note mentioning stripe once in prose.",
        );
        let title_decoy = mk_indexed_node(
            3,
            "DEC-TITLE-DECOY",
            ns,
            "Stripe Integration Guide",
            &"stripe ".repeat(24),
        );
        let audit_peer = mk_indexed_node(
            4,
            "ADR-AUDIT-01",
            ns,
            "Ledger Verification",
            "Perform audit and billing reconciliation across entries.",
        );
        for n in [&dom, &body_decoy, &title_decoy, &audit_peer] {
            rcu.upsert_node(None, n.clone(), unit_vec_with_cos(0.84), "2026-12-27T00:00:00Z")
                .unwrap();
        }
        // Populate 18 moderate-DF background docs mentioning audit + billing (`df = 19 / 80`,
        // discriminative at `<= 25%` with low per-token IDF) plus 58 unrelated filler docs so
        // `title_decoy`'s un-demoted `disc_idf_score >= 1.50` would falsely tail-prune `ADR-AUDIT-01`
        // if competition did not run before Stage-1 tail pruning.
        for i in 5..=22 {
            let n = mk_indexed_node(
                i,
                &format!("ADR-BG-{i:02}"),
                ns,
                &format!("Background Audit {i}"),
                "Routine audit and billing summary record.",
            );
            rcu.upsert_node(None, n, unit_vec_with_cos(0.75), "2026-12-27T00:00:00Z")
                .unwrap();
        }
        for i in 23..=28 {
            let n = mk_indexed_node(
                i,
                &format!("ADR-REFUND-BG-{i:02}"),
                ns,
                &format!("Subsystem Rule {i}"),
                "Standard refund timeline guideline.",
            );
            rcu.upsert_node(None, n, unit_vec_with_cos(0.74), "2026-12-27T00:00:00Z")
                .unwrap();
        }
        for i in 29..=80 {
            let n = mk_indexed_node(
                i,
                &format!("ADR-FILL-{i:02}"),
                ns,
                &format!("Subsystem Rule {i}"),
                "Unrelated architecture invariant.",
            );
            rcu.upsert_node(None, n, unit_vec_with_cos(0.74), "2026-12-27T00:00:00Z")
                .unwrap();
        }
        let snap = rcu.load_snapshot();
        let hits = vec![
            FtsSearchHit { node: dom, bm25_score: -5.0 },
            FtsSearchHit { node: body_decoy, bm25_score: -4.5 },
            FtsSearchHit { node: title_decoy, bm25_score: -6.0 },
            FtsSearchHit { node: audit_peer, bm25_score: -4.0 },
        ];
        let query = "my_stripe_refund audit billing";
        let s1 = classify_fts_hits_stage1(
            FtsStage1Input {
                snap: &snap,
                namespace: ns,
                effective_egress: "cloud_llm",
                raw_query: query,
                is_neural_e5: true,
                query_vec: &qv,
                vec_bg_median: Some(0.75),
            },
            hits,
        );
        let strong_uids = s1.strong_uid_set();
        assert!(
            !strong_uids.contains("DEC-BODY-DECOY"),
            "dominated body-only Strong decoy must be dropped before strong_uid_set() export: {strong_uids:?}"
        );
        assert!(
            strong_uids.contains("ADR-DOM"),
            "dominating compound peer must stay Strong: {strong_uids:?}"
        );
        assert!(
            strong_uids.contains("ADR-AUDIT-01"),
            "post-demotion Stage-1 tail prune must not falsely drop Strong peer ADR-AUDIT-01: {strong_uids:?}"
        );

        // Verify title decoy was demoted exactly once (`0.40x`) and `apply_multi_subtoken_competition`
        // is idempotent when invoked again.
        if let FtsStage1Payload::Scored { ref scored, .. } = s1.payload {
            let td = scored
                .iter()
                .find(|s| s.hit.node.uid == "DEC-TITLE-DECOY")
                .expect("dominated title decoy preserved with 0.40x weight");
            assert!(td.dominated_single_sub);
            assert!(
                td.disc_idf_score >= 0.60 && td.disc_idf_score < 1.0,
                "title decoy must be 0.40x-demoted from >= 1.50 into [0.60, 1.0), got {}",
                td.disc_idf_score
            );
            let raw_tokens = collect_query_raw_tokens(query, false);
            let matcher = FtsQueryMatcher::from_raw_tokens(raw_tokens);
            let live_nodes =
                crate::retrieval::collect_live_namespace_nodes(&snap, ns, "cloud_llm");
            let conj = build_corpus_conjunction_state(&live_nodes, &matcher);
            let before_idf = td.disc_idf_score;
            let mut cloned_scored: Vec<ScoredFtsHit> = scored
                .iter()
                .map(|s| ScoredFtsHit {
                    hit: s.hit.clone(),
                    is_strong: s.is_strong,
                    explicit_uid: s.explicit_uid,
                    homogeneous_majority: s.homogeneous_majority,
                    selective_code_conjunction: s.selective_code_conjunction,
                    ultra_rare_same_line_pair: s.ultra_rare_same_line_pair,
                    sole_synthetic_sub: s.sole_synthetic_sub,
                    compound_sibling_matches: s.compound_sibling_matches.clone(),
                    dominated_single_sub: s.dominated_single_sub,
                    rare_code_matches: s.rare_code_matches,
                    normative_rare_code_count: s.normative_rare_code_count,
                    disc_title_matches: s.disc_title_matches,
                    dominant_heading_disc_matches: s.dominant_heading_disc_matches,
                    disc_matches: s.disc_matches,
                    has_ultra_rare_disc_match: s.has_ultra_rare_disc_match,
                    disc_idf_score: s.disc_idf_score,
                    weighted_idf_score: s.weighted_idf_score,
                })
                .collect();
            apply_multi_subtoken_competition(&mut cloned_scored, &matcher, &conj.non_steelman_df);
            let after_idf = cloned_scored
                .iter()
                .find(|s| s.hit.node.uid == "DEC-TITLE-DECOY")
                .unwrap()
                .disc_idf_score;
            assert!(
                (before_idf - after_idf).abs() < 1e-9,
                "re-running competition must be idempotent (before={before_idf}, after={after_idf})"
            );
        } else {
            panic!("expected Scored payload");
        }

        let out = finalize_fts_hits_stage3(s1, true, &HashSet::new());
        let uids: Vec<&str> = out.hits.iter().map(|h| h.node.uid.as_str()).collect();
        assert!(!uids.contains(&"DEC-BODY-DECOY"));
        assert!(uids.contains(&"ADR-DOM") && uids.contains(&"ADR-AUDIT-01"));
        let title_pos = uids.iter().position(|&u| u == "DEC-TITLE-DECOY").unwrap();
        let dom_pos = uids.iter().position(|&u| u == "ADR-DOM").unwrap();
        let audit_pos = uids.iter().position(|&u| u == "ADR-AUDIT-01").unwrap();
        assert!(
            dom_pos < title_pos && audit_pos < title_pos,
            "dominated title decoy must rank behind ADR-DOM and ADR-AUDIT-01: {uids:?}"
        );
    }
}
