//! Lexical, morphological, corpus-DF, and neural semantic matching helpers for
//! `cortex_steelman_challenge`, `cortex_socratic_explain`, and EARS specification grounding.

#![forbid(unsafe_code)]

use crate::exocortex::{Constitution, ConstitutionAxiom, GuardianWatchEntry};
use crate::rcu::RcuIndex;
use crate::tensor::{Embedder, cosine_similarity};
use std::collections::HashMap;

/// Strict neural E5 cosine threshold for cross-lingual/semantic axiom matching when lexical overlap is 0.
const NEURAL_AXIOM_SEMANTIC_FLOOR: f32 = 0.855;
/// Strict neural E5 cosine threshold for semantic `guardian_watch` fallback when lexical overlap is 0.
const NEURAL_GUARDIAN_SEMANTIC_FLOOR: f32 = 0.855;
/// Minimum character length for a rare (`df <= 1`), non-code, non-acronym single lexical term
/// to trigger an axiom or guardian domain without a second corroborating term.
const MIN_RARE_SINGLE_TERM_CHARS: usize = 13;
/// Minimum character length for a corroborating domain term inside a small (`2..=3`-term),
/// low-coverage (`< 25%`) overlap against a long axiom statement.
const MIN_CORROBORATING_DOMAIN_TERM_CHARS: usize = 9;
/// Minimum egress-authorized live corpus size before workspace document-frequency pruning activates.
const MIN_CORPUS_DOCS_FOR_DF_PRUNING: usize = 6;
/// Minimum length for a non-anchor secondary term retained alongside a verified code/acronym anchor.
const MIN_SECONDARY_NON_ANCHOR_CHARS: usize = 7;

/// Pre-computed per-query-term document frequencies over egress-authorized workspace nodes.
pub(crate) struct WorkspaceTermDf {
    pub(crate) total_docs: usize,
    df_by_term: HashMap<String, usize>,
}

impl WorkspaceTermDf {
    /// Compute document frequencies for `query_terms` strictly over live, egress-authorized
    /// nodes in `(namespace, egress_mode)` (`local_only` nodes never leak into `cloud_llm` DF).
    pub(crate) fn compute(
        rcu: &RcuIndex,
        namespace: &str,
        egress_mode: &str,
        query_terms: &[String],
    ) -> Option<Self> {
        let snap = rcu.load_snapshot();
        Self::compute_from_snapshot(&snap, namespace, egress_mode, query_terms)
    }

    /// Compute document frequencies over an already-loaded [`crate::rcu::ActiveSnapshot`] so
    /// callers share one snapshot view across DF estimation and direct-snapshot scanning.
    pub(crate) fn compute_from_snapshot(
        snap: &crate::rcu::ActiveSnapshot,
        namespace: &str,
        egress_mode: &str,
        query_terms: &[String],
    ) -> Option<Self> {
        if query_terms.is_empty() {
            return None;
        }
        let eff_egress = crate::retrieval::normalize_retrieval_egress(egress_mode);
        let live_nodes = crate::retrieval::collect_live_namespace_nodes(snap, namespace, eff_egress);
        let total_docs = live_nodes.len();
        if total_docs < MIN_CORPUS_DOCS_FOR_DF_PRUNING {
            return None;
        }
        let term_count = query_terms.len();
        let mut counts = vec![0usize; term_count];
        let mut seen_in_doc = vec![false; term_count];
        let mut lower_buf = String::with_capacity(64);
        for node in live_nodes {
            seen_in_doc.fill(false);
            let mut remaining = term_count;
            for slice in [node.title.as_str(), node.body.as_str()] {
                if remaining == 0 {
                    break;
                }
                for raw_tok in slice.split(|c: char| !c.is_alphanumeric()) {
                    if raw_tok.chars().count() < 2 {
                        continue;
                    }
                    lower_buf.clear();
                    if raw_tok.is_ascii() {
                        for b in raw_tok.bytes() {
                            lower_buf.push(b.to_ascii_lowercase() as char);
                        }
                    } else {
                        lower_buf.push_str(&crate::util::normalize_unicode_lower(raw_tok));
                    }
                    for (idx, qt) in query_terms.iter().enumerate() {
                        if !seen_in_doc[idx] && tokens_morphologically_match(qt, &lower_buf) {
                            seen_in_doc[idx] = true;
                            counts[idx] += 1;
                            remaining -= 1;
                            if remaining == 0 {
                                break;
                            }
                        }
                    }
                    if remaining == 0 {
                        break;
                    }
                }
            }
        }
        let df_by_term = query_terms
            .iter()
            .cloned()
            .zip(counts)
            .collect();
        Some(Self {
            total_docs,
            df_by_term,
        })
    }

    #[inline]
    pub(crate) fn doc_freq_opt(&self, term: &str) -> Option<usize> {
        self.df_by_term.get(term).copied()
    }

    #[inline]
    fn is_ubiquitous_non_anchor(&self, term: &str) -> bool {
        let df = self.df_by_term.get(term).copied().unwrap_or(0);
        if df * 10 > self.total_docs * 4 {
            return true;
        }
        term.chars().count() < 6 && df * 10 > self.total_docs * 3
    }
}

pub(crate) fn is_domain_stopword(t: &str) -> bool {
    matches!(t, "and" | "the" | "for" | "with" | "from" | "into" | "that")
        || matches!(t, "this" | "are" | "not" | "use" | "via" | "of" | "in")
        || matches!(t, "to" | "on" | "at" | "by" | "an" | "as" | "or" | "is")
        || matches!(t, "be" | "it" | "we" | "do" | "no" | "if" | "ve" | "de")
        || matches!(t, "da" | "bu" | "bir" | "ile" | "all" | "any" | "can")
        || matches!(t, "must" | "should" | "never" | "always")
}

pub(crate) fn tokenize_domain_terms(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in crate::util::normalize_unicode_lower(text)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 2 && !is_domain_stopword(w))
    {
        if !out.iter().any(|existing: &String| existing == tok) {
            out.push(tok.to_string());
        }
    }
    out
}

/// Safe exact and grammatical inflection matcher: eliminates short prefix collisions
/// (`generate` != `generic`, `content` != `context`, `complex`/`complete` != `compliance`) while
/// preserving singular/plural and derivational inflections (`payment`/`payments`,
/// `atomic`/`atomics`, `transaction`/`transactional`, `isolate`/`isolation`, `izolasyon`/`izolasyonu`).
pub(crate) fn tokens_morphologically_match(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (shorter, longer) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let short_chars = shorter.chars().count();
    if short_chars >= 3 && longer.strip_prefix(shorter) == Some("s") {
        return true;
    }
    if short_chars < 5 {
        return false;
    }
    if let Some(rem) = longer.strip_prefix(shorter) {
        let is_suffix = matches!(rem, "s" | "es" | "ed" | "ing" | "er" | "ers" | "al")
            || matches!(rem, "ly" | "ion" | "ions" | "ity" | "ive" | "lar" | "ler")
            || matches!(rem, "in" | "un" | "im" | "um" | "u" | "i" | "a" | "e")
            || matches!(rem, "si" | "su" | "lari" | "leri" | "yi" | "yu");
        if rem.chars().count() <= 4 && is_suffix {
            return true;
        }
    }
    // Trailing silent-'e' inflection (`isolate` -> `isolation`, `validate` -> `validation`).
    if let Some(stem) = shorter.strip_suffix('e')
        && stem.chars().count() >= 5
        && let Some(rem) = longer.strip_prefix(stem)
        && (matches!(rem, "ing" | "ed" | "er" | "ers" | "ion" | "ions")
            || matches!(rem, "ation" | "ations" | "al" | "ity" | "ive"))
    {
        return true;
    }
    false
}

/// Extract structurally specific raw code-shaped identifiers (`snake_case`, `CamelCase`, `::`,
/// letter+digit tokens) and ALL-CAPS acronyms (`SQL`, `OIDC`, `MCP`, `JWT`, `PII`, `BOLA`)
/// without any language-specific static denylist (`ADR-0008`).
pub(crate) fn extract_specific_raw_tokens(text: &str) -> (Vec<String>, Vec<String>) {
    let mut code_tokens = Vec::new();
    let mut acronyms = Vec::new();
    for raw in text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != ':' && c != '-') {
        let trimmed = raw.trim_matches(|c: char| c == '_' || c == ':' || c == '-');
        if trimmed.chars().count() < 2 {
            continue;
        }
        let has_underscore = trimmed.contains('_');
        let has_colons = trimmed.contains("::");
        let has_digit = trimmed.chars().any(|c| c.is_ascii_digit());
        let has_letter = trimmed.chars().any(|c| c.is_alphabetic());
        let has_lower = trimmed.chars().any(|c| c.is_lowercase());
        let has_inner_upper = trimmed.chars().skip(1).any(|c| c.is_uppercase());
        if has_underscore
            || has_colons
            || (has_lower && has_inner_upper)
            || (has_letter && has_digit)
        {
            let norm = crate::util::normalize_unicode_lower(trimmed);
            if !code_tokens
                .iter()
                .any(|existing: &String| existing == &norm)
            {
                code_tokens.push(norm);
            }
        }
        for seg in trimmed.split(|c: char| !c.is_alphanumeric()) {
            if seg.chars().count() >= 2
                && seg.chars().all(|c| !c.is_alphabetic() || c.is_uppercase())
                && seg.chars().filter(|c| c.is_uppercase()).count() >= 2
            {
                let norm = crate::util::normalize_unicode_lower(seg);
                if !acronyms.iter().any(|existing: &String| existing == &norm) {
                    acronyms.push(norm);
                }
            }
        }
    }
    (code_tokens, acronyms)
}

fn corpus_term_doc_freq(term: &str, entry_token_sets: &[Vec<String>]) -> usize {
    entry_token_sets
        .iter()
        .filter(|tokens| tokens.iter().any(|t| tokens_morphologically_match(term, t)))
        .count()
}

pub(crate) fn compute_workspace_term_df_from_snapshot(
    snap: &crate::rcu::ActiveSnapshot,
    namespace: &str,
    egress_mode: &str,
    text: &str,
) -> Option<WorkspaceTermDf> {
    let query_terms = tokenize_domain_terms(text);
    WorkspaceTermDf::compute_from_snapshot(snap, namespace, egress_mode, &query_terms)
}

fn is_term_strict_code_or_acronym_anchor(
    term: &str,
    query_code_tokens: &[String],
    query_acronyms: &[String],
    entry_code_tokens: &[String],
    entry_acronyms: &[String],
) -> bool {
    if entry_code_tokens.iter().any(|ec| ec == term)
        && (query_code_tokens.iter().any(|qc| qc == term)
            || (!term.contains('_') && !term.contains("::")))
    {
        return true;
    }
    entry_acronyms.iter().any(|ac| ac == term)
        && (query_acronyms.iter().any(|qa| qa == term)
            || query_code_tokens.iter().any(|qc| {
                qc == term
                    || qc
                        .split(|c: char| !c.is_alphanumeric())
                        .any(|seg| seg == term)
            }))
}

fn is_term_snake_segment_anchor(term: &str, entry_code_tokens: &[String]) -> bool {
    term.chars().count() >= 5
        && entry_code_tokens.iter().any(|ec| {
            (ec.contains('_') || ec.contains("::"))
                && ec.split(|c: char| !c.is_alphanumeric()).any(|seg| {
                    seg.chars().count() >= 5 && tokens_morphologically_match(term, seg)
                })
        })
}

fn is_term_code_or_acronym_anchor(
    term: &str,
    query_code_tokens: &[String],
    query_acronyms: &[String],
    entry_code_tokens: &[String],
    entry_acronyms: &[String],
) -> bool {
    is_term_strict_code_or_acronym_anchor(
        term,
        query_code_tokens,
        query_acronyms,
        entry_code_tokens,
        entry_acronyms,
    ) || is_term_snake_segment_anchor(term, entry_code_tokens)
}

fn has_shared_code_or_acronym(
    matched: &[String],
    query_code_tokens: &[String],
    query_acronyms: &[String],
    entry_code_tokens: &[String],
    entry_acronyms: &[String],
) -> bool {
    if entry_code_tokens
        .iter()
        .any(|ec| query_code_tokens.iter().any(|qc| qc == ec))
    {
        return true;
    }
    matched.iter().any(|term| {
        is_term_code_or_acronym_anchor(
            term,
            query_code_tokens,
            query_acronyms,
            entry_code_tokens,
            entry_acronyms,
        )
    })
}

fn is_high_df_cold_start_term(term: &str, entry_token_sets: &[Vec<String>]) -> bool {
    let n = entry_token_sets.len();
    if n < 3 {
        return false;
    }
    let entry_df = corpus_term_doc_freq(term, entry_token_sets);
    if n >= 5 {
        entry_df * 5 >= n * 3
    } else {
        entry_df == n
    }
}

#[allow(clippy::too_many_arguments)]
fn score_entry_lexical_overlap(
    entry_raw: &str,
    entry_terms: &[String],
    entry_token_sets: &[Vec<String>],
    query_terms: &[String],
    query_code_tokens: &[String],
    query_acronyms: &[String],
    workspace_df: Option<&WorkspaceTermDf>,
) -> Vec<String> {
    let (entry_code_tokens, entry_acronyms) = extract_specific_raw_tokens(entry_raw);
    let mut matched = Vec::new();
    let mut has_long_matched_term = false;
    for qt in query_terms {
        if qt.chars().count() < 3 {
            continue;
        }
        let Some(at) = entry_terms
            .iter()
            .find(|at| tokens_morphologically_match(qt, at))
        else {
            continue;
        };
        if matched.iter().any(|m: &String| m == qt) {
            continue;
        }
        let is_strict_anchor = is_term_strict_code_or_acronym_anchor(
            qt,
            query_code_tokens,
            query_acronyms,
            &entry_code_tokens,
            &entry_acronyms,
        );
        let is_snake_seg = !is_strict_anchor && is_term_snake_segment_anchor(qt, &entry_code_tokens);
        if !is_strict_anchor {
            if let Some(ws_df) = workspace_df {
                if ws_df.is_ubiquitous_non_anchor(qt) {
                    continue;
                }
            } else if !is_snake_seg && is_high_df_cold_start_term(qt, entry_token_sets) {
                continue;
            }
        }
        if qt.chars().count() >= MIN_CORROBORATING_DOMAIN_TERM_CHARS
            || at.chars().count() >= MIN_CORROBORATING_DOMAIN_TERM_CHARS
        {
            has_long_matched_term = true;
        }
        matched.push(qt.clone());
    }
    if matched.is_empty() {
        for ec in &entry_code_tokens {
            if query_code_tokens.iter().any(|qc| qc == ec)
                && !matched.iter().any(|m: &String| m == ec)
            {
                matched.push(ec.clone());
            }
        }
        return matched;
    }
    let has_anchor = has_shared_code_or_acronym(
        &matched,
        query_code_tokens,
        query_acronyms,
        &entry_code_tokens,
        &entry_acronyms,
    );
    if has_anchor && matched.len() > 1 {
        let anchors_present = matched.iter().any(|term| {
            is_term_code_or_acronym_anchor(
                term,
                query_code_tokens,
                query_acronyms,
                &entry_code_tokens,
                &entry_acronyms,
            )
        });
        if anchors_present {
            matched.retain(|term| {
                is_term_code_or_acronym_anchor(
                    term,
                    query_code_tokens,
                    query_acronyms,
                    &entry_code_tokens,
                    &entry_acronyms,
                ) || (term.chars().count() >= MIN_SECONDARY_NON_ANCHOR_CHARS
                    && !is_high_df_cold_start_term(term, entry_token_sets))
            });
        }
    }
    if matched.len() == 1 {
        let term = &matched[0];
        let is_rare_long = term.chars().count() >= MIN_RARE_SINGLE_TERM_CHARS
            && (entry_token_sets.len() <= 1 || corpus_term_doc_freq(term, entry_token_sets) <= 1);
        if !has_anchor && !is_rare_long {
            matched.clear();
        }
    } else {
        let high_coverage = matched.len() * 4 >= entry_terms.len();
        if matched.len() < 4 && !high_coverage && !has_anchor && !has_long_matched_term {
            matched.clear();
        }
    }
    matched
}

pub(crate) fn rank_axioms_with_overlap_cached_in_corpus(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
    query_vec_cache: &mut Option<Vec<f32>>,
    passage_cache_opt: Option<(&crate::retrieval::QueryLruCache, &str)>,
    workspace_corpus_opt: Option<(&RcuIndex, &str, &str)>,
) -> Vec<(usize, Vec<String>, ConstitutionAxiom)> {
    let query_terms = tokenize_domain_terms(text);
    let workspace_df = workspace_corpus_opt
        .and_then(|(rcu, ns, egress)| WorkspaceTermDf::compute(rcu, ns, egress, &query_terms));
    rank_axioms_with_overlap_cached_with_df(
        constitution,
        text,
        neural_embedder,
        query_vec_cache,
        passage_cache_opt,
        workspace_df.as_ref(),
    )
}

pub(crate) fn rank_axioms_with_overlap_cached_with_df(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
    query_vec_cache: &mut Option<Vec<f32>>,
    passage_cache_opt: Option<(&crate::retrieval::QueryLruCache, &str)>,
    workspace_df: Option<&WorkspaceTermDf>,
) -> Vec<(usize, Vec<String>, ConstitutionAxiom)> {
    let neural = neural_embedder.filter(|e| e.is_neural_e5());
    let query_terms = tokenize_domain_terms(text);
    let (query_code_tokens, query_acronyms) = extract_specific_raw_tokens(text);
    let axiom_token_sets: Vec<Vec<String>> = constitution
        .axioms
        .iter()
        .map(|ax| tokenize_domain_terms(&ax.statement))
        .collect();
    let mut scored: Vec<(usize, f64, Vec<String>, ConstitutionAxiom)> = constitution
        .axioms
        .iter()
        .enumerate()
        .map(|(idx, ax)| {
            let mut matched = score_entry_lexical_overlap(
                &ax.statement,
                &axiom_token_sets[idx],
                &axiom_token_sets,
                &query_terms,
                &query_code_tokens,
                &query_acronyms,
                workspace_df,
            );
            let mut hits = matched.len();
            if hits == 0
                && let Some(emb) = neural
            {
                let qv = query_vec_cache.get_or_insert_with(|| match passage_cache_opt {
                    Some((cache, ns)) => cache.get_or_embed_query(ns, text, emb),
                    None => emb.embed_query(text),
                });
                let sim = match passage_cache_opt {
                    Some((cache, ns)) => {
                        let pv = cache.get_or_embed_cognitive_passage(ns, &ax.id, &ax.statement, emb);
                        cosine_similarity(qv, &pv)
                    }
                    None => cosine_similarity(qv, &emb.embed_passage(&ax.id, &ax.statement)),
                };
                if sim >= NEURAL_AXIOM_SEMANTIC_FLOOR {
                    hits = 1;
                    matched.push(format!("semantic={sim:.2}"));
                }
            }
            (hits, (hits as f64) + ax.weight, matched, ax.clone())
        })
        .collect();
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| a.3.id.cmp(&b.3.id))
    });
    scored
        .into_iter()
        .map(|(hits, _, matched, ax)| (hits, matched, ax))
        .collect()
}

pub(crate) fn rank_axioms_with_overlap_cached(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
    query_vec_cache: &mut Option<Vec<f32>>,
    passage_cache_opt: Option<(&crate::retrieval::QueryLruCache, &str)>,
) -> Vec<(usize, Vec<String>, ConstitutionAxiom)> {
    rank_axioms_with_overlap_cached_in_corpus(
        constitution,
        text,
        neural_embedder,
        query_vec_cache,
        passage_cache_opt,
        None,
    )
}

pub(crate) fn rank_axioms_with_overlap(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
) -> Vec<(usize, Vec<String>, ConstitutionAxiom)> {
    let mut query_vec_cache = None;
    rank_axioms_with_overlap_cached(constitution, text, neural_embedder, &mut query_vec_cache, None)
}

pub(crate) fn match_guardian_watch_domains_cached_with_df(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
    query_vec_cache: &mut Option<Vec<f32>>,
    passage_cache_opt: Option<(&crate::retrieval::QueryLruCache, &str)>,
    workspace_df: Option<&WorkspaceTermDf>,
) -> Vec<(usize, f32, GuardianWatchEntry)> {
    let neural = neural_embedder.filter(|e| e.is_neural_e5());
    let query_terms = tokenize_domain_terms(text);
    let (query_code_tokens, query_acronyms) = extract_specific_raw_tokens(text);
    let guardian_token_sets: Vec<Vec<String>> = constitution
        .expertise_map
        .guardian_watch
        .iter()
        .map(|g| tokenize_domain_terms(&g.domain))
        .collect();
    let mut matched_guardians: Vec<(usize, f32, GuardianWatchEntry)> = constitution
        .expertise_map
        .guardian_watch
        .iter()
        .enumerate()
        .filter_map(|(idx, g)| {
            let overlap = score_entry_lexical_overlap(
                &g.domain,
                &guardian_token_sets[idx],
                &guardian_token_sets,
                &query_terms,
                &query_code_tokens,
                &query_acronyms,
                workspace_df,
            );
            if !overlap.is_empty() {
                let lex_score = score_domain_match(text, &g.domain).max(overlap.len() * 2);
                return Some((lex_score, 1.0f32, g.clone()));
            }
            if let Some(emb) = neural {
                let qv = query_vec_cache.get_or_insert_with(|| match passage_cache_opt {
                    Some((cache, ns)) => cache.get_or_embed_query(ns, text, emb),
                    None => emb.embed_query(text),
                });
                let sim = match passage_cache_opt {
                    Some((cache, ns)) => {
                        let pv = cache.get_or_embed_cognitive_passage(ns, "", &g.domain, emb);
                        cosine_similarity(qv, &pv)
                    }
                    None => cosine_similarity(qv, &emb.embed_passage("", &g.domain)),
                };
                if sim >= NEURAL_GUARDIAN_SEMANTIC_FLOOR {
                    return Some((1, sim, g.clone()));
                }
            }
            None
        })
        .collect();
    matched_guardians.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| a.2.domain.cmp(&b.2.domain))
    });
    matched_guardians
}

#[cfg(test)]
pub(crate) fn match_guardian_watch_domains_cached(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
    query_vec_cache: &mut Option<Vec<f32>>,
    passage_cache_opt: Option<(&crate::retrieval::QueryLruCache, &str)>,
) -> Vec<(usize, f32, GuardianWatchEntry)> {
    match_guardian_watch_domains_cached_with_df(
        constitution,
        text,
        neural_embedder,
        query_vec_cache,
        passage_cache_opt,
        None,
    )
}

/// Match `guardian_watch` domains using domain-agnostic single-term specificity gating and
/// neural E5 semantic fallback.
pub(crate) fn match_guardian_watch_domains(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
) -> Vec<(usize, f32, GuardianWatchEntry)> {
    let mut query_vec_cache = None;
    match_guardian_watch_domains_cached_with_df(
        constitution,
        text,
        neural_embedder,
        &mut query_vec_cache,
        None,
        None,
    )
}

#[cfg(test)]
pub(crate) fn rank_axioms_for_text(
    constitution: &Constitution,
    text: &str,
) -> Vec<ConstitutionAxiom> {
    rank_axioms_with_overlap(constitution, text, None)
        .into_iter()
        .map(|(_, _, ax)| ax)
        .collect()
}

pub(crate) fn score_domain_match(concept: &str, domain: &str) -> usize {
    let concept_norm = crate::util::normalize_unicode_lower(concept);
    let domain_norm = crate::util::normalize_unicode_lower(domain);
    if concept_norm.is_empty() || domain_norm.is_empty() {
        return 0;
    }

    let concept_tokens = tokenize_domain_terms(&concept_norm);
    let domain_tokens = tokenize_domain_terms(&domain_norm);
    let mut score = 0usize;

    if concept_tokens.len() >= 2
        && (domain_norm.contains(&concept_norm) || concept_norm.contains(&domain_norm))
    {
        score += 6;
    }

    for ct in &concept_tokens {
        if domain_tokens.iter().any(|dt| dt == ct) {
            score += 4;
        } else if ct.chars().count() >= 5
            && domain_tokens
                .iter()
                .any(|dt| tokens_morphologically_match(ct, dt))
        {
            score += 2;
        }
    }
    score
}
