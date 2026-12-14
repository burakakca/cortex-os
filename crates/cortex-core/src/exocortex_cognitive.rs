//! Evidence-grounded `cortex_steelman_challenge` (`AC-03.2`) and `SymbolKind`-aware
//! `cortex_socratic_explain` (`AC-03.3`) cognitive assemblers split from `exocortex.rs` (`P1.3` / `DF-Q7`).

#![forbid(unsafe_code)]

use crate::db::SqlitePool;
use crate::exocortex::{Constitution, ConstitutionAxiom, GuardianWatchEntry};
pub use crate::exocortex_socratic::{
    SocraticExplainRequest, SocraticExplainResponse, execute_socratic_explain,
    execute_socratic_explain_grounded, execute_socratic_explain_grounded_with_head,
};
use crate::rcu::RcuIndex;
use crate::retrieval::{RecallNodeHit, RecallRequest, RevokedDecisionHit};
use crate::schema::Reversibility;
use crate::tensor::{Embedder, cosine_similarity};
use serde::{Deserialize, Serialize};

pub(crate) const MAX_STEELMAN_SUMMARY_SNIPPET_CHARS: usize = 160;
/// Strict neural E5 cosine threshold for cross-lingual/semantic axiom matching when lexical overlap is 0.
const NEURAL_AXIOM_SEMANTIC_FLOOR: f32 = 0.855;
/// Strict neural E5 cosine threshold for semantic `guardian_watch` fallback when lexical overlap is 0.
const NEURAL_GUARDIAN_SEMANTIC_FLOOR: f32 = 0.855;
/// Minimum character length for a rare (`df <= 1`), non-code, non-acronym single lexical term
/// to trigger an axiom or guardian domain without a second corroborating term (`DF-314-24`).
/// Kept strictly above common 9–12 char engineering nouns (`introduce`, `production`, `boundaries`,
/// `frameworks`, `distributed`, `dependencies`, `abstractions`).
const MIN_RARE_SINGLE_TERM_CHARS: usize = 13;
/// Minimum character length for a corroborating domain term inside a small (`2..=3`-term),
/// low-coverage (`< 25%`) overlap against a long axiom statement (`DF-314-24` / `DF-314-33`).
const MIN_CORROBORATING_DOMAIN_TERM_CHARS: usize = 9;

#[derive(Debug, Clone)]
pub struct SteelmanRequest<'a> {
    pub decision_summary: &'a str,
    pub reversibility: Reversibility,
    pub namespace: &'a str,
    pub egress_mode: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindSpotDimension {
    pub slot: u8,
    pub category: String,
    pub challenge_question: String,
    pub anchored_evidence: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SteelmanChallengeResponse {
    pub decision_summary: String,
    pub reversibility: Reversibility,
    pub requires_explicit_rationale: bool,
    pub counter_thesis: String,
    pub blind_spot_rubric: [BlindSpotDimension; 3],
    pub cited_axioms: Vec<ConstitutionAxiom>,
    pub guardian_alerts: Vec<GuardianWatchEntry>,
    pub revoked_decisions: Vec<RevokedDecisionHit>,
    #[serde(default)]
    pub active_pack_ids: Vec<String>,
    #[serde(default)]
    pub dropped_pack_ids: Vec<String>,
    #[serde(default)]
    pub pack_blind_spots: Vec<String>,
}

pub(crate) fn format_steelman_summary_snippet(raw: &str, max_chars: usize) -> String {
    crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(raw, max_chars)
}

fn is_domain_stopword(t: &str) -> bool {
    matches!(t, "and" | "the" | "for" | "with" | "from" | "into" | "that")
        || matches!(t, "this" | "are" | "not" | "use" | "via" | "of" | "in")
        || matches!(t, "to" | "on" | "at" | "by" | "an" | "as" | "or" | "is")
        || matches!(t, "be" | "it" | "we" | "do" | "no" | "if" | "ve" | "de")
        || matches!(t, "da" | "bu" | "bir" | "ile" | "all" | "any" | "can")
        || matches!(t, "must" | "should" | "never" | "always")
}

fn tokenize_domain_terms(text: &str) -> Vec<String> {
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

/// Safe exact + grammatical inflection matcher (`DF-Q7`): eliminates 5-char prefix collisions
/// (`generate` != `generic`, `content` != `context`, `complex`/`complete` != `compliance`) while
/// preserving genuine singular/plural and derivational inflections (`payment`/`payments`,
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
/// without any language-specific static denylist (`DF-314-24`, `ADR-0008`).
fn extract_specific_raw_tokens(text: &str) -> (Vec<String>, Vec<String>) {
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
    if matched.iter().any(|term| {
        term.chars().count() >= 5
            && entry_code_tokens.iter().any(|ec| {
                (ec.contains('_') || ec.contains("::"))
                    && ec.split(|c: char| !c.is_alphanumeric()).any(|seg| {
                        seg.chars().count() >= 5 && tokens_morphologically_match(term, seg)
                    })
            })
    }) {
        return true;
    }
    matched.iter().any(|term| {
        entry_acronyms.iter().any(|ac| ac == term)
            && (query_acronyms.iter().any(|qa| qa == term)
                || query_code_tokens.iter().any(|qc| {
                    qc == term
                        || qc
                            .split(|c: char| !c.is_alphanumeric())
                            .any(|seg| seg == term)
                }))
    })
}

fn score_entry_lexical_overlap(
    entry_raw: &str,
    entry_terms: &[String],
    entry_token_sets: &[Vec<String>],
    query_terms: &[String],
    query_code_tokens: &[String],
    query_acronyms: &[String],
) -> Vec<String> {
    let (entry_code_tokens, entry_acronyms) = extract_specific_raw_tokens(entry_raw);
    let mut matched = Vec::new();
    let mut has_long_matched_term = false;
    for qt in query_terms {
        if qt.chars().count() >= 3
            && let Some(at) = entry_terms
                .iter()
                .find(|at| tokens_morphologically_match(qt, at))
            && !matched.iter().any(|m: &String| m == qt)
        {
            if qt.chars().count() >= MIN_CORROBORATING_DOMAIN_TERM_CHARS
                || at.chars().count() >= MIN_CORROBORATING_DOMAIN_TERM_CHARS
            {
                has_long_matched_term = true;
            }
            matched.push(qt.clone());
        }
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

pub(crate) fn rank_axioms_with_overlap_cached(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
    query_vec_cache: &mut Option<Vec<f32>>,
    passage_cache_opt: Option<(&crate::retrieval::QueryLruCache, &str)>,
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
            );
            let mut hits = matched.len();
            if hits == 0
                && let Some(emb) = neural
            {
                let qv = query_vec_cache.get_or_insert_with(|| emb.embed_query(text));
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

pub(crate) fn rank_axioms_with_overlap(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
) -> Vec<(usize, Vec<String>, ConstitutionAxiom)> {
    let mut query_vec_cache = None;
    rank_axioms_with_overlap_cached(constitution, text, neural_embedder, &mut query_vec_cache, None)
}

fn match_guardian_watch_domains_cached(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
    query_vec_cache: &mut Option<Vec<f32>>,
    passage_cache_opt: Option<(&crate::retrieval::QueryLruCache, &str)>,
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
            );
            if !overlap.is_empty() {
                let lex_score = score_domain_match(text, &g.domain).max(overlap.len() * 2);
                return Some((lex_score, 1.0f32, g.clone()));
            }
            if let Some(emb) = neural {
                let qv = query_vec_cache.get_or_insert_with(|| emb.embed_query(text));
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

/// Match `guardian_watch` domains using domain-agnostic single-term specificity gating +
/// neural E5 semantic fallback (`NEURAL_GUARDIAN_SEMANTIC_FLOOR`).
pub(crate) fn match_guardian_watch_domains(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
) -> Vec<(usize, f32, GuardianWatchEntry)> {
    let mut query_vec_cache = None;
    match_guardian_watch_domains_cached(
        constitution,
        text,
        neural_embedder,
        &mut query_vec_cache,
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

fn format_hit_brief(h: &RecallNodeHit, query: &str) -> String {
    let snippet = crate::bpe_budget::distill_stage2_body_bytes(&h.body, 260, query);
    format!("[{}] {}: {}", h.uid, h.title, snippet)
}

pub fn execute_steelman_challenge(
    cortex_pool: &SqlitePool,
    code_pool_opt: Option<&SqlitePool>,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    cache: &crate::retrieval::QueryLruCache,
    constitution: &Constitution,
    req: &SteelmanRequest<'_>,
) -> rusqlite::Result<SteelmanChallengeResponse> {
    execute_steelman_challenge_for_paths(
        cortex_pool,
        code_pool_opt,
        rcu,
        embedder,
        cache,
        constitution,
        req,
        &[],
    )
}

/// Path-aware variant of [`execute_steelman_challenge`] that feeds `changed_files` into
/// non-destructive `path_globs` recall (`Step 4` + `Step 5`), boosting directly touched ADRs
/// while keeping strongly pierced out-of-scope ADRs anchored alongside them (`P12`).
#[allow(clippy::too_many_arguments)]
pub fn execute_steelman_challenge_for_paths(
    cortex_pool: &SqlitePool, code_pool_opt: Option<&SqlitePool>, rcu: &RcuIndex,
    embedder: &dyn Embedder, cache: &crate::retrieval::QueryLruCache, constitution: &Constitution,
    req: &SteelmanRequest<'_>, changed_files: &[String],
) -> rusqlite::Result<SteelmanChallengeResponse> {
    execute_steelman_challenge_for_paths_with_head(
        cortex_pool, code_pool_opt, rcu, embedder, None, cache, constitution, req, changed_files,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_steelman_challenge_for_paths_with_head(
    cortex_pool: &SqlitePool, code_pool_opt: Option<&SqlitePool>, rcu: &RcuIndex,
    embedder: &dyn Embedder, decision_head: Option<&crate::ugate::DecisionHead>,
    cache: &crate::retrieval::QueryLruCache, constitution: &Constitution,
    req: &SteelmanRequest<'_>, changed_files: &[String],
) -> rusqlite::Result<SteelmanChallengeResponse> {
    let (recall, mut shared_query_vec) =
        crate::retrieval::execute_hybrid_recall_with_path_scope_and_qvec_with_head(
            cortex_pool,
            code_pool_opt,
            rcu,
            embedder,
            decision_head,
            cache,
            &RecallRequest {
                query: req.decision_summary,
                namespace: req.namespace,
                egress_mode: req.egress_mode,
                top_k: 6,
                token_budget: 2048,
                now_iso_opt: None,
            },
            changed_files,
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )?;

    let ranked_with_hits = rank_axioms_with_overlap_cached(
        constitution,
        req.decision_summary,
        Some(embedder),
        &mut shared_query_vec,
        Some((cache, req.namespace)),
    );
    let matched_axioms: Vec<(Vec<String>, ConstitutionAxiom)> = ranked_with_hits
        .iter()
        .filter(|(hits, _, _)| *hits > 0)
        .map(|(_, terms, ax)| (terms.clone(), ax.clone()))
        .collect();
    let cited_axioms: Vec<ConstitutionAxiom> =
        matched_axioms.iter().map(|(_, ax)| ax.clone()).collect();

    let matched_guardians = match_guardian_watch_domains_cached(
        constitution,
        req.decision_summary,
        Some(embedder),
        &mut shared_query_vec,
        Some((cache, req.namespace)),
    );

    let summary_snippet =
        format_steelman_summary_snippet(req.decision_summary, MAX_STEELMAN_SUMMARY_SNIPPET_CHARS);

    let active_hit_0 = recall.active_hits.first();
    let active_hit_1 = recall.active_hits.get(1);
    let matched_revoked = recall.revoked_decisions.first();

    // Assemble an honest, evidence-grounded counter-thesis citing ONLY genuinely matched records.
    let mut counter_parts: Vec<String> = vec![format!(
        "Proceeding with `{summary_snippet}` ({rev}):",
        rev = req.reversibility.as_str(),
    )];
    if let Some((overlap, ax)) = matched_axioms.first() {
        let ax_snippet =
            crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(&ax.statement, 140);
        counter_parts.push(format!(
            "Direct tension with constitutional axiom [{}] (matched: {}; weight={:.2}): \"{}\".",
            ax.id,
            overlap.join(", "),
            ax.weight,
            ax_snippet
        ));
    }
    if let Some(hit) = active_hit_0 {
        counter_parts.push(format!(
            "Matched verified record: {}.",
            format_hit_brief(hit, req.decision_summary)
        ));
    }
    if let Some(hit2) = active_hit_1 {
        counter_parts.push(format!(
            "Additional verified record: {}.",
            format_hit_brief(hit2, req.decision_summary)
        ));
    }
    if let Some(rev) = matched_revoked {
        let sup_note = rev
            .superseded_by
            .as_deref()
            .map(|s| format!(" (superseded by {s})"))
            .unwrap_or_default();
        counter_parts.push(format!(
            "Matched revoked precedent: [{}] {}{sup_note}.",
            rev.uid, rev.title
        ));
    }
    if matched_axioms.is_empty() && active_hit_0.is_none() && matched_revoked.is_none() {
        counter_parts.push(
            "No workspace axiom, active ADR, or revoked precedent matched directly; review reversibility, blast radius, and rollback criteria manually."
                .to_string(),
        );
    }
    let counter_thesis = counter_parts.join(" ");

    // Consume active recall hits monotonically across Slots 1–3 so no ADR is duplicated across
    // rubric slots and `#1` active ADR (`active_hit_0`) is never skipped when Slot 1 cites an
    // axiom (`Step 5` Round-2 B1).
    let mut next_hit_idx: usize = 0;

    // Slot 1: Matched constitutional axiom, matched active ADR, or honest reversibility checkpoint.
    let (slot1_cat, slot1_q, slot1_ev) = if let Some((overlap, ax)) = matched_axioms.first() {
        (
            format!("Axiom Tension ({})", ax.id),
            format!(
                "How does this proposal satisfy [{}] without regressing `{}`?",
                ax.id,
                overlap.join(", ")
            ),
            format!("[{}] {}", ax.id, ax.statement),
        )
    } else if let Some(hit) = recall.active_hits.get(next_hit_idx) {
        next_hit_idx += 1;
        (
            format!("Active Record Alignment ({})", hit.uid),
            format!(
                "Does this proposal preserve every normative constraint established in [{}] ({})?",
                hit.uid, hit.title
            ),
            format_hit_brief(hit, req.decision_summary),
        )
    } else {
        (
            "Reversibility & Rollback".to_string(),
            format!(
                "What is the concrete rollback path and blast radius if this `{}` change regresses?",
                req.reversibility.as_str()
            ),
            "Unanchored: no matching ADR or axiom.".to_string(),
        )
    };

    // Slot 2: Matched guardian domain, secondary axiom, next unconsumed active ADR, or input boundary check.
    let (slot2_cat, slot2_q, slot2_ev) = if let Some((_, _, gw)) = matched_guardians.first() {
        let ev = match recall.active_hits.get(next_hit_idx) {
            Some(hit) => {
                next_hit_idx += 1;
                format!(
                    "{} ({}) | {}",
                    gw.domain,
                    gw.sensitivity,
                    format_hit_brief(hit, req.decision_summary)
                )
            }
            None => format!("{} ({})", gw.domain, gw.sensitivity),
        };
        (
            format!("Guardian Scope ({})", gw.sensitivity),
            format!(
                "Under watched domain `{}` ({}), what failure mode or trust-boundary violation could this proposal introduce?",
                gw.domain, gw.sensitivity
            ),
            ev,
        )
    } else if let Some((overlap, ax2)) = matched_axioms.get(1) {
        (
            format!("Secondary Axiom ({})", ax2.id),
            format!(
                "How does this proposal uphold [{}] around `{}`?",
                ax2.id,
                overlap.join(", ")
            ),
            format!("[{}] {}", ax2.id, ax2.statement),
        )
    } else if let Some(hit) = recall.active_hits.get(next_hit_idx) {
        next_hit_idx += 1;
        (
            format!("Precedent Boundary ({})", hit.uid),
            format!(
                "What coupling or invariant conflict with [{}] ({}) needs an explicit compatibility check?",
                hit.uid, hit.title
            ),
            format_hit_brief(hit, req.decision_summary),
        )
    } else {
        (
            "Failure & Input Boundaries".to_string(),
            "Which malformed, concurrent, or degraded inputs could cause silent failure or resource exhaustion?".to_string(),
            "Unanchored: no matching guardian_watch domain.".to_string(),
        )
    };

    // Slot 3: Matched revoked precedent, secondary guardian, next unconsumed active ADR, or verification proof.
    let (slot3_cat, slot3_q, slot3_ev) = if let Some(rev) = matched_revoked {
        let sup_note = rev
            .superseded_by
            .as_deref()
            .map(|s| format!(" (superseded by {s})"))
            .unwrap_or_default();
        (
            format!("Revoked Precedent ({})", rev.uid),
            format!(
                "How does this proposal avoid repeating the failure mode behind revoked [{}] ({}){sup_note}?",
                rev.uid, rev.title
            ),
            format!(
                "[{}] {}: {}",
                rev.uid,
                rev.title,
                crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(&rev.body, 140)
            ),
        )
    } else if let Some((_, _, gw2)) = matched_guardians.get(1) {
        let ev = match recall.active_hits.get(next_hit_idx) {
            Some(hit) => format!(
                "{} ({}) | {}",
                gw2.domain,
                gw2.sensitivity,
                format_hit_brief(hit, req.decision_summary)
            ),
            None => format!("{} ({})", gw2.domain, gw2.sensitivity),
        };
        (
            format!("Secondary Guardian ({})", gw2.sensitivity),
            format!(
                "What measurable ceiling or invariant protects `{}` ({}) under this design?",
                gw2.domain, gw2.sensitivity
            ),
            ev,
        )
    } else if let Some(hit) = recall.active_hits.get(next_hit_idx) {
        (
            format!("Secondary Precedent ({})", hit.uid),
            format!(
                "What additional invariant from [{}] ({}) must be proven compatible before merge?",
                hit.uid, hit.title
            ),
            format_hit_brief(hit, req.decision_summary),
        )
    } else {
        (
            "Falsifiable Verification".to_string(),
            "What automated test or benchmark would falsify this proposal's core assumptions before merge?".to_string(),
            "Unanchored: no matching revoked precedent.".to_string(),
        )
    };

    let blind_spot_rubric = [
        BlindSpotDimension {
            slot: 1,
            category: slot1_cat,
            challenge_question: slot1_q,
            anchored_evidence: slot1_ev,
        },
        BlindSpotDimension {
            slot: 2,
            category: slot2_cat,
            challenge_question: slot2_q,
            anchored_evidence: slot2_ev,
        },
        BlindSpotDimension {
            slot: 3,
            category: slot3_cat,
            challenge_question: slot3_q,
            anchored_evidence: slot3_ev,
        },
    ];

    // `DF-Q7`: Preserve ONLY relevance-matched revoked decisions from recall (never dump
    // unrelated deprecated decisions from the namespace).
    let revoked_decisions = recall.revoked_decisions;
    let guardian_alerts: Vec<GuardianWatchEntry> =
        matched_guardians.into_iter().map(|(_, _, g)| g).collect();
    let has_one_way_axiom = cited_axioms
        .iter()
        .any(|ax| ax.reversibility == Reversibility::OneWayDoor);
    let has_strict_guardian = guardian_alerts
        .iter()
        .any(|g| g.sensitivity.trim().eq_ignore_ascii_case("STRICT"));
    let requires_explicit_rationale =
        req.reversibility == Reversibility::OneWayDoor || has_one_way_axiom || has_strict_guardian;

    Ok(SteelmanChallengeResponse {
        decision_summary: req.decision_summary.to_string(),
        reversibility: req.reversibility,
        requires_explicit_rationale,
        counter_thesis,
        blind_spot_rubric,
        cited_axioms,
        guardian_alerts,
        revoked_decisions,
        active_pack_ids: Vec::new(),
        dropped_pack_ids: Vec::new(),
        pack_blind_spots: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{ApprovalAttestation, insert_node_attested};
    use crate::retrieval::QueryLruCache;
    use crate::schema::{EpistemicStatus, NewNode, NodeType, Sensitivity, StageStatus};
    use crate::tensor::{DeterministicEmbedder, active_quant_profile_id};

    #[test]
    fn p13_df_q7_eliminates_5char_prefix_collisions_and_unrelated_revoked_dumps() {
        // 1. Direct regression for all 3 live MCP prefix-collision hallucinations!
        assert!(!tokens_morphologically_match("generate", "generic"));
        assert!(!tokens_morphologically_match("content", "context"));
        assert!(!tokens_morphologically_match("complex", "compliance"));
        assert!(!tokens_morphologically_match("complete", "compliance"));
        // Genuine inflections still match!
        assert!(tokens_morphologically_match("payment", "payments"));
        assert!(tokens_morphologically_match("atomic", "atomics"));
        assert!(tokens_morphologically_match("isolate", "isolation"));
        assert!(tokens_morphologically_match("transaction", "transactional"));

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let rcu = RcuIndex::new(active_quant_profile_id());
        let embedder = DeterministicEmbedder::default();
        let cache = QueryLruCache::new(64);
        let c = Constitution::default_profile();

        // Seed an unrelated revoked decision to prove Steelman does NOT unconditionally dump it.
        {
            let conn = pool.acquire().unwrap();
            let att = ApprovalAttestation::TtyPin {
                reviewer_id: "alice".to_string(),
                pin_nonce_hash: "p13-seed".to_string(),
            };
            let _ = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "DEC-OLD-SQL".to_string(),
                    namespace: "ws:p13".to_string(),
                    node_type: NodeType::Decision,
                    title: "Legacy Raw SQL String Interpolation".to_string(),
                    body: "Revoked due to SQL injection.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some(embedder.model_id().to_string()),
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .unwrap();
        }

        // Exact live Turn-1 MCP probe that suffered 3-for-3 hallucinations (`AX-003`, `AX-002`, `Privacy/Compliance`).
        let resp = execute_steelman_challenge(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &c,
            &SteelmanRequest {
                decision_summary: "Generate complete static HTML content preview with complex markdown diagrams",
                reversibility: Reversibility::TwoWayDoor,
                namespace: "ws:p13",
                egress_mode: "cloud_llm",
            },
        )
        .expect("steelman");
        assert!(
            resp.cited_axioms.is_empty(),
            "DF-Q7: generate/content/complete/complex must NOT match AX-002/AX-003: {:?}",
            resp.cited_axioms
        );
        assert!(
            resp.guardian_alerts.is_empty(),
            "DF-Q7: complex/complete must NOT match Privacy & Compliance guardian: {:?}",
            resp.guardian_alerts
        );
        assert!(
            resp.revoked_decisions.is_empty(),
            "DF-Q7: unrelated revoked SQL decision must NOT be dumped unconditionally: {:?}",
            resp.revoked_decisions
        );
        assert!(
            resp.counter_thesis.contains("No workspace axiom"),
            "must honestly state zero direct matches: {}",
            resp.counter_thesis
        );

        // Positive recall still works cleanly for real domain matches!
        let pos = execute_steelman_challenge(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &c,
            &SteelmanRequest {
                decision_summary: "Bypass idempotency keys across payment boundaries",
                reversibility: Reversibility::OneWayDoor,
                namespace: "ws:p13",
                egress_mode: "cloud_llm",
            },
        )
        .expect("positive steelman");
        assert!(
            pos.cited_axioms.iter().any(|a| a.id == "AX-001"),
            "positive payment/idempotency proposal must cite AX-001: {:?}",
            pos.cited_axioms
        );
    }

    #[test]
    fn p13_socratic_questions_adapt_to_enum_member_symbol_kind() {
        let code_pool = SqlitePool::open_code_in_memory(1).expect("code pool");
        {
            let conn = code_pool.acquire().unwrap();
            crate::db::ensure_scip_symbols_fts(&conn).unwrap();
            crate::db::upsert_scip_symbol_for_namespace(
                &conn,
                "ws:p13-soc",
                Sensitivity::Public,
                &crate::schema::ScipSymbol {
                    file_path: "crates/cortex-cli/src/cli/args_hooks.rs".to_string(),
                    symbol: "rust-analyzer cargo cortex-cli 3.12.0 cli/args_hooks/HookAgyEvent#PreInvocation.".to_string(),
                    kind: "EnumMember".to_string(),
                    display_name: "PreInvocation".to_string(),
                    doc_summary: Some("Fires before every Antigravity model invocation.".to_string()),
                },
            )
            .unwrap();
        }
        let c = Constitution::default_profile();
        let resp = execute_socratic_explain(
            Some(&code_pool),
            &c,
            &SocraticExplainRequest {
                concept: "HookAgyEvent PreInvocation lifecycle",
                scip_symbol_opt: Some("PreInvocation"),
                namespace: "ws:p13-soc",
                egress_mode: "cloud_llm",
            },
        )
        .expect("socratic");
        assert_eq!(resp.code_symbols[0].kind, "EnumMember");
        assert!(
            resp.guiding_questions[0].contains("Variant contract"),
            "EnumMember should get variant-aware question, got: {:?}",
            resp.guiding_questions
        );
        assert!(
            resp.guiding_questions[1].contains("Exhaustiveness"),
            "EnumMember q2 should check match exhaustiveness, got: {:?}",
            resp.guiding_questions
        );
    }

    #[test]
    fn step5_p12_steelman_changed_files_grounds_both_adr0008_and_adr0006_with_pierced_clauses() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let embedder = crate::tensor::DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = crate::retrieval::QueryLruCache::new(64);
        let ns = "ws:step5-p12";

        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let adr_paths = [
            (
                "ADR-0005",
                "SQLite Migration v4 namespace isolation and layered ancestry",
                "docs/adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md",
            ),
            (
                "ADR-0006",
                "Triple-target neural runtime, StatelessZeroDb guard, and cortex-sys FFI isolation",
                "docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md",
            ),
            (
                "ADR-0008",
                "Language-agnostic U-Gate v2, pure-Rust E5 decision head, and is_neural_e5 gate",
                "docs/adr/ADR-0008-language-agnostic-ugate-e5-decision-head.md",
            ),
            (
                "ADR-0013",
                "Governed SCIP egress sensitivity ceiling and instant read-time revocation",
                "docs/adr/ADR-0013-governed-scip-egress-sensitivity.md",
            ),
        ];
        {
            let att = crate::db::ApprovalAttestation::TestSynthetic {
                reviewer_id: "step5_p12".to_string(),
            };
            let conn = pool.acquire().expect("conn");
            for (uid, title, rel_path) in adr_paths {
                let body =
                    std::fs::read_to_string(workspace_root.join(rel_path)).expect("read adr");
                let rec = crate::db::insert_node_attested(
                    &conn,
                    &crate::schema::NewNode {
                        uid: uid.to_string(),
                        namespace: ns.to_string(),
                        node_type: crate::schema::NodeType::Decision,
                        title: title.to_string(),
                        body,
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: crate::schema::EpistemicStatus::HumanVerified,
                        stage_status: crate::schema::StageStatus::Active,
                        sensitivity: Some(crate::schema::Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-12-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert");
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    None,
                    crate::rcu::IndexedNode::from_record(&rec),
                    vec,
                    "2026-12-01T00:00:00Z",
                )
                .expect("upsert");
            }
        }

        let mut constitution = Constitution::default_profile();
        constitution.axioms.push(ConstitutionAxiom {
            id: "AX-FFI".to_string(),
            statement: "Restrict unsafe libc FFI wrappers strictly to cortex-sys.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            weight: 0.99,
            review_horizon_days: 180,
        });
        let resp = execute_steelman_challenge_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &constitution,
            &SteelmanRequest {
                decision_summary: "Add an unsafe libc FFI wrapper directly inside cortex-core and introduce a static English/Turkish stop-word lexicon in ugate",
                reversibility: Reversibility::OneWayDoor,
                namespace: ns,
                egress_mode: "cloud_llm",
            },
            &["crates/cortex-core/src/ugate/mod.rs".to_string()],
        )
        .expect("P12 steelman");

        assert!(
            resp.counter_thesis.contains("[ADR-0008]"),
            "P12 Steelman with changed_files=ugate/mod.rs must cite ADR-0008: {}",
            resp.counter_thesis
        );
        assert!(
            resp.counter_thesis.contains("[ADR-0006]"),
            "P12 Steelman must also retain pierced ADR-0006: {}",
            resp.counter_thesis
        );
        assert!(
            resp.counter_thesis.contains("unsafe_code")
                || resp.counter_thesis.contains("cortex-sys"),
            "P12 ADR-0006 brief must quote the pierced unsafe/cortex-sys clause, not unrelated tokenizer prose: {}",
            resp.counter_thesis
        );
        assert!(
            !resp.counter_thesis.contains("SpFairseqTokenizer"),
            "P12 ADR-0006 brief must not dump irrelevant SpFairseqTokenizer prose: {}",
            resp.counter_thesis
        );
        // Step 5 Round-2 B1: matching AX-FFI takes Slot 1 (while single generic verb `introduce`
        // does NOT spuriously match AX-003), Slot 2 consumes `active_hit_0` (`ADR-0008`) without
        // skipping it, and Slot 3 consumes `active_hit_1` (`ADR-0006`) without duplication!
        assert!(
            resp.cited_axioms.iter().all(|a| a.id != "AX-003"),
            "generic single verb `introduce` must not spuriously match AX-003: {:?}",
            resp.cited_axioms
        );
        assert!(
            resp.blind_spot_rubric[0].category.contains("AX-FFI"),
            "Slot 1 must cite AX-FFI: {:?}",
            resp.blind_spot_rubric
        );
        assert!(
            resp.blind_spot_rubric[1].category.contains("ADR-0008"),
            "Slot 2 must consume active_hit_0 (ADR-0008) rather than skipping it: {:?}",
            resp.blind_spot_rubric
        );
        assert!(
            resp.blind_spot_rubric[2].category.contains("ADR-0006"),
            "Slot 3 must consume active_hit_1 (ADR-0006) without duplication: {:?}",
            resp.blind_spot_rubric
        );

        // Step 5 Round-2 B1 repro #1: When 0 axioms and 0 guardians match, Slot 1 takes ADR-0008,
        // Slot 2 takes ADR-0006, and Slot 3 MUST fall back to Falsifiable Verification (NOT duplicate ADR-0006!).
        let mut c_no_ax = Constitution::default_profile();
        c_no_ax.axioms.clear();
        c_no_ax.expertise_map.guardian_watch.clear();
        let resp_no_ax = execute_steelman_challenge_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &c_no_ax,
            &SteelmanRequest {
                decision_summary: "Add an unsafe libc FFI wrapper directly inside cortex-core and introduce a static English/Turkish stop-word lexicon in ugate",
                reversibility: Reversibility::OneWayDoor,
                namespace: ns,
                egress_mode: "cloud_llm",
            },
            &["crates/cortex-core/src/ugate/mod.rs".to_string()],
        )
        .expect("P12 steelman with 0 axioms");
        assert!(
            resp_no_ax.blind_spot_rubric[0]
                .category
                .contains("ADR-0008"),
            "Slot 1 must cite ADR-0008: {:?}",
            resp_no_ax.blind_spot_rubric
        );
        assert!(
            resp_no_ax.blind_spot_rubric[1]
                .category
                .contains("ADR-0006"),
            "Slot 2 must cite ADR-0006: {:?}",
            resp_no_ax.blind_spot_rubric
        );
        assert!(
            !resp_no_ax.blind_spot_rubric[2]
                .category
                .contains("ADR-0006")
                && resp_no_ax.blind_spot_rubric[2].category == "Falsifiable Verification",
            "Slot 3 must fall back to Falsifiable Verification rather than duplicating ADR-0006: {:?}",
            resp_no_ax.blind_spot_rubric
        );
    }

    #[test]
    fn df314_24_escalates_two_way_door_on_one_way_axiom_strict_guardian_and_filters_generic_terms()
    {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let rcu = RcuIndex::new(active_quant_profile_id());
        let embedder = DeterministicEmbedder::default();
        let cache = QueryLruCache::new(64);
        let c = Constitution::default_profile();

        // 1. TwoWayDoor matching a OneWayDoor axiom (`AX-001`) MUST escalate `requires_explicit_rationale`.
        let ax_esc = execute_steelman_challenge(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &c,
            &SteelmanRequest {
                decision_summary: "Skip idempotency keys on payment webhook settlement",
                reversibility: Reversibility::TwoWayDoor,
                namespace: "ws:df314-24",
                egress_mode: "cloud_llm",
            },
        )
        .expect("steelman ax escalation");
        assert!(ax_esc.cited_axioms.iter().any(|a| a.id == "AX-001"));
        assert!(
            ax_esc.requires_explicit_rationale,
            "TwoWayDoor touching OneWayDoor axiom must escalate requires_explicit_rationale"
        );

        // 2. TwoWayDoor matching a STRICT guardian (with 0 axioms) MUST escalate `requires_explicit_rationale`.
        let mut c_guard_only = c.clone();
        c_guard_only.axioms.clear();
        let gw_esc = execute_steelman_challenge(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &c_guard_only,
            &SteelmanRequest {
                decision_summary: "Change cryptographic compliance key rotation schedule",
                reversibility: Reversibility::TwoWayDoor,
                namespace: "ws:df314-24",
                egress_mode: "cloud_llm",
            },
        )
        .expect("steelman strict guardian escalation");
        assert!(gw_esc.cited_axioms.is_empty());
        assert!(
            gw_esc
                .guardian_alerts
                .iter()
                .any(|g| g.sensitivity.eq_ignore_ascii_case("STRICT"))
        );
        assert!(
            gw_esc.requires_explicit_rationale,
            "TwoWayDoor touching STRICT guardian must escalate requires_explicit_rationale"
        );

        // 3. Single generic words (`data`, `token`, `cloud`) MUST NOT trigger guardian alerts or escalate TwoWayDoor.
        for benign in [
            "Format tabular data export spacing",
            "Rename lexer token enum variant",
            "Render static cloud icon SVG asset",
        ] {
            let resp = execute_steelman_challenge(
                &pool,
                None,
                &rcu,
                &embedder,
                &cache,
                &c,
                &SteelmanRequest {
                    decision_summary: benign,
                    reversibility: Reversibility::TwoWayDoor,
                    namespace: "ws:df314-24",
                    egress_mode: "cloud_llm",
                },
            )
            .expect("benign steelman");
            assert!(
                resp.guardian_alerts.is_empty(),
                "generic single term `{benign}` must not fire guardian alert: {:?}",
                resp.guardian_alerts
            );
            assert!(
                !resp.requires_explicit_rationale,
                "unmatched TwoWayDoor `{benign}` must not escalate"
            );
        }

        // 4. Neural E5 fallback matches guardian semantically (`PII` -> Multi-Tenant Data Privacy STRICT)
        //    and escalates `TwoWayDoor` -> `requires_explicit_rationale == true`.
        struct MockGuardianE5;
        impl Embedder for MockGuardianE5 {
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn model_id(&self) -> &str {
                "mock-guardian-e5"
            }
            fn embed_query(&self, query: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
                if query.contains("PII") {
                    v[0] = 1.0;
                } else {
                    v[1] = 1.0;
                }
                v
            }
            fn embed_passage(&self, _title: &str, body: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
                if body.contains("Privacy") {
                    v[0] = 0.96;
                    v[2] = (1.0f32 - 0.96f32 * 0.96f32).sqrt();
                } else {
                    v[3] = 1.0;
                }
                v
            }
        }
        let neural_emb = MockGuardianE5;
        let neural_gw = execute_steelman_challenge(
            &pool,
            None,
            &rcu,
            &neural_emb,
            &cache,
            &c_guard_only,
            &SteelmanRequest {
                decision_summary: "Log raw user PII fields to debug stdout",
                reversibility: Reversibility::TwoWayDoor,
                namespace: "ws:df314-24",
                egress_mode: "cloud_llm",
            },
        )
        .expect("neural guardian steelman");
        assert!(
            neural_gw
                .guardian_alerts
                .iter()
                .any(|g| g.domain.contains("Privacy")),
            "neural E5 fallback must match Privacy guardian on PII proposal: {:?}",
            neural_gw.guardian_alerts
        );
        assert!(neural_gw.requires_explicit_rationale);
    }

    #[test]
    fn smell_fix_6_acronym_casing_generic_single_terms_and_shared_embed_query() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let rcu = RcuIndex::new(active_quant_profile_id());
        let embedder = DeterministicEmbedder::default();
        let cache = QueryLruCache::new(64);
        let mut c = Constitution::default_profile();
        c.axioms.push(ConstitutionAxiom {
            id: "AX-CAPS".to_string(),
            statement: "NEVER allow unverified deploys; ONLY use signed TLS releases.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            weight: 0.90,
            review_horizon_days: 180,
        });

        // 1. Generic single words (`production`, `boundaries`, `frameworks`) and lowercase
        //    emphasis words (`only`, `never`, `must`) MUST NOT escalate TwoWayDoor alone.
        for benign in [
            "Deploy static docs bundle to production",
            "Adjust sidebar flexbox layout boundaries",
            "Compare static CSS animation frameworks",
            "Render only light palette swatches never dark",
            "The parser shall read verified context",
            "The formatter shall enforce explicit string escaping",
        ] {
            let resp = execute_steelman_challenge(
                &pool,
                None,
                &rcu,
                &embedder,
                &cache,
                &c,
                &SteelmanRequest {
                    decision_summary: benign,
                    reversibility: Reversibility::TwoWayDoor,
                    namespace: "ws:smell6",
                    egress_mode: "cloud_llm",
                },
            )
            .expect("benign steelman");
            assert!(
                resp.cited_axioms.is_empty(),
                "benign `{benign}` must not cite axioms: {:?}",
                resp.cited_axioms
            );
            assert!(
                !resp.requires_explicit_rationale,
                "benign `{benign}` must not escalate TwoWayDoor"
            );
        }

        // 2. Uppercase technical acronym in query (`SQL`), code-shaped (`sql_query`), and short
        //    `+s` plural (`key`/`keys`) paired with a long domain term (`idempotency`) match.
        let sql_upper = rank_axioms_with_overlap(&c, "Audit SQL engine", None);
        assert!(
            sql_upper
                .iter()
                .any(|(h, _, ax)| *h > 0 && ax.id == "AX-001")
        );
        let sql_code = rank_axioms_with_overlap(&c, "Refactor sql_query runner", None);
        assert!(
            sql_code
                .iter()
                .any(|(h, _, ax)| *h > 0 && ax.id == "AX-001")
        );
        assert!(tokens_morphologically_match("key", "keys"));
        assert!(!tokens_morphologically_match("in", "ins"));
        let mut c_tr_ax = Constitution::default_profile();
        c_tr_ax.axioms[0].statement = Constitution::default_axiom_statements("tr")[0].to_string();
        let tr_idemp = rank_axioms_with_overlap(
            &c_tr_ax,
            "Introduce a bespoke proprietary binary framing protocol for payment webhooks without idempotency keys",
            None,
        );
        assert!(
            tr_idemp
                .iter()
                .any(|(h, _, ax)| *h > 0 && ax.id == "AX-001"),
            "short `+s` plural (`key`/`keys`) + `idempotency` must match Turkish AX-001: {tr_idemp:?}"
        );

        // `>= 5`-char segment (`tenant`) of a `snake_case` entry code token (`tenant_id`) anchors
        // AX-002 (`adr0003_phase1_cli`), while `<= 4`-char segments (`id`) stay excluded.
        let tenant_iso = rank_axioms_with_overlap(
            &c,
            "Change multi-tenant data privacy schema and cloud egress isolation policy",
            None,
        );
        assert!(
            tenant_iso
                .iter()
                .any(|(h, _, ax)| *h > 0 && ax.id == "AX-002"),
            "multi-tenant query must anchor AX-002 via `tenant_id` segment: {tenant_iso:?}"
        );

        // 3. Shared `query_vec_cache` + cognitive passage cache minimize neural embeds across matchers.
        struct CountingNeuralE5 {
            query_calls: AtomicUsize,
            passage_calls: AtomicUsize,
        }
        impl Embedder for CountingNeuralE5 {
            fn dim(&self) -> usize {
                crate::tensor::E5_HIDDEN_SIZE
            }
            fn model_id(&self) -> &str {
                crate::tensor::MODEL_ID_CANDLE_F16
            }
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                self.query_calls.fetch_add(1, Ordering::Relaxed);
                let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
                v[0] = 1.0;
                v
            }
            fn embed_passage(&self, _title: &str, _body: &str) -> Vec<f32> {
                self.passage_calls.fetch_add(1, Ordering::Relaxed);
                let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
                v[1] = 1.0;
                v
            }
        }
        let counting = CountingNeuralE5 {
            query_calls: AtomicUsize::new(0),
            passage_calls: AtomicUsize::new(0),
        };
        let cache = crate::retrieval::QueryLruCache::new(64);
        let mut shared_vec = None;
        let _ = rank_axioms_with_overlap_cached(
            &c,
            "Unrelated widget tweak",
            Some(&counting),
            &mut shared_vec,
            Some((&cache, "ws:count-test")),
        );
        let _ = match_guardian_watch_domains_cached(
            &c,
            "Unrelated widget tweak",
            Some(&counting),
            &mut shared_vec,
            Some((&cache, "ws:count-test")),
        );
        assert_eq!(
            counting.query_calls.load(Ordering::Relaxed),
            1,
            "shared query_vec_cache must call embed_query at most once across axiom + guardian matchers"
        );
        let cold_passages = counting.passage_calls.load(Ordering::Relaxed);
        assert!(cold_passages >= 1, "cold pass should embed axioms/guardians once");

        // Second call on a brand-new summary must reuse cached passage vectors with 0 new passage embeds.
        let mut shared_vec_2 = None;
        let _ = rank_axioms_with_overlap_cached(
            &c,
            "Another completely unrelated phrasing",
            Some(&counting),
            &mut shared_vec_2,
            Some((&cache, "ws:count-test")),
        );
        let _ = match_guardian_watch_domains_cached(
            &c,
            "Another completely unrelated phrasing",
            Some(&counting),
            &mut shared_vec_2,
            Some((&cache, "ws:count-test")),
        );
        assert_eq!(
            counting.passage_calls.load(Ordering::Relaxed),
            cold_passages,
            "warm cognitive pass must execute zero additional axiom/guardian passage embeds"
        );
    }
}
