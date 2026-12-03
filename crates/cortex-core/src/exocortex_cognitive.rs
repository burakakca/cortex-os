//! Evidence-grounded `cortex_steelman_challenge` (`AC-03.2`) and `SymbolKind`-aware
//! `cortex_socratic_explain` (`AC-03.3`) cognitive assemblers split from `exocortex.rs` (`P1.3` / `DF-Q7`).

#![forbid(unsafe_code)]

use crate::db::SqlitePool;
use crate::exocortex::{Constitution, ConstitutionAxiom, GuardianWatchEntry};
pub use crate::exocortex_socratic::{
    SocraticExplainRequest, SocraticExplainResponse, execute_socratic_explain,
};
use crate::rcu::RcuIndex;
use crate::retrieval::{
    RecallNodeHit, RecallRequest, RevokedDecisionHit, execute_hybrid_recall_for_paths,
};
use crate::schema::Reversibility;
use crate::tensor::{Embedder, cosine_similarity};
use serde::{Deserialize, Serialize};

pub(crate) const MAX_STEELMAN_SUMMARY_SNIPPET_CHARS: usize = 160;
/// Strict neural E5 cosine threshold for cross-lingual/semantic axiom matching when lexical overlap is 0.
const NEURAL_AXIOM_SEMANTIC_FLOOR: f32 = 0.855;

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

fn is_domain_stopword(token: &str) -> bool {
    matches!(
        token,
        "and" | "the" | "for" | "with" | "from" | "into" | "that" | "this" | "are" | "not"
            | "use" | "via" | "of" | "in" | "to" | "on" | "at" | "by" | "an" | "as" | "or"
            | "is" | "be" | "it" | "we" | "do" | "no" | "if" | "ve" | "de" | "da" | "bu"
            | "bir" | "ile" | "all" | "any" | "can" | "must" | "should" | "never" | "always"
    )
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
    if short_chars < 5 {
        return false;
    }
    if let Some(rem) = longer.strip_prefix(shorter) {
        let rem_chars = rem.chars().count();
        if rem_chars <= 4
            && matches!(
                rem,
                "s" | "es" | "ed" | "ing" | "er" | "ers" | "al" | "ly" | "ion" | "ions"
                    | "ity" | "ive" | "lar" | "ler" | "in" | "un" | "im" | "um" | "u" | "i"
                    | "a" | "e" | "si" | "su" | "lari" | "leri" | "yi" | "yu"
            )
        {
            return true;
        }
    }
    // Trailing silent-'e' inflection (`isolate` -> `isolation`, `validate` -> `validation`).
    if let Some(stem) = shorter.strip_suffix('e')
        && stem.chars().count() >= 5
        && let Some(rem) = longer.strip_prefix(stem)
        && matches!(
            rem,
            "ing" | "ed" | "er" | "ers" | "ion" | "ions" | "ation" | "ations" | "al" | "ity" | "ive"
        )
    {
        return true;
    }
    false
}

/// High-frequency software modifier/noun terms that must not trigger a constitutional axiom
/// alone (they still contribute when corroborated by a second overlapping domain term).
fn is_generic_single_axiom_term(term: &str) -> bool {
    matches!(
        term,
        "key" | "keys" | "generic" | "context" | "string" | "strings" | "read" | "open" | "box"
            | "over" | "before" | "after" | "three" | "case" | "cases" | "concrete" | "production"
            | "strictly" | "explicit" | "verified" | "session" | "raw" | "side" | "effect"
            | "effects" | "boundary" | "boundaries" | "code" | "file" | "files" | "data" | "type"
            | "name" | "value" | "rule" | "rules" | "check" | "system" | "systems" | "service"
    )
}

fn score_axiom_overlap(axiom: &ConstitutionAxiom, text: &str) -> Vec<String> {
    let query_terms = tokenize_domain_terms(text);
    let ax_terms = tokenize_domain_terms(&axiom.statement);
    let mut matched = Vec::new();
    for qt in &query_terms {
        if qt.chars().count() >= 3
            && ax_terms.iter().any(|at| tokens_morphologically_match(qt, at))
            && !matched.iter().any(|m: &String| m == qt)
        {
            matched.push(qt.clone());
        }
    }
    if matched.len() == 1 && is_generic_single_axiom_term(&matched[0]) {
        matched.clear();
    }
    matched
}

pub(crate) fn rank_axioms_with_overlap(
    constitution: &Constitution,
    text: &str,
    neural_embedder: Option<&dyn Embedder>,
) -> Vec<(usize, Vec<String>, ConstitutionAxiom)> {
    let query_vec = neural_embedder.filter(|e| e.is_neural_e5()).map(|e| e.embed_query(text));
    let mut scored: Vec<(usize, f64, Vec<String>, ConstitutionAxiom)> = constitution
        .axioms
        .iter()
        .map(|ax| {
            let mut matched = score_axiom_overlap(ax, text);
            let mut hits = matched.len();
            if hits == 0
                && let (Some(emb), Some(qv)) = (neural_embedder, query_vec.as_deref())
            {
                let sim = cosine_similarity(qv, &emb.embed_passage(&ax.id, &ax.statement));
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
    scored.into_iter().map(|(hits, _, matched, ax)| (hits, matched, ax)).collect()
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
    cortex_pool: &SqlitePool,
    code_pool_opt: Option<&SqlitePool>,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    cache: &crate::retrieval::QueryLruCache,
    constitution: &Constitution,
    req: &SteelmanRequest<'_>,
    changed_files: &[String],
) -> rusqlite::Result<SteelmanChallengeResponse> {
    let recall = execute_hybrid_recall_for_paths(
        cortex_pool,
        code_pool_opt,
        rcu,
        embedder,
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
    )?;

    let ranked_with_hits =
        rank_axioms_with_overlap(constitution, req.decision_summary, Some(embedder));
    let matched_axioms: Vec<(Vec<String>, ConstitutionAxiom)> = ranked_with_hits
        .iter()
        .filter(|(hits, _, _)| *hits > 0)
        .map(|(_, terms, ax)| (terms.clone(), ax.clone()))
        .collect();
    let cited_axioms: Vec<ConstitutionAxiom> = matched_axioms
        .iter()
        .map(|(_, ax)| ax.clone())
        .collect();

    let mut matched_guardians: Vec<(usize, GuardianWatchEntry)> = constitution
        .expertise_map
        .guardian_watch
        .iter()
        .filter_map(|g| {
            let s = score_domain_match(req.decision_summary, &g.domain);
            (s > 0).then(|| (s, g.clone()))
        })
        .collect();
    matched_guardians.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.domain.cmp(&b.1.domain)));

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
    let (slot2_cat, slot2_q, slot2_ev) = if let Some((_, gw)) = matched_guardians.first() {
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
    } else if let Some((_, gw2)) = matched_guardians.get(1) {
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
        matched_guardians.into_iter().map(|(_, g)| g).collect();

    Ok(SteelmanChallengeResponse {
        decision_summary: req.decision_summary.to_string(),
        reversibility: req.reversibility,
        requires_explicit_rationale: req.reversibility == Reversibility::OneWayDoor,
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
                let body = std::fs::read_to_string(workspace_root.join(rel_path)).expect("read adr");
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

        let constitution = Constitution::default_profile();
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
            resp.counter_thesis.contains("unsafe_code") || resp.counter_thesis.contains("cortex-sys"),
            "P12 ADR-0006 brief must quote the pierced unsafe/cortex-sys clause, not unrelated tokenizer prose: {}",
            resp.counter_thesis
        );
        assert!(
            !resp.counter_thesis.contains("SpFairseqTokenizer"),
            "P12 ADR-0006 brief must not dump irrelevant SpFairseqTokenizer prose: {}",
            resp.counter_thesis
        );
        // Step 5 Round-2 B1: default_profile() matches AX-003 (Slot 1), so Slot 2 MUST consume
        // active_hit_0 (`ADR-0008`) without skipping it and Slot 3 MUST consume active_hit_1 (`ADR-0006`)
        // without duplication!
        assert!(
            resp.blind_spot_rubric[0].category.contains("AX-003"),
            "Slot 1 must cite AX-003: {:?}",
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
            resp_no_ax.blind_spot_rubric[0].category.contains("ADR-0008"),
            "Slot 1 must cite ADR-0008: {:?}",
            resp_no_ax.blind_spot_rubric
        );
        assert!(
            resp_no_ax.blind_spot_rubric[1].category.contains("ADR-0006"),
            "Slot 2 must cite ADR-0006: {:?}",
            resp_no_ax.blind_spot_rubric
        );
        assert!(
            !resp_no_ax.blind_spot_rubric[2].category.contains("ADR-0006")
                && resp_no_ax.blind_spot_rubric[2].category == "Falsifiable Verification",
            "Slot 3 must fall back to Falsifiable Verification rather than duplicating ADR-0006: {:?}",
            resp_no_ax.blind_spot_rubric
        );
    }
}
