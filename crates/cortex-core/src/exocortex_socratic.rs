//! `SymbolKind`-aware `cortex_socratic_explain` (`AC-03.3`) cognitive assembler
//! split from `exocortex_cognitive.rs`.

#![forbid(unsafe_code)]

use crate::db::{CodeContextSymbolHit, SqlitePool};
use crate::exocortex::{ActiveGrowthEntry, Constitution, ConstitutionAxiom, MasteryEntry};
use crate::exocortex_cognitive::score_domain_match;
use crate::rcu::RcuIndex;
use crate::retrieval::{QueryLruCache, RecallNodeHit, RecallRequest, normalize_retrieval_egress};
use crate::schema::EpistemicStatus;
use crate::tensor::Embedder;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[cfg(debug_assertions)]
pub const DEFAULT_SOCRATIC_SCIP_DEADLINE: Duration = Duration::from_millis(500);
#[cfg(not(debug_assertions))]
pub const DEFAULT_SOCRATIC_SCIP_DEADLINE: Duration = Duration::from_millis(200);

#[derive(Debug, Clone)]
pub struct SocraticExplainRequest<'a> {
    pub concept: &'a str,
    pub scip_symbol_opt: Option<&'a str>,
    pub namespace: &'a str,
    pub egress_mode: &'a str,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SocraticExplainResponse {
    pub concept: String,
    pub is_active_growth_topic: bool,
    pub mastery: Vec<MasteryEntry>,
    pub active_growth: Vec<ActiveGrowthEntry>,
    pub code_symbols: Vec<CodeContextSymbolHit>,
    pub related_axioms: Vec<ConstitutionAxiom>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_decisions: Vec<RecallNodeHit>,
    pub analogy_bridge: String,
    pub guiding_questions: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scip_timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scip_timeout_cause: Option<String>,
}

fn primary_domain_heading(domain: &str) -> &str {
    domain
        .split([',', '&', ';', '('])
        .map(str::trim)
        .find(|seg| !seg.is_empty())
        .unwrap_or("Sistem Mimarisi")
}

fn localized_turkish_symbol_kind(kind_low: &str) -> &'static str {
    match kind_low {
        "enum" | "enummember" | "union" => "seçenek türü",
        "struct" | "trait" | "interface" | "protocol" | "typeclass" | "class" | "type"
        | "typealias" | "associatedtype" => "veri tipi",
        _ => "işlev",
    }
}

fn format_turkish_symbol_ref(sym: &CodeContextSymbolHit, preserve_en: bool) -> String {
    let kind_lbl = if preserve_en {
        sym.kind.as_str()
    } else {
        localized_turkish_symbol_kind(&sym.kind.to_ascii_lowercase())
    };
    format!("`{}` ({kind_lbl}) @ `{}`", sym.display_name, sym.file_path)
}

fn socratic_symbol_questions(
    sym: &CodeContextSymbolHit,
    sym_relations_brief: Option<&str>,
    concept_trimmed: &str,
    best_mastery_domain: &str,
    is_turkish: bool,
    preserve_english_terms: bool,
) -> (String, String) {
    let kind_low = sym.kind.to_ascii_lowercase();
    let doc_note = sym
        .doc_summary
        .as_deref()
        .map(|d| crate::scip_prune::truncate_symbol_summary_clean(d, 200))
        .filter(|d| !d.is_empty())
        .map(|d| format!(" — doc: {d}"))
        .unwrap_or_default();
    let rel_note = sym_relations_brief
        .map(|r| format!(" ({r})"))
        .unwrap_or_default();

    if is_turkish {
        let kind_label = if preserve_english_terms {
            sym.kind.as_str()
        } else {
            localized_turkish_symbol_kind(&kind_low)
        };
        let q1 = match kind_low.as_str() {
            "enum" | "enummember" | "union" => format!(
                "1. Varyant Sözleşmesi (`{}` ({kind_label}) @ `{}`): `{best_mastery_domain}` yaklaşımınla `{}` varyantının `{concept_trimmed}` içindeki durum veya dağıtım davranışını nasıl tanımlarsın{doc_note}?",
                sym.display_name, sym.file_path, sym.display_name
            ),
            "struct" | "trait" | "interface" | "protocol" | "typeclass" | "class" | "type"
            | "typealias" | "associatedtype" => format!(
                "1. Tip Değişmezi Köprüsü (`{}` ({kind_label}) @ `{}`): `{best_mastery_domain}` deneyiminden yola çıkarak her geçerli `{}` örneğinin koruması gereken yapısal değişmez nedir{doc_note}?",
                sym.display_name, sym.file_path, sym.display_name
            ),
            _ => format!(
                "1. Önkoşul ve Sınır Köprüsü (`{}` ({kind_label}) @ `{}`): `{best_mastery_domain}` modelinle `{concept_trimmed}` için `{}` çağrılmadan önce hangi önkoşullar sağlanmalı{doc_note}?",
                sym.display_name, sym.file_path, sym.display_name
            ),
        };
        let q2 = match kind_low.as_str() {
            "enum" | "enummember" | "union" => format!(
                "2. Varyant ve Dağıtım Sınırı (`{}`): `{}` içindeki `{kind_label}`{rel_note} hangi tüketici dallarda işleniyor ve yeni bir varyant eklendiğinde derleme-zamanı kapsama nasıl korunur?",
                sym.display_name, sym.file_path
            ),
            "struct" | "trait" | "interface" | "protocol" | "typeclass" | "class" | "type"
            | "typealias" | "associatedtype" => format!(
                "2. Tip Değişmezi ve Sahiplik (`{}`): `{}` içindeki `{kind_label}`{rel_note} hangi veri değişmezlerini korumalı ve geçersiz durumlar nasıl engellenir?",
                sym.display_name, sym.file_path
            ),
            _ => format!(
                "2. Çağrı Grafiği ve Hata Sınırı (`{}`): `{}` dosyasındaki `{kind_label}`{rel_note} başarısız olursa hata yayılımı ve temizlik sorumluluğu hangi katmanda?",
                sym.display_name, sym.file_path
            ),
        };
        return (q1, q2);
    }

    match kind_low.as_str() {
        "enum" | "enummember" | "union" => (
            format!(
                "1. Variant contract (`{}` ({}) @ `{}`): what state transition or dispatch behavior does `{}` represent for `{concept_trimmed}`{doc_note}?",
                sym.display_name, sym.kind, sym.file_path, sym.display_name
            ),
            format!(
                "2. Exhaustiveness & dispatch (`{}`{rel_note}): which match arms or callers branch on `{}` and how do they fail closed on unexpected inputs?",
                sym.display_name, sym.display_name
            ),
        ),
        "struct" | "trait" | "interface" | "protocol" | "typeclass" | "class" | "type"
        | "typealias" | "associatedtype" => (
            format!(
                "1. Type invariant (`{}` ({}) @ `{}`): what structural invariant must every valid `{}` instance maintain{doc_note}?",
                sym.display_name, sym.kind, sym.file_path, sym.display_name
            ),
            format!(
                "2. Boundary ownership (`{}`{rel_note}): which modules construct, mutate, or implement `{}` and where are untrusted inputs validated?",
                sym.display_name, sym.display_name
            ),
        ),
        _ => (
            format!(
                "1. Preconditions (`{}` ({}) @ `{}`): what preconditions must hold before invoking `{}` for `{concept_trimmed}`{doc_note}?",
                sym.display_name, sym.kind, sym.file_path, sym.display_name
            ),
            format!(
                "2. Call-graph & error handling (`{}`{rel_note}): when `{}` fails or hits budget/resource limits, how do its callers recover or fail closed?",
                sym.display_name, sym.display_name
            ),
        ),
    }
}

/// Backward-compatible wrapper around [`execute_socratic_explain_grounded`] without workspace
/// decision recall or neural embedder grounding.
pub fn execute_socratic_explain(
    code_pool_opt: Option<&SqlitePool>,
    constitution: &Constitution,
    req: &SocraticExplainRequest<'_>,
) -> rusqlite::Result<SocraticExplainResponse> {
    execute_socratic_explain_grounded(None, code_pool_opt, None, None, None, constitution, req)
}

/// Evidence-grounded `cortex_socratic_explain` (`DF-314-25`, `DF-314-33 [D2]`): recalls up to 3
/// verified workspace ADRs/rules respecting `egress_mode`/`namespace`, uses neural E5 axiom
/// matching when available, applies score-margin ZPD routing (`best_growth_score > best_mastery_score`),
/// derives dynamic Turkish Q1 headings, and honors `preserve_english_terms` + profile metadata.
#[allow(clippy::too_many_arguments)]
pub fn execute_socratic_explain_grounded(
    cortex_pool_opt: Option<&SqlitePool>, code_pool_opt: Option<&SqlitePool>,
    rcu_opt: Option<&RcuIndex>, embedder_opt: Option<&dyn Embedder>,
    cache_opt: Option<&QueryLruCache>, constitution: &Constitution, req: &SocraticExplainRequest<'_>,
) -> rusqlite::Result<SocraticExplainResponse> {
    execute_socratic_explain_grounded_with_head(
        cortex_pool_opt, code_pool_opt, rcu_opt, embedder_opt, None, cache_opt, constitution, req,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_socratic_explain_grounded_with_head(
    cortex_pool_opt: Option<&SqlitePool>, code_pool_opt: Option<&SqlitePool>,
    rcu_opt: Option<&RcuIndex>, embedder_opt: Option<&dyn Embedder>,
    decision_head_opt: Option<&crate::ugate::DecisionHead>, cache_opt: Option<&QueryLruCache>,
    constitution: &Constitution, req: &SocraticExplainRequest<'_>,
) -> rusqlite::Result<SocraticExplainResponse> {
    execute_socratic_explain_grounded_with_head_at(
        cortex_pool_opt, code_pool_opt, rcu_opt, embedder_opt, decision_head_opt, cache_opt,
        constitution, req, None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_socratic_explain_grounded_with_head_at(
    cortex_pool_opt: Option<&SqlitePool>, code_pool_opt: Option<&SqlitePool>,
    rcu_opt: Option<&RcuIndex>, embedder_opt: Option<&dyn Embedder>,
    decision_head_opt: Option<&crate::ugate::DecisionHead>, cache_opt: Option<&QueryLruCache>,
    constitution: &Constitution, req: &SocraticExplainRequest<'_>,
    now_iso_opt: Option<&str>,
) -> rusqlite::Result<SocraticExplainResponse> {
    let mut scored_mastery: Vec<(usize, usize, MasteryEntry)> = constitution
        .expertise_map
        .mastery
        .iter()
        .enumerate()
        .map(|(idx, m)| (score_domain_match(req.concept, &m.domain), idx, m.clone()))
        .collect();
    scored_mastery.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut scored_growth: Vec<(usize, usize, ActiveGrowthEntry)> = constitution
        .expertise_map
        .active_growth
        .iter()
        .enumerate()
        .map(|(idx, g)| (score_domain_match(req.concept, &g.domain), idx, g.clone()))
        .collect();
    scored_growth.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let best_mastery_score = scored_mastery.first().map_or(0, |(s, _, _)| *s);
    let best_growth_score = scored_growth.first().map_or(0, |(s, _, _)| *s);

    let ordered_mastery: Vec<MasteryEntry> =
        scored_mastery.into_iter().map(|(_, _, m)| m).collect();
    let ordered_growth: Vec<ActiveGrowthEntry> =
        scored_growth.into_iter().map(|(_, _, g)| g).collect();

    let matches_active_growth = best_growth_score > 0;
    let matches_mastery = best_mastery_score > 0;
    let is_active_growth_topic = if matches_mastery && matches_active_growth {
        best_growth_score > best_mastery_score
    } else {
        matches_active_growth || !matches_mastery
    };

    let effective_egress = normalize_retrieval_egress(req.egress_mode);
    let (mut code_symbols, scip_timeout_cause) = match code_pool_opt {
        Some(pool) => {
            let deadline = Instant::now() + DEFAULT_SOCRATIC_SCIP_DEADLINE;
            let acq_budget = DEFAULT_SOCRATIC_SCIP_DEADLINE.min(Duration::from_millis(25));
            match pool.acquire_timeout(acq_budget) {
                Ok(Some(conn)) => crate::db::code_search_exact::lookup_scip_symbol_exact_or_query_pooled_budgeted(
                    &conn,
                    req.namespace,
                    effective_egress,
                    req.scip_symbol_opt,
                    req.concept,
                    8,
                    Some(deadline),
                )?,
                Ok(None) => (Vec::new(), Some("socratic_acquire_busy")),
                Err(err)
                    if crate::db::code_search_store::is_sqlite_interrupted_or_busy(&err) =>
                {
                    (Vec::new(), Some("socratic_acquire_busy"))
                }
                Err(err) => return Err(err),
            }
        }
        None => (Vec::new(), None),
    };
    for sym in &mut code_symbols {
        if let Some(doc) = sym.doc_summary.as_deref() {
            let clean = crate::scip_prune::truncate_symbol_summary_clean(doc, 200);
            sym.doc_summary = (!clean.is_empty()).then_some(clean);
        }
    }

    let mut shared_query_vec: Option<Vec<f32>> = None;
    let related_decisions: Vec<RecallNodeHit> =
        if let (Some(cortex_pool), Some(rcu), Some(embedder), Some(cache)) =
            (cortex_pool_opt, rcu_opt, embedder_opt, cache_opt)
        {
            let (recall, qvec_opt) =
                crate::retrieval::execute_hybrid_recall_active_only_with_qvec_with_head(
                    cortex_pool,
                    rcu,
                    embedder,
                    decision_head_opt,
                    cache,
                    &RecallRequest {
                        query: req.concept,
                        namespace: req.namespace,
                        egress_mode: effective_egress,
                        top_k: 6,
                        token_budget: 1024,
                        now_iso_opt,
                    },
                )?;
            shared_query_vec = qvec_opt;
            recall
                .active_hits
                .into_iter()
                .filter(|h| h.epistemic_status != EpistemicStatus::Constitutional)
                .take(3)
                .collect()
        } else {
            Vec::new()
        };

    let ranked_axioms_overlap =
        crate::exocortex_matching::rank_axioms_with_overlap_cached_in_corpus(
            constitution,
            req.concept,
            embedder_opt,
            &mut shared_query_vec,
            cache_opt.map(|c| (c, req.namespace)),
            rcu_opt.map(|r| (r, req.namespace, effective_egress)),
        );
    let matched_axioms: Vec<(Vec<String>, ConstitutionAxiom)> = ranked_axioms_overlap
        .into_iter()
        .filter(|(hits, _, _)| *hits > 0)
        .map(|(_, terms, ax)| (terms, ax))
        .collect();
    let related_axioms: Vec<ConstitutionAxiom> =
        matched_axioms.iter().map(|(_, ax)| ax.clone()).collect();

    let is_turkish = constitution
        .identity
        .primary_language
        .trim()
        .to_ascii_lowercase()
        .starts_with("tr");
    let preserve_en = constitution.identity.preserve_english_terms;

    let concept_trimmed = req.concept.trim();
    let profile_fallback = constitution.identity.profile.trim();
    let best_mastery_domain = ordered_mastery
        .first()
        .map(|m| m.domain.as_str())
        .or_else(|| (!profile_fallback.is_empty()).then_some(profile_fallback))
        .unwrap_or("Systems Architecture");
    let best_mastery_level = ordered_mastery
        .first()
        .map(|m| m.level.trim())
        .filter(|s| !s.is_empty());
    let mastery_anchor = match best_mastery_level {
        Some(lvl) => format!("{best_mastery_domain} ({lvl})"),
        None => best_mastery_domain.to_string(),
    };
    let best_growth_domain = ordered_growth
        .first()
        .map(|g| format!("{} -> {}", g.domain, g.target_level));

    let primary_sym = code_symbols.first();
    let primary_dec = related_decisions.first();
    let sym_relations_brief = primary_sym
        .map(|s| crate::scip_prune::format_compact_scip_relations(&s.outgoing_relations, 3, 140))
        .filter(|r| !r.is_empty());

    let (analogy_bridge, guiding_questions) = if is_active_growth_topic {
        if is_turkish {
            let sym_clause = primary_sym.map_or_else(
                || {
                    if preserve_en {
                        "doğrudan SCIP sembolü eşleşmedi".to_string()
                    } else {
                        "doğrudan kod sembolü eşleşmedi".to_string()
                    }
                },
                |s| format_turkish_symbol_ref(s, preserve_en),
            );
            let growth_clause = if matches_active_growth {
                best_growth_domain
                    .as_deref()
                    .map(|g| format!(" [{g}]"))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let dec_clause = primary_dec
                .map(|d| {
                    let lbl = if preserve_en {
                        "ADR/karar"
                    } else {
                        "mimari karar"
                    };
                    format!(" İlgili {lbl}: [{}] {}.", d.uid, d.title)
                })
                .unwrap_or_default();
            let (q1, q2) = if let Some(s) = primary_sym {
                socratic_symbol_questions(
                    s,
                    sym_relations_brief.as_deref(),
                    concept_trimmed,
                    best_mastery_domain,
                    true,
                    preserve_en,
                )
            } else {
                let q1_heading = if preserve_en {
                    format!("{} Köprüsü", primary_domain_heading(best_mastery_domain))
                } else {
                    "Temel Değişmez Köprüsü".to_string()
                };
                (
                    format!(
                        "1. {q1_heading}: `{best_mastery_domain}` içindeki sınırlarınla `{concept_trimmed}` için temel değişmezleri nasıl ayırırsın?"
                    ),
                    format!(
                        "2. Hata Sınırı: `{concept_trimmed}` içinde beklenmeyen veya bozuk bir girdi geldiğinde hangi katman hatayı yakalayıp izole eder?"
                    ),
                )
            };
            let q3 = if let Some((overlap, ax)) = matched_axioms.first() {
                format!(
                    "3. Anayasal Kısıt ([{}]): `{concept_trimmed}` tasarımı `{}` ({}) ilkesini nasıl korur?",
                    ax.id,
                    overlap.join(", "),
                    crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(&ax.statement, 100)
                )
            } else if let Some(dec) = primary_dec {
                let snippet =
                    crate::bpe_budget::distill_stage2_body_bytes(&dec.body, 180, concept_trimmed);
                format!(
                    "3. Mimari Karar Uyumu ([{}]): `{concept_trimmed}` yaklaşımı `{}` ({snippet}) kararındaki kısıtları nasıl korur?",
                    dec.uid, dec.title
                )
            } else {
                format!(
                    "3. Doğrulama Kriteri: `{concept_trimmed}` için temel değişmezi kanıtlayan en küçük deterministik test hangisidir?"
                )
            };
            let bridge_prefix = if preserve_en {
                "ZPD Analoji Köprüsü"
            } else {
                "Öğrenme Alanı Analoji Köprüsü"
            };
            (
                format!(
                    "{bridge_prefix}: `{concept_trimmed}` ({sym_clause}){growth_clause} — `{mastery_anchor}` deneyimini bu bileşenin sınırlarına bağla.{dec_clause}"
                ),
                vec![q1, q2, q3],
            )
        } else {
            let sym_clause = primary_sym.map_or_else(
                || "no SCIP symbol matched".to_string(),
                |s| format!("`{}` ({}) in `{}`", s.display_name, s.kind, s.file_path),
            );
            let dec_clause = primary_dec
                .map(|d| format!(" Grounded precedent: [{}] {}.", d.uid, d.title))
                .unwrap_or_default();
            let bridge = if matches_active_growth {
                let g_label = best_growth_domain.as_deref().unwrap_or("Active Growth");
                format!(
                    "Active-growth bridge [{g_label}]: map `{concept_trimmed}` ({sym_clause}) against your `{mastery_anchor}` mental model.{dec_clause}"
                )
            } else if let Some((overlap, ax)) = matched_axioms.first() {
                format!(
                    "Grounded bridge for `{concept_trimmed}` ({sym_clause}): align this component with [{}] ({}).{dec_clause}",
                    ax.id,
                    overlap.join(", ")
                )
            } else if let Some(dec) = primary_dec {
                format!(
                    "Grounded bridge for `{concept_trimmed}` ({sym_clause}): align this component with [{}] ({}).",
                    dec.uid, dec.title
                )
            } else {
                format!(
                    "Concept map for `{concept_trimmed}` ({sym_clause}): clarify core invariants, failure boundaries, and verification tests."
                )
            };
            let (q1, q2) = if let Some(s) = primary_sym {
                socratic_symbol_questions(
                    s,
                    sym_relations_brief.as_deref(),
                    concept_trimmed,
                    best_mastery_domain,
                    false,
                    preserve_en,
                )
            } else {
                (
                    format!(
                        "1. Core invariant (bridging from `{best_mastery_domain}`): what invariant must hold across `{concept_trimmed}` even under partial failure?"
                    ),
                    format!(
                        "2. Failure boundary: when inputs to `{concept_trimmed}` are malformed or exceed resource budgets, where does execution fail closed?"
                    ),
                )
            };
            let q3 = if let Some((overlap, ax)) = matched_axioms.first() {
                format!(
                    "3. Axiom check ([{}], {}): how does `{concept_trimmed}` uphold \"{}\"?",
                    ax.id,
                    overlap.join(", "),
                    crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(&ax.statement, 100)
                )
            } else if let Some(dec) = primary_dec {
                let snippet =
                    crate::bpe_budget::distill_stage2_body_bytes(&dec.body, 180, concept_trimmed);
                format!(
                    "3. Precedent alignment ([{}]): how does `{concept_trimmed}` preserve `{}` ({snippet})?",
                    dec.uid, dec.title
                )
            } else {
                format!(
                    "3. Verification test: what minimal unit test proves `{concept_trimmed}` preserves its contract deterministically?"
                )
            };
            (bridge, vec![q1, q2, q3])
        }
    } else if is_turkish {
        let sym_note = primary_sym.map_or_else(
            || "sembol eşleşmesi yok".to_string(),
            |s| format_turkish_symbol_ref(s, preserve_en),
        );
        let ax_note = matched_axioms
            .first()
            .map(|(_, ax)| format!("; kısıt: [{}]", ax.id))
            .unwrap_or_default();
        let dec_note = primary_dec
            .map(|d| format!("; ilgili karar: [{}] {}", d.uid, d.title))
            .unwrap_or_default();
        (
            format!(
                "Doğrudan Uzmanlık Köprüsü (`{mastery_anchor}`): `{concept_trimmed}` ({sym_note}) doğrudan uzmanlık alanınla eşleşiyor{ax_note}{dec_note}."
            ),
            Vec::new(),
        )
    } else {
        let sym_note = primary_sym.map_or_else(
            || "no SCIP symbol matched".to_string(),
            |s| format!("`{}` ({}) @ `{}`", s.display_name, s.kind, s.file_path),
        );
        let ax_note = matched_axioms
            .first()
            .map(|(_, ax)| format!("; constraint: [{}]", ax.id))
            .unwrap_or_default();
        let dec_note = primary_dec
            .map(|d| format!("; precedent: [{}] {}", d.uid, d.title))
            .unwrap_or_default();
        (
            format!(
                "Mastery bridge (`{mastery_anchor}`): `{concept_trimmed}` ({sym_note}) aligns directly with your mastery profile{ax_note}{dec_note}."
            ),
            Vec::new(),
        )
    };

    Ok(SocraticExplainResponse {
        concept: req.concept.to_string(),
        is_active_growth_topic,
        mastery: ordered_mastery,
        active_growth: ordered_growth,
        code_symbols,
        related_axioms,
        related_decisions,
        analogy_bridge,
        guiding_questions,
        scip_timed_out: scip_timeout_cause.is_some(),
        scip_timeout_cause: scip_timeout_cause.map(str::to_string),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{ApprovalAttestation, insert_node_attested};
    use crate::rcu::IndexedNode;
    use crate::schema::{NewNode, NodeType, Reversibility, Sensitivity, StageStatus};
    use crate::tensor::{DeterministicEmbedder, active_quant_profile_id};

    #[test]
    fn df314_25_grounded_adr_recall_respects_egress_and_grounds_questions() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(active_quant_profile_id());
        let cache = QueryLruCache::new(64);
        let ns = "ws:df314-25-soc";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "df314-25".to_string(),
        };

        {
            let conn = pool.acquire().expect("conn");
            for (uid, target_ns, sens, title, body) in [
                (
                    "ADR-SOC-PUB",
                    ns,
                    Sensitivity::Public,
                    "Lock-Free RcuIndex Snapshot Compaction",
                    "Compact DeltaOverlay into immutable ActiveSnapshot via ArcSwap without blocking readers.",
                ),
                (
                    "ADR-SOC-LOCAL",
                    ns,
                    Sensitivity::LocalOnly,
                    "Private Local RcuIndex Snapshot Key Derivation",
                    "Derive local-only snapshot HMAC key from workstation secret.",
                ),
                (
                    "ADR-SOC-FOREIGN",
                    "ws:other-tenant",
                    Sensitivity::Public,
                    "Lock-Free RcuIndex Snapshot Compaction",
                    "Foreign namespace ADR with identical title that must never cross BOLA boundary.",
                ),
            ] {
                let rec = insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: target_ns.to_string(),
                        node_type: NodeType::Decision,
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(sens),
                        model_id: Some(embedder.model_id().to_string()),
                        valid_from: "2026-12-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert adr");
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    None,
                    IndexedNode::from_record(&rec),
                    vec,
                    "2026-12-01T00:00:00Z",
                )
                .expect("upsert");
            }
        }

        let c = Constitution::default_profile();
        crate::exocortex::sync_constitution_axioms_into_store(
            &pool,
            &rcu,
            &embedder,
            ns,
            &c,
            "2026-12-01T00:00:00Z",
        )
        .expect("sync axioms");
        let cloud_resp = execute_socratic_explain_grounded(
            Some(&pool),
            None,
            Some(&rcu),
            Some(&embedder),
            Some(&cache),
            &c,
            &SocraticExplainRequest {
                concept: "Lock-Free RcuIndex Snapshot Compaction",
                scip_symbol_opt: None,
                namespace: ns,
                egress_mode: "cloud_llm",
            },
        )
        .expect("grounded cloud socratic");

        assert!(
            cloud_resp
                .related_decisions
                .iter()
                .any(|d| d.uid == "ADR-SOC-PUB"),
            "must recall grounded workspace ADR without axiom slot crowding: {:?}",
            cloud_resp.related_decisions
        );
        assert!(
            cloud_resp
                .related_decisions
                .iter()
                .all(|d| d.uid != "ADR-SOC-LOCAL"
                    && d.uid != "ADR-SOC-FOREIGN"
                    && !d.uid.starts_with("AX-")),
            "cloud_llm socratic must enforce local_only, BOLA namespace isolation, and axiom separation: {:?}",
            cloud_resp.related_decisions
        );
        assert!(
            cloud_resp.analogy_bridge.contains("ADR-SOC-PUB"),
            "analogy_bridge should reference grounded ADR: {}",
            cloud_resp.analogy_bridge
        );
        assert!(
            cloud_resp.guiding_questions[2].contains("ADR-SOC-PUB"),
            "Q3 should ground on recalled ADR when no axiom matches: {:?}",
            cloud_resp.guiding_questions
        );
    }

    #[test]
    fn df314_25_zpd_strong_mastery_beats_weak_one_word_growth_overlap() {
        let c = Constitution::default_profile();
        // Matches 4 tokens in `Frontend Architecture, State Machines, TypeScript & Modern UI Systems` (score=16)
        // vs only 1 generic token (`systems`) in `Neuro-Symbolic Agentic Systems, Rust Systems Programming & Protocol Design` (score=4).
        let resp = execute_socratic_explain(
            None,
            &c,
            &SocraticExplainRequest {
                concept: "Frontend Architecture TypeScript Systems",
                scip_symbol_opt: None,
                namespace: "ws:zpd",
                egress_mode: "cloud_llm",
            },
        )
        .expect("socratic zpd");
        assert!(
            !resp.is_active_growth_topic,
            "strong mastery match must beat weak 1-word active_growth overlap"
        );
        assert!(resp.guiding_questions.is_empty());
        assert!(resp.analogy_bridge.contains("SENIOR_PLUS"));
    }

    #[test]
    fn df314_25_and_33_dynamic_turkish_q1_and_preserve_english_terms_and_profile_fallback() {
        let mut c = Constitution::default_profile();
        c.identity.primary_language = "tr".to_string();
        c.expertise_map.mastery = vec![MasteryEntry {
            domain: "Container Orchestration, Observability & Zero-Trust IAM".to_string(),
            level: "STAFF".to_string(),
        }];

        // With preserve_english_terms=true: dynamic mastery heading, zero hardcoded Durum Makinesi fossil.
        c.identity.preserve_english_terms = true;
        let tr_en_terms = execute_socratic_explain(
            None,
            &c,
            &SocraticExplainRequest {
                concept: "Rust lock-free atomic ordering",
                scip_symbol_opt: None,
                namespace: "ws:tr",
                egress_mode: "cloud_llm",
            },
        )
        .expect("tr preserve_en");
        assert!(tr_en_terms.analogy_bridge.contains("ZPD Analoji Köprüsü"));
        assert!(tr_en_terms.analogy_bridge.contains("STAFF"));
        assert!(
            tr_en_terms.guiding_questions[0].contains("Container Orchestration Köprüsü"),
            "Q1 must derive from mastery domain: {}",
            tr_en_terms.guiding_questions[0]
        );
        assert!(!tr_en_terms.guiding_questions[0].contains("Durum Makinesi Köprüsü"));

        // With preserve_english_terms=false: pure Turkish technical labels without ZPD/SCIP/English Q1 heading.
        c.identity.preserve_english_terms = false;
        let tr_pure = execute_socratic_explain(
            None,
            &c,
            &SocraticExplainRequest {
                concept: "Rust lock-free atomic ordering",
                scip_symbol_opt: None,
                namespace: "ws:tr",
                egress_mode: "cloud_llm",
            },
        )
        .expect("tr pure");
        assert!(
            tr_pure
                .analogy_bridge
                .contains("Öğrenme Alanı Analoji Köprüsü")
        );
        assert!(!tr_pure.analogy_bridge.contains("SCIP"));
        assert!(tr_pure.guiding_questions[0].contains("Temel Değişmez Köprüsü"));

        // Empty mastery falls back cleanly to `identity.profile` in both Q1 (unmatched concept)
        // and active-growth `analogy_bridge` (keeping unmatched fallback bridge boilerplate-free).
        c.identity.primary_language = "en".to_string();
        c.identity.profile = "Principal Storage Kernel Engineer".to_string();
        c.expertise_map.mastery.clear();
        let prof_unmatched = execute_socratic_explain(
            None,
            &c,
            &SocraticExplainRequest {
                concept: "WAL checkpoint fsync ordering",
                scip_symbol_opt: None,
                namespace: "ws:prof",
                egress_mode: "cloud_llm",
            },
        )
        .expect("profile fallback unmatched");
        assert!(
            prof_unmatched.guiding_questions[0].contains("Principal Storage Kernel Engineer"),
            "empty mastery Q1 should anchor on identity.profile: {:?}",
            prof_unmatched.guiding_questions
        );
        let prof_growth = execute_socratic_explain(
            None,
            &c,
            &SocraticExplainRequest {
                concept: "Rust systems WAL checkpoint fsync",
                scip_symbol_opt: None,
                namespace: "ws:prof",
                egress_mode: "cloud_llm",
            },
        )
        .expect("profile fallback growth");
        assert!(
            prof_growth
                .analogy_bridge
                .contains("Principal Storage Kernel Engineer"),
            "empty mastery active-growth bridge should anchor on identity.profile: {}",
            prof_growth.analogy_bridge
        );
        assert!(
            prof_growth.guiding_questions[0].contains("Principal Storage Kernel Engineer"),
            "empty mastery active-growth Q1 should anchor on identity.profile: {:?}",
            prof_growth.guiding_questions
        );
    }

    #[test]
    fn smell_fix_12_turkish_mastery_localizes_symbol_kind_when_preserve_english_terms_false() {
        let code_pool = SqlitePool::open_code_in_memory(1).expect("code pool");
        {
            let conn = code_pool.acquire().expect("code conn");
            crate::db::ensure_scip_symbols_fts(&conn).expect("fts");
            crate::db::upsert_scip_symbol_for_namespace(
                &conn,
                "ws:tr-mastery",
                Sensitivity::Public,
                &crate::schema::ScipSymbol {
                    file_path: "src/ui/state_machine.ts".to_string(),
                    symbol: "scip-ts npm ui 1.0.0 state_machine/StateMachine#".to_string(),
                    kind: "Struct".to_string(),
                    display_name: "StateMachine".to_string(),
                    doc_summary: None,
                },
            )
            .expect("upsert scip");
        }
        let mut c = Constitution::default_profile();
        c.identity.primary_language = "tr".to_string();

        c.identity.preserve_english_terms = false;
        let tr_pure = execute_socratic_explain(
            Some(&code_pool),
            &c,
            &SocraticExplainRequest {
                concept: "Frontend Architecture State Machines TypeScript",
                scip_symbol_opt: Some("StateMachine"),
                namespace: "ws:tr-mastery",
                egress_mode: "cloud_llm",
            },
        )
        .expect("tr mastery localized");
        assert!(!tr_pure.is_active_growth_topic);
        assert!(
            tr_pure.analogy_bridge.contains("(veri tipi)"),
            "Turkish mastery with preserve_english_terms=false must localize symbol kind: {}",
            tr_pure.analogy_bridge
        );
        assert!(!tr_pure.analogy_bridge.contains("(Struct)"));

        c.identity.preserve_english_terms = true;
        let tr_en = execute_socratic_explain(
            Some(&code_pool),
            &c,
            &SocraticExplainRequest {
                concept: "Frontend Architecture State Machines TypeScript",
                scip_symbol_opt: Some("StateMachine"),
                namespace: "ws:tr-mastery",
                egress_mode: "cloud_llm",
            },
        )
        .expect("tr mastery english terms");
        assert!(!tr_en.is_active_growth_topic);
        assert!(
            tr_en.analogy_bridge.contains("(Struct)"),
            "Turkish mastery with preserve_english_terms=true must preserve raw kind: {}",
            tr_en.analogy_bridge
        );
    }

    #[test]
    fn socratic_normalizes_multiline_quoted_docs_and_prefers_production_exact_symbols() {
        let code_pool = SqlitePool::open_code_in_memory(1).expect("code pool");
        {
            let conn = code_pool.acquire().expect("conn");
            crate::db::ensure_scip_symbols_fts(&conn).expect("fts");
            // 40 test definitions sharing display_name `verify_token` + 1 production definition
            // (verifying test rows at lower rowids never starve the production row).
            for i in 0..40 {
                crate::db::upsert_scip_symbol_for_namespace(
                    &conn,
                    "ws:soc-clean",
                    crate::schema::Sensitivity::Public,
                    &crate::schema::ScipSymbol {
                        file_path: format!("tests/auth_test_{i:02}.rs"),
                        symbol: format!("rust-analyzer cargo app 0.1.0 tests/verify_token_{i:02}()."),
                        kind: "Function".to_string(),
                        display_name: "verify_token".to_string(),
                        doc_summary: Some("Test helper".to_string()),
                    },
                )
                .expect("test sym");
            }
            crate::db::upsert_scip_symbol_for_namespace(
                &conn,
                "ws:soc-clean",
                crate::schema::Sensitivity::Public,
                &crate::schema::ScipSymbol {
                    file_path: "src/auth.rs".to_string(),
                    symbol: "rust-analyzer cargo app 0.1.0 auth/verify_token().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "verify_token".to_string(),
                    doc_summary: Some("Checks \"strict\" signatures.\n\nRejects expired tokens.".to_string()),
                },
            )
            .expect("prod sym");
            // Bare test-only symbol explicitly queried when no production symbol shares its name.
            crate::db::upsert_scip_symbol_for_namespace(
                &conn,
                "ws:soc-clean",
                crate::schema::Sensitivity::Public,
                &crate::schema::ScipSymbol {
                    file_path: "tests/regression.rs".to_string(),
                    symbol: "rust-analyzer cargo app 0.1.0 tests/specific_regression_case().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "specific_regression_case".to_string(),
                    doc_summary: Some("Regression check.".to_string()),
                },
            )
            .expect("bare test sym");
        }

        let c = Constitution::default_profile();
        let resp = execute_socratic_explain(
            Some(&code_pool),
            &c,
            &SocraticExplainRequest {
                concept: "auth token verification",
                scip_symbol_opt: Some("verify_token"),
                namespace: "ws:soc-clean",
                egress_mode: "cloud_llm",
            },
        )
        .expect("socratic prod");
        assert_eq!(resp.code_symbols[0].file_path, "src/auth.rs");
        assert_eq!(
            resp.code_symbols[0].doc_summary.as_deref(),
            Some("Checks \"strict\" signatures. Rejects expired tokens.")
        );
        assert!(
            !resp.guiding_questions[0].contains('\n'),
            "guiding question must stay single-line: {}",
            resp.guiding_questions[0]
        );
        assert!(
            resp.guiding_questions[0].contains("— doc: Checks \"strict\" signatures. Rejects expired tokens."),
            "doc note must render cleanly without outer quote breakage: {}",
            resp.guiding_questions[0]
        );

        let bare_test_resp = execute_socratic_explain(
            Some(&code_pool),
            &c,
            &SocraticExplainRequest {
                concept: "regression check",
                scip_symbol_opt: Some("specific_regression_case"),
                namespace: "ws:soc-clean",
                egress_mode: "cloud_llm",
            },
        )
        .expect("socratic bare test");
        assert!(
            bare_test_resp
                .code_symbols
                .iter()
                .any(|s| s.display_name == "specific_regression_case"),
            "explicit bare test function name must resolve when no production symbol shares its name"
        );
    }

    #[test]
    fn socratic_explain_fails_soft_on_acquire_busy_and_expired_deadline_without_erroring() {
        let code_pool = SqlitePool::open_code_in_memory(1).expect("code pool");
        {
            let conn = code_pool.acquire().expect("seed conn");
            crate::db::upsert_scip_symbol_for_namespace(
                &conn,
                "ws:soc-bound",
                Sensitivity::Shareable,
                &crate::schema::ScipSymbol {
                    file_path: "src/auth.rs".to_string(),
                    symbol: "rust-analyzer cargo app 0.1.0 auth/verify_sig().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "verify_sig".to_string(),
                    doc_summary: Some("Verify signature".to_string()),
                },
            )
            .expect("seed sym");
        }

        // 1. Holding the sole pool slot makes execute_socratic_explain fail soft with socratic_acquire_busy.
        let held = code_pool.acquire().expect("hold sole slot");
        let c = Constitution::default_profile();
        let started = Instant::now();
        let busy_resp = execute_socratic_explain(
            Some(&code_pool),
            &c,
            &SocraticExplainRequest {
                concept: "signature verification",
                scip_symbol_opt: Some("verify_sig"),
                namespace: "ws:soc-bound",
                egress_mode: "cloud_llm",
            },
        )
        .expect("busy pool must fail soft instead of returning Err");
        let elapsed = started.elapsed();
        drop(held);
        assert!(busy_resp.scip_timed_out);
        assert_eq!(
            busy_resp.scip_timeout_cause.as_deref(),
            Some("socratic_acquire_busy")
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "acquire_timeout must bound wait (took {elapsed:?})"
        );

        // 2. Expired deadline in pooled exact lookup returns socratic_scip_timeout cleanly,
        //    and valid deadline succeeds while restoring busy_timeout cleanly.
        let conn = code_pool.acquire().expect("conn");
        let (expired_hits, expired_cause) =
            crate::db::code_search_exact::lookup_scip_symbol_exact_or_query_pooled_budgeted(
                &conn,
                "ws:soc-bound",
                "cloud_llm",
                Some("verify_sig"),
                "signature verification",
                8,
                Some(Instant::now()),
            )
            .expect("expired lookup ok");
        assert!(expired_hits.is_empty());
        assert_eq!(expired_cause, Some("socratic_scip_timeout"));

        let (ok_hits, ok_cause) =
            crate::db::code_search_exact::lookup_scip_symbol_exact_or_query_pooled_budgeted(
                &conn,
                "ws:soc-bound",
                "cloud_llm",
                Some("verify_sig"),
                "signature verification",
                8,
                Some(Instant::now() + Duration::from_secs(1)),
            )
            .expect("valid lookup ok");
        assert_eq!(ok_cause, None);
        assert!(ok_hits.iter().any(|h| h.display_name == "verify_sig"));
        let restored_busy: i64 = conn
            .query_row("PRAGMA busy_timeout;", [], |r| r.get(0))
            .expect("read busy_timeout");
        assert_eq!(restored_busy, 5000);
    }
}
