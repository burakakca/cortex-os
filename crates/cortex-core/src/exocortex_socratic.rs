//! `SymbolKind`-aware `cortex_socratic_explain` (`AC-03.3`) cognitive assembler
//! split from `exocortex_cognitive.rs`.

#![forbid(unsafe_code)]

use crate::db::{CodeContextSymbolHit, SqlitePool, lookup_scip_symbol_exact_or_query};
use crate::exocortex::{ActiveGrowthEntry, Constitution, ConstitutionAxiom, MasteryEntry};
use crate::exocortex_cognitive::{rank_axioms_with_overlap, score_domain_match};
use crate::retrieval::normalize_retrieval_egress;
use serde::{Deserialize, Serialize};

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
    pub analogy_bridge: String,
    pub guiding_questions: Vec<String>,
}

fn socratic_symbol_questions(
    sym: &CodeContextSymbolHit,
    sym_relations_brief: Option<&str>,
    concept_trimmed: &str,
    best_mastery_domain: &str,
    is_turkish: bool,
) -> (String, String) {
    let kind_low = sym.kind.to_ascii_lowercase();
    let doc_note = sym
        .doc_summary
        .as_deref()
        .filter(|d| !d.trim().is_empty())
        .map(|d| format!(" — doc: \"{d}\""))
        .unwrap_or_default();
    let rel_note = sym_relations_brief
        .map(|r| format!(" ({r})"))
        .unwrap_or_default();

    if is_turkish {
        let q1 = format!(
            "1. Durum Makinesi Köprüsü (`{}` @ `{}`): `{best_mastery_domain}` içindeki sınırlarınla `{}` ({}) için geçerli durum geçişlerini nasıl tanımlarsın{doc_note}?",
            sym.display_name, sym.file_path, sym.display_name, sym.kind
        );
        let q2 = match kind_low.as_str() {
            "enum" | "enummember" => format!(
                "2. Varyant ve Dağıtım Sınırı (`{}`): `{}` içindeki `{}` varyantı/türü{rel_note} hangi tüketici dallarda işleniyor ve yeni bir varyant eklendiğinde derleme-zamanı kapsama nasıl korunur?",
                sym.display_name, sym.file_path, sym.kind
            ),
            "struct" | "trait" | "interface" | "class" | "type" | "typealias" => format!(
                "2. Tip Değişmezi ve Sahiplik (`{}`): `{}` içindeki `{}` tipi{rel_note} hangi veri değişmezlerini korumalı ve geçersiz durumlar nasıl engellenir?",
                sym.display_name, sym.file_path, sym.kind
            ),
            _ => format!(
                "2. Çağrı Grafiği ve Hata Sınırı (`{}`): `{}` dosyasındaki `{}`{rel_note} başarısız olursa hata yayılımı ve temizlik sorumluluğu hangi katmanda?",
                sym.display_name, sym.file_path, sym.kind
            ),
        };
        return (q1, q2);
    }

    match kind_low.as_str() {
        "enum" | "enummember" => (
            format!(
                "1. Variant contract (`{}` ({}) @ `{}`): what state transition or dispatch behavior does `{}` represent for `{concept_trimmed}`{doc_note}?",
                sym.display_name, sym.kind, sym.file_path, sym.display_name
            ),
            format!(
                "2. Exhaustiveness & dispatch (`{}`{rel_note}): which match arms or callers branch on `{}` and how do they fail closed on unexpected inputs?",
                sym.display_name, sym.display_name
            ),
        ),
        "struct" | "trait" | "interface" | "class" | "type" | "typealias" => (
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

pub fn execute_socratic_explain(
    code_pool_opt: Option<&SqlitePool>,
    constitution: &Constitution,
    req: &SocraticExplainRequest<'_>,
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
    let is_active_growth_topic = matches_active_growth || !matches_mastery;

    let effective_egress = normalize_retrieval_egress(req.egress_mode);
    let mut code_symbols = match code_pool_opt {
        Some(pool) => {
            let conn = pool.acquire()?;
            lookup_scip_symbol_exact_or_query(
                &conn,
                req.namespace,
                effective_egress,
                req.scip_symbol_opt,
                req.concept,
                8,
            )?
        }
        None => Vec::new(),
    };
    for sym in &mut code_symbols {
        if let Some(doc) = sym.doc_summary.as_deref()
            && doc.len() > 200
        {
            sym.doc_summary = Some(crate::scip_prune::truncate_doc_summary_utf8(doc, 200));
        }
    }

    let ranked_axioms_overlap = rank_axioms_with_overlap(constitution, req.concept, None);
    let matched_axioms: Vec<(Vec<String>, ConstitutionAxiom)> = ranked_axioms_overlap
        .into_iter()
        .filter(|(hits, _, _)| *hits > 0)
        .map(|(_, terms, ax)| (terms, ax))
        .collect();
    let related_axioms: Vec<ConstitutionAxiom> = matched_axioms
        .iter()
        .map(|(_, ax)| ax.clone())
        .collect();

    let is_turkish = constitution
        .identity
        .primary_language
        .trim()
        .to_ascii_lowercase()
        .starts_with("tr");

    let concept_trimmed = req.concept.trim();
    let best_mastery_domain = ordered_mastery
        .first()
        .map(|m| m.domain.as_str())
        .unwrap_or("Systems Architecture");
    let best_growth_domain = ordered_growth
        .first()
        .map(|g| format!("{} -> {}", g.domain, g.target_level));

    let primary_sym = code_symbols.first();
    let sym_relations_brief = primary_sym
        .map(|s| crate::scip_prune::format_compact_scip_relations(&s.outgoing_relations, 3, 140))
        .filter(|r| !r.is_empty());

    let (analogy_bridge, guiding_questions) = if is_active_growth_topic {
        if is_turkish {
            let sym_clause = primary_sym.map_or_else(
                || "doğrudan SCIP sembolü eşleşmedi".to_string(),
                |s| format!("`{}` ({}) @ `{}`", s.display_name, s.kind, s.file_path),
            );
            let growth_clause = if matches_active_growth {
                best_growth_domain
                    .as_deref()
                    .map(|g| format!(" [{g}]"))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let (q1, q2) = if let Some(s) = primary_sym {
                socratic_symbol_questions(
                    s,
                    sym_relations_brief.as_deref(),
                    concept_trimmed,
                    best_mastery_domain,
                    true,
                )
            } else {
                (
                    format!(
                        "1. Durum Makinesi Köprüsü: `{best_mastery_domain}` içindeki sınırlarınla `{concept_trimmed}` için geçerli durum geçişlerini nasıl ayırırsın?"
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
            } else {
                format!(
                    "3. Doğrulama Kriteri: `{concept_trimmed}` için temel değişmezi kanıtlayan en küçük deterministik test hangisidir?"
                )
            };
            (
                format!(
                    "ZPD Analoji Köprüsü: `{concept_trimmed}` ({sym_clause}){growth_clause} — `{best_mastery_domain}` deneyimini bu bileşenin sınırlarına bağla."
                ),
                vec![q1, q2, q3],
            )
        } else {
            let sym_clause = primary_sym.map_or_else(
                || "no SCIP symbol matched".to_string(),
                |s| format!("`{}` ({}) in `{}`", s.display_name, s.kind, s.file_path),
            );
            let bridge = if matches_active_growth {
                let g_label = best_growth_domain.as_deref().unwrap_or("Active Growth");
                format!(
                    "Active-growth bridge [{g_label}]: map `{concept_trimmed}` ({sym_clause}) against your `{best_mastery_domain}` mental model."
                )
            } else if let Some((overlap, ax)) = matched_axioms.first() {
                format!(
                    "Grounded bridge for `{concept_trimmed}` ({sym_clause}): align this component with [{}] ({}).",
                    ax.id,
                    overlap.join(", ")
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
            |s| format!("`{}` ({}) @ `{}`", s.display_name, s.kind, s.file_path),
        );
        let ax_note = matched_axioms
            .first()
            .map(|(_, ax)| format!("; kısıt: [{}]", ax.id))
            .unwrap_or_default();
        (
            format!(
                "Doğrudan Uzmanlık Köprüsü (`{best_mastery_domain}`): `{concept_trimmed}` ({sym_note}) doğrudan uzmanlık alanınla eşleşiyor{ax_note}."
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
        (
            format!(
                "Mastery bridge (`{best_mastery_domain}`): `{concept_trimmed}` ({sym_note}) aligns directly with your mastery profile{ax_note}."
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
        analogy_bridge,
        guiding_questions,
    })
}
