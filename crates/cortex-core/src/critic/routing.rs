//! Deterministic `<= 2` active `.cortex-pack` Tag Router (`AC-04.1`, `ADR-0003`, `ADR-0025` §4).

#![forbid(unsafe_code)]

use super::guards::{
    evaluate_routing_guards, glob_matches_path, keyword_matches_haystack, normalize_tag_token,
};
use super::schema::CortexPack;
use crate::exocortex::Constitution;
use crate::scip_ingest::ScipNeighborHit;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Hard ceiling (`<= 2`) on active `.cortex-pack` cartridges per critic / steelman invocation (`AC-04.1`).
pub const MAX_ACTIVE_PACKS: usize = 2;

/// Cap per-pack changed-file glob score contribution (`2` files × `40`) so multi-file PRs
/// cannot score-flood out `STRICT` Security/Compliance cartridges (`ADR-0003`).
pub const MAX_FILE_GLOB_SCORE_PER_PACK: u32 = 80;

/// Cap per-pack changed-file path-tag score contribution (`2` files × `18`) (`ADR-0003`).
pub const MAX_FILE_TAG_SCORE_PER_PACK: u32 = 36;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedPackSelection {
    pub pack_id: String,
    pub title: String,
    pub priority: u32,
    pub score: u32,
    pub matched_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackRoutingOutcome {
    pub selected: Vec<RoutedPackSelection>,
    #[serde(default)]
    pub dropped: Vec<RoutedPackSelection>,
}

/// Deterministic Tag Router selecting **at most [`MAX_ACTIVE_PACKS`] (`2`)** `.cortex-pack`
/// cartridges while reserving Slot 1 (inside the strict `<= 2` ceiling) for the highest-ranked
/// matched `STRICT` Security/Compliance guardian pack, deduplicating `pack_id` case-insensitively,
/// enforcing declarative `routing_guards`, and surfacing any overflow in `dropped` (`ADR-0003`, `ADR-0025`).
pub fn route_packs_for_context_with_dropped(
    packs: &[CortexPack],
    changed_files: &[String],
    one_hop_neighbors: &[ScipNeighborHit],
    constitution: &Constitution,
    diff_or_summary_hint: Option<&str>,
) -> PackRoutingOutcome {
    if packs.is_empty() {
        return PackRoutingOutcome {
            selected: Vec::new(),
            dropped: Vec::new(),
        };
    }

    let hint_raw = diff_or_summary_hint.unwrap_or("");
    let hint_lower = hint_raw.to_ascii_lowercase();
    let has_explicit_context =
        !changed_files.is_empty() || !one_hop_neighbors.is_empty() || !hint_lower.trim().is_empty();

    // `(total_score, priority, is_strict_guardian, selection)`
    let mut candidates: Vec<(u32, u32, bool, RoutedPackSelection)> = Vec::new();
    let mut seen_pack_ids_lower: HashSet<String> = HashSet::with_capacity(packs.len());

    for pack in packs {
        if !seen_pack_ids_lower.insert(pack.pack_id.to_ascii_lowercase()) {
            continue;
        }
        let mut file_glob_score: u32 = 0;
        let mut file_tag_score: u32 = 0;
        let mut concrete_score: u32 = 0;
        let mut constitution_score: u32 = 0;
        let mut is_strict_guardian = false;
        let mut reasons: Vec<String> = Vec::new();

        let pack_tags_lower: Vec<String> = pack
            .domain_tags
            .iter()
            .map(|t| normalize_tag_token(t))
            .filter(|t| !t.is_empty())
            .collect();
        let pack_sym_kw_lower: Vec<String> = pack
            .symbol_keywords
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();

        // 1a. Direct changed-file `path_globs` matches (unaffected by `routing_guards`).
        let mut non_glob_files: Vec<&String> = Vec::new();
        for cf in changed_files {
            if pack.path_globs.iter().any(|g| glob_matches_path(g, cf)) {
                file_glob_score = file_glob_score
                    .saturating_add(40)
                    .min(MAX_FILE_GLOB_SCORE_PER_PACK);
                reasons.push(format!("changed_path_glob:{cf}"));
            } else {
                non_glob_files.push(cf);
            }
        }

        // Evaluate declarative `routing_guards` after computing `file_glob_score` (`ADR-0025` §4.1).
        let suppression = evaluate_routing_guards(
            pack.routing_guards.as_ref(),
            file_glob_score,
            changed_files,
            hint_raw,
            &hint_lower,
            one_hop_neighbors,
        );

        // 1b. Changed-file path-segment tags (respecting `routing_guards` keyword suppression).
        for cf in non_glob_files {
            let cf_lower = cf.to_ascii_lowercase();
            for tag in &pack_tags_lower {
                if suppression.skips_token(tag) {
                    continue;
                }
                if tag.len() >= 3 && cf_lower.split(['/', '_', '-', '.']).any(|seg| seg == tag) {
                    file_tag_score = file_tag_score
                        .saturating_add(18)
                        .min(MAX_FILE_TAG_SCORE_PER_PACK);
                    reasons.push(format!("changed_path_tag:{cf}:{tag}"));
                    break;
                }
            }
        }
        concrete_score = concrete_score
            .saturating_add(file_glob_score)
            .saturating_add(file_tag_score);

        // 2. `cortex_code.sqlite` 1..=3-hop SCIP symbol & neighbor file matches
        for nb in one_hop_neighbors {
            if nb.neighbor_file != "<external>"
                && pack
                    .path_globs
                    .iter()
                    .any(|g| glob_matches_path(g, &nb.neighbor_file))
            {
                concrete_score = concrete_score.saturating_add(25);
                reasons.push(format!("scip_1hop_file:{}", nb.neighbor_file));
            }

            let sym_haystack_raw = format!(
                "{} {} {}",
                nb.neighbor_symbol, nb.neighbor_display_name, nb.changed_symbol
            );
            let sym_haystack_lower = sym_haystack_raw.to_ascii_lowercase();
            for kw in &pack_sym_kw_lower {
                if suppression.skips_token(kw) {
                    continue;
                }
                if keyword_matches_haystack(&sym_haystack_raw, &sym_haystack_lower, kw.as_str()) {
                    concrete_score = concrete_score.saturating_add(20);
                    reasons.push(format!("scip_1hop_symbol:{kw}"));
                    break;
                }
            }
        }

        // 3. Diff or summary hint keywords
        if !hint_lower.is_empty() {
            for tag in &pack_tags_lower {
                if suppression.skips_token(tag) {
                    continue;
                }
                if tag.len() >= 3 && keyword_matches_haystack(hint_raw, &hint_lower, tag.as_str()) {
                    concrete_score = concrete_score.saturating_add(14);
                    reasons.push(format!("context_tag:{tag}"));
                }
            }
            for kw in &pack_sym_kw_lower {
                if suppression.skips_token(kw) {
                    continue;
                }
                if kw.len() >= 3 && keyword_matches_haystack(hint_raw, &hint_lower, kw.as_str()) {
                    concrete_score = concrete_score.saturating_add(16);
                    reasons.push(format!("context_symbol_kw:{kw}"));
                }
            }
        }

        // 4. `_genesis/constitution.yaml` `guardian_watch` & `:Axiom` alignment
        for gw in &constitution.expertise_map.guardian_watch {
            let gw_trimmed = gw.domain.trim();
            let gw_lower = gw_trimmed.to_ascii_lowercase();
            if gw_lower.is_empty() {
                continue;
            }
            let domain_matches = pack.guardian_domains.iter().any(|gd| {
                let gd_trimmed = gd.trim();
                !gd_trimmed.is_empty()
                    && (gd_trimmed.eq_ignore_ascii_case(gw_trimmed)
                        || gw_lower.contains(&gd_trimmed.to_ascii_lowercase()))
            }) || pack_tags_lower.iter().any(|t| {
                t.len() >= 4 && keyword_matches_haystack(gw_trimmed, &gw_lower, t.as_str())
            });
            if domain_matches {
                let boost = if gw.sensitivity.eq_ignore_ascii_case("STRICT") {
                    is_strict_guardian = true;
                    12
                } else if gw.sensitivity.eq_ignore_ascii_case("HIGH") {
                    8
                } else {
                    5
                };
                constitution_score = constitution_score.saturating_add(boost);
                reasons.push(format!("guardian_watch:{}", gw.domain));
            }
        }

        for ax in &constitution.axioms {
            if pack
                .axiom_refs
                .iter()
                .any(|ar| ar.eq_ignore_ascii_case(&ax.id))
            {
                let boost = ((ax.weight.clamp(0.0, 1.0)) * 6.0).round() as u32;
                constitution_score = constitution_score.saturating_add(boost.max(1));
                reasons.push(format!("axiom_ref:{}", ax.id));
            }
        }

        let total_score = if has_explicit_context {
            if concrete_score == 0 {
                0
            } else {
                concrete_score.saturating_add(constitution_score)
            }
        } else {
            constitution_score
        };

        if total_score > 0 {
            reasons.dedup();
            candidates.push((
                total_score,
                pack.priority,
                is_strict_guardian,
                RoutedPackSelection {
                    pack_id: pack.pack_id.clone(),
                    title: pack.title.clone(),
                    priority: pack.priority,
                    score: total_score,
                    matched_reasons: reasons,
                },
            ));
        }
    }

    candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| {
                a.3.pack_id
                    .to_ascii_lowercase()
                    .cmp(&b.3.pack_id.to_ascii_lowercase())
            })
            .then_with(|| a.3.pack_id.cmp(&b.3.pack_id))
    });

    if candidates.len() <= MAX_ACTIVE_PACKS {
        return PackRoutingOutcome {
            selected: candidates.into_iter().map(|(_, _, _, sel)| sel).collect(),
            dropped: Vec::new(),
        };
    }

    let top_has_strict = candidates
        .iter()
        .take(MAX_ACTIVE_PACKS)
        .any(|(_, _, is_strict, _)| *is_strict);
    let protected_idx = if top_has_strict {
        None
    } else {
        candidates
            .iter()
            .enumerate()
            .skip(MAX_ACTIVE_PACKS)
            .find_map(|(idx, (_, _, is_strict, _))| is_strict.then_some(idx))
    };

    let mut selected = Vec::with_capacity(MAX_ACTIVE_PACKS);
    let mut dropped = Vec::with_capacity(candidates.len().saturating_sub(MAX_ACTIVE_PACKS));
    if let Some(p_idx) = protected_idx {
        let mut protected_sel: Option<RoutedPackSelection> = None;
        let mut others = Vec::with_capacity(candidates.len().saturating_sub(1));
        for (idx, (_, _, _, sel)) in candidates.into_iter().enumerate() {
            if idx == p_idx {
                protected_sel = Some(sel);
            } else {
                others.push(sel);
            }
        }
        if let Some(ps) = protected_sel {
            selected.push(ps);
        }
        for sel in others {
            if selected.len() < MAX_ACTIVE_PACKS {
                selected.push(sel);
            } else {
                dropped.push(sel);
            }
        }
    } else {
        for (idx, (_, _, _, sel)) in candidates.into_iter().enumerate() {
            if idx < MAX_ACTIVE_PACKS {
                selected.push(sel);
            } else {
                dropped.push(sel);
            }
        }
    }

    PackRoutingOutcome { selected, dropped }
}

/// Deterministic Tag Router selecting **at most [`MAX_ACTIVE_PACKS`] (`2`)** `.cortex-pack`
/// cartridges (delegating to [`route_packs_for_context_with_dropped`]).
pub fn route_packs_for_context(
    packs: &[CortexPack],
    changed_files: &[String],
    one_hop_neighbors: &[ScipNeighborHit],
    constitution: &Constitution,
    diff_or_summary_hint: Option<&str>,
) -> Vec<RoutedPackSelection> {
    route_packs_for_context_with_dropped(
        packs,
        changed_files,
        one_hop_neighbors,
        constitution,
        diff_or_summary_hint,
    )
    .selected
}
