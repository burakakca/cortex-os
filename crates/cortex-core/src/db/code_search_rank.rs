//! Polyglot SCIP symbol kind-priority ranking, candidate collection, FTS5 query construction,
//! and deterministic multi-target round-robin interleaving (`DF-317-04`).

#![forbid(unsafe_code)]

use super::code_search::CodeContextSymbolHit;
use super::code_search_paths::active_path_boost_rank;
use crate::scip_prune::CodeSearchQuerySpec;
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, HashSet, VecDeque};

pub(super) const SELECT_OUTGOING_RELS_SQL: &str = "SELECT r.rel_kind, r.dst_file_path, r.dst_symbol
     FROM scip_relationships r
     LEFT JOIN scip_symbols dst
       ON dst.namespace = r.namespace
      AND dst.file_path = r.dst_file_path
      AND dst.symbol = r.dst_symbol
     WHERE r.namespace = ?1
       AND r.src_file_path = ?2
       AND r.src_symbol = ?3
       AND (?4 = 'strictly_local' OR dst.sensitivity IS NULL OR dst.sensitivity != 'local_only')
     ORDER BY
       CASE WHEN r.dst_file_path != '<external>' THEN 0 ELSE 1 END ASC,
       CASE r.rel_kind
         WHEN 'CALLS' THEN 0
         WHEN 'IMPLEMENTS' THEN 1
         WHEN 'EXPORTS' THEN 2
         WHEN 'TYPE_DEF' THEN 3
         WHEN 'TYPE_REF' THEN 4
         ELSE 5
       END ASC,
       r.dst_file_path ASC,
       r.dst_symbol ASC
     LIMIT 16";

pub(super) fn collect_outgoing_rels(
    rel_stmt: &mut rusqlite::Statement<'_>,
    namespace: &str,
    file_path: &str,
    symbol: &str,
    effective_egress: &str,
) -> rusqlite::Result<Vec<String>> {
    rel_stmt
        .query_map(
            params![namespace, file_path, symbol, effective_egress],
            |row| {
                let rel_kind: String = row.get(0)?;
                let dst_file: String = row.get(1)?;
                let dst_sym: String = row.get(2)?;
                Ok(format!("{rel_kind} -> {dst_file}::{dst_sym}"))
            },
        )?
        .collect()
}

/// Retrieval source group for deterministic multi-target round-robin interleaving (`DF-317-04`).
/// Ordering prioritizes `ActivePath` first so active-file boost invariants keep slot `0`, followed
/// by explicit code identifiers, explicit indexed file paths, secondary prose topics, and general
/// fallback hits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum TargetGroup {
    ActivePath(usize),
    PrimaryIdent(usize),
    ExplicitPath(usize),
    SecondaryProse,
    General,
}

/// Lightweight SCIP search candidate held before ranking, round-robin interleaving, truncation,
/// and deferred 1-hop relationship lookup.
#[derive(Debug, Clone)]
pub(crate) struct RankedCodeCandidate {
    pub(crate) file_path: String,
    pub(crate) symbol: String,
    pub(crate) kind: String,
    pub(crate) display_name: String,
    pub(crate) doc_summary: Option<String>,
    pub(crate) group: TargetGroup,
    pub(crate) ord: usize,
}

/// Deduplicating candidate collector tracking insertion order across retrieval phases.
pub(crate) struct CandidateCollector {
    seen: HashSet<(String, String)>,
    candidates: Vec<RankedCodeCandidate>,
    next_ord: usize,
}

impl CandidateCollector {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            seen: HashSet::with_capacity(capacity),
            candidates: Vec::with_capacity(capacity),
            next_ord: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.candidates.len()
    }

    pub(crate) fn seen_len(&self) -> usize {
        self.seen.len()
    }

    pub(crate) fn contains_symbol(&self, file_path: &str, symbol: &str) -> bool {
        self.seen
            .contains(&(file_path.to_string(), symbol.to_string()))
    }

    pub(crate) fn push_unique(
        &mut self,
        file_path: String,
        symbol: String,
        kind: String,
        display_name: String,
        doc_summary: Option<String>,
        group: TargetGroup,
    ) -> bool {
        if !self.seen.insert((file_path.clone(), symbol.clone())) {
            return false;
        }
        let ord = self.next_ord;
        self.next_ord += 1;
        self.candidates.push(RankedCodeCandidate {
            file_path,
            symbol,
            kind,
            display_name,
            doc_summary,
            group,
            ord,
        });
        true
    }

    pub(crate) fn covered_files_lower(&self) -> HashSet<String> {
        self.candidates
            .iter()
            .map(|cand| {
                cand.file_path
                    .trim()
                    .replace('\\', "/")
                    .to_ascii_lowercase()
            })
            .collect()
    }

    pub(crate) fn into_candidates(self) -> Vec<RankedCodeCandidate> {
        self.candidates
    }
}

/// Build an FTS5 `MATCH` expression joining `tokens` with `OR` (and `AND` within snake_case parts).
pub(crate) fn build_combined_fts5_query(
    tokens: &[String],
    allow_prefix_for: impl Fn(&str) -> bool,
) -> Option<String> {
    let mut token_clauses = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let parts: Vec<&str> = tok
            .split('_')
            .filter(|part| !part.is_empty() && part.chars().all(char::is_alphanumeric))
            .collect();
        if parts.is_empty() {
            continue;
        }
        let tok_prefix = allow_prefix_for(tok);
        let part_clauses: Vec<String> = parts
            .iter()
            .map(|part| {
                if tok_prefix && part.chars().count() >= 4 {
                    format!("\"{part}\"*")
                } else {
                    format!("\"{part}\"")
                }
            })
            .collect();
        if part_clauses.len() == 1 {
            token_clauses.push(part_clauses.into_iter().next().unwrap_or_default());
        } else {
            token_clauses.push(format!("({})", part_clauses.join(" AND ")));
        }
    }
    if token_clauses.is_empty() {
        None
    } else {
        Some(token_clauses.join(" OR "))
    }
}

/// Language-agnostic SCIP symbol kind priority tier (`DF-317-04`):
/// - `0`: primary code definitions (`Function`, `Method`, `Constructor`, `Macro`, `Struct`,
///   `Class`, `Trait`, `Interface`, `Enum`, `Type`, `TypeAlias`)
/// - `1`: member/value declarations (`EnumMember`, `Property`, `Symbol`)
/// - `2`: constants and structural containers (`Constant`, `Module`, `Namespace`, `Package`,
///   `File`, `UnspecifiedKind`, `TypeParameter`, etc.)
pub(crate) fn scip_kind_priority_tier(kind: &str) -> u8 {
    match kind.trim() {
        "Function" | "Method" | "Constructor" | "Macro" | "Struct" | "Class" | "Trait"
        | "Interface" | "Enum" | "Type" | "TypeAlias" => 0,
        "EnumMember" | "Property" | "Symbol" => 1,
        _ => 2,
    }
}

fn candidate_sort_key(
    candidate: &RankedCodeCandidate,
    norm_active: &[String],
    spec: &CodeSearchQuerySpec,
) -> (u8, bool, u8, usize) {
    let active_rank = if norm_active.is_empty() {
        2u8
    } else {
        active_path_boost_rank(&candidate.file_path, norm_active)
    };
    let explicit_sym = spec.explicitly_names_symbol(&candidate.symbol, &candidate.display_name);
    let effective_kind_tier = if explicit_sym {
        0u8
    } else {
        scip_kind_priority_tier(&candidate.kind)
    };
    (
        active_rank,
        !explicit_sym,
        effective_kind_tier,
        candidate.ord,
    )
}

/// Sort candidates within each [`TargetGroup`] by `(active_rank, !explicit_sym, effective_kind_tier, ord)`
/// and round-robin interleave across `>= 2` non-empty groups before truncating to `limit`
/// (`DF-317-04`).
pub(crate) fn rank_and_interleave_candidates(
    candidates: Vec<RankedCodeCandidate>,
    norm_active: &[String],
    spec: &CodeSearchQuerySpec,
    limit: usize,
) -> Vec<RankedCodeCandidate> {
    if candidates.is_empty() || limit == 0 {
        return Vec::new();
    }
    let mut grouped: BTreeMap<TargetGroup, Vec<RankedCodeCandidate>> = BTreeMap::new();
    for candidate in candidates {
        grouped.entry(candidate.group).or_default().push(candidate);
    }

    let mut ordered_queues: Vec<VecDeque<RankedCodeCandidate>> = Vec::with_capacity(grouped.len());
    for (_, mut items) in grouped {
        items.sort_by_key(|cand| candidate_sort_key(cand, norm_active, spec));
        ordered_queues.push(VecDeque::from(items));
    }

    if ordered_queues.len() == 1 {
        return ordered_queues
            .into_iter()
            .next()
            .unwrap_or_default()
            .into_iter()
            .take(limit)
            .collect();
    }

    let mut out = Vec::with_capacity(limit);
    while out.len() < limit {
        let mut progressed = false;
        for queue in &mut ordered_queues {
            if let Some(cand) = queue.pop_front() {
                out.push(cand);
                progressed = true;
                if out.len() >= limit {
                    break;
                }
            }
        }
        if !progressed {
            break;
        }
    }
    out
}

/// Hydrate final ranked/interleaved winners (`<= limit`) with deferred 1-hop SCIP relationships.
pub(crate) fn hydrate_ranked_hits(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
    winners: Vec<RankedCodeCandidate>,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    if winners.is_empty() {
        return Ok(Vec::new());
    }
    let mut rel_stmt = conn.prepare(SELECT_OUTGOING_RELS_SQL)?;
    let mut hits = Vec::with_capacity(winners.len());
    for winner in winners {
        let outgoing_relations = collect_outgoing_rels(
            &mut rel_stmt,
            namespace,
            &winner.file_path,
            &winner.symbol,
            effective_egress,
        )?;
        hits.push(CodeContextSymbolHit {
            file_path: winner.file_path,
            symbol: winner.symbol,
            kind: winner.kind,
            display_name: winner.display_name,
            doc_summary: winner.doc_summary,
            outgoing_relations,
        });
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scip_prune::analyze_code_search_query;

    #[test]
    fn polyglot_kind_priority_tiers_classify_primary_members_and_containers() {
        for primary in [
            "Function",
            "Method",
            "Constructor",
            "Macro",
            "Struct",
            "Class",
            "Trait",
            "Interface",
            "Enum",
            "Type",
            "TypeAlias",
        ] {
            assert_eq!(
                scip_kind_priority_tier(primary),
                0,
                "expected tier 0 for {primary}"
            );
        }
        for member in ["EnumMember", "Property", "Symbol"] {
            assert_eq!(
                scip_kind_priority_tier(member),
                1,
                "expected tier 1 for {member}"
            );
        }
        for secondary in [
            "Constant",
            "Module",
            "Namespace",
            "Package",
            "File",
            "UnspecifiedKind",
            "TypeParameter",
        ] {
            assert_eq!(
                scip_kind_priority_tier(secondary),
                2,
                "expected tier 2 for {secondary}"
            );
        }
    }

    #[test]
    fn round_robin_interleaves_groups_and_preserves_explicit_constant_override() {
        let spec = analyze_code_search_query(
            "check crates/cortex-core/src/bpe_budget.rs and execute_macos_seatbelt_scip",
            &[],
        );
        let candidates = vec![
            RankedCodeCandidate {
                file_path: "crates/cortex-cli/src/scip_runner/exec.rs".to_string(),
                symbol: "scip_runner/exec/execute_macos_seatbelt_scip().".to_string(),
                kind: "Function".to_string(),
                display_name: "execute_macos_seatbelt_scip".to_string(),
                doc_summary: None,
                group: TargetGroup::PrimaryIdent(0),
                ord: 0,
            },
            RankedCodeCandidate {
                file_path: "crates/cortex-core/src/bpe_budget.rs".to_string(),
                symbol: "bpe_budget/DEFAULT_HOOK_TOKEN_BUDGET.".to_string(),
                kind: "Constant".to_string(),
                display_name: "DEFAULT_HOOK_TOKEN_BUDGET".to_string(),
                doc_summary: None,
                group: TargetGroup::ExplicitPath(0),
                ord: 1,
            },
            RankedCodeCandidate {
                file_path: "crates/cortex-core/src/bpe_budget.rs".to_string(),
                symbol: "bpe_budget/distill_stage2_body_bytes_detailed().".to_string(),
                kind: "Function".to_string(),
                display_name: "distill_stage2_body_bytes_detailed".to_string(),
                doc_summary: None,
                group: TargetGroup::ExplicitPath(0),
                ord: 2,
            },
        ];
        let ranked = rank_and_interleave_candidates(candidates, &[], &spec, 2);
        let names: Vec<&str> = ranked.iter().map(|c| c.display_name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "execute_macos_seatbelt_scip",
                "distill_stage2_body_bytes_detailed"
            ]
        );
    }
}
