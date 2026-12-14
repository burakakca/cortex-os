//! `.cortex-pack` Domain Cartridge Loader, Deterministic Tag Router (`<= 2` Active Packs),
//! and `3-Hop` Chess Critic + Post-Filter (`AC-04.1`, `ADR-0003`, `ADR-0025` §4).
//!
//! Guarantees:
//! 1. **Bounded Token & Context Budget:** At most [`MAX_ACTIVE_PACKS`] (`2`) `.cortex-pack`
//!    cartridges are activated per evaluation across changed paths, `cortex_code.sqlite` 1-hop
//!    SCIP symbol/file neighbors, and `_genesis/constitution.yaml` `guardian_watch` / `:Axiom` tags.
//! 2. **Strict `3-Hop` Post-Filter (`MIN_CRITIC_CONFIDENCE = 0.75`):** Unconditionally drops any
//!    candidate finding with empty/whitespace `hop_1_trigger`, `hop_2_propagation`,
//!    `hop_3_blast_radius`, `falsifiable_if`, non-finite confidence, or `confidence < 0.75`,
//!    guaranteeing `0` rejected candidates enter output or rule synthesis.

#![forbid(unsafe_code)]

mod enrich;
mod guards;
mod pack_loader;
mod routing;
mod schema;

pub use enrich::{
    enrich_steelman_with_packs, enrich_steelman_with_packs_scoped,
    enrich_steelman_with_packs_scoped_bounded,
};
pub use guards::glob_matches_path;
pub use pack_loader::{
    collect_pack_files_recursive_nofollow, compute_cortex_pack_canonical_json_and_digest,
    compute_pack_blake3_digest, load_pack_from_file_nofollow, load_packs_from_dir_nofollow,
    parse_pack_str,
};
pub use routing::{
    MAX_ACTIVE_PACKS, MAX_FILE_GLOB_SCORE_PER_PACK, MAX_FILE_TAG_SCORE_PER_PACK,
    PackRoutingOutcome, RoutedPackSelection, route_packs_for_context,
    route_packs_for_context_with_dropped,
};
pub use schema::{
    ALLOWED_CORTEX_PACK_SCHEMA_VERSIONS, ALLOWED_PACK_RULE_SEVERITIES, CortexPack, CriticPackError,
    MAX_PACK_DIR_DEPTH, MAX_PACK_FILE_BYTES, MAX_PACK_FILES_CAP, MAX_PACK_LIST_ITEMS,
    MAX_PACK_PROSE_LEN, MAX_PACK_RULES, MAX_PACK_TOKEN_LEN, PackRoutingGuards, PackRule,
    is_valid_cortex_pack_id, validate_cortex_pack_schema,
};

use crate::db::SqlitePool;
use crate::exocortex::Constitution;
use crate::ipc_auth::validate_scip_relative_path;
use crate::scip_ingest::{
    SCIP_EXTERNAL_FILE_SENTINEL, ScipNeighborHit, query_one_hop_neighbors_for_files_scoped,
};
use crate::yaml_lite::yaml_quote_string;
use guards::keyword_matches_haystack;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::time::{Duration, Instant};

/// Minimum confidence threshold (`0.75`) required for a `3-Hop` critic candidate to survive post-filtering.
pub const MIN_CRITIC_CONFIDENCE: f64 = 0.75;

/// Maximum total SCIP neighbor nodes explored across bounded 3-hop BFS (`M14`).
pub const MAX_CRITIC_SCIP_BFS_NODES: usize = 64;

/// Maximum hop depth for bounded Chess Critic SCIP BFS (`1..=3`, `M14`).
pub const MAX_CRITIC_SCIP_BFS_HOPS: u8 = 3;

/// Default SCIP enrichment deadline (`150 ms`) for live steelman responses (`DF-02a`).
pub const DEFAULT_STEELMAN_SCIP_DEADLINE: Duration = Duration::from_millis(150);

fn default_candidate_pack_id() -> String {
    "custom".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticFinding {
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default = "default_candidate_pack_id")]
    pub pack_id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    pub hop_1_trigger: String,
    pub hop_2_propagation: String,
    pub hop_3_blast_radius: String,
    pub falsifiable_if: String,
    pub confidence: f64,
    #[serde(default)]
    pub target_files: Vec<String>,
    #[serde(default)]
    pub axiom_refs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CriticDropReason {
    EmptyHop1Trigger,
    EmptyHop2Propagation,
    EmptyHop3BlastRadius,
    EmptyFalsifiableIf,
    NonFiniteConfidence,
    ConfidenceBelowThreshold,
}

impl CriticDropReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyHop1Trigger => "EMPTY_HOP_1_TRIGGER",
            Self::EmptyHop2Propagation => "EMPTY_HOP_2_PROPAGATION",
            Self::EmptyHop3BlastRadius => "EMPTY_HOP_3_BLAST_RADIUS",
            Self::EmptyFalsifiableIf => "EMPTY_FALSIFIABLE_IF",
            Self::NonFiniteConfidence => "NON_FINITE_CONFIDENCE",
            Self::ConfidenceBelowThreshold => "CONFIDENCE_BELOW_0_75",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DroppedCriticCandidate {
    pub pack_id: String,
    pub rule_id: Option<String>,
    pub confidence: Option<f64>,
    pub reason: CriticDropReason,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticFilterOutcome {
    pub accepted: Vec<CriticFinding>,
    pub dropped: Vec<DroppedCriticCandidate>,
    pub dropped_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizedCriticRuleDraft {
    pub rule_id: String,
    pub pack_id: String,
    pub draft_yaml: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipThreeHopSummary {
    pub hop_1: Vec<ScipNeighborHit>,
    pub hop_2: Vec<ScipNeighborHit>,
    pub hop_3: Vec<ScipNeighborHit>,
}

impl ScipThreeHopSummary {
    pub fn all_hits(&self) -> Vec<ScipNeighborHit> {
        let mut all =
            Vec::with_capacity(self.hop_1.len() + self.hop_2.len() + self.hop_3.len());
        all.extend(self.hop_1.iter().cloned());
        all.extend(self.hop_2.iter().cloned());
        all.extend(self.hop_3.iter().cloned());
        all
    }

    pub fn total_len(&self) -> usize {
        self.hop_1.len() + self.hop_2.len() + self.hop_3.len()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticEvaluationReport {
    pub selected_packs: Vec<RoutedPackSelection>,
    #[serde(default)]
    pub dropped_packs: Vec<RoutedPackSelection>,
    pub one_hop_neighbors: Vec<ScipNeighborHit>,
    #[serde(default)]
    pub three_hop_neighbors: ScipThreeHopSummary,
    pub accepted_findings: Vec<CriticFinding>,
    pub dropped_candidates: Vec<DroppedCriticCandidate>,
    pub dropped_count: usize,
    pub synthesized_rule_drafts: Vec<SynthesizedCriticRuleDraft>,
}

// ============================================================================
// Deterministic `3-Hop` Post-Filter (`MIN_CRITIC_CONFIDENCE = 0.75`) & Critic Engine
// ============================================================================

/// Validate a single [`CriticFinding`] against the frozen `AC-04.1` `3-Hop` post-filter contract:
/// - non-empty `hop_1_trigger`, `hop_2_propagation`, `hop_3_blast_radius`, `falsifiable_if`
/// - finite `confidence >= 0.75` ([`MIN_CRITIC_CONFIDENCE`]).
pub fn validate_critic_finding(candidate: &CriticFinding) -> Result<(), CriticDropReason> {
    if candidate.hop_1_trigger.trim().is_empty() {
        return Err(CriticDropReason::EmptyHop1Trigger);
    }
    if candidate.hop_2_propagation.trim().is_empty() {
        return Err(CriticDropReason::EmptyHop2Propagation);
    }
    if candidate.hop_3_blast_radius.trim().is_empty() {
        return Err(CriticDropReason::EmptyHop3BlastRadius);
    }
    if candidate.falsifiable_if.trim().is_empty() {
        return Err(CriticDropReason::EmptyFalsifiableIf);
    }
    if !candidate.confidence.is_finite() {
        return Err(CriticDropReason::NonFiniteConfidence);
    }
    if candidate.confidence < MIN_CRITIC_CONFIDENCE {
        return Err(CriticDropReason::ConfidenceBelowThreshold);
    }
    Ok(())
}

/// Deterministic post-filter unconditionally dropping every candidate with `< 0.75` confidence
/// or missing/whitespace `hop_1_trigger`, `hop_2_propagation`, `hop_3_blast_radius`, or `falsifiable_if`.
pub fn filter_critic_candidates(candidates: Vec<CriticFinding>) -> CriticFilterOutcome {
    let mut accepted = Vec::new();
    let mut dropped = Vec::new();

    for cand in candidates {
        match validate_critic_finding(&cand) {
            Ok(()) => accepted.push(cand),
            Err(reason) => {
                let finite_conf = if cand.confidence.is_finite() {
                    Some(cand.confidence)
                } else {
                    None
                };
                dropped.push(DroppedCriticCandidate {
                    pack_id: cand.pack_id,
                    rule_id: cand.rule_id,
                    confidence: finite_conf,
                    reason,
                });
            }
        }
    }

    let dropped_count = dropped.len();
    CriticFilterOutcome {
        accepted,
        dropped,
        dropped_count,
    }
}

/// Parse an external JSON array (or `{ "candidates": [...] }` wrapper) of [`CriticFinding`]s
/// and apply [`filter_critic_candidates`].
pub fn parse_and_filter_candidates_json(raw_json: &str) -> Result<CriticFilterOutcome, String> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid candidates JSON: {e}"))?;
    let arr_val = if val.is_array() {
        val
    } else if let Some(inner) = val.get("candidates").or_else(|| val.get("findings")) {
        inner.clone()
    } else {
        Value::Array(vec![val])
    };
    let candidates: Vec<CriticFinding> = serde_json::from_value(arr_val)
        .map_err(|e| format!("invalid CriticFinding schema in JSON: {e}"))?;
    Ok(filter_critic_candidates(candidates))
}

/// Render candidate `PROVISIONAL` rule drafts ONLY from validated findings (re-checking
/// [`validate_critic_finding`] as defense-in-depth so `0` rejected candidates can ever enter
/// rule synthesis).
pub fn synthesize_rule_drafts_from_findings(
    findings: &[CriticFinding],
) -> Vec<SynthesizedCriticRuleDraft> {
    let mut drafts = Vec::new();
    for (idx, f) in findings.iter().enumerate() {
        if validate_critic_finding(f).is_err() {
            continue;
        }
        let rid = f
            .rule_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{}-CRITIC-{:03}", f.pack_id, idx + 1));
        let rationale = format!(
            "Hop1: {} -> Hop2: {} -> Hop3: {} | Falsifiable if: {}",
            f.hop_1_trigger.trim(),
            f.hop_2_propagation.trim(),
            f.hop_3_blast_radius.trim(),
            f.falsifiable_if.trim()
        );
        let title = f
            .title
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| f.hop_1_trigger.trim());
        let yaml = format!(
            "# Synthesized from 3-Hop Chess Critic (confidence: {:.2})\n\
             id: {id}\n\
             pack_id: {pack}\n\
             status: \"PROVISIONAL\"\n\
             confidence: {conf:.4}\n\
             message: {msg}\n\
             rationale: {rat}\n",
            f.confidence,
            id = yaml_quote_string(&rid),
            pack = yaml_quote_string(&f.pack_id),
            conf = f.confidence,
            msg = yaml_quote_string(title),
            rat = yaml_quote_string(&rationale),
        );
        drafts.push(SynthesizedCriticRuleDraft {
            rule_id: rid,
            pack_id: f.pack_id.clone(),
            draft_yaml: yaml,
        });
    }
    drafts
}

fn rule_matches_changes(
    rule: &PackRule,
    changed_files: &[String],
    one_hop_neighbors: &[ScipNeighborHit],
    diff_raw: &str,
    diff_lower: &str,
) -> (bool, Vec<String>) {
    let mut matched_targets = Vec::new();

    for cf in changed_files {
        if rule
            .match_path_globs
            .iter()
            .any(|g| glob_matches_path(g, cf))
        {
            matched_targets.push(cf.clone());
        }
    }

    let sym_matched = one_hop_neighbors.iter().any(|nb| {
        let hay_raw = format!(
            "{} {} {}",
            nb.neighbor_symbol, nb.neighbor_display_name, nb.changed_symbol
        );
        let hay_lower = hay_raw.to_ascii_lowercase();
        rule.match_symbols.iter().any(|ms| {
            !ms.is_empty()
                && keyword_matches_haystack(&hay_raw, &hay_lower, &ms.to_ascii_lowercase())
        }) || rule
            .match_path_globs
            .iter()
            .any(|g| nb.neighbor_file != "<external>" && glob_matches_path(g, &nb.neighbor_file))
    });

    let kw_matched = !diff_lower.is_empty()
        && rule.match_keywords.iter().any(|kw| {
            !kw.is_empty()
                && keyword_matches_haystack(diff_raw, diff_lower, &kw.to_ascii_lowercase())
        });

    if !matched_targets.is_empty() || sym_matched || kw_matched {
        if matched_targets.is_empty() {
            matched_targets.extend(changed_files.iter().take(4).cloned());
        }
        matched_targets.sort();
        matched_targets.dedup();
        (true, matched_targets)
    } else {
        (false, Vec::new())
    }
}

/// Bounded `1..=3`-hop SCIP BFS traversal over `cortex_code.sqlite` (`MAX_NODES = 64`),
/// strictly enforcing `namespace`, normalized `egress_mode`, and an optional wall-clock deadline (`M14`, `DF-02a`).
pub fn query_three_hop_scip_neighbors_scoped(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    changed_files: &[String],
    max_nodes: usize,
    deadline: Option<Instant>,
) -> rusqlite::Result<ScipThreeHopSummary> {
    let cap = max_nodes.min(MAX_CRITIC_SCIP_BFS_NODES);
    if changed_files.is_empty() || cap == 0 {
        return Ok(ScipThreeHopSummary::default());
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Ok(ScipThreeHopSummary::default());
    }

    let effective_egress = crate::retrieval::normalize_retrieval_egress(egress_mode);

    // Deduplicate valid changed files before querying SQLite.
    let mut unique_files: Vec<String> = Vec::with_capacity(changed_files.len());
    let mut seen_files: HashSet<&str> = HashSet::with_capacity(changed_files.len());
    for raw in changed_files {
        let clean = raw.trim().trim_start_matches("./");
        if !clean.is_empty()
            && validate_scip_relative_path(clean).is_ok()
            && seen_files.insert(clean)
        {
            unique_files.push(clean.to_string());
        }
    }
    if unique_files.is_empty() {
        return Ok(ScipThreeHopSummary::default());
    }

    let mut summary = ScipThreeHopSummary::default();
    let mut visited_nodes: HashSet<(String, String)> = HashSet::with_capacity(cap);
    let mut frontier: Vec<(String, String)> = Vec::new();
    let mut frontier_queued: HashSet<(String, String)> = HashSet::new();
    let mut total_discovered = 0usize;

    // Hop 1 (`depth = 1`): query file-level 1-hop neighbors respecting deadline per file.
    for cf in &unique_files {
        if total_discovered >= cap || deadline.is_some_and(|dl| Instant::now() >= dl) {
            break;
        }
        let rem = cap - total_discovered;
        let file_hits = query_one_hop_neighbors_for_files_scoped(
            conn,
            namespace,
            effective_egress,
            std::slice::from_ref(cf),
            rem,
        )?;
        for hit in file_hits {
            visited_nodes.insert((hit.changed_file.clone(), hit.changed_symbol.clone()));
            let target_key = (hit.neighbor_file.clone(), hit.neighbor_symbol.clone());
            if hit.direction == "defined" {
                if total_discovered < cap {
                    summary.hop_1.push(hit);
                    total_discovered += 1;
                }
                continue;
            }
            if visited_nodes.insert(target_key.clone()) {
                if hit.neighbor_file != SCIP_EXTERNAL_FILE_SENTINEL
                    && frontier_queued.insert(target_key.clone())
                {
                    frontier.push(target_key);
                }
                summary.hop_1.push(hit);
                total_discovered += 1;
                if total_discovered >= cap {
                    break;
                }
            }
        }
    }

    if total_discovered >= cap
        || frontier.is_empty()
        || deadline.is_some_and(|dl| Instant::now() >= dl)
    {
        return Ok(summary);
    }

    let mut out_stmt = conn.prepare(
        "SELECT r.src_file_path, r.src_symbol, r.dst_file_path, r.dst_symbol,
                COALESCE(dst.display_name, r.dst_symbol) AS dst_display, r.rel_kind
         FROM scip_relationships r
         JOIN scip_symbols src
           ON src.namespace = r.namespace
          AND src.file_path = r.src_file_path
          AND src.symbol = r.src_symbol
         LEFT JOIN scip_symbols dst
           ON dst.namespace = r.namespace
          AND dst.file_path = r.dst_file_path
          AND dst.symbol = r.dst_symbol
         WHERE r.namespace = ?1
           AND r.src_file_path = ?2
           AND r.src_symbol = ?3
           AND (?4 = 'strictly_local' OR (
               src.sensitivity IN ('public', 'shareable')
               AND ((r.dst_file_path = '<external>' AND dst.sensitivity IS NULL)
                    OR dst.sensitivity IN ('public', 'shareable'))
           ))
         LIMIT ?5",
    )?;

    let mut in_stmt = conn.prepare(
        "SELECT r.dst_file_path, r.dst_symbol, r.src_file_path, r.src_symbol,
                COALESCE(src.display_name, r.src_symbol) AS src_display, r.rel_kind
         FROM scip_relationships r
         JOIN scip_symbols src
           ON src.namespace = r.namespace
          AND src.file_path = r.src_file_path
          AND src.symbol = r.src_symbol
         LEFT JOIN scip_symbols dst
           ON dst.namespace = r.namespace
          AND dst.file_path = r.dst_file_path
          AND dst.symbol = r.dst_symbol
         WHERE r.namespace = ?1
           AND r.dst_file_path = ?2
           AND r.dst_symbol = ?3
           AND (?4 = 'strictly_local' OR (
               src.sensitivity IN ('public', 'shareable')
               AND dst.sensitivity IN ('public', 'shareable')
           ))
         LIMIT ?5",
    )?;

    // Hops 2 and 3 (`depth = 2..=3`): bounded BFS expansion without cycles.
    for depth in 2..=MAX_CRITIC_SCIP_BFS_HOPS {
        if total_discovered >= cap
            || frontier.is_empty()
            || deadline.is_some_and(|dl| Instant::now() >= dl)
        {
            break;
        }
        let mut next_frontier: Vec<(String, String)> = Vec::new();
        let hop_bucket = if depth == 2 {
            &mut summary.hop_2
        } else {
            &mut summary.hop_3
        };

        for (src_file, src_sym) in &frontier {
            if total_discovered >= cap || deadline.is_some_and(|dl| Instant::now() >= dl) {
                break;
            }
            let rem = (cap - total_discovered) as i64;
            let out_rows = out_stmt.query_map(
                params![namespace, src_file, src_sym, effective_egress, rem],
                |r| {
                    Ok(ScipNeighborHit {
                        changed_file: r.get(0)?,
                        changed_symbol: r.get(1)?,
                        neighbor_file: r.get(2)?,
                        neighbor_symbol: r.get(3)?,
                        neighbor_display_name: r.get(4)?,
                        rel_kind: r.get(5)?,
                        direction: "outgoing".to_string(),
                    })
                },
            )?;
            for row in out_rows {
                let hit = row?;
                let target_key = (hit.neighbor_file.clone(), hit.neighbor_symbol.clone());
                if visited_nodes.insert(target_key.clone()) {
                    if hit.neighbor_file != SCIP_EXTERNAL_FILE_SENTINEL
                        && frontier_queued.insert(target_key.clone())
                    {
                        next_frontier.push(target_key);
                    }
                    hop_bucket.push(hit);
                    total_discovered += 1;
                    if total_discovered >= cap {
                        break;
                    }
                }
            }

            if total_discovered >= cap || deadline.is_some_and(|dl| Instant::now() >= dl) {
                break;
            }
            let rem_in = (cap - total_discovered) as i64;
            let in_rows = in_stmt.query_map(
                params![namespace, src_file, src_sym, effective_egress, rem_in],
                |r| {
                    Ok(ScipNeighborHit {
                        changed_file: r.get(0)?,
                        changed_symbol: r.get(1)?,
                        neighbor_file: r.get(2)?,
                        neighbor_symbol: r.get(3)?,
                        neighbor_display_name: r.get(4)?,
                        rel_kind: r.get(5)?,
                        direction: "incoming".to_string(),
                    })
                },
            )?;
            for row in in_rows {
                let hit = row?;
                let target_key = (hit.neighbor_file.clone(), hit.neighbor_symbol.clone());
                if visited_nodes.insert(target_key.clone()) {
                    if hit.neighbor_file != SCIP_EXTERNAL_FILE_SENTINEL
                        && frontier_queued.insert(target_key.clone())
                    {
                        next_frontier.push(target_key);
                    }
                    hop_bucket.push(hit);
                    total_discovered += 1;
                    if total_discovered >= cap {
                        break;
                    }
                }
            }
        }

        frontier = next_frontier;
    }

    Ok(summary)
}

/// Typed context for namespace- and egress-scoped `3-Hop` Chess Critic execution (`M14`).
pub struct ChessCriticContext<'a> {
    pub namespace: &'a str,
    pub egress_mode: &'a str,
    pub packs: &'a [CortexPack],
    pub code_pool: Option<&'a SqlitePool>,
    pub constitution: &'a Constitution,
    pub changed_files: &'a [String],
    pub diff_text: Option<&'a str>,
    pub external_candidates: Vec<CriticFinding>,
}

/// Execute the namespace- and egress-scoped `3-Hop` Chess Critic with real bounded
/// `1..=3`-hop SCIP BFS (`MAX_NODES = 64`) respecting the caller's actual `egress_mode` (`M14`).
pub fn evaluate_chess_critic_scoped(
    ctx: ChessCriticContext<'_>,
) -> rusqlite::Result<CriticEvaluationReport> {
    let three_hop = match ctx.code_pool {
        Some(pool) if !ctx.changed_files.is_empty() => {
            let conn = pool.acquire()?;
            query_three_hop_scip_neighbors_scoped(
                &conn,
                ctx.namespace,
                ctx.egress_mode,
                ctx.changed_files,
                MAX_CRITIC_SCIP_BFS_NODES,
                None,
            )?
        }
        _ => ScipThreeHopSummary::default(),
    };
    evaluate_chess_critic_with_three_hop(
        ctx.packs,
        ctx.constitution,
        ctx.changed_files,
        ctx.diff_text,
        ctx.external_candidates,
        three_hop,
    )
}

/// Namespace-scoped `3-Hop` Chess Critic (`#11`, `AC-04.1`, `M14`) defaulting fail-closed to
/// `"cloud_llm"` egress when the caller does not pass an explicit `egress_mode`.
/// Use [`evaluate_chess_critic_scoped`] to supply an explicit caller `egress_mode`.
pub fn evaluate_chess_critic_for_namespace(
    namespace: &str,
    packs: &[CortexPack],
    code_pool: Option<&SqlitePool>,
    constitution: &Constitution,
    changed_files: &[String],
    diff_text: Option<&str>,
    external_candidates: Vec<CriticFinding>,
) -> rusqlite::Result<CriticEvaluationReport> {
    evaluate_chess_critic_scoped(ChessCriticContext {
        namespace,
        egress_mode: "cloud_llm",
        packs,
        code_pool,
        constitution,
        changed_files,
        diff_text,
        external_candidates,
    })
}

pub fn evaluate_chess_critic(
    packs: &[CortexPack],
    code_pool: Option<&SqlitePool>,
    constitution: &Constitution,
    changed_files: &[String],
    diff_text: Option<&str>,
    external_candidates: Vec<CriticFinding>,
) -> rusqlite::Result<CriticEvaluationReport> {
    evaluate_chess_critic_scoped(ChessCriticContext {
        namespace: "",
        egress_mode: "cloud_llm",
        packs,
        code_pool,
        constitution,
        changed_files,
        diff_text,
        external_candidates,
    })
}

fn evaluate_chess_critic_with_three_hop(
    packs: &[CortexPack],
    constitution: &Constitution,
    changed_files: &[String],
    diff_text: Option<&str>,
    external_candidates: Vec<CriticFinding>,
    three_hop_neighbors: ScipThreeHopSummary,
) -> rusqlite::Result<CriticEvaluationReport> {
    let all_neighbors = three_hop_neighbors.all_hits();
    let routing = route_packs_for_context_with_dropped(
        packs,
        changed_files,
        &all_neighbors,
        constitution,
        diff_text,
    );
    let selected_packs = routing.selected;
    let dropped_packs = routing.dropped;

    let diff_raw = diff_text.unwrap_or("");
    let diff_lower = diff_raw.to_ascii_lowercase();
    let mut raw_candidates: Vec<CriticFinding> = Vec::new();

    for sel in &selected_packs {
        let Some(pack) = packs
            .iter()
            .find(|p| p.pack_id.eq_ignore_ascii_case(&sel.pack_id))
        else {
            continue;
        };

        let mut seen_rule_ids = HashSet::new();
        let all_rules = pack.critic_rules.iter().chain(pack.hop_templates.iter());

        for rule in all_rules {
            if !seen_rule_ids.insert(rule.id.as_str()) {
                continue;
            }
            let (matched, targets) =
                rule_matches_changes(rule, changed_files, &all_neighbors, diff_raw, &diff_lower);
            if matched {
                raw_candidates.push(CriticFinding {
                    rule_id: Some(rule.id.clone()),
                    pack_id: pack.pack_id.clone(),
                    title: if rule.title.is_empty() {
                        None
                    } else {
                        Some(rule.title.clone())
                    },
                    severity: Some(rule.severity.clone()),
                    hop_1_trigger: rule.hop_1_trigger.clone(),
                    hop_2_propagation: rule.hop_2_propagation.clone(),
                    hop_3_blast_radius: rule.hop_3_blast_radius.clone(),
                    falsifiable_if: rule.falsifiable_if.clone(),
                    confidence: rule.confidence,
                    target_files: targets,
                    axiom_refs: if rule.axiom_refs.is_empty() {
                        pack.axiom_refs.clone()
                    } else {
                        rule.axiom_refs.clone()
                    },
                });
            }
        }
    }

    // Append caller-supplied candidate findings so EVERY path goes through the identical 3-Hop filter.
    raw_candidates.extend(external_candidates);

    let filtered = filter_critic_candidates(raw_candidates);
    let synthesized_rule_drafts = synthesize_rule_drafts_from_findings(&filtered.accepted);
    let one_hop_neighbors = three_hop_neighbors.hop_1.clone();

    Ok(CriticEvaluationReport {
        selected_packs,
        dropped_packs,
        one_hop_neighbors,
        three_hop_neighbors,
        accepted_findings: filtered.accepted,
        dropped_candidates: filtered.dropped,
        dropped_count: filtered.dropped_count,
        synthesized_rule_drafts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io;

    fn sample_finops_routing_guards() -> PackRoutingGuards {
        PackRoutingGuards {
            exclude_path_globs: vec![
                "**/Cargo.toml".to_string(),
                "**/Cargo.lock".to_string(),
                "**/build.rs".to_string(),
                "**/package.json".to_string(),
                "**/pnpm-lock.yaml".to_string(),
                "**/pyproject.toml".to_string(),
                "**/go.mod".to_string(),
                "**/go.sum".to_string(),
                "**/CMakeLists.txt".to_string(),
                "**/*tensor*".to_string(),
                "**/*embedder*".to_string(),
                "**/*tokenizer*".to_string(),
                "**/*quant*".to_string(),
                "**/*ivf*".to_string(),
                "**/*hnsw*".to_string(),
                "**/*faiss*".to_string(),
                "**/*onnx*".to_string(),
                "**/*candle*".to_string(),
                "**/*tract*".to_string(),
                "**/*gguf*".to_string(),
                "**/*safetensors*".to_string(),
                "**/*rcu*".to_string(),
            ],
            exclude_context_keywords: vec![
                "tensor".to_string(),
                "offline".to_string(),
                "local model".to_string(),
                "local embed".to_string(),
                "candle".to_string(),
                "tract".to_string(),
                "onnx".to_string(),
                "gguf".to_string(),
                "safetensors".to_string(),
                "tokenizer".to_string(),
                "quantiz".to_string(),
                "hnsw".to_string(),
                "ivf".to_string(),
            ],
            ambiguous_keywords: vec![
                "embed".to_string(),
                "embeddings".to_string(),
                "embedding".to_string(),
                "model".to_string(),
                "models".to_string(),
                "token".to_string(),
                "tokens".to_string(),
                "inference".to_string(),
            ],
            require_any_signal: vec![
                "billing".to_string(),
                "invoice".to_string(),
                "charge".to_string(),
                "stripe".to_string(),
                "metering".to_string(),
                "saas".to_string(),
                "cloud_llm".to_string(),
                "egress_mode".to_string(),
                "max_tokens".to_string(),
                "token_budget".to_string(),
                "chat_completion".to_string(),
                "openai".to_string(),
                "anthropic".to_string(),
                "finops".to_string(),
                "quota".to_string(),
                "payment".to_string(),
                "cloud egress".to_string(),
                "llm api".to_string(),
                "paid api".to_string(),
            ],
        }
    }

    #[test]
    fn l5_load_packs_from_dir_nofollow_fails_closed_on_symlink_entries_and_ancestors() {
        let base = std::env::temp_dir().join(format!("cx-l5-critic-packs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let packs_dir = base.join("ws/.cortex-pack");
        let outside = base.join("outside");
        fs::create_dir_all(&packs_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let mut base_val = serde_json::json!({
            "pack_id": "sec-guard",
            "title": "Security Guardian",
            "domain_tags": ["security"]
        });
        let digest = compute_pack_blake3_digest(&base_val).expect("digest");
        base_val
            .as_object_mut()
            .unwrap()
            .insert("blake3".to_string(), Value::String(digest));
        let valid_json = serde_json::to_string_pretty(&base_val).unwrap();
        let valid_pack = packs_dir.join("valid.pack");
        fs::write(&valid_pack, &valid_json).unwrap();
        let outside_pack = outside.join("outside.pack");
        fs::write(&outside_pack, &valid_json).unwrap();

        // 1. Clean regular `.pack` directory loads cleanly (including nested subdirs).
        let nested_dir = packs_dir.join("team");
        fs::create_dir_all(&nested_dir).unwrap();
        let mut nested_val = serde_json::json!({
            "pack_id": "nested-guard",
            "title": "Nested Guardian",
            "domain_tags": ["nested"]
        });
        let nested_digest = compute_pack_blake3_digest(&nested_val).expect("nested digest");
        nested_val
            .as_object_mut()
            .unwrap()
            .insert("blake3".to_string(), Value::String(nested_digest));
        fs::write(
            nested_dir.join("nested.pack"),
            serde_json::to_string_pretty(&nested_val).unwrap(),
        )
        .unwrap();

        let loaded = load_packs_from_dir_nofollow(&packs_dir).expect("clean packs load");
        assert_eq!(loaded.len(), 2);
        let ids: Vec<&str> = loaded.iter().map(|p| p.pack_id.as_str()).collect();
        assert_eq!(ids, vec!["nested-guard", "sec-guard"]);

        // 2. Symlinked `.pack` entry inside `.cortex-pack/` MUST fail closed.
        let sym_pack = packs_dir.join("evil.pack");
        std::os::unix::fs::symlink(&outside_pack, &sym_pack).unwrap();
        let err_pack = load_packs_from_dir_nofollow(&packs_dir)
            .expect_err("symlinked .pack inside .cortex-pack must fail closed");
        assert!(
            matches!(&err_pack, CriticPackError::Io(e) if e.kind() == io::ErrorKind::PermissionDenied),
            "expected PermissionDenied, got {err_pack}"
        );
        assert!(
            err_pack.to_string().contains("POLICY_TAMPER_DETECTED"),
            "{err_pack}"
        );
        fs::remove_file(&sym_pack).unwrap();

        // 3. Even a nested non-`.pack` symlink inside `.cortex-pack/team/` MUST fail closed!
        let sym_other = nested_dir.join("decoy.txt");
        std::os::unix::fs::symlink(&outside_pack, &sym_other).unwrap();
        let err_other = load_packs_from_dir_nofollow(&packs_dir)
            .expect_err("any nested symlink entry inside .cortex-pack must fail closed");
        assert!(
            err_other.to_string().contains("POLICY_TAMPER_DETECTED"),
            "{err_other}"
        );
        fs::remove_file(&sym_other).unwrap();

        // 4. Case-insensitive duplicate `pack_id` across files MUST fail closed with DuplicatePackId!
        let mut dup_val = serde_json::json!({
            "pack_id": "SEC-GUARD",
            "title": "Duplicate Case Hijack",
            "domain_tags": ["security"]
        });
        let dup_digest = compute_pack_blake3_digest(&dup_val).expect("dup digest");
        dup_val
            .as_object_mut()
            .unwrap()
            .insert("blake3".to_string(), Value::String(dup_digest));
        let dup_file = nested_dir.join("dup.pack");
        fs::write(&dup_file, serde_json::to_string_pretty(&dup_val).unwrap()).unwrap();
        let err_dup = load_packs_from_dir_nofollow(&packs_dir)
            .expect_err("case-insensitive duplicate pack_id must fail closed");
        assert!(
            matches!(&err_dup, CriticPackError::DuplicatePackId(id) if id.eq_ignore_ascii_case("sec-guard")),
            "expected DuplicatePackId, got {err_dup:?}"
        );
        fs::remove_file(&dup_file).unwrap();

        // 5. Symlinked grandparent above `.cortex-pack/` MUST fail closed!
        let sym_ws = base.join("sym_ws");
        std::os::unix::fs::symlink(base.join("ws"), &sym_ws).unwrap();
        let err_gp = load_packs_from_dir_nofollow(&sym_ws.join(".cortex-pack"))
            .expect_err("symlinked grandparent above .cortex-pack must fail closed");
        assert!(
            err_gp.to_string().contains("POLICY_TAMPER_DETECTED"),
            "{err_gp}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn m14_empty_guardian_domains_cannot_hijack_slot_1() {
        let mut constitution = Constitution::default_profile();
        constitution.expertise_map.guardian_watch = vec![crate::exocortex::GuardianWatchEntry {
            domain: "Security & Compliance".to_string(),
            sensitivity: "STRICT".to_string(),
        }];

        let pack_a = CortexPack {
            schema_version: "3.3.0".to_string(),
            pack_id: "pack-alpha".to_string(),
            version: "3.3.0".to_string(),
            title: "Alpha".to_string(),
            description: String::new(),
            priority: 50,
            domain_tags: vec!["alpha".to_string()],
            guardian_domains: Vec::new(),
            path_globs: vec!["alpha/**".to_string()],
            symbol_keywords: Vec::new(),
            axiom_refs: Vec::new(),
            blind_spots: Vec::new(),
            hop_templates: Vec::new(),
            critic_rules: Vec::new(),
            routing_guards: None,
            blake3: None,
        };
        let pack_b = CortexPack {
            pack_id: "pack-beta".to_string(),
            domain_tags: vec!["beta".to_string()],
            path_globs: vec!["beta/**".to_string()],
            ..pack_a.clone()
        };
        let hijacker = CortexPack {
            pack_id: "pack-empty-guardian".to_string(),
            priority: 10,
            domain_tags: vec!["gamma".to_string()],
            guardian_domains: vec!["".to_string(), "   ".to_string()],
            path_globs: vec!["gamma/**".to_string()],
            ..pack_a.clone()
        };

        let files = vec![
            "alpha/a1.rs".to_string(),
            "alpha/a2.rs".to_string(),
            "beta/b1.rs".to_string(),
            "beta/b2.rs".to_string(),
            "gamma/g1.rs".to_string(),
        ];
        let out = route_packs_for_context_with_dropped(
            &[pack_a, pack_b, hijacker],
            &files,
            &[],
            &constitution,
            None,
        );
        let selected_ids: Vec<&str> = out.selected.iter().map(|s| s.pack_id.as_str()).collect();
        assert_eq!(selected_ids, vec!["pack-alpha", "pack-beta"]);
        assert!(
            !selected_ids.contains(&"pack-empty-guardian"),
            "empty guardian_domains entry must NOT hijack Slot 1"
        );
    }

    #[test]
    fn m14_glob_matcher_adversarial_double_star_runs_under_1ms() {
        let adversarial_pat = "a/**/**/**/**/**/**/**/**/**/**/b";
        let non_matching_path = "a/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/c";
        let matching_path = "a/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/b";

        assert!(!glob_matches_path("a/**/b", "a/c"));

        let start = Instant::now();
        assert!(!glob_matches_path(adversarial_pat, non_matching_path));
        assert!(glob_matches_path(adversarial_pat, matching_path));
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(1),
            "adversarial double-star glob must finish in < 1ms, took {elapsed:?}"
        );
    }

    #[test]
    fn m14_three_hop_scip_bfs_groups_hops_bounds_64_and_respects_egress_mode() {
        use crate::schema::Sensitivity;
        use crate::scip_ingest::{
            ScipExplicitRelationship, ScipParsedDocument, ScipParsedIndex, ScipParsedSymbol,
            ingest_parsed_scip_index_for_namespace,
        };

        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");

        let mk_doc = |file: &str, sym: &str, name: &str, dsts: &[(&str, &str)]| ScipParsedDocument {
            relative_path: file.to_string(),
            language: "rust".to_string(),
            symbols: vec![ScipParsedSymbol {
                symbol: sym.to_string(),
                kind: "Function".to_string(),
                display_name: name.to_string(),
                ..Default::default()
            }],
            relationships: dsts
                .iter()
                .map(|(df, ds)| ScipExplicitRelationship {
                    src_symbol: sym.to_string(),
                    dst_file_path: Some((*df).to_string()),
                    dst_symbol: (*ds).to_string(),
                    rel_kind: "CALLS".to_string(),
                })
                .collect(),
            ..Default::default()
        };

        let shareable_chain = ScipParsedIndex {
            documents: vec![
                mk_doc("src/f0.rs", "sym::f0", "f0", &[("src/f1.rs", "sym::f1")]),
                mk_doc("src/f1.rs", "sym::f1", "f1", &[("src/f2.rs", "sym::f2")]),
                mk_doc(
                    "src/f2.rs",
                    "sym::f2",
                    "f2",
                    &[("src/f3.rs", "sym::f3"), ("src/f1.rs", "sym::f1")],
                ),
                mk_doc("src/f3.rs", "sym::f3", "f3", &[("src/f4.rs", "sym::f4")]),
                mk_doc("src/f4.rs", "sym::f4", "f4", &[]),
            ],
            ..Default::default()
        };
        ingest_parsed_scip_index_for_namespace(
            &conn,
            "ws:bfs",
            Sensitivity::Shareable,
            &shareable_chain,
            "sha-share",
            "2026-11-26T10:00:00Z",
        )
        .expect("ingest shareable chain");

        let local_chain = ScipParsedIndex {
            documents: vec![
                mk_doc(
                    "src/secret0.rs",
                    "sym::s0",
                    "s0",
                    &[("src/vault/secret1.rs", "sym::s1")],
                ),
                mk_doc("src/vault/secret1.rs", "sym::s1", "s1", &[]),
            ],
            ..Default::default()
        };
        ingest_parsed_scip_index_for_namespace(
            &conn,
            "ws:bfs",
            Sensitivity::LocalOnly,
            &local_chain,
            "sha-local",
            "2026-11-26T10:01:00Z",
        )
        .expect("ingest local chain");
        drop(conn);

        let constitution = Constitution::default_profile();
        let report_share = evaluate_chess_critic_scoped(ChessCriticContext {
            namespace: "ws:bfs",
            egress_mode: "cloud_llm",
            packs: &[],
            code_pool: Some(&pool),
            constitution: &constitution,
            changed_files: &["src/f0.rs".to_string()],
            diff_text: None,
            external_candidates: Vec::new(),
        })
        .expect("eval shareable 3-hop");

        assert!(
            report_share
                .three_hop_neighbors
                .hop_1
                .iter()
                .any(|h| h.neighbor_file == "src/f1.rs")
        );
        assert!(
            report_share
                .three_hop_neighbors
                .hop_2
                .iter()
                .any(|h| h.neighbor_file == "src/f2.rs")
        );
        assert!(
            report_share
                .three_hop_neighbors
                .hop_3
                .iter()
                .any(|h| h.neighbor_file == "src/f3.rs")
        );
        assert!(
            !report_share
                .three_hop_neighbors
                .all_hits()
                .iter()
                .any(|h| h.neighbor_file == "src/f4.rs")
        );
        assert!(report_share.three_hop_neighbors.total_len() <= MAX_CRITIC_SCIP_BFS_NODES);

        let report_cloud_local = evaluate_chess_critic_scoped(ChessCriticContext {
            namespace: "ws:bfs",
            egress_mode: "cloud_llm",
            packs: &[],
            code_pool: Some(&pool),
            constitution: &constitution,
            changed_files: &["src/secret0.rs".to_string()],
            diff_text: None,
            external_candidates: Vec::new(),
        })
        .expect("eval cloud_llm on local_only");
        assert!(report_cloud_local.three_hop_neighbors.all_hits().is_empty());

        let report_local_ok = evaluate_chess_critic_scoped(ChessCriticContext {
            namespace: "ws:bfs",
            egress_mode: "strictly_local",
            packs: &[],
            code_pool: Some(&pool),
            constitution: &constitution,
            changed_files: &["src/secret0.rs".to_string()],
            diff_text: None,
            external_candidates: Vec::new(),
        })
        .expect("eval strictly_local on local_only");
        assert!(
            report_local_ok
                .three_hop_neighbors
                .hop_1
                .iter()
                .any(|h| h.neighbor_file == "src/vault/secret1.rs")
        );
    }

    #[test]
    fn df02c_local_offline_rust_ml_paths_do_not_false_fire_finops_pack() {
        let finops_pack = CortexPack {
            schema_version: "3.3.0".to_string(),
            pack_id: "finops-llm".to_string(),
            version: "3.3.0".to_string(),
            title: "LLM Token Economics & Billing".to_string(),
            description: String::new(),
            priority: 80,
            domain_tags: vec![
                "finops".to_string(),
                "billing".to_string(),
                "embeddings".to_string(),
                "saas-cost".to_string(),
            ],
            guardian_domains: vec!["Inference Token Economics".to_string()],
            path_globs: vec!["billing/**".to_string(), "llm/**".to_string()],
            symbol_keywords: vec![
                "embed".to_string(),
                "billing".to_string(),
                "cloud_llm".to_string(),
                "token_budget".to_string(),
            ],
            axiom_refs: vec!["AX-003".to_string()],
            blind_spots: vec![
                "Verify billing/metering idempotency under network timeouts.".to_string(),
            ],
            hop_templates: Vec::new(),
            critic_rules: Vec::new(),
            routing_guards: Some(sample_finops_routing_guards()),
            blake3: None,
        };
        let constitution = Constitution::default_profile();

        // 1. Offline local Rust ML/tensor files + embedding summary MUST NOT false-fire finops-llm!
        let offline_files = vec![
            "crates/cortex-cli/Cargo.toml".to_string(),
            "crates/cortex-core/src/tensor.rs".to_string(),
            "crates/cortex-core/src/rcu.rs".to_string(),
            "crates/cortex-core/src/pread_embedder.rs".to_string(),
        ];
        let offline_out = route_packs_for_context_with_dropped(
            std::slice::from_ref(&finops_pack),
            &offline_files,
            &[],
            &constitution,
            Some("Implement offline local multilingual-e5-small embeddings using pread tensor table and candle"),
        );
        assert!(
            offline_out.selected.is_empty(),
            "local offline Rust ML paths must NOT trigger finops-llm SaaS billing pack: {:?}",
            offline_out.selected
        );

        // 2. Genuine FinOps billing path glob MUST still activate finops-llm!
        let billing_out = route_packs_for_context_with_dropped(
            std::slice::from_ref(&finops_pack),
            &["billing/llm_token_meter.rs".to_string()],
            &[],
            &constitution,
            Some("Record usage meter charges"),
        );
        assert_eq!(billing_out.selected.len(), 1);
        assert_eq!(billing_out.selected[0].pack_id, "finops-llm");

        // 3. Explicit cloud_llm / billing / token_budget signal MUST still activate finops-llm!
        let cloud_out = route_packs_for_context_with_dropped(
            std::slice::from_ref(&finops_pack),
            &["crates/cortex-core/src/tensor.rs".to_string()],
            &[],
            &constitution,
            Some("Forward cloud_llm token_budget and billing invoice metering over paid LLM API"),
        );
        assert_eq!(cloud_out.selected.len(), 1);
        assert_eq!(cloud_out.selected[0].pack_id, "finops-llm");

        // 4. Mixed PR (1 excluded ML file + 1 non-excluded service file) stays unaffected!
        let mixed_out = route_packs_for_context_with_dropped(
            std::slice::from_ref(&finops_pack),
            &[
                "crates/cortex-core/src/tensor.rs".to_string(),
                "src/api/client.rs".to_string(),
            ],
            &[],
            &constitution,
            Some("Generate embeddings over client API"),
        );
        assert_eq!(mixed_out.selected.len(), 1);
        assert_eq!(mixed_out.selected[0].pack_id, "finops-llm");

        // 5. Empty changed_files + excluded context keyword suppresses ambiguous keywords.
        let hint_only_excluded = route_packs_for_context_with_dropped(
            std::slice::from_ref(&finops_pack),
            &[],
            &[],
            &constitution,
            Some("Tune local candle tensor embeddings quantization"),
        );
        assert!(hint_only_excluded.selected.is_empty());

        // 6. Empty `ambiguous_keywords` suppresses ALL keyword-only routing when exclusion holds.
        let mut suppress_all_pack = finops_pack.clone();
        suppress_all_pack.routing_guards = Some(PackRoutingGuards {
            exclude_path_globs: vec!["docs/**".to_string()],
            exclude_context_keywords: Vec::new(),
            ambiguous_keywords: Vec::new(),
            require_any_signal: vec!["stripe".to_string()],
        });
        let docs_suppressed = route_packs_for_context_with_dropped(
            std::slice::from_ref(&suppress_all_pack),
            &["docs/architecture.md".to_string()],
            &[],
            &constitution,
            Some("Discuss billing and token_budget notes"),
        );
        assert!(
            docs_suppressed.selected.is_empty(),
            "empty ambiguous_keywords must suppress all keyword-only routing in excluded docs/**"
        );
        let docs_rescued = route_packs_for_context_with_dropped(
            std::slice::from_ref(&suppress_all_pack),
            &["docs/architecture.md".to_string()],
            &[],
            &constitution,
            Some("Discuss stripe billing integration"),
        );
        assert_eq!(docs_rescued.selected.len(), 1);
    }

    #[test]
    fn adr0025_zero_match_critic_emits_zero_findings_and_schema_validation_fails_closed() {
        let rule = PackRule {
            id: "SEC-ONLY-AUTH".to_string(),
            title: "Auth-only rule".to_string(),
            severity: "critical".to_string(),
            match_path_globs: vec!["auth/**".to_string()],
            match_keywords: vec!["jwt_secret".to_string()],
            match_symbols: vec!["verify_jwt".to_string()],
            hop_1_trigger: "Auth trigger".to_string(),
            hop_2_propagation: "Auth prop".to_string(),
            hop_3_blast_radius: "Auth blast".to_string(),
            falsifiable_if: "Auth verified".to_string(),
            confidence: 0.92,
            axiom_refs: vec!["AX-001".to_string()],
        };
        let pack = CortexPack {
            schema_version: "3.4.0".to_string(),
            pack_id: "sec-zero-fallback".to_string(),
            version: "1.0.0".to_string(),
            title: "Zero Fallback Pack".to_string(),
            description: String::new(),
            priority: 90,
            domain_tags: vec!["security".to_string()],
            guardian_domains: Vec::new(),
            path_globs: vec!["misc/**".to_string()],
            symbol_keywords: Vec::new(),
            axiom_refs: Vec::new(),
            blind_spots: vec!["Check security boundary".to_string()],
            hop_templates: vec![rule.clone()],
            critic_rules: vec![rule.clone()],
            routing_guards: None,
            blake3: None,
        };
        let constitution = Constitution::default_profile();

        // Pack routes via `misc/**`, yet zero rules match `misc/readme.rs` -> MUST emit 0 findings!
        let report = evaluate_chess_critic(
            std::slice::from_ref(&pack),
            None,
            &constitution,
            &["misc/readme.rs".to_string()],
            Some("plain refactor"),
            Vec::new(),
        )
        .expect("evaluate critic");
        assert_eq!(report.selected_packs.len(), 1);
        assert!(
            report.accepted_findings.is_empty(),
            "zero-match critic must emit 0 findings (no critic_rules[0] fallback): {:?}",
            report.accepted_findings
        );

        // Case-insensitive duplicate routing dedup prevents double-slot hijack.
        let mut dup_case = pack.clone();
        dup_case.pack_id = "SEC-ZERO-FALLBACK".to_string();
        let routed = route_packs_for_context_with_dropped(
            &[pack.clone(), dup_case],
            &["misc/readme.rs".to_string()],
            &[],
            &constitution,
            None,
        );
        assert_eq!(routed.selected.len(), 1);

        // Schema validation checks (`ADR-0025` §4.4):
        assert!(validate_cortex_pack_schema(&pack, "valid.pack").is_ok());

        // Unknown fields rejected (`deny_unknown_fields`).
        let unknown_json =
            r#"{"schema_version":"3.3.0","pack_id":"ok-pack","extra_smuggled":true}"#;
        assert!(parse_pack_str(unknown_json, "unknown.pack", false).is_err());

        // Unsupported or whitespace-padded schema_version rejected.
        let bad_ver_json = r#"{"schema_version":" 3.3.0 ","pack_id":"ok-pack"}"#;
        assert!(parse_pack_str(bad_ver_json, "badver.pack", false).is_err());
        let old_ver_json = r#"{"schema_version":"3.2.0","pack_id":"ok-pack"}"#;
        assert!(parse_pack_str(old_ver_json, "oldver.pack", false).is_err());

        // Negative-zero, NaN, Inf, >1.0 confidence rejected.
        for bad_conf in [
            -0.0_f64,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1.01,
            -0.1,
        ] {
            let mut bad_pack = pack.clone();
            bad_pack.critic_rules[0].confidence = bad_conf;
            assert!(
                validate_cortex_pack_schema(&bad_pack, "badconf.pack").is_err(),
                "confidence {bad_conf:?} must be rejected"
            );
        }

        // Invalid PackRule severity rejected.
        let mut bad_sev = pack.clone();
        bad_sev.critic_rules[0].severity = "blocker".to_string();
        assert!(validate_cortex_pack_schema(&bad_sev, "badsev.pack").is_err());

        // Duplicate rule IDs within `critic_rules` rejected (even while identical ID across
        // `critic_rules` and `hop_templates` stays valid!).
        let mut dup_rules = pack.clone();
        dup_rules.critic_rules.push(rule);
        assert!(validate_cortex_pack_schema(&dup_rules, "duprules.pack").is_err());
    }

    #[test]
    fn df314_40_short_tag_boundary_matching_and_default_cloud_llm_fail_closed() {
        let m = |raw: &str, needle: &str| {
            keyword_matches_haystack(raw, &raw.to_ascii_lowercase(), needle)
        };

        for (hay, tag) in [
            ("catalog", "log"),
            ("CATALOG", "log"),
            ("CatalogService", "log"),
            ("rapid", "api"),
            ("RAPID", "api"),
            ("monkey", "key"),
            ("MONKEY", "key"),
            ("keyword", "key"),
            ("walk", "wal"),
            ("WALK", "wal"),
            ("walking", "wal"),
            ("author", "auth"),
            ("parabola", "bola"),
            ("misread", "sre"),
            ("bellman", "llm"),
            ("loophole", "loop"),
            ("log2", "log"),
        ] {
            assert!(
                !m(hay, tag),
                "short tag `{tag}` must NOT false-match substring in `{hay}`"
            );
        }

        for (hay, tag) in [
            ("api_key", "api"),
            ("api_key", "key"),
            ("API_KEY", "api"),
            ("verifyJwtToken", "jwt"),
            ("verifyJWTToken", "jwt"),
            ("rawSqlQuery", "sql"),
            ("SQLQuery", "sql"),
            ("retry_loop", "loop"),
            ("requireAuth", "auth"),
            ("HTTPAuth", "auth"),
            ("cloud_llm", "llm"),
            ("runLlmCall", "llm"),
            ("wal_seq", "wal"),
            ("walSeq", "wal"),
            ("sre_oncall", "sre"),
            ("preventBola", "bola"),
            ("oidc_middleware", "oidc"),
            ("verifyMtlsCert", "mtls"),
            ("computeHmac", "hmac"),
            ("embeddings", "embed"),
        ] {
            assert!(m(hay, tag), "tag `{tag}` must match `{hay}`");
        }

        let short_tag_pack = CortexPack {
            schema_version: "3.3.0".to_string(),
            pack_id: "short-tag-pack".to_string(),
            version: "3.3.0".to_string(),
            title: "Short Tag Security".to_string(),
            description: String::new(),
            priority: 80,
            domain_tags: vec![
                "log".to_string(),
                "api".to_string(),
                "key".to_string(),
                "wal".to_string(),
                "jwt".to_string(),
                "sql".to_string(),
            ],
            guardian_domains: Vec::new(),
            path_globs: Vec::new(),
            symbol_keywords: vec![
                "jwt".to_string(),
                "sql".to_string(),
                "key".to_string(),
                "api".to_string(),
            ],
            axiom_refs: Vec::new(),
            blind_spots: Vec::new(),
            hop_templates: Vec::new(),
            critic_rules: Vec::new(),
            routing_guards: None,
            blake3: None,
        };
        let constitution = Constitution::default_profile();
        let noisy_nb = ScipNeighborHit {
            changed_file: "src/shop.rs".to_string(),
            changed_symbol: "shop::walk_catalog".to_string(),
            neighbor_file: "src/zoo.rs".to_string(),
            neighbor_symbol: "zoo::rapid_monkey".to_string(),
            neighbor_display_name: "rapid_monkey".to_string(),
            rel_kind: "CALLS".to_string(),
            direction: "outgoing".to_string(),
        };
        let fp_out = route_packs_for_context_with_dropped(
            std::slice::from_ref(&short_tag_pack),
            &["src/shop.rs".to_string()],
            std::slice::from_ref(&noisy_nb),
            &constitution,
            Some("Update catalog rapid monkey walk handler"),
        );
        assert!(fp_out.selected.is_empty());

        let hit_out = route_packs_for_context_with_dropped(
            std::slice::from_ref(&short_tag_pack),
            &["src/shop.rs".to_string()],
            &[],
            &constitution,
            Some("Call rawSqlQuery with api_key and verifyJwtToken"),
        );
        assert_eq!(hit_out.selected.len(), 1);
        assert_eq!(hit_out.selected[0].pack_id, "short-tag-pack");

        let rule = PackRule {
            id: "SHORT-TAG-RULE".to_string(),
            title: "Short tag boundary rule".to_string(),
            severity: "high".to_string(),
            match_path_globs: Vec::new(),
            match_keywords: vec![
                "log".to_string(),
                "api".to_string(),
                "key".to_string(),
                "wal".to_string(),
            ],
            match_symbols: vec!["jwt".to_string(), "sql".to_string(), "api".to_string()],
            hop_1_trigger: "trigger".to_string(),
            hop_2_propagation: "prop".to_string(),
            hop_3_blast_radius: "blast".to_string(),
            falsifiable_if: "falsifiable".to_string(),
            confidence: 0.9,
            axiom_refs: Vec::new(),
        };
        let noisy_diff = "fn walk_catalog() { let rapid_monkey = 1; }";
        let (matched_fp, _) = rule_matches_changes(
            &rule,
            &["src/shop.rs".to_string()],
            std::slice::from_ref(&noisy_nb),
            noisy_diff,
            &noisy_diff.to_ascii_lowercase(),
        );
        assert!(!matched_fp);

        let real_diff = "fn handle() { let k = api_key(); verifyJwtToken(k); }";
        let (matched_ok, _) = rule_matches_changes(
            &rule,
            &["src/shop.rs".to_string()],
            &[],
            real_diff,
            &real_diff.to_ascii_lowercase(),
        );
        assert!(matched_ok);

        let turkish_raw = "İ_api_key";
        let turkish_unicode_lower = turkish_raw.to_lowercase();
        assert_ne!(turkish_raw.len(), turkish_unicode_lower.len());
        assert!(!keyword_matches_haystack(
            turkish_raw,
            &turkish_unicode_lower,
            "api"
        ));
        assert!(keyword_matches_haystack(
            turkish_raw,
            &turkish_raw.to_ascii_lowercase(),
            "api"
        ));
    }

    #[test]
    fn adr0025_content_digest_n1_alias_verifies_and_dual_digest_fails_closed() {
        let base_val = serde_json::json!({
            "schema_version": "3.3.0",
            "pack_id": "legacy-n1-cartridge",
            "version": "3.3.0",
            "title": "Legacy N-1 Cartridge",
            "domain_tags": ["security"]
        });
        let digest = compute_pack_blake3_digest(&base_val).expect("compute digest");

        // 1. N-1 `.pack` using `content_digest` alias verifies cleanly under `verify_digest = true`.
        let mut n1_val = base_val.clone();
        n1_val
            .as_object_mut()
            .unwrap()
            .insert("content_digest".to_string(), Value::String(digest.clone()));
        let n1_raw = serde_json::to_string_pretty(&n1_val).unwrap();
        let parsed = parse_pack_str(&n1_raw, "legacy-n1.pack", true)
            .expect("N-1 content_digest alias must verify cleanly");
        assert_eq!(parsed.pack_id, "legacy-n1-cartridge");
        assert_eq!(parsed.blake3.as_deref(), Some(digest.as_str()));

        // 2. Tampered N-1 payload fails closed with `DigestMismatch`.
        let mut tampered_val = n1_val.clone();
        tampered_val.as_object_mut().unwrap().insert(
            "title".to_string(),
            Value::String("Tampered Title".to_string()),
        );
        let tampered_raw = serde_json::to_string_pretty(&tampered_val).unwrap();
        assert!(matches!(
            parse_pack_str(&tampered_raw, "tampered-n1.pack", true),
            Err(CriticPackError::DigestMismatch { .. })
        ));

        // 3. Dual `blake3` + `content_digest` keys MUST fail closed in both verified & unverified modes.
        let mut dual_val = n1_val;
        dual_val
            .as_object_mut()
            .unwrap()
            .insert("blake3".to_string(), Value::String(digest));
        let dual_raw = serde_json::to_string_pretty(&dual_val).unwrap();
        assert!(matches!(
            parse_pack_str(&dual_raw, "dual.pack", true),
            Err(CriticPackError::InvalidSchema(_))
        ));
        assert!(matches!(
            parse_pack_str(&dual_raw, "dual.pack", false),
            Err(CriticPackError::InvalidSchema(_))
        ));
    }
}
