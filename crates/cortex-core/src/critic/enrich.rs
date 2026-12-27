//! `.cortex-pack` and 1-hop SCIP blast-radius enrichment helpers for `SteelmanChallengeResponse`.

#![forbid(unsafe_code)]

use super::{
    CortexPack, DEFAULT_STEELMAN_SCIP_DEADLINE, ScipThreeHopSummary,
    query_three_hop_scip_neighbors_scoped_guarded, route_packs_for_context_with_dropped,
};
use crate::db::SqlitePool;
use crate::exocortex::{Constitution, SteelmanChallengeResponse};
use crate::scip_ingest::ScipNeighborHit;
use std::collections::HashSet;
use std::time::Instant;

const MAX_SCIP_IMPACT_BLIND_SPOTS: usize = 2;

#[inline]
fn normalize_rel_file(path: &str) -> &str {
    path.trim()
        .trim_start_matches("./")
        .trim_start_matches('/')
}

fn synthesize_one_hop_scip_impact_blind_spots(
    hop_1: &[ScipNeighborHit],
    changed_files: &[String],
    effective_egress: &str,
) -> Vec<String> {
    if hop_1.is_empty() {
        return Vec::new();
    }
    let changed_set: HashSet<&str> = changed_files
        .iter()
        .map(|p| normalize_rel_file(p))
        .filter(|p| !p.is_empty())
        .collect();
    let allow_sensitive_paths = effective_egress == "strictly_local";
    let mut candidates: Vec<(u8, &ScipNeighborHit)> = hop_1
        .iter()
        .filter_map(|hit| {
            let neigh_file = normalize_rel_file(&hit.neighbor_file);
            let changed_file = normalize_rel_file(&hit.changed_file);
            let sym_name = hit.neighbor_display_name.trim();
            if neigh_file.is_empty()
                || neigh_file == "<external>"
                || sym_name.is_empty()
                || neigh_file == changed_file
                || changed_set.contains(neigh_file)
                || (!allow_sensitive_paths
                    && crate::scip_prune::is_sensitive_scip_document_path(neigh_file))
            {
                return None;
            }
            let priority = match hit.direction.as_str() {
                "incoming" => 0u8,
                "outgoing" => 1u8,
                _ => return None,
            };
            Some((priority, hit))
        })
        .collect();
    candidates.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.neighbor_file.cmp(&b.1.neighbor_file))
            .then_with(|| a.1.neighbor_display_name.cmp(&b.1.neighbor_display_name))
            .then_with(|| a.1.changed_file.cmp(&b.1.changed_file))
    });
    let mut seen: HashSet<(&str, &str)> = HashSet::new();
    let mut out = Vec::with_capacity(MAX_SCIP_IMPACT_BLIND_SPOTS);
    for (_, hit) in candidates {
        let neigh_file = normalize_rel_file(&hit.neighbor_file);
        let sym_name = hit.neighbor_display_name.trim();
        if !seen.insert((neigh_file, sym_name)) {
            continue;
        }
        let changed_file = normalize_rel_file(&hit.changed_file);
        let rel_kind = hit.rel_kind.trim();
        let line = if hit.direction == "incoming" {
            format!(
                "[SCIP 1-hop caller] `{sym_name}` (`{neigh_file}`) depends on `{changed_file}` via `{rel_kind}` — verify caller contract compatibility."
            )
        } else {
            format!(
                "[SCIP 1-hop dependency] `{changed_file}` depends on `{sym_name}` (`{neigh_file}`) via `{rel_kind}` — verify downstream invariants."
            )
        };
        out.push(line);
        if out.len() >= MAX_SCIP_IMPACT_BLIND_SPOTS {
            break;
        }
    }
    out
}

/// Namespace- and egress-scoped `.cortex-pack` and 1-hop SCIP blast-radius enrichment for
/// [`SteelmanChallengeResponse`] with an optional bounded SCIP query deadline (`ADR-0003`).
#[allow(clippy::too_many_arguments)]
pub fn enrich_steelman_with_packs_scoped_bounded(
    resp: &mut SteelmanChallengeResponse,
    packs: &[CortexPack],
    code_pool: Option<&SqlitePool>,
    constitution: &Constitution,
    changed_files: &[String],
    namespace: &str,
    egress_mode: &str,
    scip_deadline: Option<Instant>,
) -> rusqlite::Result<()> {
    let run_scip = code_pool.is_some() && !changed_files.is_empty();
    if packs.is_empty() && !run_scip {
        return Ok(());
    }
    let eff_egress = crate::retrieval::normalize_retrieval_egress(egress_mode);
    let mut fanout_alert_opt: Option<String> = None;
    let mut enrich_degraded_cause: Option<String> = None;
    let three_hop = match code_pool {
        Some(pool) if !changed_files.is_empty() => {
            if scip_deadline.is_some_and(|dl| Instant::now() >= dl) {
                enrich_degraded_cause = Some("steelman_three_hop_timeout".to_string());
                ScipThreeHopSummary {
                    timed_out: true,
                    timeout_cause: Some("steelman_three_hop_timeout".to_string()),
                    ..ScipThreeHopSummary::default()
                }
            } else {
                let acq_budget = scip_deadline
                    .map(|dl| {
                        dl.saturating_duration_since(Instant::now())
                            .min(std::time::Duration::from_millis(25))
                    })
                    .unwrap_or(std::time::Duration::from_millis(25));
                match pool.acquire_timeout(acq_budget) {
                    Ok(Some(conn)) => {
                        let _guard = crate::db::code_search_store::SqliteDeadlineGuard::install(
                            &conn,
                            scip_deadline,
                        );
                        let summary = query_three_hop_scip_neighbors_scoped_guarded(
                            &conn,
                            namespace,
                            eff_egress,
                            changed_files,
                            32,
                            scip_deadline,
                        )?;
                        if summary.timed_out {
                            enrich_degraded_cause = summary
                                .timeout_cause
                                .clone()
                                .or_else(|| Some("steelman_three_hop_timeout".to_string()));
                        }
                        let already_has_fanout = resp.risk_lens_blind_spots.iter().any(|s| {
                            s.starts_with(
                                crate::exocortex_risk_lenses::SCIP_FANOUT_BLIND_SPOT_PREFIX,
                            )
                        });
                        if !already_has_fanout && !summary.timed_out {
                            match crate::exocortex_risk_lenses::evaluate_scip_fanout_risk_lens_guarded(
                                &conn,
                                namespace,
                                eff_egress,
                                changed_files,
                                scip_deadline,
                            ) {
                                Ok((alert, fanout_cause)) => {
                                    fanout_alert_opt = alert;
                                    if enrich_degraded_cause.is_none()
                                        && let Some(fc) = fanout_cause
                                    {
                                        enrich_degraded_cause = Some(fc.to_string());
                                    }
                                }
                                Err(err) if err.to_string().contains("no such table") => {}
                                Err(err) => return Err(err),
                            }
                        }
                        summary
                    }
                    Ok(None) => {
                        enrich_degraded_cause = Some("steelman_acquire_busy".to_string());
                        ScipThreeHopSummary::default()
                    }
                    Err(err) if crate::db::code_search_store::is_sqlite_interrupted(&err) => {
                        enrich_degraded_cause = Some("steelman_acquire_timeout".to_string());
                        ScipThreeHopSummary::default()
                    }
                    Err(err) if crate::db::code_search_store::is_sqlite_busy_or_locked(&err) => {
                        enrich_degraded_cause = Some("steelman_acquire_busy".to_string());
                        ScipThreeHopSummary::default()
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        _ => ScipThreeHopSummary::default(),
    };
    if let Some(cause) = enrich_degraded_cause {
        resp.scip_timed_out = true;
        if resp.scip_timeout_cause.is_none() {
            resp.scip_timeout_cause = Some(cause);
        }
    }
    resp.scip_impact_blind_spots =
        synthesize_one_hop_scip_impact_blind_spots(&three_hop.hop_1, changed_files, eff_egress);
    if let Some(fanout_alert) = fanout_alert_opt {
        resp.requires_explicit_rationale = true;
        resp.risk_lens_blind_spots.push(fanout_alert);
    }
    if packs.is_empty() {
        return Ok(());
    }
    let neighbors = three_hop.all_hits();
    let routing = route_packs_for_context_with_dropped(
        packs,
        changed_files,
        &neighbors,
        constitution,
        Some(&resp.decision_summary),
    );
    resp.active_pack_ids = routing.selected.iter().map(|s| s.pack_id.clone()).collect();
    resp.dropped_pack_ids = routing.dropped.iter().map(|s| s.pack_id.clone()).collect();
    let mut blind_spots = Vec::new();
    for sel in &routing.selected {
        let remaining = MAX_PACK_BLIND_SPOTS.saturating_sub(blind_spots.len());
        if remaining == 0 {
            break;
        }
        if let Some(pack) = packs
            .iter()
            .find(|p| p.pack_id.eq_ignore_ascii_case(&sel.pack_id))
        {
            blind_spots.extend(select_relevant_pack_blind_spots(
                pack,
                changed_files,
                &neighbors,
                &resp.decision_summary,
                remaining,
            ));
        }
    }
    resp.pack_blind_spots = blind_spots;
    Ok(())
}

/// Hard cap on pack-contributed blind spots surfaced in a single Steelman challenge response.
const MAX_PACK_BLIND_SPOTS: usize = 3;

fn is_pack_blind_spot_stopword(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "verify"
            | "check"
            | "ensure"
            | "always"
            | "never"
            | "cannot"
            | "without"
            | "across"
            | "outside"
            | "remain"
            | "remains"
            | "every"
            | "their"
            | "these"
            | "those"
            | "error"
            | "fields"
            | "files"
    )
}

fn select_relevant_pack_blind_spots(
    pack: &CortexPack,
    changed_files: &[String],
    neighbors: &[ScipNeighborHit],
    decision_summary: &str,
    remaining_cap: usize,
) -> Vec<String> {
    if remaining_cap == 0 || pack.blind_spots.is_empty() {
        return Vec::new();
    }
    if pack.critic_rules.is_empty() && pack.blind_spots.len() <= 2 {
        return pack
            .blind_spots
            .iter()
            .take(remaining_cap)
            .map(|bs| format!("[{}] {}", pack.pack_id, bs))
            .collect();
    }

    let summary_lower = decision_summary.to_ascii_lowercase();
    let rule_hits: Vec<bool> = pack
        .critic_rules
        .iter()
        .map(|rule| {
            super::rule_matches_changes(
                rule,
                changed_files,
                neighbors,
                decision_summary,
                &summary_lower,
            )
            .0
        })
        .collect();

    let mut context_blob = String::with_capacity(decision_summary.len() + 256);
    context_blob.push_str(&summary_lower);
    for cf in changed_files {
        context_blob.push(' ');
        context_blob.push_str(&cf.to_ascii_lowercase());
    }
    for nb in neighbors {
        context_blob.push(' ');
        context_blob.push_str(&nb.neighbor_symbol.to_ascii_lowercase());
        context_blob.push(' ');
        context_blob.push_str(&nb.neighbor_display_name.to_ascii_lowercase());
        context_blob.push(' ');
        context_blob.push_str(&nb.neighbor_file.to_ascii_lowercase());
    }
    for (rule, &hit) in pack.critic_rules.iter().zip(&rule_hits) {
        if hit {
            context_blob.push(' ');
            context_blob.push_str(&rule.title.to_ascii_lowercase());
            for kw in &rule.match_keywords {
                context_blob.push(' ');
                context_blob.push_str(&kw.to_ascii_lowercase());
            }
        }
    }

    let mut scored: Vec<(usize, usize, &str)> = pack
        .blind_spots
        .iter()
        .enumerate()
        .filter_map(|(idx, bs)| {
            let direct_rule_hit =
                pack.critic_rules.len() == pack.blind_spots.len() && rule_hits[idx];
            let token_overlap = bs
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|w| w.len() >= 5 && !is_pack_blind_spot_stopword(w))
                .filter(|w| context_blob.contains(&w.to_ascii_lowercase()))
                .count();
            let score = if direct_rule_hit { 10 } else { 0 } + token_overlap;
            (score > 0).then_some((score, idx, bs.as_str()))
        })
        .collect();

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    if !scored.is_empty() {
        return scored
            .into_iter()
            .take(remaining_cap)
            .map(|(_, _, bs)| format!("[{}] {}", pack.pack_id, bs))
            .collect();
    }
    if pack.blind_spots.len() <= 2 {
        return pack
            .blind_spots
            .iter()
            .take(1.min(remaining_cap))
            .map(|bs| format!("[{}] {}", pack.pack_id, bs))
            .collect();
    }
    Vec::new()
}

/// Namespace- and egress-scoped `.cortex-pack` enrichment for [`SteelmanChallengeResponse`] (`ADR-0003`):
/// queries `cortex_code.sqlite` bounded SCIP neighbors strictly within `(namespace, egress_mode)`
/// and surfaces both `active_pack_ids` (`<= 2`) and `dropped_pack_ids`.
pub fn enrich_steelman_with_packs_scoped(
    resp: &mut SteelmanChallengeResponse,
    packs: &[CortexPack],
    code_pool: Option<&SqlitePool>,
    constitution: &Constitution,
    changed_files: &[String],
    namespace: &str,
    egress_mode: &str,
) -> rusqlite::Result<()> {
    enrich_steelman_with_packs_scoped_bounded(
        resp,
        packs,
        code_pool,
        constitution,
        changed_files,
        namespace,
        egress_mode,
        Some(Instant::now() + DEFAULT_STEELMAN_SCIP_DEADLINE),
    )
}

/// Backward-compatible wrapper around [`enrich_steelman_with_packs_scoped`] using fail-closed
/// `cloud_llm` egress when the caller does not pass an explicit workspace namespace/egress.
pub fn enrich_steelman_with_packs(
    resp: &mut SteelmanChallengeResponse,
    packs: &[CortexPack],
    code_pool: Option<&SqlitePool>,
    constitution: &Constitution,
    changed_files: &[String],
) -> rusqlite::Result<()> {
    enrich_steelman_with_packs_scoped(
        resp,
        packs,
        code_pool,
        constitution,
        changed_files,
        "",
        "cloud_llm",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{upsert_scip_relationship_for_namespace, upsert_scip_symbol_for_namespace};
    use crate::{ScipRelationship, ScipSymbol};
    use crate::exocortex_cognitive::BlindSpotDimension;
    use crate::schema::{Reversibility, Sensitivity};

    fn empty_steelman() -> SteelmanChallengeResponse {
        let dim = |slot: u8| BlindSpotDimension {
            slot,
            category: "Test".to_string(),
            challenge_question: "Q?".to_string(),
            anchored_evidence: "E".to_string(),
        };
        SteelmanChallengeResponse {
            decision_summary: "Replace QueryLruCache".to_string(),
            reversibility: Reversibility::OneWayDoor,
            requires_explicit_rationale: true,
            counter_thesis: "Counter".to_string(),
            blind_spot_rubric: [dim(1), dim(2), dim(3)],
            cited_axioms: Vec::new(),
            guardian_alerts: Vec::new(),
            revoked_decisions: Vec::new(),
            active_pack_ids: Vec::new(),
            dropped_pack_ids: Vec::new(),
            pack_blind_spots: Vec::new(),
            scip_impact_blind_spots: Vec::new(),
            risk_lens_blind_spots: Vec::new(),
            drift_blind_spots: Vec::new(),
            rejected_option_blind_spots: Vec::new(),
            draft_audit_blind_spots: Vec::new(),
            scip_timed_out: false,
            scip_timeout_cause: None,
        }
    }

    #[test]
    fn one_hop_scip_impact_blind_spots_surface_callers_without_packs_and_enforce_egress_isolation() {
        let code_pool = SqlitePool::open_code_in_memory(1).expect("code pool");
        let ns = "ws:impact-test";
        let other_ns = "ws:other-ns";
        {
            let conn = code_pool.acquire().expect("conn");
            let sym_cache = "rust-analyzer cargo cortex-core 1.0 retrieval/cache/QueryLruCache#";
            let sym_ret = "rust-analyzer cargo cortex-core 1.0 retrieval/execute_hybrid_recall().";
            let sym_dep = "rust-analyzer cargo cortex-core 1.0 tensor/cosine_similarity().";
            let sym_local = "rust-analyzer cargo cortex-core 1.0 secret/local_secret_caller().";
            for (fp, sym, name, sens) in [
                ("src/cache.rs", sym_cache, "QueryLruCache", Sensitivity::Shareable),
                ("src/retrieval.rs", sym_ret, "execute_hybrid_recall", Sensitivity::Shareable),
                ("src/tensor.rs", sym_dep, "cosine_similarity", Sensitivity::Shareable),
                ("src/local_only.rs", sym_local, "local_secret_caller", Sensitivity::LocalOnly),
            ] {
                upsert_scip_symbol_for_namespace(
                    &conn,
                    ns,
                    sens,
                    &ScipSymbol {
                        file_path: fp.to_string(),
                        symbol: sym.to_string(),
                        kind: "Function".to_string(),
                        display_name: name.to_string(),
                        doc_summary: None,
                    },
                )
                .expect("upsert sym");
            }
            for (src_fp, src, dst_fp, dst, rel_kind) in [
                ("src/retrieval.rs", sym_ret, "src/cache.rs", sym_cache, "CALLS"),
                ("src/cache.rs", sym_cache, "src/tensor.rs", sym_dep, "CALLS"),
                ("src/local_only.rs", sym_local, "src/cache.rs", sym_cache, "REFERENCES"),
            ] {
                upsert_scip_relationship_for_namespace(
                    &conn,
                    ns,
                    &ScipRelationship {
                        src_file_path: src_fp.to_string(),
                        src_symbol: src.to_string(),
                        dst_file_path: dst_fp.to_string(),
                        dst_symbol: dst.to_string(),
                        rel_kind: rel_kind.to_string(),
                    },
                )
                .expect("upsert rel");
            }
            // Add 40 `<external>` outgoing edges to confirm incoming callers are never starved.
            for ext_idx in 0..40usize {
                upsert_scip_relationship_for_namespace(
                    &conn,
                    ns,
                    &ScipRelationship {
                        src_file_path: "src/cache.rs".to_string(),
                        src_symbol: sym_cache.to_string(),
                        dst_file_path: "<external>".to_string(),
                        dst_symbol: format!("rust-analyzer cargo std 1.0 ext_{ext_idx:02}()."),
                        rel_kind: "REFERENCES".to_string(),
                    },
                )
                .expect("upsert ext rel");
            }
        }

        let constitution = Constitution::default_profile();
        let changed = vec!["src/cache.rs".to_string()];

        // 1. Empty packs + cloud_llm: surfaces incoming caller first, then outgoing dep; excludes local_only.
        let mut resp_cloud = empty_steelman();
        enrich_steelman_with_packs_scoped(
            &mut resp_cloud,
            &[],
            Some(&code_pool),
            &constitution,
            &changed,
            ns,
            "cloud_llm",
        )
        .expect("cloud enrich");
        assert!(resp_cloud.pack_blind_spots.is_empty());
        assert_eq!(resp_cloud.scip_impact_blind_spots.len(), 2);
        assert!(
            resp_cloud.scip_impact_blind_spots[0].contains("[SCIP 1-hop caller]")
                && resp_cloud.scip_impact_blind_spots[0].contains("execute_hybrid_recall"),
            "incoming caller must be prioritized first: {:?}",
            resp_cloud.scip_impact_blind_spots
        );
        assert!(
            resp_cloud
                .scip_impact_blind_spots
                .iter()
                .all(|s| !s.contains("local_secret_caller")),
            "cloud_llm must never leak local_only SCIP callers: {:?}",
            resp_cloud.scip_impact_blind_spots
        );

        // 2. Cross-namespace isolation: `other_ns` receives zero SCIP impact blind spots.
        let mut resp_other = empty_steelman();
        enrich_steelman_with_packs_scoped(
            &mut resp_other,
            &[],
            Some(&code_pool),
            &constitution,
            &changed,
            other_ns,
            "strictly_local",
        )
        .expect("other_ns enrich");
        assert!(resp_other.scip_impact_blind_spots.is_empty());

        // 3. Dangling non-`<external>` SCIP target missing from `scip_symbols` (e.g. deleted
        //    `local_only` file during incremental ingest) MUST NOT leak under `cloud_llm`.
        {
            let conn = code_pool.acquire().expect("conn");
            upsert_scip_relationship_for_namespace(
                &conn,
                ns,
                &ScipRelationship {
                    src_file_path: "src/cache.rs".to_string(),
                    src_symbol: "rust-analyzer cargo cortex-core 1.0 retrieval/cache/QueryLruCache#"
                        .to_string(),
                    dst_file_path: "src/dangling_secret.rs".to_string(),
                    dst_symbol: "rust-analyzer cargo cortex-core 1.0 secret/dangling_fn()."
                        .to_string(),
                    rel_kind: "CALLS".to_string(),
                },
            )
            .expect("upsert dangling rel");
        }
        let mut resp_dangling = empty_steelman();
        enrich_steelman_with_packs_scoped(
            &mut resp_dangling,
            &[],
            Some(&code_pool),
            &constitution,
            &changed,
            ns,
            "cloud_llm",
        )
        .expect("dangling enrich");
        assert!(
            resp_dangling
                .scip_impact_blind_spots
                .iter()
                .all(|s| !s.contains("dangling_secret") && !s.contains("dangling_fn")),
            "cloud_llm must never surface dangling unverified SCIP targets: {:?}",
            resp_dangling.scip_impact_blind_spots
        );
    }

    #[test]
    fn steelman_enrich_preserves_partial_hits_and_surfaces_busy_and_timeout_degradation() {
        let code_pool = SqlitePool::open_code_in_memory(1).expect("code pool");
        let ns = "ws:steelman-bound";
        {
            let conn = code_pool.acquire().expect("seed conn");
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "src/cache.rs".to_string(),
                    symbol: "rust-analyzer cargo app 1.0 cache/QueryLruCache#".to_string(),
                    kind: "Struct".to_string(),
                    display_name: "QueryLruCache".to_string(),
                    doc_summary: None,
                },
            )
            .expect("seed cache");
        }
        let constitution = Constitution::default_profile();
        let changed = vec!["src/cache.rs".to_string()];

        // 1. Pool slot held -> fail-soft steelman_acquire_busy without Err.
        let held = code_pool.acquire().expect("hold sole slot");
        let mut resp_busy = empty_steelman();
        enrich_steelman_with_packs_scoped_bounded(
            &mut resp_busy,
            &[],
            Some(&code_pool),
            &constitution,
            &changed,
            ns,
            "cloud_llm",
            Some(Instant::now() + std::time::Duration::from_millis(200)),
        )
        .expect("busy enrich must fail soft");
        drop(held);
        assert!(resp_busy.scip_timed_out);
        assert_eq!(
            resp_busy.scip_timeout_cause.as_deref(),
            Some("steelman_acquire_busy")
        );

        // 2. Expired deadline -> fail-soft steelman_three_hop_timeout.
        let mut resp_expired = empty_steelman();
        enrich_steelman_with_packs_scoped_bounded(
            &mut resp_expired,
            &[],
            Some(&code_pool),
            &constitution,
            &changed,
            ns,
            "cloud_llm",
            Some(Instant::now()),
        )
        .expect("expired enrich must fail soft");
        assert!(resp_expired.scip_timed_out);
        assert_eq!(
            resp_expired.scip_timeout_cause.as_deref(),
            Some("steelman_three_hop_timeout")
        );

        // 3. Active SQLITE_INTERRUPT fails soft in both 3-hop BFS and fanout lens without Err.
        let conn = code_pool.acquire().expect("conn");
        conn.progress_handler(1, Some(|| true));
        let three_hop = query_three_hop_scip_neighbors_scoped_guarded(
            &conn,
            ns,
            "cloud_llm",
            &changed,
            32,
            Some(Instant::now() + std::time::Duration::from_secs(1)),
        )
        .expect("interrupted three_hop must fail soft");
        assert!(three_hop.timed_out);
        assert_eq!(
            three_hop.timeout_cause.as_deref(),
            Some("steelman_three_hop_timeout")
        );

        let (fanout_alert, fanout_cause) =
            crate::exocortex_risk_lenses::evaluate_scip_fanout_risk_lens_guarded(
                &conn,
                ns,
                "cloud_llm",
                &changed,
                Some(Instant::now() + std::time::Duration::from_secs(1)),
            )
            .expect("interrupted fanout must fail soft");
        assert!(fanout_alert.is_none());
        assert_eq!(fanout_cause, Some("steelman_fanout_timeout"));
        conn.progress_handler(0, None::<fn() -> bool>);

        // 4. Mid-file Hop 1 interrupt during def_stmt preserves already-fetched outgoing edges.
        let sym_cache = "rust-analyzer cargo app 1.0 cache/QueryLruCache#";
        upsert_scip_relationship_for_namespace(
            &conn,
            ns,
            &ScipRelationship {
                src_file_path: "src/cache.rs".to_string(),
                src_symbol: sym_cache.to_string(),
                dst_file_path: "<external>".to_string(),
                dst_symbol: "rust-analyzer cargo std 1.0 ext_partial().".to_string(),
                rel_kind: "REFERENCES".to_string(),
            },
        )
        .expect("seed external rel");
        // Warm prepare_cached statements first so VM-op counts match across runs.
        let _ = query_three_hop_scip_neighbors_scoped_guarded(
            &conn,
            ns,
            "cloud_llm",
            &changed,
            32,
            None,
        )
        .expect("warm hop1");
        // Measure exact warm VM-op count for Hop 1 (out_stmt + in_stmt + def_stmt; empty Hop 2).
        let measure_ticks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let measure_cb = std::sync::Arc::clone(&measure_ticks);
        conn.progress_handler(
            1,
            Some(move || {
                measure_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                false
            }),
        );
        let full = query_three_hop_scip_neighbors_scoped_guarded(
            &conn,
            ns,
            "cloud_llm",
            &changed,
            32,
            Some(Instant::now() + std::time::Duration::from_secs(1)),
        )
        .expect("full hop1");
        assert!(!full.timed_out && full.hop_1.len() >= 2);
        let total_ops = measure_ticks.load(std::sync::atomic::Ordering::Relaxed);
        assert!(total_ops > 4, "expected >4 sqlite VM ticks, got {total_ops}");

        // Interrupt strictly inside the final query (def_stmt) of the single-file Hop 1 lookup.
        let stop_at = total_ops - 2;
        let ticks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ticks_cb = std::sync::Arc::clone(&ticks);
        conn.progress_handler(
            1,
            Some(move || ticks_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= stop_at),
        );
        let partial = query_three_hop_scip_neighbors_scoped_guarded(
            &conn,
            ns,
            "cloud_llm",
            &changed,
            32,
            Some(Instant::now() + std::time::Duration::from_secs(1)),
        )
        .expect("mid-hop partial interrupt must fail soft");
        conn.progress_handler(0, None::<fn() -> bool>);
        assert!(partial.timed_out, "expected mid-hop timeout: {partial:?}");
        assert!(
            !partial.hop_1.is_empty(),
            "partial Hop 1 hits already fetched before mid-file interrupt must be preserved: {partial:?}"
        );
        drop(conn);

        // 5. Prior scip_timed_out or existing fanout alert skips redundant fanout query cleanly.
        let mut resp_skip_fanout = empty_steelman();
        resp_skip_fanout.scip_timed_out = true;
        resp_skip_fanout.scip_timeout_cause = Some("steelman_drift_timeout".to_string());
        let existing_alert = format!(
            "{} pre-existing",
            crate::exocortex_risk_lenses::SCIP_FANOUT_BLIND_SPOT_PREFIX
        );
        resp_skip_fanout
            .risk_lens_blind_spots
            .push(existing_alert.clone());
        enrich_steelman_with_packs_scoped_bounded(
            &mut resp_skip_fanout,
            &[],
            Some(&code_pool),
            &constitution,
            &changed,
            ns,
            "cloud_llm",
            Some(Instant::now() + std::time::Duration::from_secs(1)),
        )
        .expect("skip fanout enrich");
        assert_eq!(resp_skip_fanout.risk_lens_blind_spots, vec![existing_alert]);
        assert_eq!(
            resp_skip_fanout.scip_timeout_cause.as_deref(),
            Some("steelman_drift_timeout")
        );

        // 6. Prior drift timeout without an existing fanout alert does NOT block LENS-SCIP-FANOUT
        //    when enrich has a fresh SCIP deadline and 3-hop SCIP succeeds.
        {
            let seed_conn = code_pool.acquire().expect("seed fanout callers");
            for (fp, name) in [
                ("src/caller_a.rs", "caller_a1"),
                ("src/caller_a.rs", "caller_a2"),
                ("src/caller_b.rs", "caller_b1"),
                ("src/caller_b.rs", "caller_b2"),
                ("src/caller_c.rs", "caller_c1"),
            ] {
                let sym = format!("rust-analyzer cargo app 1.0 callers/{name}().");
                upsert_scip_symbol_for_namespace(
                    &seed_conn,
                    ns,
                    Sensitivity::Shareable,
                    &ScipSymbol {
                        file_path: fp.to_string(),
                        symbol: sym.clone(),
                        kind: "Function".to_string(),
                        display_name: name.to_string(),
                        doc_summary: None,
                    },
                )
                .expect("upsert fanout caller sym");
                upsert_scip_relationship_for_namespace(
                    &seed_conn,
                    ns,
                    &ScipRelationship {
                        src_file_path: fp.to_string(),
                        src_symbol: sym,
                        dst_file_path: "src/cache.rs".to_string(),
                        dst_symbol: sym_cache.to_string(),
                        rel_kind: "CALLS".to_string(),
                    },
                )
                .expect("upsert fanout caller rel");
            }
        }
        let mut resp_fresh_fanout = empty_steelman();
        resp_fresh_fanout.scip_timed_out = true;
        resp_fresh_fanout.scip_timeout_cause = Some("steelman_drift_timeout".to_string());
        enrich_steelman_with_packs_scoped_bounded(
            &mut resp_fresh_fanout,
            &[],
            Some(&code_pool),
            &constitution,
            &changed,
            ns,
            "cloud_llm",
            Some(Instant::now() + std::time::Duration::from_secs(1)),
        )
        .expect("fresh deadline fanout enrich");
        assert!(
            resp_fresh_fanout.scip_timed_out,
            "prior drift timeout flag stays preserved"
        );
        assert_eq!(
            resp_fresh_fanout.scip_timeout_cause.as_deref(),
            Some("steelman_drift_timeout")
        );
        assert!(
            resp_fresh_fanout.risk_lens_blind_spots.iter().any(|s| {
                s.starts_with(crate::exocortex_risk_lenses::SCIP_FANOUT_BLIND_SPOT_PREFIX)
            }),
            "LENS-SCIP-FANOUT must still execute under a fresh enrich deadline despite prior drift timeout: {:?}",
            resp_fresh_fanout.risk_lens_blind_spots
        );
    }

    #[test]
    fn select_relevant_pack_blind_spots_filters_unrelated_rules_and_enforces_cap() {
        let make_rule = |id: &str, glob: &str, kw: &str| crate::critic::PackRule {
            id: id.to_string(),
            title: format!("Rule {id}"),
            severity: "high".to_string(),
            match_path_globs: vec![glob.to_string()],
            match_keywords: vec![kw.to_string()],
            match_symbols: Vec::new(),
            hop_1_trigger: "trigger".to_string(),
            hop_2_propagation: "prop".to_string(),
            hop_3_blast_radius: "blast".to_string(),
            falsifiable_if: "safe".to_string(),
            confidence: 0.9,
            axiom_refs: Vec::new(),
        };
        let pack = CortexPack {
            schema_version: "3.3.0".to_string(),
            pack_id: "gov-kernel".to_string(),
            version: "3.3.0".to_string(),
            title: "Kernel".to_string(),
            description: "Kernel".to_string(),
            priority: 100,
            domain_tags: vec!["governance".to_string()],
            guardian_domains: Vec::new(),
            path_globs: vec!["**/crates/**".to_string()],
            symbol_keywords: Vec::new(),
            axiom_refs: Vec::new(),
            routing_guards: Default::default(),
            blind_spots: vec![
                "Check symlink O_NOFOLLOW boundary.".to_string(),
                "Check human SSHSIG authority.".to_string(),
                "Check cloud_llm egress redaction.".to_string(),
                "Check unsafe FFI and bounded RCU snapshots.".to_string(),
                "Check SQLite migration compatibility.".to_string(),
            ],
            hop_templates: Vec::new(),
            critic_rules: vec![
                make_rule("R1", "**/fs_safe.rs", "o_nofollow"),
                make_rule("R2", "**/exocortex.rs", "sshsig"),
                make_rule("R3", "**/retrieval/**", "cloud_llm"),
                make_rule("R4", "**/rcu/**", "snapshot"),
                make_rule("R5", "**/migrations.rs", "migration"),
            ],
            blake3: None,
        };

        let rcu_only = select_relevant_pack_blind_spots(
            &pack,
            &["crates/cortex-core/src/rcu/snapshot_codec.rs".to_string()],
            &[],
            "Bump snapshot magic for Decision-first passage vectors",
            MAX_PACK_BLIND_SPOTS,
        );
        assert_eq!(rcu_only.len(), 1, "only matching RCU blind spot should surface: {rcu_only:?}");
        assert!(rcu_only[0].contains("bounded RCU snapshots"));

        // Matching 4+ rules still caps total pack blind spots at MAX_PACK_BLIND_SPOTS (3).
        let multi = select_relevant_pack_blind_spots(
            &pack,
            &[
                "crates/cortex-core/src/fs_safe.rs".to_string(),
                "crates/cortex-core/src/exocortex.rs".to_string(),
                "crates/cortex-core/src/retrieval/fts.rs".to_string(),
                "crates/cortex-core/src/rcu/snapshot_codec.rs".to_string(),
                "crates/cortex-core/src/db/migrations.rs".to_string(),
            ],
            &[],
            "Broad audit across kernel modules",
            MAX_PACK_BLIND_SPOTS,
        );
        assert_eq!(multi.len(), MAX_PACK_BLIND_SPOTS);
    }
}
