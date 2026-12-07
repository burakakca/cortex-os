//! `.cortex-pack` enrichment helpers for `SteelmanChallengeResponse` split from `critic.rs`.

#![forbid(unsafe_code)]

use super::{
    CortexPack, DEFAULT_STEELMAN_SCIP_DEADLINE, query_three_hop_scip_neighbors_scoped,
    route_packs_for_context_with_dropped,
};
use crate::db::SqlitePool;
use crate::exocortex::{Constitution, SteelmanChallengeResponse};
use std::time::Instant;

/// Namespace- and egress-scoped `.cortex-pack` enrichment for [`SteelmanChallengeResponse`]
/// with an optional bounded SCIP query deadline (`DF-02a`, `ADR-0003`).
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
    if packs.is_empty() {
        return Ok(());
    }
    let eff_egress = crate::retrieval::normalize_retrieval_egress(egress_mode);
    let neighbors = match code_pool {
        Some(pool) if !changed_files.is_empty() => {
            if scip_deadline.is_some_and(|dl| Instant::now() >= dl) {
                Vec::new()
            } else {
                let conn = pool.acquire()?;
                query_three_hop_scip_neighbors_scoped(
                    &conn,
                    namespace,
                    eff_egress,
                    changed_files,
                    32,
                    scip_deadline,
                )?
                .all_hits()
            }
        }
        _ => Vec::new(),
    };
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
        if let Some(pack) = packs
            .iter()
            .find(|p| p.pack_id.eq_ignore_ascii_case(&sel.pack_id))
        {
            for bs in &pack.blind_spots {
                blind_spots.push(format!("[{}] {}", pack.pack_id, bs));
            }
        }
    }
    resp.pack_blind_spots = blind_spots;
    Ok(())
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
