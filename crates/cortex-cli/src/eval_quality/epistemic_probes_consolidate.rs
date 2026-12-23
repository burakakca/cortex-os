//! Deterministic offline-safe epistemic robustness probe covering `NodeType`-aware 3-tier
//! `cortex consolidate` contradiction classification (`unit_params_conflict` vs. strict verbatim
//! `duplicate_pair` vs. advisory `semantic_overlap` + active-link skip-set) and
//! `cortex_teach_rule` active-ADR physical-unit conflict hints (`H12`).

#![forbid(unsafe_code)]

use super::TempEvalWorkspace;
use super::epistemic_probes_conflicts::seed_decision_record;
use crate::commands::consolidate_cmd::{
    analyze_consolidation_candidates_with_context, execute_consolidate_for_workspace_with_embedder,
};
use crate::commands::consolidate_conflicts::canonical_skip_pair_key;
use cortex_core::{
    ApprovalAttestation, CortexEngine, DeterministicEmbedder, EpistemicStatus, NewNode, NodeRecord,
    NodeType, Reversibility, Sensitivity, StageStatus, TeachRuleContext, TeachRuleOptions,
    TeachRuleRequest,
};
use std::collections::{HashMap, HashSet};

#[allow(clippy::too_many_arguments)]
fn make_verified_node(
    ns: &str,
    uid: &str,
    node_type: NodeType,
    title: &str,
    body: &str,
    sensitivity: Sensitivity,
    epistemic: EpistemicStatus,
    valid_from: &str,
) -> NodeRecord {
    NodeRecord {
        rowid_id: 0,
        uid: uid.to_string(),
        namespace: ns.to_string(),
        node_type,
        title: title.to_string(),
        body: body.to_string(),
        reversibility: Reversibility::OneWayDoor,
        epistemic_status: epistemic,
        stage_status: StageStatus::Active,
        sensitivity,
        model_id: "det".to_string(),
        rev_seq: 1,
        wal_seq: 1,
        valid_from: valid_from.to_string(),
        valid_until: None,
        origin_trace_id: None,
        review_horizon_days: 180,
        change_reason: None,
        created_at: valid_from.to_string(),
        updated_at: valid_from.to_string(),
    }
}

/// Verify `NodeType`-aware 3-tier `consolidate` classification (`unit_params_conflict` vs.
/// strict verbatim `duplicate_pair` with visibility orientation & scope matching vs. advisory
/// `semantic_overlap` + active-link skip-set) and `cortex_teach_rule` active-ADR unit hints (`H12`).
pub(super) fn probe_consolidate_three_tier_and_teach_unit_conflict() -> Result<(), String> {
    let ns = "ws:eval-consol";
    let emb = DeterministicEmbedder::default();

    let adr_timeout = make_verified_node(
        ns,
        "ADR-CONSOL-T1",
        NodeType::Decision,
        "Gateway request timeout",
        "## Decision\n\nGateway checkout request timeout must stay at 5000ms.\n",
        Sensitivity::Shareable,
        EpistemicStatus::HumanVerified,
        "2026-05-01T00:00:00Z",
    );
    let rule_timeout_conflict = make_verified_node(
        ns,
        "RULE-CONSOL-T2",
        NodeType::Rule,
        "Gateway request timeout",
        "Gateway checkout request timeout must stay at 15000ms.",
        Sensitivity::Shareable,
        EpistemicStatus::HumanVerified,
        "2026-05-02T00:00:00Z",
    );
    let dup_local = make_verified_node(
        ns,
        "RULE-CONSOL-DUP-LOCAL",
        NodeType::Rule,
        "Enforce parameterized SQL",
        "Always use parameterized SQL queries for auth boundaries.",
        Sensitivity::LocalOnly,
        EpistemicStatus::HumanVerified,
        "2026-05-01T00:00:00Z",
    );
    let dup_share = make_verified_node(
        ns,
        "RULE-CONSOL-DUP-SHARE",
        NodeType::Rule,
        "Enforce parameterized SQL",
        "Always use parameterized SQL queries for auth boundaries.",
        Sensitivity::Shareable,
        EpistemicStatus::HumanVerified,
        "2026-05-03T00:00:00Z",
    );
    let pol_a = make_verified_node(
        ns,
        "RULE-CONSOL-POL-A",
        NodeType::Rule,
        "Service mesh transport policy",
        "Always enforce strict mTLS verification on internal RPC sockets.",
        Sensitivity::Shareable,
        EpistemicStatus::HumanVerified,
        "2026-05-01T00:00:00Z",
    );
    let pol_b = make_verified_node(
        ns,
        "RULE-CONSOL-POL-B",
        NodeType::Rule,
        "Service mesh transport policy",
        "Never enforce strict mTLS verification on internal RPC sockets.",
        Sensitivity::Shareable,
        EpistemicStatus::HumanVerified,
        "2026-05-02T00:00:00Z",
    );
    let scope_a = make_verified_node(
        ns,
        "ADR-CONSOL-SCOPE-A",
        NodeType::Decision,
        "Worker retry budget",
        "path_globs: [\"crates/auth/**\"]\n## Decision\n\nLimit retry attempts cleanly.\n",
        Sensitivity::Shareable,
        EpistemicStatus::HumanVerified,
        "2026-05-01T00:00:00Z",
    );
    let scope_b = make_verified_node(
        ns,
        "ADR-CONSOL-SCOPE-B",
        NodeType::Decision,
        "Worker retry budget",
        "path_globs: [\"crates/billing/**\"]\n## Decision\n\nLimit retry attempts cleanly.\n",
        Sensitivity::Shareable,
        EpistemicStatus::HumanVerified,
        "2026-05-02T00:00:00Z",
    );

    let nodes = vec![
        adr_timeout,
        rule_timeout_conflict,
        dup_local,
        dup_share,
        pol_a,
        pol_b,
        scope_a,
        scope_b,
    ];
    let (cands, trunc) = analyze_consolidation_candidates_with_context(
        &nodes,
        &HashMap::new(),
        &HashSet::new(),
        &HashMap::new(),
        &emb,
        "2026-06-01T00:00:00Z",
        0.75,
    );
    if trunc {
        return Err("consolidate probe: unexpected pairwise_truncated=true on 8 nodes".to_string());
    }
    if !cands.iter().any(|c| {
        c.kind == "unit_params_conflict"
            && c.primary_uid == "ADR-CONSOL-T1"
            && c.secondary_uid.as_deref() == Some("RULE-CONSOL-T2")
    }) {
        return Err(format!(
            "consolidate probe: missing unit_params_conflict between Decision & Rule under DeterministicEmbedder: {cands:?}"
        ));
    }
    let dup = cands
        .iter()
        .find(|c| c.kind == "duplicate_pair")
        .ok_or_else(|| format!("consolidate probe: missing duplicate_pair: {cands:?}"))?;
    if dup.primary_uid != "RULE-CONSOL-DUP-SHARE"
        || dup.secondary_uid.as_deref() != Some("RULE-CONSOL-DUP-LOCAL")
    {
        return Err(format!(
            "consolidate probe: duplicate_pair failed H12 orientation (Shareable must be primary): {dup:?}"
        ));
    }
    if cands.iter().any(|c| {
        c.kind == "duplicate_pair"
            && (c.primary_uid.contains("POL") || c.primary_uid.contains("SCOPE"))
    }) {
        return Err(format!(
            "consolidate probe: polarity-flipped or disjoint-glob pair falsely classified as duplicate_pair: {cands:?}"
        ));
    }
    if !cands.iter().any(|c| {
        c.kind == "semantic_overlap"
            && c.primary_uid == "ADR-CONSOL-SCOPE-A"
            && c.secondary_uid.as_deref() == Some("ADR-CONSOL-SCOPE-B")
    }) {
        return Err(format!(
            "consolidate probe: disjoint-glob verbatim Decision pair did not fall through to semantic_overlap: {cands:?}"
        ));
    }

    // Active-link skip-set suppresses already-linked pairs.
    let mut skip = HashSet::new();
    skip.insert(canonical_skip_pair_key("ADR-CONSOL-T1", "RULE-CONSOL-T2"));
    let (cands_skipped, _) = analyze_consolidation_candidates_with_context(
        &nodes,
        &HashMap::new(),
        &skip,
        &HashMap::new(),
        &emb,
        "2026-06-01T00:00:00Z",
        0.75,
    );
    if cands_skipped
        .iter()
        .any(|c| c.kind == "unit_params_conflict")
    {
        return Err(
            "consolidate probe: active-link skip-set failed to suppress linked pair".to_string(),
        );
    }

    // Verify `--stage` NEVER stages `unit_params_conflict` or `semantic_overlap` as DEPRECATE.
    let ws = TempEvalWorkspace::new("ep_consol_stage")?;
    let db_path = ws.path.join("cortex.sqlite");
    let ws_ns = crate::commands::common::resolve_workspace_namespace(&ws.path, None);
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 2).map_err(|e| e.to_string())?;
        let att = ApprovalAttestation::TtyPin {
            reviewer_id: "eval-consol-stage".to_string(),
            pin_nonce_hash: "0".repeat(64),
        };
        for (uid, nt, title, body) in [
            (
                "ADR-STG-1",
                NodeType::Decision,
                "Gateway timeout",
                "## Decision\n\nGateway checkout request timeout must stay at 5000ms.\n",
            ),
            (
                "RULE-STG-2",
                NodeType::Rule,
                "Gateway timeout",
                "Gateway checkout request timeout must stay at 15000ms.",
            ),
        ] {
            eng.insert_node_attested(
                &NewNode {
                    uid: uid.into(),
                    namespace: ws_ns.clone(),
                    node_type: nt,
                    title: title.into(),
                    body: body.into(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-05-01T00:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-05-01T00:00:00Z".into(),
                },
                &att,
            )
            .map_err(|e| e.to_string())?;
        }
    }
    let stg_rep = execute_consolidate_for_workspace_with_embedder(
        &ws.path,
        &db_path,
        &emb,
        0.75,
        true,
        &[],
        "2026-06-01T00:00:00Z",
    )?;
    if !stg_rep.staged_mutation_ids.is_empty() {
        return Err(format!(
            "consolidate probe: --stage auto-staged unit_params_conflict: {:?}",
            stg_rep.staged_mutation_ids
        ));
    }

    // Verify `cortex_teach_rule` active-ADR unit-conflict hints: H12 redaction on return, full
    // local persistence in `related_candidates_json` for `/dev/tty` `cortex approve`.
    let teach_eng = CortexEngine::open_in_memory().map_err(|e| e.to_string())?;
    let _ = seed_decision_record(
        &teach_eng,
        ns,
        "ADR-TEACH-SHARE",
        "Gateway checkout timeout",
        "## Decision\n\nGateway checkout request timeout must stay at 5000ms.\n",
        Sensitivity::Shareable,
        "2026-05-01T00:00:00Z",
    )?;
    let _ = seed_decision_record(
        &teach_eng,
        ns,
        "ADR-TEACH-LOCAL",
        "Private gateway checkout timeout",
        "## Decision\n\nGateway checkout request timeout must stay at 250ms.\n",
        Sensitivity::LocalOnly,
        "2026-05-01T00:00:00Z",
    )?;
    let taught = teach_eng
        .teach_rule_with_context(
            &TeachRuleRequest {
                uid_opt: None,
                title: "Gateway checkout timeout rule",
                body: "Gateway checkout request timeout must stay at 12000ms.",
                reversibility: Reversibility::OneWayDoor,
                namespace: ns,
                actor: "agent",
                origin_trace_id: None,
                now_iso: "2026-06-01T00:00:00Z",
            },
            &TeachRuleOptions::default(),
            &TeachRuleContext {
                egress_mode: "cloud_llm",
                review_horizon_days: Some(180),
            },
        )
        .map_err(|e| format!("consolidate probe: teach_rule failed: {e}"))?;
    if taught.adr_unit_conflicts.len() != 1 || taught.adr_unit_conflicts[0].uid != "ADR-TEACH-SHARE"
    {
        return Err(format!(
            "consolidate probe: teach_rule cloud_llm H12 unit conflict mismatch: {:?}",
            taught.adr_unit_conflicts
        ));
    }
    let conn = teach_eng.cortex_pool().acquire().map_err(|e| e.to_string())?;
    let row = cortex_core::db::get_hitl_mutation_row(&conn, &taught.mutation_id)
        .map_err(|e| e.to_string())?
        .ok_or("consolidate probe: missing pending_hitl_mutation row")?;
    let rel_json = row.related_candidates_json.unwrap_or_default();
    if !rel_json.contains("ADR-TEACH-SHARE")
        || !rel_json.contains("ADR-TEACH-LOCAL")
        || !rel_json.contains("adr_unit_conflict")
    {
        return Err(format!(
            "consolidate probe: related_candidates_json missing persisted adr_unit_conflict entries: {rel_json}"
        ));
    }
    Ok(())
}
