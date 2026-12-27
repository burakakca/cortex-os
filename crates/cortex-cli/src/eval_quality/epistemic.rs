//! Deterministic offline-safe epistemic robustness evaluation probes:
//! bi-directional Steelman dialectic, `revocation_kind` differentiation, and confined
//! `draft_adr_path` security + `H12` online/offline parity.

#![forbid(unsafe_code)]

use super::TempEvalWorkspace;
use super::epistemic_probes::{
    probe_amended_corecall_h12_redaction, probe_drift_and_multilingual_parity,
    probe_minimal_preset_structural_risk_lenses, probe_zombie_adr_restoration_prevention,
};
use crate::harnesses::guard_core::evaluate_pre_tool_use_payload;
use crate::ipc::SteelmanRequest as IpcSteelmanRequest;
use crate::ipc::peer_process::PeerAncestryTier;
use crate::mcp_stdio::offline::offline_steelman_challenge_with_peer_tier;
use crate::mcp_stdio::steelman_args::{
    check_draft_peer_ancestry_allowed, steelman_uds_error_to_jsonrpc,
};
use crate::mcp_stdio::{JSONRPC_INVALID_PARAMS, JSONRPC_PERMISSION_DENIED, McpBridgeConfig};
use crate::serve::CortexCoreBackend;
use crate::serve::steelman_ops::map_steelman_challenge_to_response;
use cortex_core::db::adr_epistemic_ops::{
    upsert_adr_epistemic_lifecycle, upsert_adr_epistemic_meta,
};
use cortex_core::exocortex_dialectic::{
    RevocationFraming, build_bidirectional_rubric, classify_revocation_framing,
};
use cortex_core::retrieval::RevokedDecisionHit;
use cortex_core::{
    ApprovalAttestation, Constitution, CortexEngine, EpistemicStatus, NewNode, NodeType,
    Reversibility, Sensitivity, StageStatus, SteelmanChallengeOptions,
    SteelmanRequest as CoreSteelmanRequest, execute_steelman_challenge_with_options,
};
use serde_json::json;
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpistemicProbeSummary {
    pub verified: bool,
    pub passed: usize,
    pub total: usize,
}

fn trigram_jaccard(a: &str, b: &str) -> f64 {
    let grams = |s: &str| -> HashSet<String> {
        let w: Vec<String> = s
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| !t.is_empty())
            .map(str::to_lowercase)
            .collect();
        if w.len() < 3 {
            return w.into_iter().collect();
        }
        w.windows(3)
            .map(|x| format!("{} {} {}", x[0], x[1], x[2]))
            .collect()
    };
    let sa = grams(a);
    let sb = grams(b);
    let union = sa.union(&sb).count();
    if union == 0 {
        0.0
    } else {
        (sa.intersection(&sb).count() as f64) / (union as f64)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn seed_verified_decision(
    engine: &CortexEngine,
    ns: &str,
    uid: &str,
    title: &str,
    body: &str,
    sens: Sensitivity,
    valid_from: &str,
    horizon_days: i64,
) -> Result<(), String> {
    let conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
    let rec = cortex_core::db::insert_node_attested(
        &conn,
        &NewNode {
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Some(sens),
            model_id: Some(engine.embedder().model_id().to_string()),
            valid_from: valid_from.to_string(),
            origin_trace_id: None,
            review_horizon_days: Some(horizon_days),
            created_at: format!("{valid_from}T00:00:00Z"),
        },
        &ApprovalAttestation::TtyPin {
            reviewer_id: format!("eval-{uid}"),
            pin_nonce_hash: "0".repeat(64),
        },
    )
    .map_err(|e| e.to_string())?;
    let vec = cortex_core::embed_node_passage(
        engine.embedder().as_ref(),
        rec.node_type,
        &rec.title,
        &rec.body,
    );
    engine
        .rcu()
        .upsert_node(
            Some(&conn),
            cortex_core::rcu::IndexedNode::from_record(&rec),
            vec,
            "2026-12-23T00:00:00Z",
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn probe_bidirectional_dialectic_and_diversity() -> Result<(), String> {
    let eng = CortexEngine::open_in_memory().map_err(|e| e.to_string())?;
    let ns = "ws:epistemic-dialectic";
    seed_verified_decision(
        &eng,
        ns,
        "ADR-STALE-POLL",
        "Use 5s polling loop for session cache refresh",
        "## Decision\n\nPoll session cache every 5s from single regional daemon.\n",
        Sensitivity::Shareable,
        "2025-01-01",
        180,
    )?;
    seed_verified_decision(
        &eng,
        ns,
        "ADR-FRESH-CRYPTO",
        "Require Ed25519 SSHSIG signatures on ledger exports",
        "## Decision\n\nVerify Ed25519 SSHSIG signatures on every ledger export.\n",
        Sensitivity::Shareable,
        "2026-12-10",
        365,
    )?;
    {
        let conn = eng.cortex_pool().acquire().map_err(|e| e.to_string())?;
        if let Some(meta) = upsert_adr_epistemic_meta(
            &conn,
            ns,
            "ADR-STALE-POLL",
            &["Single-region deployment only".to_string()],
            &["Multi-region rollout begins".to_string()],
            &[],
            &[],
            "2026-12-23T00:00:00Z",
        )
        .map_err(|e| e.to_string())?
        {
            eng.rcu().apply_epistemic_meta_mutation(&meta);
        }
        if let Some(lc) = upsert_adr_epistemic_lifecycle(
            &conn,
            ns,
            "ADR-STALE-POLL",
            None,
            "contested",
            Some("Latency regressions"),
            None,
            "2026-12-23T00:00:01Z",
        )
        .map_err(|e| e.to_string())?
        {
            eng.rcu().apply_epistemic_meta_mutation(&lc);
        }
    }
    let mut c = Constitution::neutral_uncalibrated_fallback();
    c.axioms.clear();
    c.expertise_map.guardian_watch.clear();

    let stale_resp = execute_steelman_challenge_with_options(
        eng.cortex_pool(),
        None,
        eng.rcu(),
        eng.embedder().as_ref(),
        None,
        eng.cache(),
        &c,
        &CoreSteelmanRequest {
            decision_summary: "Replace 5s polling loop for session cache refresh with push events",
            reversibility: Reversibility::OneWayDoor,
            namespace: ns,
            egress_mode: "cloud_llm",
        },
        &SteelmanChallengeOptions {
            now_iso_opt: Some("2026-12-23T12:00:00Z"),
            ..SteelmanChallengeOptions::default()
        },
    )
    .map_err(|e| e.to_string())?;

    let fresh_resp = execute_steelman_challenge_with_options(
        eng.cortex_pool(),
        None,
        eng.rcu(),
        eng.embedder().as_ref(),
        None,
        eng.cache(),
        &c,
        &CoreSteelmanRequest {
            decision_summary: "Require Ed25519 SSHSIG signatures on ledger exports in new CLI",
            reversibility: Reversibility::OneWayDoor,
            namespace: ns,
            egress_mode: "cloud_llm",
        },
        &SteelmanChallengeOptions {
            now_iso_opt: Some("2026-12-23T12:00:00Z"),
            ..SteelmanChallengeOptions::default()
        },
    )
    .map_err(|e| e.to_string())?;

    if !stale_resp.counter_thesis.contains("Matched verified record:")
        || !stale_resp.counter_thesis.contains("CONTESTED")
        || !stale_resp.counter_thesis.contains("REVIEW_DUE")
    {
        return Err(format!(
            "stale counter_thesis missing dialectic signals: {}",
            stale_resp.counter_thesis
        ));
    }
    if !stale_resp.blind_spot_rubric[0]
        .category
        .contains("Bi-Directional Premise Check")
        || !stale_resp.blind_spot_rubric[0]
            .challenge_question
            .contains("challenge its premises")
    {
        return Err(format!(
            "expected Bi-Directional Premise Check in Slot 1: {:?}",
            stale_resp.blind_spot_rubric[0]
        ));
    }
    if fresh_resp.counter_thesis.contains("CONTESTED")
        || fresh_resp.counter_thesis.contains("REVIEW_DUE")
        || fresh_resp.blind_spot_rubric[0]
            .category
            .contains("Bi-Directional Premise Check")
    {
        return Err(format!(
            "fresh uncontested ADR must not emit dialectic boilerplate: {:?}",
            fresh_resp
        ));
    }
    let j = trigram_jaccard(&stale_resp.counter_thesis, &fresh_resp.counter_thesis);
    if j > 0.35 {
        return Err(format!("dialectic counter_thesis Jaccard {j:.3} > 0.35"));
    }
    Ok(())
}

fn probe_revocation_kind_differentiation() -> Result<(), String> {
    let mk = |uid: &str, kind: Option<&str>, sup: Option<&str>| RevokedDecisionHit {
        uid: uid.to_string(),
        title: format!("Decision {uid}"),
        body: "Prior architecture choice.".to_string(),
        sensitivity: Sensitivity::Shareable,
        valid_from: "2026-01-01".to_string(),
        superseded_by: sup.map(ToOwned::to_owned),
        revocation_kind: kind.map(ToOwned::to_owned),
    };
    let failed = mk("ADR-FAIL", Some("failed_in_production"), None);
    let vetoed = mk("ADR-VETO", Some("vetoed_security"), None);
    let evolved = mk("ADR-EVO", Some("superseded_by_evolution"), Some("ADR-NEXT"));
    let oos = mk("ADR-OOS", Some("out_of_scope"), None);
    let none_sup = mk("ADR-NSUP", None, Some("ADR-NEXT"));
    let none_plain = mk("ADR-NPLAIN", None, None);

    if classify_revocation_framing(&failed) != RevocationFraming::FailurePrecedent
        || classify_revocation_framing(&vetoed) != RevocationFraming::FailurePrecedent
        || classify_revocation_framing(&evolved) != RevocationFraming::ArchitecturalEvolution
        || classify_revocation_framing(&oos) != RevocationFraming::ArchitecturalEvolution
        || classify_revocation_framing(&none_sup) != RevocationFraming::ArchitecturalEvolution
        || classify_revocation_framing(&none_plain) != RevocationFraming::HistoricalRevocation
    {
        return Err("revocation_kind framing classification mismatch".to_string());
    }
    let evo_rubric = build_bidirectional_rubric(
        Reversibility::OneWayDoor,
        &[],
        &[],
        &[],
        Some(&evolved),
        None,
        "storage migration",
    );
    if evo_rubric[2]
        .challenge_question
        .to_ascii_lowercase()
        .contains("failure mode")
    {
        return Err(format!(
            "evolved revocation mislabeled as failure mode: {:?}",
            evo_rubric[2]
        ));
    }
    let fail_rubric = build_bidirectional_rubric(
        Reversibility::OneWayDoor,
        &[],
        &[],
        &[],
        Some(&failed),
        None,
        "storage migration",
    );
    if !fail_rubric[2].category.contains("Failure Precedent") {
        return Err(format!(
            "failed_in_production missing Failure Precedent label: {:?}",
            fail_rubric[2]
        ));
    }
    let dummy_core = cortex_core::SteelmanChallengeResponse {
        decision_summary: "test".into(),
        reversibility: Reversibility::OneWayDoor,
        requires_explicit_rationale: true,
        counter_thesis: "ct".into(),
        blind_spot_rubric: evo_rubric,
        cited_axioms: Vec::new(),
        guardian_alerts: Vec::new(),
        revoked_decisions: vec![failed, evolved],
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
    };
    let dto = map_steelman_challenge_to_response(dummy_core, None, None);
    if !dto.prior_failures[0].contains("[failed_in_production]")
        || !dto.prior_failures[1].contains("[superseded_by_evolution]")
        || !dto.prior_failures[1].contains("(superseded by ADR-NEXT)")
    {
        return Err(format!("prior_failures tagging mismatch: {:?}", dto.prior_failures));
    }
    Ok(())
}

fn probe_draft_adr_security_and_online_offline_parity() -> Result<(), String> {
    let tmp = TempEvalWorkspace::new("draft-parity")?;
    let ws = tmp.path.join("ws");
    let ch = tmp.path.join("ch");
    fs::create_dir_all(ws.join("docs/adr")).map_err(|e| e.to_string())?;
    fs::create_dir_all(&ch).map_err(|e| e.to_string())?;
    let canon_ws = fs::canonicalize(&ws).map_err(|e| e.to_string())?;

    let valid_draft = "---\nuid: ADR-20261223-11AA22\ntitle: \"Billing Ledger Partitioning\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\npath_globs:\n  - \"billing/**\"\n---\n\n# ADR-20261223-11AA22\n\n## Decision\n\nPartition billing ledger tables by tenant shard.\n";
    let local_draft = "---\nuid: ADR-20261223-22BB33\ntitle: \"LOCAL_DRAFT_SECRET_TOKEN\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: local_only\n---\n\n# Secret\n\n## Decision\n\nLOCAL_DRAFT_SECRET_TOKEN body.\n";
    let omitted_draft = "---\nuid: ADR-20261223-33CC44\ntitle: \"OMITTED_SENS_SECRET_TOKEN\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\n---\n\n# Omitted\n\n## Decision\n\nOMITTED_SENS_SECRET_TOKEN body.\n";
    let forged_sealed = "---\nuid: ADR-20261223-44DD55\ntitle: \"Forged Sealed\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\n---\n\n# Sealed\n\n## Decision\n\nForged.\n";
    let oversized = format!(
        "---\nuid: ADR-20261223-55EE66\nsensitivity: shareable\n---\n{}",
        "a".repeat(70 * 1024)
    );
    let unparseable = "---\nuid: ADR-BAD\nkey: 1\nkey: 2\n---\n";

    fs::write(canon_ws.join("docs/adr/ADR-20261223-11AA22-valid.md"), valid_draft)
        .map_err(|e| e.to_string())?;
    fs::write(canon_ws.join("docs/adr/ADR-20261223-22BB33-local.md"), local_draft)
        .map_err(|e| e.to_string())?;
    fs::write(canon_ws.join("docs/adr/ADR-20261223-33CC44-omitted.md"), omitted_draft)
        .map_err(|e| e.to_string())?;
    fs::write(canon_ws.join("docs/adr/ADR-20261223-44DD55-sealed.md"), forged_sealed)
        .map_err(|e| e.to_string())?;
    fs::write(canon_ws.join("docs/adr/ADR-20261223-55EE66-big.md"), oversized)
        .map_err(|e| e.to_string())?;
    fs::write(canon_ws.join("docs/adr/bad-yaml.md"), unparseable).map_err(|e| e.to_string())?;
    fs::write(canon_ws.join("docs/adr/note.txt"), "not markdown").map_err(|e| e.to_string())?;
    fs::write(canon_ws.join("docs/adr/.env.md"), "dotfile").map_err(|e| e.to_string())?;
    let outside = tmp.path.join("outside.md");
    fs::write(&outside, valid_draft).map_err(|e| e.to_string())?;
    let hl_src = tmp.path.join("hardlink_src.md");
    fs::write(&hl_src, valid_draft).map_err(|e| e.to_string())?;
    fs::hard_link(&hl_src, canon_ws.join("docs/adr/hardlink-draft.md"))
        .map_err(|e| e.to_string())?;

    let eng = Arc::new(CortexEngine::open_in_memory().map_err(|e| e.to_string())?);
    let backend = CortexCoreBackend::new(eng).with_cortex_home(&ch);
    let cfg_cloud = McpBridgeConfig {
        socket_path: tmp.path.join("missing.sock"),
        workspace_dir: canon_ws.clone(),
        env_egress_mode: Some("cloud_llm".to_string()),
        local_endpoint_verified: false,
        env_origin_trace_id: None,
        rpc_timeout: Duration::from_secs(1),
    };
    let human_tier = PeerAncestryTier::VerifiedHumanParent;
    let sub_tier = PeerAncestryTier::QuarantinedSubagent {
        trace_id: "critic-sub-1".to_string(),
    };
    let unverified_tier = PeerAncestryTier::Unverified {
        reason: "test_unverified".to_string(),
    };

    let mk_req = |p: &str, rev: &str| IpcSteelmanRequest {
        decision_summary: "Partition billing ledger".to_string(),
        reversibility: rev.to_string(),
        namespace: None,
        changed_files: Vec::new(),
        draft_adr_path: Some(p.to_string()),
    };

    let valid_path = "docs/adr/ADR-20261223-11AA22-valid.md";
    let on_ok = backend.exec_steelman(
        &canon_ws,
        "ws:draft-eval",
        "cloud_llm",
        &mk_req(valid_path, "two_way_door"),
    )?;
    let off_ok = offline_steelman_challenge_with_peer_tier(
        json!(1),
        mk_req(valid_path, "two_way_door"),
        None,
        &sub_tier,
        &cfg_cloud,
    );
    if on_ok.reversibility != "one_way_door"
        || !on_ok.requires_checklist_coverage
        || off_ok.pointer("/result/structuredContent/reversibility") != Some(&json!("one_way_door"))
        || off_ok.pointer("/result/structuredContent/requires_checklist_coverage")
            != Some(&json!(true))
    {
        return Err(format!(
            "reversibility ratchet parity failed: online={on_ok:?} offline={off_ok}"
        ));
    }

    if check_draft_peer_ancestry_allowed(&unverified_tier, None).is_ok()
        || check_draft_peer_ancestry_allowed(&human_tier, Some("__reauth__:REAUTH-1")).is_ok()
    {
        return Err("daemon peer-ancestry gate must reject Unverified and reserved prefixes".into());
    }
    for r in [
        offline_steelman_challenge_with_peer_tier(
            json!(2),
            mk_req(valid_path, "one_way_door"),
            None,
            &unverified_tier,
            &cfg_cloud,
        ),
        offline_steelman_challenge_with_peer_tier(
            json!(3),
            mk_req(valid_path, "one_way_door"),
            Some("__reauth__:REAUTH-1"),
            &human_tier,
            &cfg_cloud,
        ),
    ] {
        if r["error"]["code"] != json!(JSONRPC_PERMISSION_DENIED)
            || r["error"]["data"]["code"] != json!("PERMISSION_DENIED")
        {
            return Err(format!("offline peer gate mismatch: {r}"));
        }
    }

    let mut offline_oracle_msgs = Vec::new();
    for p in [
        "docs/adr/nonexistent-oracle.md",
        "docs/adr/ADR-20261223-22BB33-local.md",
        "docs/adr/ADR-20261223-33CC44-omitted.md",
        "docs/adr/ADR-20261223-55EE66-big.md",
        "docs/adr/bad-yaml.md",
    ] {
        let on_err = backend
            .exec_steelman(&canon_ws, "ws:draft-eval", "cloud_llm", &mk_req(p, "one_way_door"))
            .err()
            .ok_or_else(|| format!("expected online error for {p}"))?;
        let on_rpc = steelman_uds_error_to_jsonrpc(
            json!(10),
            &format!("steelman_challenge failed (POLICY_EGRESS_DENIED): {on_err}"),
        );
        let off_rpc = offline_steelman_challenge_with_peer_tier(
            json!(10),
            mk_req(p, "one_way_door"),
            None,
            &human_tier,
            &cfg_cloud,
        );
        let off_msg = off_rpc["error"]["message"].as_str().unwrap_or("").to_string();
        if on_rpc["error"]["code"] != json!(JSONRPC_PERMISSION_DENIED)
            || off_rpc["error"]["code"] != json!(JSONRPC_PERMISSION_DENIED)
            || off_rpc["error"]["data"]["code"] != json!("POLICY_EGRESS_DENIED")
            || off_msg.contains("SECRET_TOKEN")
            || on_err.contains("SECRET_TOKEN")
        {
            return Err(format!("H12 zero-oracle violation for {p}: on={on_err} off={off_rpc}"));
        }
        offline_oracle_msgs.push(off_msg);
    }
    if offline_oracle_msgs.windows(2).any(|w| w[0] != w[1]) {
        return Err(format!("H12 existence/sensitivity oracle diverged: {offline_oracle_msgs:?}"));
    }

    let cfg_local = McpBridgeConfig {
        env_egress_mode: Some("strictly_local".to_string()),
        local_endpoint_verified: true,
        ..cfg_cloud.clone()
    };
    let off_local_ok = offline_steelman_challenge_with_peer_tier(
        json!(11),
        mk_req("docs/adr/ADR-20261223-22BB33-local.md", "one_way_door"),
        None,
        &human_tier,
        &cfg_local,
    );
    if off_local_ok.get("error").is_some() {
        return Err(format!("strictly_local must allow local_only draft: {off_local_ok}"));
    }

    symlink(&outside, canon_ws.join("docs/adr/sym-draft.md")).map_err(|e| e.to_string())?;
    for (p, exp_code, exp_data) in [
        ("docs/adr/note.txt", JSONRPC_INVALID_PARAMS, "INVALID_PARAMS"),
        ("docs/adr/.env.md", JSONRPC_INVALID_PARAMS, "INVALID_PARAMS"),
        ("_cortex/decisions/ADR-1.md", JSONRPC_INVALID_PARAMS, "INVALID_PARAMS"),
        ("docs/adr/ADR-20261223-44DD55-sealed.md", JSONRPC_INVALID_PARAMS, "INVALID_PARAMS"),
        ("../etc/passwd", JSONRPC_PERMISSION_DENIED, "POLICY_TAMPER_DETECTED"),
        ("docs/adr/sym-draft.md", JSONRPC_PERMISSION_DENIED, "POLICY_TAMPER_DETECTED"),
        ("docs/adr/hardlink-draft.md", JSONRPC_PERMISSION_DENIED, "POLICY_TAMPER_DETECTED"),
    ] {
        let on_err = backend
            .exec_steelman(&canon_ws, "ws:draft-eval", "cloud_llm", &mk_req(p, "one_way_door"))
            .err()
            .ok_or_else(|| format!("expected online reject for {p}"))?;
        let on_rpc = steelman_uds_error_to_jsonrpc(json!(20), &on_err);
        let off_rpc = offline_steelman_challenge_with_peer_tier(
            json!(20),
            mk_req(p, "one_way_door"),
            None,
            &human_tier,
            &cfg_cloud,
        );
        if on_rpc["error"]["code"] != json!(exp_code)
            || off_rpc["error"]["code"] != json!(exp_code)
            || on_rpc["error"]["data"]["code"] != json!(exp_data)
            || off_rpc["error"]["data"]["code"] != json!(exp_data)
        {
            return Err(format!("error parity mismatch for {p}: on={on_rpc} off={off_rpc}"));
        }
    }

    let allow_dec = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "toolCall": {
                "name": "cortex_steelman_challenge",
                "args": {
                    "decision_summary": "Audit draft",
                    "reversibility": "one_way_door",
                    "changed_files": ["AGENTS.md"],
                    "draft_adr_path": valid_path
                }
            }
        }),
        None,
        Some(&ch),
    );
    let deny_dec = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": canon_ws.to_string_lossy(),
            "toolCall": {
                "name": "cortex_steelman_challenge",
                "args": {
                    "decision_summary": "Audit secret",
                    "reversibility": "one_way_door",
                    "draft_adr_path": ".env"
                }
            }
        }),
        None,
        Some(&ch),
    );
    if allow_dec.decision != "allow" || deny_dec.decision != "deny" {
        return Err(format!(
            "PreToolUse draft_adr_path mismatch: allow={allow_dec:?} deny={deny_dec:?}"
        ));
    }
    Ok(())
}

use super::epistemic_probes_conflicts::{
    probe_conflicts_with_corecall_h12_and_dedup, probe_cortex_admin_edge_revisions_h12,
};
use super::epistemic_probes_consolidate::probe_consolidate_three_tier_and_teach_unit_conflict;

pub(super) fn run_epistemic_robustness_probes(
    diagnostics: &mut Vec<String>,
    failures: &mut Vec<String>,
) -> EpistemicProbeSummary {
    type ProbeFn = fn() -> Result<(), String>;
    let probes: [(&str, ProbeFn); 10] = [
        ("bidirectional_dialectic", probe_bidirectional_dialectic_and_diversity),
        ("revocation_kind_framing", probe_revocation_kind_differentiation),
        ("draft_adr_security_parity", probe_draft_adr_security_and_online_offline_parity),
        ("amended_corecall_h12", probe_amended_corecall_h12_redaction),
        ("zombie_adr_prevention", probe_zombie_adr_restoration_prevention),
        ("minimal_preset_risk_lenses", probe_minimal_preset_structural_risk_lenses),
        ("drift_and_multilingual_parity", probe_drift_and_multilingual_parity),
        ("conflicts_with_corecall_h12_and_dedup", probe_conflicts_with_corecall_h12_and_dedup),
        ("cortex_admin_edge_revisions_h12", probe_cortex_admin_edge_revisions_h12),
        ("consolidate_three_tier_and_teach_unit_conflict", probe_consolidate_three_tier_and_teach_unit_conflict),
    ];
    let mut passed = 0usize;
    let total = probes.len();
    for (name, f) in probes {
        match f() {
            Ok(()) => passed += 1,
            Err(err) => failures.push(format!("epistemic probe `{name}` failed: {err}")),
        }
    }
    diagnostics.push(format!("epistemic_robustness: {passed}/{total} passed"));
    EpistemicProbeSummary {
        verified: passed == total,
        passed,
        total,
    }
}
