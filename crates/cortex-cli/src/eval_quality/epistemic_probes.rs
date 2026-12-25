//! Deterministic offline-safe epistemic robustness evaluation probes:
//! amended co-recall `H12` redaction, lifecycle ledger zombie-ADR prevention,
//! minimal-preset structural risk lenses, and bounded codebase drift + multilingual parity.

#![forbid(unsafe_code)]

use super::TempEvalWorkspace;
use super::epistemic::seed_verified_decision;
use crate::adr::stamp_markdown_document_with_sig;
use cortex_core::adr_health::steelman_drift::{
    SteelmanDriftTarget, collect_git_tracked_files_bounded, evaluate_steelman_drift_bounded,
};
use cortex_core::adr_lifecycle::{
    ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION, AdrContestStatus, AdrLifecycleEntry, AdrLifecycleLedger,
    AdrLifecycleStatus, AdrRevocationKind, generate_adr_lifecycle_ledger_id,
    serialize_adr_lifecycle_ledger, write_adr_lifecycle_ledger_atomic_nofollow,
    write_solo_lifecycle_pin,
};
use cortex_core::db::adr_epistemic_ops::upsert_adr_amendment_active;
use cortex_core::db::{
    upsert_scip_relationship_for_namespace, upsert_scip_symbol_for_namespace,
};
use cortex_core::exocortex_risk_lenses::{
    apply_repo_policy_protected_path_lens_with_globs, evaluate_scip_fanout_risk_lens,
};
use cortex_core::exocortex_steelman_draft::{
    evaluate_draft_audit_blind_spots, load_and_validate_draft_adr,
};
use cortex_core::policy_ratchet::{PolicyControls, PolicyTemplateKind};
use cortex_core::retrieval::RecallRequest;
use cortex_core::{
    AdrAmendmentOrigin, Constitution, CortexEngine, DeterministicEmbedder, EpistemicStatus,
    NodeType, QueryLruCache, RcuIndex, RepoPathPolicy, Reversibility, ScipRelationship,
    ScipSymbol, Sensitivity, SqlitePool, StageStatus, SteelmanChallengeOptions,
    SteelmanRequest as CoreSteelmanRequest, active_quant_profile_id,
    execute_steelman_challenge_with_options, parse_markdown_adr,
};
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};

pub(super) fn probe_amended_corecall_h12_redaction() -> Result<(), String> {
    let eng = CortexEngine::open_in_memory().map_err(|e| e.to_string())?;
    let ns = "ws:epistemic-amends";
    seed_verified_decision(
        &eng,
        ns,
        "ADR-BASE-1",
        "Payment Gateway Idempotency Contract",
        "## Decision\n\nRequire idempotency keys on all payment gateway calls.\n",
        Sensitivity::Shareable,
        "2026-06-01",
        365,
    )?;
    seed_verified_decision(
        &eng,
        ns,
        "ADR-AMEND-PUB",
        "Clarify payment gateway timeout bounds",
        "## Decision\n\nAmend payment gateway idempotency timeouts to 10s.\n",
        Sensitivity::Shareable,
        "2026-11-01",
        365,
    )?;
    seed_verified_decision(
        &eng,
        ns,
        "ADR-AMEND-LOC",
        "Internal local payment gateway override",
        "## Decision\n\nLocal-only payment gateway internal note.\n",
        Sensitivity::LocalOnly,
        "2026-11-05",
        365,
    )?;
    {
        let conn = eng.cortex_pool().acquire().map_err(|e| e.to_string())?;
        let pub_am = upsert_adr_amendment_active(
            &conn,
            ns,
            "ADR-AMEND-PUB",
            "ADR-BASE-1",
            AdrAmendmentOrigin::Frontmatter,
            "2026-11-01T00:00:00Z",
            "Clarify timeout",
        )
        .map_err(|e| e.to_string())?;
        eng.rcu().apply_amendment_mutation(&pub_am);
        let loc_am = upsert_adr_amendment_active(
            &conn,
            ns,
            "ADR-AMEND-LOC",
            "ADR-BASE-1",
            AdrAmendmentOrigin::Frontmatter,
            "2026-11-05T00:00:00Z",
            "Local internal override",
        )
        .map_err(|e| e.to_string())?;
        eng.rcu().apply_amendment_mutation(&loc_am);
    }
    let cloud = eng
        .recall_context(&RecallRequest {
            query: "payment gateway idempotency contract",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 6,
            token_budget: 1024,
            now_iso_opt: Some("2026-12-23T00:00:00Z"),
        })
        .map_err(|e| e.to_string())?;
    let base_cloud = cloud
        .active_hits
        .iter()
        .find(|h| h.uid == "ADR-BASE-1")
        .ok_or("ADR-BASE-1 missing in cloud recall")?;
    if !base_cloud.amended_by.iter().any(|a| a.contains("ADR-AMEND-PUB"))
        || base_cloud.amended_by.iter().any(|a| a.contains("ADR-AMEND-LOC"))
    {
        return Err(format!("cloud amended_by H12 mismatch: {:?}", base_cloud.amended_by));
    }
    let local = eng
        .recall_context(&RecallRequest {
            query: "payment gateway idempotency contract",
            namespace: ns,
            egress_mode: "strictly_local",
            top_k: 6,
            token_budget: 1024,
            now_iso_opt: Some("2026-12-23T00:00:00Z"),
        })
        .map_err(|e| e.to_string())?;
    let base_local = local
        .active_hits
        .iter()
        .find(|h| h.uid == "ADR-BASE-1")
        .ok_or("ADR-BASE-1 missing in local recall")?;
    if !base_local.amended_by.iter().any(|a| a.contains("ADR-AMEND-LOC")) {
        return Err(format!("strictly_local missing local amender: {:?}", base_local.amended_by));
    }
    Ok(())
}

pub(super) fn probe_zombie_adr_restoration_prevention() -> Result<(), String> {
    let tmp = TempEvalWorkspace::new("zombie-adr")?;
    let ws = tmp.path.join("ws");
    let ch = tmp.path.join("ch");
    fs::create_dir_all(ws.join("docs/adr")).map_err(|e| e.to_string())?;
    fs::create_dir_all(&ch).map_err(|e| e.to_string())?;
    let init_ok = Command::new("git")
        .current_dir(&ws)
        .args(["init", "-q"])
        .status()
        .map_err(|e| e.to_string())?;
    if !init_ok.success() {
        return Err("git init failed in zombie-adr workspace".to_string());
    }
    let canon_ws = fs::canonicalize(&ws).map_err(|e| e.to_string())?;

    let (stamped, _, _) = stamp_markdown_document_with_sig(
        "---\nuid: ADR-ZOMBIE-1\ntitle: \"Deprecated Polling Store\"\nnode_type: DECISION\nreversibility: one_way_door\nsensitivity: shareable\n---\n\n# ADR-ZOMBIE-1\n\n## Decision\n\nLegacy polling store.\n",
        "docs/adr/ADR-ZOMBIE-1.md",
        "2026-12-01T00:00:00Z",
        None,
        None,
    )
    .map_err(|e| e.to_string())?;
    let md_path = canon_ws.join("docs/adr/ADR-ZOMBIE-1.md");
    fs::write(&md_path, &stamped).map_err(|e| e.to_string())?;
    let bound = parse_markdown_adr(&stamped)
        .map_err(|e| e.to_string())?
        .frontmatter
        .cortex_bound_blake3
        .ok_or("missing cortex_bound_blake3")?;

    let mut entries = BTreeMap::new();
    entries.insert(
        "ADR-ZOMBIE-1".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            status: AdrLifecycleStatus::Deprecated,
            target_bound_digest: bound,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-NEW-9".to_string()),
            reason: Some("Replaced by event stream".to_string()),
            updated_at: "2026-12-10T00:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    let ledger = AdrLifecycleLedger {
        schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.to_string(),
        ledger_id: generate_adr_lifecycle_ledger_id().map_err(|e| e.to_string())?,
        revision: 1,
        entries,
    };
    write_adr_lifecycle_ledger_atomic_nofollow(&canon_ws, &ledger).map_err(|e| e.to_string())?;
    let raw = serialize_adr_lifecycle_ledger(&ledger).map_err(|e| e.to_string())?;
    write_solo_lifecycle_pin(&ch, &canon_ws, &raw, 1).map_err(|e| e.to_string())?;

    let fresh_eng = CortexEngine::open_in_memory().map_err(|e| e.to_string())?;
    let ns = "ws:zombie-check";
    for ts in ["2026-12-23T10:00:00Z", "2026-12-23T10:01:00Z"] {
        fresh_eng
            .sync_markdown_file_with_home(&md_path, ns, ts, Some(&ch))
            .map_err(|e| e.to_string())?;
    }
    let conn = fresh_eng.cortex_pool().acquire().map_err(|e| e.to_string())?;
    let rec = cortex_core::db::get_node_by_namespace_and_uid(&conn, ns, "ADR-ZOMBIE-1")
        .map_err(|e| e.to_string())?
        .ok_or("ADR-ZOMBIE-1 missing after sync")?;
    if rec.stage_status != StageStatus::Deprecated {
        return Err(format!("zombie ADR resurrected as {:?}", rec.stage_status));
    }
    Ok(())
}

pub(super) fn probe_minimal_preset_structural_risk_lenses() -> Result<(), String> {
    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls
        .protected_paths_tier1
        .insert("billing/ledger.rs".to_string());
    let custom_policy = RepoPathPolicy::from_controls(&controls).map_err(|e| e.to_string())?;
    let pool = SqlitePool::open_cortex_in_memory(1).map_err(|e| e.to_string())?;
    let rcu = RcuIndex::new(active_quant_profile_id());
    let cache = QueryLruCache::new(8);
    let mut minimal = Constitution::neutral_uncalibrated_fallback();
    minimal.axioms.clear();
    minimal.expertise_map.guardian_watch.clear();

    let changed = vec![".github/workflows/release.yml".to_string()];
    let draft_globs = vec!["billing/**".to_string()];
    let mut resp = execute_steelman_challenge_with_options(
        &pool,
        None,
        &rcu,
        &DeterministicEmbedder::default(),
        None,
        &cache,
        &minimal,
        &CoreSteelmanRequest {
            decision_summary: "Update settlement job",
            reversibility: Reversibility::TwoWayDoor,
            namespace: "ws:minimal-lens",
            egress_mode: "cloud_llm",
        },
        &SteelmanChallengeOptions {
            changed_files: &changed,
            now_iso_opt: Some("2026-12-23T10:00:00Z"),
            ..SteelmanChallengeOptions::default()
        },
    )
    .map_err(|e| e.to_string())?;
    apply_repo_policy_protected_path_lens_with_globs(
        &mut resp,
        &changed,
        &draft_globs,
        "cloud_llm",
        &custom_policy,
    );
    if !resp.requires_explicit_rationale
        || resp.risk_lens_blind_spots.is_empty()
        || !resp.risk_lens_blind_spots[0].contains("billing/**")
        || !resp.risk_lens_blind_spots[0].contains(".github/workflows/release.yml")
    {
        return Err(format!(
            "minimal preset protected-path lens failed: {:?}",
            resp.risk_lens_blind_spots
        ));
    }

    let code_pool = SqlitePool::open_code_in_memory(1).map_err(|e| e.to_string())?;
    let conn = code_pool.acquire().map_err(|e| e.to_string())?;
    let ns = "ws:minimal-fanout";
    let target = "scip core 1.0 billing/post_entry().";
    upsert_scip_symbol_for_namespace(
        &conn,
        ns,
        Sensitivity::Shareable,
        &ScipSymbol {
            file_path: "src/billing.rs".into(),
            symbol: target.into(),
            kind: "Function".into(),
            display_name: "post_entry".into(),
            doc_summary: None,
        },
    )
    .map_err(|e| e.to_string())?;
    for (idx, file) in ["src/a.rs", "src/b.rs", "src/c.rs"].iter().enumerate() {
        let caller = format!("scip core 1.0 mod{idx}/call_{idx}().");
        upsert_scip_symbol_for_namespace(
            &conn,
            ns,
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: (*file).into(),
                symbol: caller.clone(),
                kind: "Function".into(),
                display_name: format!("call_{idx}"),
                doc_summary: None,
            },
        )
        .map_err(|e| e.to_string())?;
        upsert_scip_relationship_for_namespace(
            &conn,
            ns,
            &ScipRelationship {
                src_file_path: (*file).into(),
                src_symbol: caller,
                dst_file_path: "src/billing.rs".into(),
                dst_symbol: target.into(),
                rel_kind: "CALLS".into(),
            },
        )
        .map_err(|e| e.to_string())?;
    }
    let fanout =
        evaluate_scip_fanout_risk_lens(&conn, ns, "cloud_llm", &["src/billing.rs".to_string()], None)
            .map_err(|e| e.to_string())?;
    if fanout.is_none() {
        return Err("expected LENS-SCIP-FANOUT alert on 3 external callers".to_string());
    }
    Ok(())
}

pub(super) fn probe_drift_and_multilingual_parity() -> Result<(), String> {
    let tmp = TempEvalWorkspace::new("drift-i18n")?;
    let ws = tmp.path.join("ws");
    fs::create_dir_all(ws.join("src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(ws.join("docs/adr")).map_err(|e| e.to_string())?;
    fs::write(ws.join("src/live.rs"), "pub fn live_fn() {}\n").map_err(|e| e.to_string())?;
    let git_ok = |args: &[&str]| -> Result<(), String> {
        let st = Command::new("git")
            .current_dir(&ws)
            .env("GIT_AUTHOR_NAME", "Eval")
            .env("GIT_AUTHOR_EMAIL", "eval@example.test")
            .env("GIT_COMMITTER_NAME", "Eval")
            .env("GIT_COMMITTER_EMAIL", "eval@example.test")
            .args(args)
            .status()
            .map_err(|e| e.to_string())?;
        if st.success() {
            Ok(())
        } else {
            Err(format!("git {:?} failed", args))
        }
    };
    git_ok(&["init", "-q"])?;
    git_ok(&["add", "src/live.rs"])?;
    git_ok(&["commit", "-q", "-m", "init"])?;
    let canon_ws = fs::canonicalize(&ws).map_err(|e| e.to_string())?;

    let probe_budget = Duration::from_secs(2);
    let git_snap = collect_git_tracked_files_bounded(&canon_ws, Instant::now() + probe_budget);
    let head_sha = git_snap
        .head_sha
        .as_deref()
        .ok_or("collect_git_tracked_files_bounded returned no HEAD SHA")?;
    let code_pool = SqlitePool::open_code_in_memory(1).map_err(|e| e.to_string())?;
    {
        let conn = code_pool.acquire().map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO scip_meta (namespace, scip_version, commit_sha, indexed_at)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params!["ws:drift", "0.4.0", head_sha, "2026-12-23T00:00:00Z"],
        )
        .map_err(|e| e.to_string())?;
        upsert_scip_symbol_for_namespace(
            &conn,
            "ws:drift",
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: "src/live.rs".into(),
                symbol: "scip 1.0 live_fn().".into(),
                kind: "Function".into(),
                display_name: "live_fn".into(),
                doc_summary: None,
            },
        )
        .map_err(|e| e.to_string())?;
    }
    let globs = vec!["src/deleted/**".to_string()];
    let report = evaluate_steelman_drift_bounded(
        &canon_ws,
        &git_snap,
        Some(&code_pool),
        "ws:drift",
        "cloud_llm",
        "2026-12-23T12:00:00Z",
        crate::ipc::current_euid(),
        &[SteelmanDriftTarget {
            uid: "ADR-DRIFT-1",
            body: "## Decision\n\nCall `src/live.rs::removed_legacy_fn` for billing sync.\n",
            valid_from: "2026-12-01",
            last_reviewed_at: None,
            path_globs: &globs,
            exclude_path_globs: &[],
        }],
        Instant::now() + probe_budget,
    );
    let summary = report
        .by_uid
        .get("ADR-DRIFT-1")
        .ok_or("missing drift summary for ADR-DRIFT-1")?;
    if summary.dead_globs.is_empty() || summary.drifted_symbols.is_empty() {
        return Err(format!(
            "expected dead_globs + drifted_symbols, got: {summary:?} (scip_timed_out={}, cause={:?})",
            report.scip_timed_out, report.scip_timeout_cause
        ));
    }

    let tr_draft = "---\nuid: ADR-20261223-99AA00\ntitle: \"Oturum zaman asimi politikasi / タイムアウト設計\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n# Oturum Politikasi\n\n## Decision\n\nOturum zaman asimi 30s olarak ayarlanir.\n";
    fs::write(canon_ws.join("docs/adr/ADR-20261223-99AA00-i18n.md"), tr_draft)
        .map_err(|e| e.to_string())?;
    let loaded = load_and_validate_draft_adr(
        &canon_ws,
        "docs/adr/ADR-20261223-99AA00-i18n.md",
        "cloud_llm",
        crate::ipc::current_euid(),
        &RepoPathPolicy::empty(),
    )
    .map_err(|e| format!("multilingual draft load failed: {e:?}"))?;
    let peer_hit = cortex_core::retrieval::RecallNodeHit {
        uid: "ADR-PEER-TIMEOUT".to_string(),
        namespace: "ws:drift".to_string(),
        node_type: NodeType::Decision,
        title: "Oturum zaman asimi 5s".to_string(),
        body: "## Decision\n\nOturum zaman asimi 5s ile sinirlanir.\n".to_string(),
        reversibility: Reversibility::OneWayDoor,
        epistemic_status: EpistemicStatus::HumanVerified,
        sensitivity: Sensitivity::Shareable,
        rrf_score: 0.9,
        valid_from: "2026-01-01".to_string(),
        wal_seq: 1,
        review_horizon_days: 180,
        review_due: false,
        last_reviewed_at: None,
        contest_status: None,
        omitted_clauses: 0,
        total_clauses: 1,
        matched_bullet_flags: Vec::new(),
        bullet_source_indices: Vec::new(),
        bullet_uncondensed_flags: Vec::new(),
        stage1_incomplete: false,
        amended_by: Vec::new(),
        conflicts_with: Vec::new(),
    };
    let (audit_bullets, _) =
        evaluate_draft_audit_blind_spots(&loaded, None, "ws:drift", "cloud_llm", &[&peer_hit]);
    if !audit_bullets.iter().any(|b| b.contains("ADR-PEER-TIMEOUT")) {
        return Err(format!(
            "multilingual unit_params_conflict failed to surface peer ADR: {audit_bullets:?}"
        ));
    }
    Ok(())
}
