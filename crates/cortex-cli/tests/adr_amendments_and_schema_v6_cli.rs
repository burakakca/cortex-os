//! CLI, daemon WAL sync, `H12` privacy wall, post-escape XML cap, session-dedup invalidation,
//! `stateless_fallback`, `adr site`, `cortex-admin` `audit revisions`, and epistemic-meta-only
//! `--allow-restamp` integration tests (`ADR-20261222-BD73E9`).

#![forbid(unsafe_code)]

use cortex_admin::AdminReadStore;
use cortex_cli::adr::{stamp_markdown_document, stamp_markdown_document_with_sig};
use cortex_cli::commands::adr_site_cmd::run_adr_site_cli_impl;
use cortex_cli::commands::adr_sync::sync_and_approve_locally_stamped_adr_with_options;
use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::exit_codes::EXIT_OK;
use cortex_cli::harnesses::stateless_fallback::{
    StatelessFallbackOutcome, build_stateless_offline_xml_fallback,
    build_stateless_offline_xml_fallback_deduped,
};
use cortex_cli::serve::{BackendRecallParams, CortexCoreBackend, RecallBackend, SessionDedupCache};
use cortex_cli::serve::session_dedup::compute_scoped_session_key;
use cortex_cli::xml_envelope::{
    MAX_AMENDED_BY_ATTR_BYTES, RecallEnvelopeData, RecallNodeItem,
    render_cortex_context_xml_with_report_for_query,
};
use cortex_core::db::adr_epistemic_ops::{
    get_adr_epistemic_meta, soft_deprecate_adr_amendment, upsert_adr_amendment_active,
};
use cortex_core::db::nodes::get_node_by_namespace_and_uid;
use cortex_core::{
    AdrAmendmentOrigin, ApprovalAttestation, CortexEngine, EpistemicStatus, NewNode, NodeType,
    PathGlobScopeMode, PolicyControls, PolicyTemplateKind, Reversibility, Sensitivity, StageStatus,
    compute_policy_lock, write_policy_lock_nofollow,
};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "cx-cli-v6-{tag}-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir");
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let kp = dir.join(format!("{name}_ed25519"));
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .expect("ssh-keygen")
            .success()
    );
    let pubkey = fs::read_to_string(kp.with_extension("pub"))
        .expect("read pub")
        .trim()
        .to_string();
    (kp, pubkey)
}

#[test]
fn h12_local_only_wall_across_daemon_wal_sync_bootstrap_and_admin_audit_revisions() {
    let tmp = TempDir::new("h12-daemon-admin");
    let db_path = tmp.path().join("cortex.sqlite");
    let ns = "ws:h12-wall";
    let now = "2026-12-22T12:00:00Z";
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "h12-test".into(),
    };

    let engine = Arc::new(CortexEngine::open(&db_path, None, None, None, 2).unwrap());
    engine
        .insert_node_attested(
            &NewNode {
                uid: "ADR-H12-BASE".into(),
                namespace: ns.into(),
                node_type: NodeType::Decision,
                title: "Public Baseline Storage".into(),
                body: "Keep deterministic storage layouts.".into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-12-22T10:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-22T10:00:00Z".into(),
            },
            &att,
        )
        .unwrap();
    engine
        .insert_node_attested(
            &NewNode {
                uid: "ADR-H12-SECRET".into(),
                namespace: ns.into(),
                node_type: NodeType::Decision,
                title: "TOPSECRET_INTERNAL_CODENAME".into(),
                body: "TOPSECRET_PAYLOAD_NEVER_LEAK".into(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-12-22T10:05:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-22T10:05:00Z".into(),
            },
            &att,
        )
        .unwrap();
    engine
        .insert_node_attested(
            &NewNode {
                uid: "ADR-H12-PUB".into(),
                namespace: ns.into(),
                node_type: NodeType::Decision,
                title: "Public Narrow Clarification".into(),
                body: "Clarify deterministic alignment.".into(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-12-22T10:06:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-22T10:06:00Z".into(),
            },
            &att,
        )
        .unwrap();

    let backend = CortexCoreBackend::with_now_iso(Arc::clone(&engine), now)
        .with_home_dir(tmp.path())
        .with_cortex_home(tmp.path().join("cortex-home"));

    // Warm QueryLruCache before external SQLite amendment writes!
    let _warm = backend
        .recall(&BackendRecallParams {
            query: "Public Baseline Storage deterministic".to_string(),
            namespace: ns.into(),
            egress_mode: "cloud_llm",
            token_budget: 1200,
            code_db_budget: Duration::from_millis(200),
            active_paths: Vec::new(),
            path_scope_mode: PathGlobScopeMode::BoostOnly,
            workspace_head_sha: None,
        })
        .unwrap();

    // External process writes BOTH a `local_only` and a `shareable` amendment directly into SQLite
    // (simulating `cortex adr amend` outside the daemon), then soft-deprecates the secret one so
    // `adr_amendment_revisions` holds a row with a secret `change_reason`!
    {
        let ext_conn = rusqlite::Connection::open(&db_path).unwrap();
        cortex_core::db::apply_connection_init_hook(&ext_conn).unwrap();
        upsert_adr_amendment_active(
            &ext_conn,
            ns,
            "ADR-H12-SECRET",
            "ADR-H12-BASE",
            AdrAmendmentOrigin::CliDb,
            "2026-12-22T11:00:00Z",
            "TOPSECRET_REASON_CREATE",
        )
        .unwrap();
        upsert_adr_amendment_active(
            &ext_conn,
            ns,
            "ADR-H12-PUB",
            "ADR-H12-BASE",
            AdrAmendmentOrigin::Frontmatter,
            "2026-12-22T11:01:00Z",
            "public_reason",
        )
        .unwrap();
    }

    // 1. Live `sync_external_sqlite_wal` replays amendments, busts `QueryLruCache`, surfaces
    //    `ADR-H12-PUB`, and NEVER leaks `ADR-H12-SECRET` under `cloud_llm`!
    let cloud_out = backend
        .recall(&BackendRecallParams {
            query: "Public Baseline Storage deterministic".to_string(),
            namespace: ns.into(),
            egress_mode: "cloud_llm",
            token_budget: 1200,
            code_db_budget: Duration::from_millis(200),
            active_paths: Vec::new(),
            path_scope_mode: PathGlobScopeMode::BoostOnly,
            workspace_head_sha: None,
        })
        .unwrap();
    let base_cloud = cloud_out
        .envelope
        .active_nodes
        .iter()
        .find(|n| n.uid == "ADR-H12-BASE")
        .expect("base hit under cloud_llm");
    assert!(
        base_cloud.amended_by.iter().any(|s| s.contains("ADR-H12-PUB")),
        "external WAL amendment must bust cache and surface ADR-H12-PUB: {:?}",
        base_cloud.amended_by
    );
    assert!(
        !base_cloud
            .amended_by
            .iter()
            .any(|s| s.contains("ADR-H12-SECRET") || s.contains("TOPSECRET")),
        "H12 violation: local_only amender leaked under cloud_llm: {:?}",
        base_cloud.amended_by
    );
    assert!(
        !cloud_out
            .envelope
            .active_nodes
            .iter()
            .any(|n| n.uid == "ADR-H12-SECRET"),
        "H12 violation: local_only amender co-retrieved under cloud_llm"
    );

    // Under `strictly_local`, `ADR-H12-SECRET` IS visible in `amended_by`!
    let local_out = backend
        .recall(&BackendRecallParams {
            query: "Public Baseline Storage deterministic".to_string(),
            namespace: ns.into(),
            egress_mode: "strictly_local",
            token_budget: 1200,
            code_db_budget: Duration::from_millis(200),
            active_paths: Vec::new(),
            path_scope_mode: PathGlobScopeMode::BoostOnly,
            workspace_head_sha: None,
        })
        .unwrap();
    let base_local = local_out
        .envelope
        .active_nodes
        .iter()
        .find(|n| n.uid == "ADR-H12-BASE")
        .expect("base hit under strictly_local");
    assert!(
        base_local.amended_by.iter().any(|s| s.contains("ADR-H12-SECRET")),
        "strictly_local should see local_only amendment: {:?}",
        base_local.amended_by
    );

    // 2. Archive both amendments to populate `adr_amendment_revisions`, then verify `cortex-admin`
    //    `list_entity_revisions_for_namespace` filters out ANY revision where `src_uid` OR `dst_uid`
    //    is `local_only` BEFORE `--entity-id` matching under `cloud_llm`!
    {
        let ext_conn = rusqlite::Connection::open(&db_path).unwrap();
        cortex_core::db::apply_connection_init_hook(&ext_conn).unwrap();
        soft_deprecate_adr_amendment(
            &ext_conn,
            ns,
            "ADR-H12-SECRET",
            "ADR-H12-BASE",
            "2026-12-22T11:10:00Z",
            "TOPSECRET_ARCHIVE_REASON",
        )
        .unwrap();
        soft_deprecate_adr_amendment(
            &ext_conn,
            ns,
            "ADR-H12-PUB",
            "ADR-H12-BASE",
            "2026-12-22T11:11:00Z",
            "public_archive_reason",
        )
        .unwrap();
    }

    let admin = AdminReadStore::open(&db_path, None, None).unwrap();
    // Querying directly with the secret entity ID or base UID under non-strictly_local (`exclude_local_only = true`):
    let secret_direct = admin
        .list_entity_revisions_for_namespace(
            Some(ns),
            Some("AMENDS:ADR-H12-SECRET->ADR-H12-BASE"),
            true,
            50,
        )
        .unwrap();
    assert!(
        secret_direct.is_empty(),
        "H12 violation: direct --entity-id lookup leaked local_only amendment revision: {secret_direct:?}"
    );
    let base_cloud_revs = admin
        .list_entity_revisions_for_namespace(Some(ns), Some("ADR-H12-BASE"), true, 50)
        .unwrap();
    assert!(
        base_cloud_revs
            .iter()
            .any(|r| r.entity_id == "AMENDS:ADR-H12-PUB->ADR-H12-BASE"),
        "public amendment revision should appear: {base_cloud_revs:?}"
    );
    assert!(
        !base_cloud_revs
            .iter()
            .any(|r| r.entity_id.contains("SECRET") || r.change_reason.contains("TOPSECRET")),
        "H12 violation: local_only amendment revision leaked on base UID query: {base_cloud_revs:?}"
    );
    // Under `strictly_local` (`exclude_local_only = false`), the local_only revision IS returned!
    let secret_local = admin
        .list_entity_revisions_for_namespace(
            Some(ns),
            Some("AMENDS:ADR-H12-SECRET->ADR-H12-BASE"),
            false,
            50,
        )
        .unwrap();
    assert_eq!(secret_local.len(), 1);
    assert_eq!(secret_local[0].change_reason, "TOPSECRET_ARCHIVE_REASON");
}

#[test]
fn xml_amended_by_post_escape_cap_and_all_three_session_dedup_sites_invalidate_cleanly() {
    let nonce = "0123456789abcdef0123456789abcdef";
    let hostile_entries = vec![
        format!("ADR-9001 ({})", "\"&<>\n".repeat(40)),
        "ADR-9002 (Second Amender)".to_string(),
    ];
    let make_env = |amended_by: Vec<String>| RecallEnvelopeData {
        active_nodes: vec![RecallNodeItem {
            uid: "ADR-DEDUP-BASE".into(),
            node_type: "DECISION".into(),
            title: "Base Contract".into(),
            body: "Keep deterministic contracts.".into(),
            epistemic_status: "HUMAN_VERIFIED".into(),
            reversibility: "one_way_door".into(),
            sensitivity: "shareable".into(),
            omitted_clauses: 0,
            valid_from: Some("2026-12-22T10:00:00Z".into()),
            review_due: false,
            amended_by,
            conflicts_with: Vec::new(),
            last_reviewed_at: None,
            contest_status: None,
        }],
        ..RecallEnvelopeData::default()
    };

    // 1. Post-escape byte cap strictly <= MAX_AMENDED_BY_ATTR_BYTES (160) with zero broken entities!
    let rep = render_cortex_context_xml_with_report_for_query(
        nonce,
        &make_env(hostile_entries.clone()),
        1200,
        None,
    )
    .unwrap();
    let start = rep.xml.find(" amended_by=\"").expect("amended_by attr present") + " amended_by=\"".len();
    let rest = &rep.xml[start..];
    let end = rest.find('"').expect("closing quote");
    let attr_val = &rest[..end];
    assert!(
        attr_val.len() <= MAX_AMENDED_BY_ATTR_BYTES,
        "escaped amended_by exceeded {MAX_AMENDED_BY_ATTR_BYTES} B: {} B ({attr_val})",
        attr_val.len()
    );
    assert!(!attr_val.contains('\n'), "amended_by must be single-line");
    assert!(!attr_val.ends_with('&'), "must never split XML entity: {attr_val}");

    // 2. SessionDedupCache invalidation for BOTH `wal_seq > 0` (full & clause-level) AND `wal_seq == 0`!
    for (label, seqs) in [
        ("wal_seq_nonzero", HashMap::from([("ADR-DEDUP-BASE".to_string(), 5u64)])),
        ("wal_seq_zero", HashMap::new()),
    ] {
        let cache = SessionDedupCache::with_boot_secret([0x55u8; 32]);
        let skey = compute_scoped_session_key(label, "ws:dedup", "cloud_llm", None);
        let (f1, n1, _) = cache.filter_envelope_scoped(Some(&skey), make_env(Vec::new()), &seqs);
        assert_eq!(f1.active_nodes.len(), 1);
        let r1 = render_cortex_context_xml_with_report_for_query(n1.as_deref().unwrap(), &f1, 1200, None).unwrap();
        cache.record_rendered_scoped(Some(&skey), &f1, &r1, &seqs);

        let (f2, _, saved2) = cache.filter_envelope_scoped(Some(&skey), make_env(Vec::new()), &seqs);
        assert!(f2.active_nodes.is_empty() && saved2 > 0, "{label}: repeat must suppress");

        // Adding `amended_by` with IDENTICAL `wal_seq` MUST invalidate cache!
        let (f3, _, _) = cache.filter_envelope_scoped(
            Some(&skey),
            make_env(vec!["ADR-9002 (Clarification)".into()]),
            &seqs,
        );
        assert_eq!(
            f3.active_nodes.len(),
            1,
            "{label}: adding amended_by with unchanged wal_seq must invalidate dedup"
        );
    }
}

#[test]
fn offline_stateless_fallback_and_adr_site_enforce_h12_rbac_and_dedup_invalidation() {
    let tmp = TempDir::new("offline-and-site");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    let now = "2026-12-22T12:00:00Z";

    let (sec_k, sec_pub) = gen_key(tmp.path(), "sec");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\
             [[maintainers]]\nid = \"sec\"\nrole = \"security\"\npubkey = \"{sec_pub}\"\n"
        ),
    )
    .unwrap();
    let lock = compute_policy_lock(
        &ws,
        &PolicyControls::from_template_and_preset(
            PolicyTemplateKind::Startup,
            Some(cortex_core::policy_ratchet::ConstitutionPreset::Minimal),
        ),
        &[],
    )
    .unwrap();
    write_policy_lock_nofollow(&ws, &lock).unwrap();

    // Base shareable ADR.
    let (base_doc, _, _) = stamp_markdown_document_with_sig(
        "---\nuid: ADR-7001\ntitle: Offline Base Architecture\nsensitivity: shareable\nreversibility: one_way_door\n---\n\nAlways verify offline signatures.\n",
        "docs/adr/ADR-7001.md",
        now,
        Some("sec"),
        Some(&sec_k),
    )
    .unwrap();
    // Local-only amending ADR — MUST NEVER leak into offline fallback OR `adr site`!
    let (secret_amender, _, _) = stamp_markdown_document_with_sig(
        "---\nuid: ADR-7002\ntitle: SECRET_OFFLINE_AMENDER\nsensitivity: local_only\nreversibility: two_way_door\namends:\n  - ADR-7001\n---\n\nConfidential internal override.\n",
        "docs/adr/ADR-7002.md",
        now,
        Some("sec"),
        Some(&sec_k),
    )
    .unwrap();
    fs::write(ws.join("docs/adr/ADR-7001.md"), &base_doc).unwrap();
    fs::write(ws.join("docs/adr/ADR-7002.md"), &secret_amender).unwrap();

    // Turn 1 offline deduped recall: emits ADR-7001 with NO secret amender leak.
    let sid = format!("offline-amend-sess-{}", std::process::id());
    let o1 = build_stateless_offline_xml_fallback_deduped(&ws, "offline base architecture signatures", Some(&sid));
    let StatelessFallbackOutcome::Emit(xml1) = o1 else {
        panic!("expected Emit on turn 1, got {o1:?}");
    };
    assert!(xml1.contains("ADR-7001"));
    assert!(!xml1.contains("ADR-7002") && !xml1.contains("SECRET_OFFLINE_AMENDER"));

    // Turn 2 identical -> dedup suppressed.
    let o2 = build_stateless_offline_xml_fallback_deduped(&ws, "offline base architecture signatures", Some(&sid));
    assert_eq!(o2, StatelessFallbackOutcome::AlreadyEmittedForSession);

    // Seal a new shareable amending ADR (`ADR-7003`) -> MUST invalidate offline dedup & surface `amended_by`!
    let (pub_amender, _, _) = stamp_markdown_document_with_sig(
        "---\nuid: ADR-7003\ntitle: Public Offline Clarification\nsensitivity: shareable\nreversibility: two_way_door\namends:\n  - ADR-7001\n---\n\nClarify key rotation window.\n",
        "docs/adr/ADR-7003.md",
        "2026-12-22T12:05:00Z",
        Some("sec"),
        Some(&sec_k),
    )
    .unwrap();
    fs::write(ws.join("docs/adr/ADR-7003.md"), &pub_amender).unwrap();

    let o3 = build_stateless_offline_xml_fallback_deduped(&ws, "offline base architecture signatures", Some(&sid));
    let StatelessFallbackOutcome::Emit(xml3) = o3 else {
        panic!("expected offline dedup invalidation when new amending ADR is sealed, got {o3:?}");
    };
    assert!(
        xml3.contains("amended_by=\"ADR-7003"),
        "offline fallback must surface shareable amended_by: {xml3}"
    );
    assert!(!xml3.contains("ADR-7002") && !xml3.contains("SECRET_OFFLINE_AMENDER"));

    // Also test non-deduped offline fallback.
    let plain = build_stateless_offline_xml_fallback(&ws, "offline base architecture signatures").unwrap();
    assert!(plain.contains("amended_by=\"ADR-7003"));

    // `cortex adr site`: emits `AMENDS` edge for `ADR-7003 -> ADR-7001`, renders badges, and excludes `ADR-7002`!
    let site_out = ws.join("portal");
    let empty_site_db = tmp.path().join("site_empty.sqlite");
    let _ = CortexEngine::open(&empty_site_db, None, None, None, 1).unwrap();
    let rc = run_adr_site_cli_impl(site_out.clone(), Some(ws), Some(empty_site_db), false);
    assert_eq!(rc, ExitCode::from(EXIT_OK));
    let html = fs::read_to_string(site_out.join("index.html")).unwrap();
    let json_txt = fs::read_to_string(site_out.join("portal-data.json")).unwrap();
    assert!(html.contains("Amended by: ADR-7003"), "missing Amended by badge in HTML");
    assert!(html.contains("Amends: ADR-7001"), "missing Amends badge in HTML");
    assert!(!html.contains("ADR-7002") && !json_txt.contains("ADR-7002"));
    assert!(!html.contains("SECRET_OFFLINE_AMENDER") && !json_txt.contains("SECRET_OFFLINE_AMENDER"));
}

#[test]
fn adr_sync_epistemic_meta_only_restamp_preserves_node_valid_from_and_blocks_without_flag() {
    let tmp = TempDir::new("meta-only-restamp");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    assert!(
        Command::new("git")
            .current_dir(&ws)
            .args(["init", "-q", "-b", "main"])
            .status()
            .unwrap()
            .success()
    );
    let db = tmp.path().join("cortex.sqlite");
    let ns = resolve_workspace_namespace(&ws, None);
    let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();

    let adr_path = ws.join("docs/adr/ADR-8001.md");
    let (v1, _, _) = stamp_markdown_document(
        "---\nuid: ADR-8001\ntitle: Stable Core Decision\nsensitivity: shareable\nassumptions:\n  - \"Single writer pool\"\n---\n\nKeep single writer pool.\n",
        "docs/adr/ADR-8001.md",
        "2026-12-22T10:00:00Z",
    )
    .unwrap();
    fs::write(&adr_path, &v1).unwrap();
    sync_and_approve_locally_stamped_adr_with_options(
        &engine,
        &adr_path,
        "ADR-8001",
        &ns,
        "2026-12-22T10:00:00Z",
        false,
    )
    .unwrap();

    let (orig_valid_from, orig_rev_seq) = {
        let conn = engine.cortex_pool().acquire().unwrap();
        let n = get_node_by_namespace_and_uid(&conn, &ns, "ADR-8001").unwrap().unwrap();
        (n.valid_from, n.rev_seq)
    };

    // Modify ONLY `assumptions` (core title/body/reversibility/sensitivity untouched) and re-stamp.
    let (v2, _, _) = stamp_markdown_document(
        "---\nuid: ADR-8001\ntitle: Stable Core Decision\nsensitivity: shareable\nassumptions:\n  - \"Single writer pool\"\n  - \"WAL mode enabled\"\n---\n\nKeep single writer pool.\n",
        "docs/adr/ADR-8001.md",
        "2026-12-22T11:00:00Z",
    )
    .unwrap();
    fs::write(&adr_path, &v2).unwrap();

    // Without `--allow-restamp`, editing existing `adr_epistemic_meta` fails closed with `ADR_UID_COLLISION:`!
    let err = sync_and_approve_locally_stamped_adr_with_options(
        &engine,
        &adr_path,
        "ADR-8001",
        &ns,
        "2026-12-22T11:00:00Z",
        false,
    )
    .expect_err("epistemic meta edit without --allow-restamp must fail");
    assert!(err.contains("ADR_UID_COLLISION:"), "{err}");

    // With `--allow-restamp`, updates `adr_epistemic_meta` WITHOUT mutating `nodes.valid_from` or `nodes.rev_seq`!
    sync_and_approve_locally_stamped_adr_with_options(
        &engine,
        &adr_path,
        "ADR-8001",
        &ns,
        "2026-12-22T11:00:00Z",
        true,
    )
    .unwrap();

    let conn = engine.cortex_pool().acquire().unwrap();
    let after_node = get_node_by_namespace_and_uid(&conn, &ns, "ADR-8001").unwrap().unwrap();
    assert_eq!(after_node.valid_from, orig_valid_from, "meta-only restamp must not mutate nodes.valid_from");
    assert_eq!(after_node.rev_seq, orig_rev_seq, "meta-only restamp must not bump nodes.rev_seq");
    let meta = get_adr_epistemic_meta(&conn, &ns, "ADR-8001").unwrap().unwrap();
    assert_eq!(meta.assumptions, vec!["Single writer pool", "WAL mode enabled"]);

    // Clip block scalar (`|`) trailing newline in frontmatter must NOT trigger false `ADR_UID_COLLISION`
    // on idempotent re-sync without `--allow-restamp`!
    let clip_adr_path = ws.join("docs/adr/ADR-8002.md");
    let (clip_doc, _, _) = stamp_markdown_document(
        "---\nuid: ADR-8002\ntitle: Block Scalar Stability\nsensitivity: shareable\nassumptions:\n  - |\n    Single writer pool\n---\n\nKeep block scalars stable.\n",
        "docs/adr/ADR-8002.md",
        "2026-12-22T11:10:00Z",
    )
    .unwrap();
    fs::write(&clip_adr_path, &clip_doc).unwrap();
    sync_and_approve_locally_stamped_adr_with_options(
        &engine,
        &clip_adr_path,
        "ADR-8002",
        &ns,
        "2026-12-22T11:10:00Z",
        false,
    )
    .unwrap();
    sync_and_approve_locally_stamped_adr_with_options(
        &engine,
        &clip_adr_path,
        "ADR-8002",
        &ns,
        "2026-12-22T11:11:00Z",
        false,
    )
    .expect("idempotent re-sync with clip block scalar must succeed without --allow-restamp");

    // Solo `amends:` + `cortex_bound_blake3:` strip attack in `adr_sync`:
    // 1. Sync `ADR-8003` amending `ADR-8001` (with empty epistemic meta lists).
    let amend_path = ws.join("docs/adr/ADR-8003.md");
    let (amend_v1, _, _) = stamp_markdown_document(
        "---\nuid: ADR-8003\ntitle: Narrow Pool Clarification\nsensitivity: shareable\namends:\n  - ADR-8001\n---\n\nClarify pool busy timeout.\n",
        "docs/adr/ADR-8003.md",
        "2026-12-22T11:20:00Z",
    )
    .unwrap();
    fs::write(&amend_path, &amend_v1).unwrap();
    sync_and_approve_locally_stamped_adr_with_options(
        &engine,
        &amend_path,
        "ADR-8003",
        &ns,
        "2026-12-22T11:20:00Z",
        false,
    )
    .unwrap();
    // 2. Strip BOTH `amends:` and `cortex_bound_blake3:` without re-stamping!
    let stripped: String = amend_v1
        .lines()
        .filter(|l| {
            !l.starts_with("amends:")
                && !l.trim_start().starts_with("- ADR-8001")
                && !l.starts_with("cortex_bound_blake3:")
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&amend_path, &stripped).unwrap();
    let strip_err = sync_and_approve_locally_stamped_adr_with_options(
        &engine,
        &amend_path,
        "ADR-8003",
        &ns,
        "2026-12-22T11:25:00Z",
        false,
    )
    .expect_err("stripping amends: + cortex_bound_blake3: must fail closed without --allow-restamp");
    assert!(strip_err.contains("ADR_UID_COLLISION:"), "{strip_err}");
}

#[test]
fn negative_matrix_tags_reverse_supersedes_admin_h12_dst_missing_and_site_solo_guard() {
    let tmp = TempDir::new("neg-matrix");

    // 1. YAML tag smuggling (`!x` / `!!str`) fails closed during `stamp_markdown_document`.
    let tagged_adr = "---\nuid: ADR-9101\ntitle: Tagged Smuggle\nexclude_path_globs: [!x \"**\"]\n---\n\nBody.\n";
    assert!(
        stamp_markdown_document(tagged_adr, "docs/adr/ADR-9101.md", "2026-12-22T12:00:00Z").is_err(),
        "stamp_markdown_document must reject YAML tags (!x)"
    );

    // 2. Reverse-direction `dst.supersedes.contains(src)` blocks `AMENDS` in BOTH `stateless_fallback` and `adr site`!
    let ws = tmp.path().join("ws-rev");
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    let (k, k_pub) = gen_key(tmp.path(), "lead");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!("version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n[[maintainers]]\nid = \"lead\"\nrole = \"lead\"\npubkey = \"{k_pub}\"\n"),
    )
    .unwrap();
    let lock = compute_policy_lock(
        &ws,
        &PolicyControls::from_template_and_preset(
            PolicyTemplateKind::Startup,
            Some(cortex_core::policy_ratchet::ConstitutionPreset::Minimal),
        ),
        &[],
    )
    .unwrap();
    write_policy_lock_nofollow(&ws, &lock).unwrap();

    // `ADR-9201` declares `amends: [ADR-9202]`, while `ADR-9202` declares `supersedes: [ADR-9201]`!
    let (a1, _, _) = stamp_markdown_document_with_sig(
        "---\nuid: ADR-9201\ntitle: Earlier Protocol\nsensitivity: shareable\namends:\n  - ADR-9202\n---\n\nUse protocol v1.\n",
        "docs/adr/ADR-9201.md",
        "2026-12-22T12:00:00Z",
        Some("lead"),
        Some(&k),
    )
    .unwrap();
    let (a2, _, _) = stamp_markdown_document_with_sig(
        "---\nuid: ADR-9202\ntitle: Replacement Protocol\nsensitivity: shareable\nsupersedes:\n  - ADR-9201\n---\n\nUse protocol v2.\n",
        "docs/adr/ADR-9202.md",
        "2026-12-22T12:01:00Z",
        Some("lead"),
        Some(&k),
    )
    .unwrap();
    fs::write(ws.join("docs/adr/ADR-9201.md"), &a1).unwrap();
    fs::write(ws.join("docs/adr/ADR-9202.md"), &a2).unwrap();

    let offline_xml = build_stateless_offline_xml_fallback(&ws, "protocol replacement").unwrap();
    assert!(
        !offline_xml.contains("amended_by="),
        "reverse supersedes (dst supersedes src) must suppress amended_by in offline fallback: {offline_xml}"
    );
    let site_rev = ws.join("portal");
    let rev_empty_db = tmp.path().join("rev_empty.sqlite");
    let _ = CortexEngine::open(&rev_empty_db, None, None, None, 1).unwrap();
    assert_eq!(
        run_adr_site_cli_impl(site_rev.clone(), Some(ws.clone()), Some(rev_empty_db), false),
        ExitCode::from(EXIT_OK)
    );
    let portal_json = fs::read_to_string(site_rev.join("portal-data.json")).unwrap();
    assert!(
        !portal_json.contains("\"relation\": \"AMENDS\"") && !portal_json.contains("\"relation\":\"AMENDS\""),
        "reverse supersedes must suppress AMENDS edge in adr site: {portal_json}"
    );

    // 3. `cortex-admin`: `dst_uid = local_only` (with `shareable` `src_uid`) AND missing-node `LEFT JOIN NULL`
    //    MUST BOTH fail closed under `exclude_local_only = true`!
    let admin_db = tmp.path().join("admin_h12.sqlite");
    let ns_adm = "ws:admin-h12";
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "adm".into(),
    };
    {
        let eng = CortexEngine::open(&admin_db, None, None, None, 2).unwrap();
        eng.insert_node_attested(
            &NewNode {
                uid: "ADR-PUB-SRC".into(),
                namespace: ns_adm.into(),
                node_type: NodeType::Decision,
                title: "Public Source".into(),
                body: "Public body.".into(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-12-22T10:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(90),
                created_at: "2026-12-22T10:00:00Z".into(),
            },
            &att,
        )
        .unwrap();
        eng.insert_node_attested(
            &NewNode {
                uid: "ADR-LOC-DST".into(),
                namespace: ns_adm.into(),
                node_type: NodeType::Decision,
                title: "Secret Target".into(),
                body: "Secret body.".into(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-12-22T10:01:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(90),
                created_at: "2026-12-22T10:01:00Z".into(),
            },
            &att,
        )
        .unwrap();
        let conn = eng.cortex_pool().acquire().unwrap();
        // Shareable src -> local_only dst
        upsert_adr_amendment_active(
            &conn,
            ns_adm,
            "ADR-PUB-SRC",
            "ADR-LOC-DST",
            AdrAmendmentOrigin::CliDb,
            "2026-12-22T10:05:00Z",
            "DST_LOCAL_REASON",
        )
        .unwrap();
        soft_deprecate_adr_amendment(
            &conn,
            ns_adm,
            "ADR-PUB-SRC",
            "ADR-LOC-DST",
            "2026-12-22T10:06:00Z",
            "DST_LOCAL_ARCHIVE",
        )
        .unwrap();
        // Shareable src -> missing dst node: FK rejects live insert, AND an orphan audit row
        // in `adr_amendment_revisions` still fails closed (`LEFT JOIN NULL` -> hidden under cloud_llm)!
        assert!(
            upsert_adr_amendment_active(
                &conn,
                ns_adm,
                "ADR-PUB-SRC",
                "ADR-GHOST-DST",
                AdrAmendmentOrigin::CliDb,
                "2026-12-22T10:07:00Z",
                "GHOST_REASON",
            )
            .is_err(),
            "Schema v6 FK must reject live amendment to nonexistent dst node"
        );
        // Simulate an imported/legacy orphan audit row (FK off on raw SQLite handle) to prove
        // `cortex-admin` STILL fails closed on `LEFT JOIN NULL` under non-`strictly_local` egress!
        let raw_conn = rusqlite::Connection::open(&admin_db).unwrap();
        raw_conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        raw_conn
            .execute(
                "INSERT INTO adr_amendment_revisions (
                     namespace, src_uid, dst_uid, rev_seq, origin, stage_status,
                     wal_seq, valid_from, valid_until, change_reason, archived_at
                 ) VALUES (?1, ?2, ?3, 1, 'cli_db', 'ACTIVE', 999, '2026-12-22T10:07:00Z',
                           '2026-12-22T10:08:00Z', 'GHOST_ARCHIVE', '2026-12-22T10:08:00Z')",
                rusqlite::params![ns_adm, "ADR-PUB-SRC", "ADR-GHOST-DST"],
            )
            .unwrap();
    }
    let store = AdminReadStore::open(&admin_db, None, None).unwrap();
    let cloud_revs = store
        .list_entity_revisions_for_namespace(Some(ns_adm), Some("ADR-PUB-SRC"), true, 50)
        .unwrap();
    assert!(
        cloud_revs.is_empty(),
        "H12 must hide amendment revisions when dst is local_only OR missing: {cloud_revs:?}"
    );
    let local_revs = store
        .list_entity_revisions_for_namespace(Some(ns_adm), Some("ADR-PUB-SRC"), false, 50)
        .unwrap();
    assert_eq!(local_revs.len(), 2, "strictly_local should see both archived revisions");

    // 4. `adr site` solo Unbounded-Frontmatter Guard: tampered solo ADR with stripped
    //    `cortex_bound_blake3` + `exclude_path_globs` MUST be blocked (and NOT resurrected from SQLite)!
    let ws_solo = tmp.path().join("ws-solo-site");
    fs::create_dir_all(ws_solo.join("docs/adr")).unwrap();
    let solo_db = tmp.path().join("solo_site.sqlite");
    let solo_ns = resolve_workspace_namespace(&ws_solo, None);
    let (solo_ok, _, _) = stamp_markdown_document(
        "---\nuid: ADR-9301\ntitle: Solo Protected\nsensitivity: shareable\nexclude_path_globs:\n  - \"legacy/**\"\n---\n\nProtected solo rule.\n",
        "docs/adr/ADR-9301.md",
        "2026-12-22T12:00:00Z",
    )
    .unwrap();
    fs::write(ws_solo.join("docs/adr/ADR-9301.md"), &solo_ok).unwrap();
    {
        let eng = CortexEngine::open(&solo_db, None, None, None, 2).unwrap();
        sync_and_approve_locally_stamped_adr_with_options(
            &eng,
            &ws_solo.join("docs/adr/ADR-9301.md"),
            "ADR-9301",
            &solo_ns,
            "2026-12-22T12:00:00Z",
            false,
        )
        .unwrap();
    }
    // Strip `cortex_bound_blake3` on disk while leaving `exclude_path_globs`!
    let solo_tampered: String = solo_ok
        .lines()
        .filter(|l| !l.starts_with("cortex_bound_blake3:"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(ws_solo.join("docs/adr/ADR-9301.md"), &solo_tampered).unwrap();
    let site_solo_out = ws_solo.join("portal");
    assert_eq!(
        run_adr_site_cli_impl(
            site_solo_out.clone(),
            Some(ws_solo),
            Some(solo_db),
            false,
        ),
        ExitCode::from(EXIT_OK)
    );
    let solo_json = fs::read_to_string(site_solo_out.join("portal-data.json")).unwrap();
    assert!(
        !solo_json.contains("\"epistemic_status\": \"HUMAN_VERIFIED\"")
            && !solo_json.contains("\"epistemic_status\":\"HUMAN_VERIFIED\""),
        "tampered solo ADR with stripped cortex_bound_blake3 must NOT be emitted as HUMAN_VERIFIED or resurrected from SQLite: {solo_json}"
    );
}
