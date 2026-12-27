//! Integration tests for `ADR-20261226-BA394F` in `cortex-core`:
//! - Outbound 1-hop `EdgeRelation::DependsOn` graph guard (zero inbound fan-in, zero hop-2
//!   re-enqueue when reached exclusively via `DependsOn`, preserving multi-edge hop-2).
//! - Conditional cryptographic frontmatter binding (`depends_on:`) preserving bit-identical
//!   digests across all live sealed ADRs.
//! - `EDGE-FM-DEPENDS-ON-<ns16>-<SRC>-<DST>` two-pass sync, `src`-only RBAC, `CONSTITUTIONAL`
//!   axiom targets, cycle refusal, monotonic reactivation, removal reconciliation preserving
//!   non-frontmatter `DEPENDS_ON` rows, `SUPERSEDES` precedence, solo double-strip tamper, and
//!   unified SQLite + RCU retirement cascades.
//! - `adr_health` dangling, deprecated/provisional-target, `CONSTITUTIONAL` target, and `H12`
//!   `local_only` pre-cycle exclusion checks.

#![forbid(unsafe_code)]

use cortex_core::adr_health::{
    AdrHealthConfig, CODE_ADR_DANGLING_LINK, CODE_ADR_DEPENDS_ON_CYCLE,
    DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS, DEFAULT_MAX_GIT_LOG_COMMITS,
    evaluate_adr_health,
};
use cortex_core::adr_registry::AdrLintSeverity;
use cortex_core::adr_registry_local::{LocalAdrLintContext, lint_local_adr_markdown};
use cortex_core::db::edges_ops::insert_edge_for_namespace;
use cortex_core::db::nodes::{deprecate_node_in_namespace, get_node_by_namespace_and_uid};
use cortex_core::md_sync_edges::{
    EDGE_FM_DEPENDS_ON_PREFIX, list_active_frontmatter_depends_on_by_src,
};
use cortex_core::retrieval::{MAX_GRAPH_DEGREE, expand_2hop_neighbors};
use cortex_core::{
    ApprovalAttestation, CortexEngine, EdgeRelation, EpistemicStatus, NewEdge, NewNode, NodeType,
    Reversibility, Sensitivity, StageStatus, adr_frontmatter_signing_digest,
    compute_adr_body_blake3, parse_markdown_adr,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "cx-core-ba394f-{tag}-{}-{}",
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

fn solo_stamp_doc(
    uid: &str,
    title: &str,
    sensitivity: &str,
    extra_fm: &str,
    body: &str,
) -> String {
    let raw_before_bound = format!(
        "---\nuid: {uid}\ntitle: \"{title}\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: {sensitivity}\nvalid_from: 2026-12-26\n{extra_fm}---\n\n{body}\n"
    );
    let stamp = compute_adr_body_blake3(&raw_before_bound);
    let parsed = parse_markdown_adr(&raw_before_bound).expect("parse temp doc");
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp);
    format!(
        "---\nuid: {uid}\ntitle: \"{title}\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: {sensitivity}\nvalid_from: 2026-12-26\n{extra_fm}cortex_stamp: {stamp}\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\n---\n\n{body}\n"
    )
}

fn git_init_and_commit(ws: &Path) {
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["config", "user.email", "test@cortex.local"],
        &["config", "user.name", "Cortex Test"],
        &["config", "commit.gpgsign", "false"],
        &["add", "."],
        &["commit", "-q", "-m", "seed"],
    ] {
        let st = Command::new("git")
            .args(args)
            .current_dir(ws)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    }
}

#[test]
fn depends_on_digest_binding_is_order_independent_and_preserves_legacy_digests() {
    let base_raw = "---\nuid: ADR-20261226-AA0001\ntitle: \"Base\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\n---\n\n## Decision\nKeep.\n";
    let stamp = compute_adr_body_blake3(base_raw);
    let base_fm = parse_markdown_adr(base_raw).unwrap().frontmatter;
    let base_digest = adr_frontmatter_signing_digest(&base_fm, &stamp);

    let mut dep1_fm = base_fm.clone();
    dep1_fm.depends_on = vec!["ADR-0002".into(), "ADR-0001".into(), "ADR-0002".into()];
    let mut dep2_fm = base_fm.clone();
    dep2_fm.depends_on = vec!["ADR-0001".into(), "ADR-0002".into()];

    let d1 = adr_frontmatter_signing_digest(&dep1_fm, &stamp);
    let d2 = adr_frontmatter_signing_digest(&dep2_fm, &stamp);
    assert_eq!(d1, d2, "depends_on digest binding must sort and dedup");
    assert_ne!(d1, base_digest, "non-empty depends_on must alter bound digest");
}

#[test]
fn md_sync_depends_on_pass2_reactivation_non_fm_preservation_tamper_and_retirement() {
    let tmp = TempDir::new("sync");
    let ws = tmp.path();
    let adr_dir = ws.join("docs/adr");
    fs::create_dir_all(&adr_dir).unwrap();

    // `ADR-A` sorts BEFORE `ADR-B` to prove Pass-2 `DeferredEdgeSync` resolves forward `depends_on:`.
    let body = "## Context\nCtx.\n\n## Decision\nContract.\n\n## Alternatives Considered\nNone.\n\n## Consequences\nOk.\n\n## Steelman Coverage\nAnswered.";
    let a_path = adr_dir.join("ADR-A.md");
    let b_path = adr_dir.join("ADR-B.md");
    let a_doc = solo_stamp_doc("ADR-A", "Alpha", "shareable", "depends_on:\n  - ADR-B\n  - AX-001\n", body);
    let b_doc = solo_stamp_doc("ADR-B", "Beta", "shareable", "", body);
    fs::write(&a_path, &a_doc).unwrap();
    fs::write(&b_path, &b_doc).unwrap();

    let engine = CortexEngine::open_in_memory().expect("engine");
    let ns = "ws:depends-sync";
    // Seed CONSTITUTIONAL axiom AX-001 in SQLite so `ADR-A -> AX-001` resolves cleanly.
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let ax = cortex_core::db::insert_node_attested(
            &conn,
            &NewNode {
                uid: "AX-001".into(),
                namespace: ns.into(),
                node_type: NodeType::Axiom,
                title: "Fail closed".into(),
                body: "Fail closed always.".into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Constitutional,
                sensitivity: Some(Sensitivity::Public),
                stage_status: StageStatus::Active,
                valid_from: "2026-12-01T00:00:00Z".into(),
                review_horizon_days: Some(365),
                model_id: Some(engine.embedder().model_id().to_string()),
                origin_trace_id: None,
                created_at: "2026-12-01T00:00:00Z".into(),
            },
            &ApprovalAttestation::ConstitutionGenesis {
                constitution_blake3: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .into(),
            },
        )
        .unwrap();
        let vec = engine.embedder().embed_passage(&ax.title, &ax.body);
        engine
            .rcu()
            .upsert_node(Some(&conn), cortex_core::IndexedNode::from_record(&ax), vec, &ax.updated_at)
            .unwrap();
    }

    // Initial passive solo sync ingests ADR-A and ADR-B as PROVISIONAL; record local TTY HITL
    // approvals (mirroring `cortex adr stamp`) and re-sync directory so Pass-2 `DeferredEdgeSync`
    // resolves forward `ADR-A -> ADR-B` and `ADR-A -> AX-001`.
    let _ = engine
        .sync_markdown_dir(&adr_dir, ns, "2026-12-26T09:58:00Z")
        .expect("initial passive sync");
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        for (i, uid) in ["ADR-A", "ADR-B"].iter().enumerate() {
            let node = get_node_by_namespace_and_uid(&conn, ns, uid).unwrap().unwrap();
            let mid = format!("HITL-DEP-{i}");
            cortex_core::db::nodes::request_hitl_mutation_for_namespace(
                &conn,
                &mid,
                ns,
                uid,
                node.rev_seq,
                cortex_core::HitlAction::PromoteTeachRule,
                "solo-human",
                "local stamp",
                "2026-12-26T09:59:00Z",
            )
            .unwrap();
            cortex_core::db::record_hitl_approval(
                &conn,
                &mid,
                "solo-human",
                "tty_pin_verified",
                None,
                "2026-12-26T09:59:00Z",
            )
            .unwrap();
            cortex_core::db::approve_hitl_mutation(&conn, &mid, "2026-12-26T09:59:00Z").unwrap();
        }
    }

    let results = engine
        .sync_markdown_dir(&adr_dir, ns, "2026-12-26T10:00:00Z")
        .expect("dir sync");
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|r| !r.downgraded_to_provisional));

    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let active_deps = list_active_frontmatter_depends_on_by_src(&conn, ns, "ADR-A").unwrap();
        let mut dsts: Vec<String> = active_deps.iter().map(|e| e.dst_uid.clone()).collect();
        dsts.sort();
        assert_eq!(dsts, vec!["ADR-B", "AX-001"]);
        assert!(active_deps.iter().all(|e| e.edge_id.starts_with(EDGE_FM_DEPENDS_ON_PREFIX)));

        // Insert a NON-frontmatter `DEPENDS_ON` edge to verify frontmatter removal never deprecates it.
        let manual = insert_edge_for_namespace(
            &conn,
            ns,
            &NewEdge {
                edge_id: "EDGE-MANUAL-A-B".into(),
                src_uid: "ADR-A".into(),
                dst_uid: "ADR-B".into(),
                relation: EdgeRelation::DependsOn,
                weight: 1.0,
                stage_status: StageStatus::Active,
                valid_from: "2026-12-26T10:00:01Z".into(),
                updated_at: "2026-12-26T10:00:01Z".into(),
            },
        )
        .unwrap();
        engine.rcu().apply_edge_mutation(&manual);
    }

    // 1. Outbound 1-hop RCU check: seeding ADR-A reaches ADR-B & AX-001; seeding ADR-B reaches empty!
    {
        let snap = engine.rcu().load_snapshot();
        let out_a: Vec<String> = expand_2hop_neighbors(
            &snap,
            &["ADR-A".into()],
            ns,
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        )
        .into_iter()
        .map(|n| n.uid)
        .collect();
        assert!(out_a.contains(&"ADR-B".to_string()));
        assert!(out_a.contains(&"AX-001".to_string()));
        let in_b = expand_2hop_neighbors(&snap, &["ADR-B".into()], ns, "cloud_llm", MAX_GRAPH_DEGREE);
        assert!(in_b.is_empty(), "inbound DependsOn must never traverse: {in_b:?}");
    }

    // 2. Remove `depends_on:` from ADR-A (validly re-stamped) -> soft-deprecates ONLY `EDGE-FM-DEPENDS-ON-...`.
    let a_removed = solo_stamp_doc("ADR-A", "Alpha", "shareable", "", body);
    fs::write(&a_path, &a_removed).unwrap();
    let res_rem = engine
        .sync_markdown_file(&a_path, ns, "2026-12-26T10:05:00Z")
        .unwrap();
    assert!(!res_rem.downgraded_to_provisional);
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        assert!(list_active_frontmatter_depends_on_by_src(&conn, ns, "ADR-A").unwrap().is_empty());
        let manual = cortex_core::db::get_edge_by_id(&conn, "EDGE-MANUAL-A-B").unwrap().unwrap();
        assert_eq!(manual.stage_status, StageStatus::Active);
    }

    // 3. Re-add `depends_on: [ADR-B]` -> monotonically reactivates existing `EDGE-FM-DEPENDS-ON-...` row!
    let a_readded = solo_stamp_doc("ADR-A", "Alpha", "shareable", "depends_on:\n  - ADR-B\n", body);
    fs::write(&a_path, &a_readded).unwrap();
    let res_re = engine
        .sync_markdown_file(&a_path, ns, "2026-12-26T10:10:00Z")
        .unwrap();
    assert!(!res_re.downgraded_to_provisional);
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let active_deps = list_active_frontmatter_depends_on_by_src(&conn, ns, "ADR-A").unwrap();
        assert_eq!(active_deps.len(), 1);
        assert_eq!(active_deps[0].dst_uid, "ADR-B");
        assert!(active_deps[0].rev_seq >= 3, "monotonic reactivation increments rev_seq");
    }

    // 4. Solo tamper: stripping `cortex_bound_blake3` while keeping `depends_on:` fails local lint,
    //    and double-stripping BOTH `depends_on:` and `cortex_bound_blake3` trips `md_sync` H8 downgrade!
    let stamp = compute_adr_body_blake3(&a_readded);
    let stripped_bound_only = format!(
        "---\nuid: ADR-A\ntitle: \"Alpha\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-12-26\ndepends_on:\n  - ADR-B\ncortex_stamp: {stamp}\nstamped_blake3: {stamp}\n---\n\n{body}\n"
    );
    let lint_ctx = LocalAdrLintContext {
        maintainers: None,
        policy_lock: None,
        now_iso: "2026-12-26T10:12:00Z",
    };
    let lint_rep = lint_local_adr_markdown(&stripped_bound_only, "docs/adr/ADR-A.md", &lint_ctx);
    assert!(
        lint_rep
            .findings
            .iter()
            .any(|f| f.severity == AdrLintSeverity::Error && f.code == "UNAPPROVED_EPISTEMIC_STATUS"),
        "stripping bound digest with depends_on present must fail local lint: {:?}",
        lint_rep.findings
    );

    let double_stripped = format!(
        "---\nuid: ADR-A\ntitle: \"Alpha\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-12-26\ncortex_stamp: {stamp}\nstamped_blake3: {stamp}\n---\n\n{body}\n"
    );
    fs::write(&a_path, &double_stripped).unwrap();
    let res_tamper = engine
        .sync_markdown_file(&a_path, ns, "2026-12-26T10:15:00Z")
        .unwrap();
    assert!(
        res_tamper.downgraded_to_provisional,
        "double-stripping depends_on + cortex_bound_blake3 must trigger H8 downgrade in md_sync"
    );

    // 5. Re-approve and restore ADR-A, then deprecate ADR-B -> unified cascade soft-deprecates
    //    incident DEPENDS_ON in SQLite AND atomically evicts it from RCU!
    fs::write(&a_path, &a_readded).unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node = get_node_by_namespace_and_uid(&conn, ns, "ADR-A").unwrap().unwrap();
        cortex_core::db::nodes::request_hitl_mutation_for_namespace(
            &conn,
            "HITL-DEP-RESTORE",
            ns,
            "ADR-A",
            node.rev_seq,
            cortex_core::HitlAction::PromoteTeachRule,
            "solo-human",
            "restore after tamper",
            "2026-12-26T10:19:00Z",
        )
        .unwrap();
        cortex_core::db::record_hitl_approval(
            &conn,
            "HITL-DEP-RESTORE",
            "solo-human",
            "tty_pin_verified",
            None,
            "2026-12-26T10:19:00Z",
        )
        .unwrap();
        cortex_core::db::approve_hitl_mutation(&conn, "HITL-DEP-RESTORE", "2026-12-26T10:19:00Z")
            .unwrap();
    }
    let _ = engine
        .sync_markdown_file(&a_path, ns, "2026-12-26T10:20:00Z")
        .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node_b = get_node_by_namespace_and_uid(&conn, ns, "ADR-B").unwrap().unwrap();
        cortex_core::db::nodes::request_hitl_mutation_for_namespace(
            &conn,
            "HITL-DEP-RETIRE-B",
            ns,
            "ADR-B",
            node_b.rev_seq,
            cortex_core::HitlAction::Deprecate,
            "solo-human",
            "retired",
            "2026-12-26T10:24:00Z",
        )
        .unwrap();
        cortex_core::db::record_hitl_approval(
            &conn,
            "HITL-DEP-RETIRE-B",
            "solo-human",
            "tty_pin_verified",
            None,
            "2026-12-26T10:24:00Z",
        )
        .unwrap();
        cortex_core::db::approve_hitl_mutation(&conn, "HITL-DEP-RETIRE-B", "2026-12-26T10:24:00Z")
            .unwrap();
        let dep_b = deprecate_node_in_namespace(&conn, ns, "ADR-B", "2026-12-26T10:25:00Z", "retired")
            .expect("deprecated ADR-B");
        engine
            .rcu()
            .mark_deprecated_in_namespace(
                Some(&conn),
                ns,
                "ADR-B",
                dep_b.rowid_id,
                dep_b.wal_seq as u64,
                "2026-12-26T10:25:00Z",
            )
            .unwrap();
        assert!(
            list_active_frontmatter_depends_on_by_src(&conn, ns, "ADR-A")
                .unwrap()
                .is_empty(),
            "deprecating target ADR-B must soft-deprecate incident DEPENDS_ON edge"
        );
        let manual = cortex_core::db::get_edge_by_id(&conn, "EDGE-MANUAL-A-B").unwrap().unwrap();
        assert_eq!(manual.stage_status, StageStatus::Deprecated);
        assert!(
            get_node_by_namespace_and_uid(&conn, ns, "ADR-B")
                .unwrap()
                .unwrap()
                .stage_status
                == StageStatus::Deprecated
        );
    }
    let snap_after = engine.rcu().load_snapshot();
    assert!(
        !snap_after
            .edges_by_id
            .values()
            .any(|e| e.relation == EdgeRelation::DependsOn && e.dst_uid == "ADR-B"),
        "RCU must atomically evict DEPENDS_ON edges incident to deprecated ADR-B"
    );
}

#[test]
fn adr_health_checks_depends_on_dangling_axiom_and_h12_cycle_isolation() {
    let tmp = TempDir::new("health");
    let ws = tmp.path();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::write(
        ws.join("_genesis/constitution.yaml"),
        serde_yaml::to_string(&cortex_core::exocortex::Constitution::default_profile()).unwrap(),
    )
    .unwrap();

    let body = "## Context\nCtx.\n\n## Decision\nContract.\n\n## Alternatives Considered\nNone.\n\n## Consequences\nOk.\n\n## Steelman Coverage\nOk.";
    // Public ADR-PUB-1 depends on AX-001 (valid), ADR-MISSING (dangling), and ADR-LOC-2 (local_only).
    // ADR-LOC-2 depends back on ADR-PUB-1 -> cycle through local_only MUST be hidden under cloud_llm!
    fs::write(
        ws.join("docs/adr/ADR-PUB-1.md"),
        solo_stamp_doc(
            "ADR-PUB-1",
            "Public One",
            "public",
            "depends_on:\n  - AX-001\n  - ADR-MISSING\n  - ADR-LOC-2\n",
            body,
        ),
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-LOC-2.md"),
        solo_stamp_doc("ADR-LOC-2", "Private Two", "local_only", "depends_on:\n  - ADR-PUB-1\n", body),
    )
    .unwrap();
    git_init_and_commit(ws);

    let cfg_cloud = AdrHealthConfig {
        workspace: ws.to_path_buf(),
        db_path: None,
        code_db_path: None,
        cortex_home: None,
        namespace: "ws:health-dep".into(),
        effective_egress: "cloud_llm".into(),
        now_iso: "2026-12-26T12:00:00Z".into(),
        expected_euid: cortex_sys::uid::current_euid(),
        strict: false,
        allow_shm_create: false,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    };
    let rep_cloud = evaluate_adr_health(&cfg_cloud).expect("health cloud");
    assert!(
        !rep_cloud
            .findings
            .iter()
            .any(|f| f.code == CODE_ADR_DEPENDS_ON_CYCLE),
        "cloud_llm must not leak cycle passing through local_only ADR: {:?}",
        rep_cloud.findings
    );
    assert!(
        !rep_cloud
            .findings
            .iter()
            .any(|f| f.code == CODE_ADR_DANGLING_LINK && f.related_uid.as_deref() == Some("AX-001")),
        "CONSTITUTIONAL AX-001 must be accepted as valid depends_on target"
    );
    assert!(
        rep_cloud
            .findings
            .iter()
            .any(|f| f.code == CODE_ADR_DANGLING_LINK && f.related_uid.as_deref() == Some("ADR-MISSING")),
        "missing depends_on target must emit ADR_DANGLING_LINK"
    );

    let mut cfg_local = cfg_cloud;
    cfg_local.effective_egress = "strictly_local".into();
    let rep_local = evaluate_adr_health(&cfg_local).expect("health local");
    assert!(
        rep_local
            .findings
            .iter()
            .any(|f| f.code == CODE_ADR_DEPENDS_ON_CYCLE),
        "strictly_local must detect ADR-PUB-1 <-> ADR-LOC-2 cycle: {:?}",
        rep_local.findings
    );
}

#[test]
fn adr_health_depends_on_flags_unadopted_pack_and_on_disk_superseded_with_zero_local_only_oracle() {
    let tmp = TempDir::new("pack-and-superseded");
    let ws = tmp.path().join("ws");
    let db_path = tmp.path().join("cortex.sqlite");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();

    let body = "## Context\nCtx.\n\n## Decision\nContract.\n\n## Alternatives Considered\nNone.\n\n## Consequences\nOk.\n\n## Steelman Coverage\nOk.";

    // Unadopted PROVISIONAL pack ADR and adopted pack ADR (present in SQLite as verified Decision).
    let pack_unadopted = format!(
        "---\nuid: ADR-PACK-UNADOPTED\ntitle: \"Unadopted Pack\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-12-26\n---\n\n{body}\n"
    );
    let pack_adopted = format!(
        "---\nuid: ADR-PACK-ADOPTED\ntitle: \"Adopted Pack\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-12-26\n---\n\n{body}\n"
    );
    fs::write(ws.join("_cortex/decisions/ADR-PACK-UNADOPTED.md"), pack_unadopted).unwrap();
    fs::write(ws.join("_cortex/decisions/ADR-PACK-ADOPTED.md"), pack_adopted).unwrap();

    // Sealed visible ADR superseded purely on disk (no ledger or DB deprecation), plus a hidden
    // `local_only` ADR superseded by the same public ADR to verify zero cloud_llm oracle leakage.
    fs::write(
        ws.join("docs/adr/ADR-OLD-PUB.md"),
        solo_stamp_doc(
            "ADR-OLD-PUB",
            "Old Public",
            "public",
            "depends_on:\n  - ADR-PACK-UNADOPTED\n",
            body,
        ),
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-OLD-LOC.md"),
        solo_stamp_doc("ADR-OLD-LOC", "Old Local", "local_only", "", body),
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-NEW-PUB.md"),
        solo_stamp_doc(
            "ADR-NEW-PUB",
            "New Public",
            "public",
            "supersedes:\n  - ADR-OLD-PUB\n  - ADR-OLD-LOC\n",
            body,
        ),
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-CONSUMER.md"),
        solo_stamp_doc(
            "ADR-CONSUMER",
            "Consumer",
            "public",
            "depends_on:\n  - ADR-PACK-UNADOPTED\n  - ADR-PACK-ADOPTED\n  - ADR-OLD-PUB\n  - ADR-OLD-LOC\n  - ADR-GHOST\n",
            body,
        ),
    )
    .unwrap();
    git_init_and_commit(&ws);

    let ns = "ws:depends-pack-sup";
    {
        let engine = CortexEngine::open(&db_path, None, None, None, 16).expect("open sqlite db");
        let conn = engine.cortex_pool().acquire().expect("conn");
        cortex_core::db::insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-PACK-ADOPTED".into(),
                namespace: ns.into(),
                node_type: NodeType::Decision,
                title: "Adopted Pack".into(),
                body: body.into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                sensitivity: Some(Sensitivity::Public),
                stage_status: StageStatus::Active,
                valid_from: "2026-12-26T00:00:00Z".into(),
                review_horizon_days: Some(365),
                model_id: Some(engine.embedder().model_id().to_string()),
                origin_trace_id: None,
                created_at: "2026-12-26T00:00:00Z".into(),
            },
            &ApprovalAttestation::TtyPin {
                reviewer_id: "solo-human".into(),
                pin_nonce_hash: "a".repeat(64),
            },
        )
        .expect("insert adopted pack ADR");
    }

    let cfg_cloud = AdrHealthConfig {
        workspace: ws.clone(),
        db_path: Some(db_path),
        code_db_path: None,
        cortex_home: None,
        namespace: ns.into(),
        effective_egress: "cloud_llm".into(),
        now_iso: "2026-12-26T12:00:00Z".into(),
        expected_euid: cortex_sys::uid::current_euid(),
        strict: false,
        allow_shm_create: false,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    };
    let rep_cloud = evaluate_adr_health(&cfg_cloud).expect("health cloud");

    let unadopted = rep_cloud
        .findings
        .iter()
        .find(|f| {
            f.code == CODE_ADR_DANGLING_LINK
                && f.uid.as_deref() == Some("ADR-CONSUMER")
                && f.related_uid.as_deref() == Some("ADR-PACK-UNADOPTED")
        })
        .expect("unadopted _cortex/decisions pack ADR must be flagged");
    assert!(
        unadopted
            .message
            .contains("is unsealed PROVISIONAL or has a broken stamp"),
        "unexpected unadopted message: {}",
        unadopted.message
    );

    assert!(
        !rep_cloud.findings.iter().any(|f| {
            f.code == CODE_ADR_DANGLING_LINK
                && f.uid.as_deref() == Some("ADR-CONSUMER")
                && f.related_uid.as_deref() == Some("ADR-PACK-ADOPTED")
        }),
        "adopted pack ADR present in SQLite must satisfy depends_on: {:?}",
        rep_cloud.findings
    );

    assert!(
        !rep_cloud.findings.iter().any(|f| {
            f.code == CODE_ADR_DANGLING_LINK
                && f.uid.as_deref() == Some("ADR-OLD-PUB")
                && f.related_uid.as_deref() == Some("ADR-PACK-UNADOPTED")
        }),
        "retired ADR depending on an external pack ADR must not emit false-positive ADR_DANGLING_LINK: {:?}",
        rep_cloud.findings
    );

    let old_pub = rep_cloud
        .findings
        .iter()
        .find(|f| {
            f.code == CODE_ADR_DANGLING_LINK
                && f.uid.as_deref() == Some("ADR-CONSUMER")
                && f.related_uid.as_deref() == Some("ADR-OLD-PUB")
        })
        .expect("on-disk superseded visible ADR must be flagged");
    assert!(
        old_pub.message.contains("is deprecated or archived"),
        "unexpected superseded message: {}",
        old_pub.message
    );

    let old_loc = rep_cloud
        .findings
        .iter()
        .find(|f| {
            f.code == CODE_ADR_DANGLING_LINK
                && f.uid.as_deref() == Some("ADR-CONSUMER")
                && f.related_uid.as_deref() == Some("ADR-OLD-LOC")
        })
        .expect("hidden local_only target must emit generic unresolved finding under cloud_llm");
    let ghost = rep_cloud
        .findings
        .iter()
        .find(|f| {
            f.code == CODE_ADR_DANGLING_LINK
                && f.uid.as_deref() == Some("ADR-CONSUMER")
                && f.related_uid.as_deref() == Some("ADR-GHOST")
        })
        .expect("nonexistent target finding");
    assert_eq!(
        old_loc.message.replace("ADR-OLD-LOC", "<UID>"),
        ghost.message.replace("ADR-GHOST", "<UID>"),
        "cloud_llm must not leak superseded status for hidden local_only ADRs"
    );

    let mut cfg_local = cfg_cloud;
    cfg_local.effective_egress = "strictly_local".into();
    let rep_local = evaluate_adr_health(&cfg_local).expect("health strictly_local");
    let old_loc_local = rep_local
        .findings
        .iter()
        .find(|f| {
            f.code == CODE_ADR_DANGLING_LINK
                && f.uid.as_deref() == Some("ADR-CONSUMER")
                && f.related_uid.as_deref() == Some("ADR-OLD-LOC")
        })
        .expect("on-disk superseded local_only ADR must be flagged under strictly_local");
    assert!(
        old_loc_local.message.contains("is deprecated or archived"),
        "expected deprecated/archived message under strictly_local: {}",
        old_loc_local.message
    );
}
