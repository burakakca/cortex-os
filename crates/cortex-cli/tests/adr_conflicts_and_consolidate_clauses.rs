//! End-to-end integration tests for active operational `CONFLICTS_WITH` edges, Git-authoritative
//! `md_sync` `amends:` precedence, `adr health` `ADR_ACTIVE_CONFLICT`, `adr site` `H12` conflict
//! badges, and daemon WAL-sync batch replay + `QueryLruCache` invalidation (`ADR-20261223-63CB25`).

#![forbid(unsafe_code)]

use cortex_cli::adr::stamp_markdown_document;
use cortex_cli::commands::adr_site_cmd::run_adr_site_cli_impl;
use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::exit_codes::EXIT_OK;
use cortex_cli::ipc::current_euid;
use cortex_cli::serve::{BackendRecallParams, CortexCoreBackend, RecallBackend};
use cortex_core::adr_health::{
    AdrHealthConfig, CODE_ADR_ACTIVE_CONFLICT, DEFAULT_CHURN_COMMIT_THRESHOLD,
    DEFAULT_CHURN_MIN_AGE_DAYS, DEFAULT_MAX_GIT_LOG_COMMITS, evaluate_adr_health,
};
use cortex_core::conflicts_ops::{
    has_active_conflicts_with_edge_between, resolve_conflict_edge_in_tx,
    upsert_conflict_edge_active_in_tx,
};
use cortex_core::{
    ApprovalAttestation, CortexEngine, EpistemicStatus, NewNode, NodeRecord, NodeType,
    PathGlobScopeMode, Reversibility, Sensitivity, StageStatus,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "cx-cli-conflicts-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join(".git")).expect("mkdir .git");
        fs::create_dir_all(p.join("docs/adr")).expect("mkdir docs/adr");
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

fn seed_verified_adr(
    eng: &CortexEngine,
    ns: &str,
    uid: &str,
    title: &str,
    body: &str,
    sens: Sensitivity,
    ts: &str,
) -> NodeRecord {
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "conflicts-int-test".into(),
    };
    eng.insert_node_attested(
        &NewNode {
            uid: uid.into(),
            namespace: ns.into(),
            node_type: NodeType::Decision,
            title: title.into(),
            body: body.into(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Some(sens),
            model_id: None,
            valid_from: ts.into(),
            origin_trace_id: None,
            review_horizon_days: Some(180),
            created_at: ts.into(),
        },
        &att,
    )
    .expect("seed verified ADR")
}

#[test]
fn md_sync_git_amends_overrides_sqlite_local_conflicts_with() {
    let tmp = TempDir::new("mdsync-amends-override");
    let ws = tmp.path();
    let db = ws.join("cortex.sqlite");
    let ns = resolve_workspace_namespace(ws, None);

    {
        let eng = CortexEngine::open(&db, None, None, None, 2).unwrap();
        let a = seed_verified_adr(
            &eng,
            &ns,
            "ADR-AM-1",
            "Primary Gateway Timeout",
            "## Decision\n\nGateway timeout is 5000ms.\n",
            Sensitivity::Shareable,
            "2026-06-01T00:00:00Z",
        );
        let b = seed_verified_adr(
            &eng,
            &ns,
            "ADR-AM-2",
            "Extended Gateway Timeout",
            "## Decision\n\nGateway timeout is 10000ms.\n",
            Sensitivity::Shareable,
            "2026-06-02T00:00:00Z",
        );
        let conn = eng.cortex_pool().acquire().unwrap();
        let _ = upsert_conflict_edge_active_in_tx(
            &conn,
            &ns,
            &a,
            &b,
            "2026-06-03T00:00:00Z",
            "active conflict",
        )
        .unwrap();
        assert!(has_active_conflicts_with_edge_between(&conn, &ns, "ADR-AM-1", "ADR-AM-2").unwrap());
    }

    // Git-authoritative `amends:` in `md_sync` soft-deprecates SQLite-local `CONFLICTS_WITH`.
    let (md_a, _, _) = stamp_markdown_document(
        "---\nuid: ADR-AM-1\ntitle: Primary Gateway Timeout\nepistemic_status: PROVISIONAL\nreversibility: one_way_door\nsensitivity: shareable\n---\n\n## Decision\n\nGateway timeout is 5000ms.\n",
        "docs/adr/ADR-AM-1.md",
        "2026-06-01T00:00:00Z",
    )
    .unwrap();
    let (md_b, _, _) = stamp_markdown_document(
        "---\nuid: ADR-AM-2\ntitle: Extended Gateway Timeout\nepistemic_status: PROVISIONAL\nreversibility: one_way_door\nsensitivity: shareable\namends:\n  - ADR-AM-1\n---\n\n## Decision\n\nGateway timeout is 10000ms.\n",
        "docs/adr/ADR-AM-2.md",
        "2026-06-02T00:00:00Z",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/ADR-AM-1.md"), md_a).unwrap();
    fs::write(ws.join("docs/adr/ADR-AM-2.md"), md_b).unwrap();

    let eng = CortexEngine::open(&db, None, None, None, 2).unwrap();
    let _ = eng
        .sync_markdown_dir(&ws.join("docs/adr"), &ns, "2026-06-10T00:00:00Z")
        .unwrap();
    let conn = eng.cortex_pool().acquire().unwrap();
    assert!(
        !has_active_conflicts_with_edge_between(&conn, &ns, "ADR-AM-1", "ADR-AM-2").unwrap(),
        "Git-authoritative `amends:` in md_sync must soft-deprecate SQLite-local CONFLICTS_WITH"
    );
}

#[test]
fn adr_health_and_adr_site_respect_h12_for_active_conflicts() {
    let tmp = TempDir::new("health-site-h12");
    let ws = tmp.path();
    let db = ws.join("cortex.sqlite");
    let out_dir = ws.join("portal");
    let ns = resolve_workspace_namespace(ws, None);

    let (md_a, _, _) = stamp_markdown_document(
        "---\nuid: ADR-HS-1\ntitle: Shareable Gateway Policy\nepistemic_status: PROVISIONAL\nreversibility: one_way_door\nsensitivity: shareable\n---\n\n## Decision\n\nKeep gateway timeout strictly bounded.\n",
        "docs/adr/ADR-HS-1.md",
        "2026-06-01T00:00:00Z",
    )
    .unwrap();
    let (md_b, _, _) = stamp_markdown_document(
        "---\nuid: ADR-HS-2\ntitle: Shareable Queue Policy\nepistemic_status: PROVISIONAL\nreversibility: one_way_door\nsensitivity: shareable\n---\n\n## Decision\n\nKeep queue timeout bounded.\n",
        "docs/adr/ADR-HS-2.md",
        "2026-06-02T00:00:00Z",
    )
    .unwrap();
    let (md_local, _, _) = stamp_markdown_document(
        "---\nuid: ADR-HS-SECRET\ntitle: TOPSECRET_LOCAL_POLICY\nepistemic_status: PROVISIONAL\nreversibility: one_way_door\nsensitivity: local_only\n---\n\n## Decision\n\nTOPSECRET_INTERNAL_PAYLOAD.\n",
        "docs/adr/ADR-HS-SECRET.md",
        "2026-06-03T00:00:00Z",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/ADR-HS-1.md"), md_a).unwrap();
    fs::write(ws.join("docs/adr/ADR-HS-2.md"), md_b).unwrap();
    fs::write(ws.join("docs/adr/ADR-HS-SECRET.md"), md_local).unwrap();

    {
        let eng = CortexEngine::open(&db, None, None, None, 2).unwrap();
        let n1 = seed_verified_adr(
            &eng,
            &ns,
            "ADR-HS-1",
            "Shareable Gateway Policy",
            "## Decision\n\nKeep gateway timeout strictly bounded.\n",
            Sensitivity::Shareable,
            "2026-06-01T00:00:00Z",
        );
        let n2 = seed_verified_adr(
            &eng,
            &ns,
            "ADR-HS-2",
            "Shareable Queue Policy",
            "## Decision\n\nKeep queue timeout bounded.\n",
            Sensitivity::Shareable,
            "2026-06-02T00:00:00Z",
        );
        let n_loc = seed_verified_adr(
            &eng,
            &ns,
            "ADR-HS-SECRET",
            "TOPSECRET_LOCAL_POLICY",
            "## Decision\n\nTOPSECRET_INTERNAL_PAYLOAD.\n",
            Sensitivity::LocalOnly,
            "2026-06-03T00:00:00Z",
        );
        let conn = eng.cortex_pool().acquire().unwrap();
        let _ = upsert_conflict_edge_active_in_tx(
            &conn,
            &ns,
            &n1,
            &n2,
            "2026-06-04T00:00:00Z",
            "shareable conflict",
        )
        .unwrap();
        let _ = upsert_conflict_edge_active_in_tx(
            &conn,
            &ns,
            &n1,
            &n_loc,
            "2026-06-05T00:00:00Z",
            "secret local conflict",
        )
        .unwrap();
    }

    // 1. `cortex adr health` emits `ADR_ACTIVE_CONFLICT` ONLY for `ADR-HS-1 <-> ADR-HS-2`, never
    //    leaking `ADR-HS-SECRET` under `cloud_llm`.
    let health = evaluate_adr_health(&AdrHealthConfig {
        workspace: ws.to_path_buf(),
        namespace: ns.clone(),
        db_path: Some(db.clone()),
        code_db_path: None,
        cortex_home: Some(ws.join("cortex-home")),
        effective_egress: "cloud_llm".into(),
        now_iso: "2026-06-10T00:00:00Z".into(),
        expected_euid: current_euid(),
        strict: false,
        allow_shm_create: true,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    })
    .expect("evaluate_adr_health");
    let conflict_findings: Vec<_> = health
        .findings
        .iter()
        .filter(|f| f.code == CODE_ADR_ACTIVE_CONFLICT)
        .collect();
    assert_eq!(
        conflict_findings.len(),
        1,
        "expected exactly 1 visible ADR_ACTIVE_CONFLICT finding, got {conflict_findings:?}"
    );
    assert_eq!(conflict_findings[0].uid.as_deref(), Some("ADR-HS-1"));
    assert_eq!(conflict_findings[0].related_uid.as_deref(), Some("ADR-HS-2"));
    assert!(
        !health.findings.iter().any(|f| {
            f.message.contains("ADR-HS-SECRET")
                || f.uid.as_deref() == Some("ADR-HS-SECRET")
                || f.related_uid.as_deref() == Some("ADR-HS-SECRET")
        }),
        "H12 violation: ADR-HS-SECRET leaked into adr health findings"
    );

    // 2. `cortex adr site` renders deduplicated `Conflicts with:` badge for shareable pair and
    //    strictly omits `ADR-HS-SECRET` from both HTML and JSON portal artifacts.
    let rc = run_adr_site_cli_impl(
        out_dir.clone(),
        Some(ws.to_path_buf()),
        Some(db.clone()),
        true,
    );
    assert_eq!(rc, ExitCode::from(EXIT_OK));
    let html = fs::read_to_string(out_dir.join("index.html")).expect("read index.html");
    let portal_json =
        fs::read_to_string(out_dir.join("portal-data.json")).expect("read portal-data.json");
    assert!(html.contains("Conflicts with:"), "missing Conflicts with badge in HTML");
    assert!(portal_json.contains("ADR-HS-2"));
    assert!(!html.contains("ADR-HS-SECRET"), "H12 leaked LocalOnly conflict into HTML");
    assert!(!portal_json.contains("ADR-HS-SECRET"), "H12 leaked LocalOnly conflict into JSON");
}

#[test]
fn daemon_wal_sync_replays_external_conflict_mutations_and_busts_recall_cache() {
    let tmp = TempDir::new("daemon-wal-sync");
    let ws = tmp.path();
    let db = ws.join("cortex.sqlite");
    let ns = "ws:daemon-conflict-wal";
    let now = "2026-06-15T12:00:00Z";

    let engine = Arc::new(CortexEngine::open(&db, None, None, None, 2).unwrap());
    let n1 = seed_verified_adr(
        &engine,
        ns,
        "ADR-DW-1",
        "Checkout Payment Timeout Contract",
        "## Decision\n\nCheckout payment timeout is strictly 5000ms.\n",
        Sensitivity::Shareable,
        "2026-06-01T00:00:00Z",
    );
    let n2 = seed_verified_adr(
        &engine,
        ns,
        "ADR-DW-2",
        "Legacy Checkout Retry Budget",
        "## Decision\n\nLegacy checkout retry loop runs up to 15000ms.\n",
        Sensitivity::Shareable,
        "2026-06-02T00:00:00Z",
    );

    let backend = CortexCoreBackend::with_now_iso(Arc::clone(&engine), now)
        .with_home_dir(ws)
        .with_cortex_home(ws.join("cortex-home"));

    let req_params = || BackendRecallParams {
        query: "Checkout Payment Timeout Contract 5000ms".to_string(),
        namespace: ns.into(),
        egress_mode: "cloud_llm",
        token_budget: 2048,
        code_db_budget: Duration::from_millis(200),
        active_paths: Vec::new(),
        path_scope_mode: PathGlobScopeMode::BoostOnly,
        workspace_head_sha: None,
    };
    let r1 = backend.recall(&req_params()).expect("initial recall");
    let h1 = r1
        .envelope
        .active_nodes
        .iter()
        .find(|n| n.uid == "ADR-DW-1")
        .expect("ADR-DW-1 hit");
    assert!(h1.conflicts_with.is_empty());

    // External CLI connection declares conflict (mirroring `cortex adr conflict --declare`).
    {
        let ext_pool = cortex_core::SqlitePool::open_cortex(&db, 1).unwrap();
        let ext_conn = ext_pool.acquire().unwrap();
        let _ = upsert_conflict_edge_active_in_tx(
            &ext_conn,
            ns,
            &n1,
            &n2,
            "2026-06-10T00:00:00Z",
            "external declare",
        )
        .unwrap();
        let _ = ext_conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    }

    // Daemon WAL sync picks up the external conflict edge and busts `QueryLruCache` immediately.
    let r2 = backend.recall(&req_params()).expect("post-declare recall");
    let h2 = r2
        .envelope
        .active_nodes
        .iter()
        .find(|n| n.uid == "ADR-DW-1")
        .expect("ADR-DW-1 hit");
    assert_eq!(h2.conflicts_with, vec!["ADR-DW-2".to_string()]);

    // External CLI connection resolves conflict -> daemon WAL sync evicts edge & busts cache.
    {
        let ext_pool = cortex_core::SqlitePool::open_cortex(&db, 1).unwrap();
        let ext_conn = ext_pool.acquire().unwrap();
        let _ = resolve_conflict_edge_in_tx(
            &ext_conn,
            ns,
            &n1.uid,
            &n2.uid,
            "2026-06-11T00:00:00Z",
            "external resolve",
        )
        .unwrap();
        let _ = ext_conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    }
    let r3 = backend.recall(&req_params()).expect("post-resolve recall");
    let h3 = r3
        .envelope
        .active_nodes
        .iter()
        .find(|n| n.uid == "ADR-DW-1")
        .expect("ADR-DW-1 hit");
    assert!(
        h3.conflicts_with.is_empty(),
        "resolved conflict must disappear on next recall"
    );
}
