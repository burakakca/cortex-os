use super::*;
use crate::CortexEngine;
use crate::db::edges_ops::insert_edge_for_namespace;
use crate::db::nodes::ApprovalAttestation;
use crate::md_sync::{adr_frontmatter_signing_digest, compute_adr_body_blake3, parse_markdown_adr};
use crate::schema::{
    EdgeRelation, EpistemicStatus, NewEdge, NewNode, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use rusqlite::{Connection, params};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch_dir(label: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cortex-adr-health-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn current_euid_for_test() -> u32 {
    cortex_sys::uid::current_euid()
}

fn git_ok(ws: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(ws)
        .env("GIT_AUTHOR_NAME", "Test Author")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test Author")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_git_repo(ws: &Path) {
    git_ok(ws, &["init", "-q"]);
    git_ok(ws, &["config", "user.name", "Test Author"]);
    git_ok(ws, &["config", "user.email", "test@example.com"]);
}

fn seal_adr_md(frontmatter_body: &str, body: &str) -> String {
    let draft = format!("---\n{frontmatter_body}\n---\n\n{body}\n");
    let parsed = parse_markdown_adr(&draft).expect("parse draft ADR");
    let body_hash = compute_adr_body_blake3(&draft);
    let bound_hash = adr_frontmatter_signing_digest(&parsed.frontmatter, &body_hash);
    format!(
        "---\n{frontmatter_body}\ncortex_stamp: {body_hash}\nstamped_blake3: {body_hash}\nstamped_at: 2026-06-01T00:00:00Z\ncortex_bound_blake3: {bound_hash}\n---\n\n{body}\n"
    )
}

fn base_config(ws: &Path, egress: &str) -> AdrHealthConfig {
    AdrHealthConfig {
        workspace: ws.to_path_buf(),
        namespace: "ws:test".to_string(),
        db_path: None,
        code_db_path: None,
        cortex_home: None,
        effective_egress: egress.to_string(),
        now_iso: "2026-06-15T12:00:00Z".to_string(),
        expected_euid: current_euid_for_test(),
        strict: false,
        allow_shm_create: true,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    }
}

#[test]
fn adr_broken_stamp_duplicate_uid_oversized_and_provisional_skip() {
    let ws = scratch_dir("integrity");
    init_git_repo(&ws);
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/app.ts"), "export const ok = true;\n").unwrap();

    // 1. Valid sealed ADR with non-ADR prefix UID (RFC-042, ADR-0010).
    let valid = seal_adr_md(
        "uid: RFC-042\ntitle: \"App config\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/**/*.ts\"",
        "# RFC-042\n\n## Decision\n\nUse `src/app.ts` for bootstrap.\n",
    );
    fs::write(ws.join("docs/adr/RFC-042-app.md"), &valid).unwrap();

    // 2. Duplicate UID (case-insensitive duplicate of RFC-042).
    let dup = seal_adr_md(
        "uid: rfc-042\ntitle: \"Duplicate\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-01",
        "# Dup\n\n## Decision\n\nDuplicate entry.\n",
    );
    fs::write(ws.join("docs/adr/RFC-042-dup.md"), &dup).unwrap();

    // 3. Tampered HUMAN_VERIFIED ADR (bad stamped_blake3).
    let tampered = "---\nuid: DEC-AUTH-1\ntitle: \"Tampered\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nstamped_blake3: \"0000000000000000000000000000000000000000000000000000000000000000\"\n---\n\n## Decision\n\nModified after stamp.\n";
    fs::write(ws.join("docs/adr/DEC-AUTH-1-tampered.md"), tampered).unwrap();

    // 4. Oversized > 64 KiB ADR file (must emit ADR_BROKEN_STAMP without aborting scan).
    let huge_body = "x".repeat(70 * 1024);
    fs::write(
        ws.join("docs/adr/ADR-20260601-ABCDEF-huge.md"),
        format!("---\nuid: ADR-20260601-ABCDEF\nsensitivity: shareable\n---\n{huge_body}\n"),
    )
    .unwrap();

    // 5. Provisional draft with dead path_glob (must be skipped from drift warnings).
    let draft = "---\nuid: ADR-20260602-112233\ntitle: \"Draft\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\npath_globs:\n  - \"nonexistent/**\"\n---\n\n## Decision\n\nDraft in progress.\n";
    fs::write(ws.join("docs/adr/ADR-20260602-112233-draft.md"), draft).unwrap();

    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "seed"]);

    let report = evaluate_adr_health(&base_config(&ws, "cloud_llm")).expect("evaluate");
    assert!(!report.ok, "errors must set ok=false");
    assert_eq!(report.summary.total_files, 5);
    assert_eq!(report.summary.provisional_adrs, 1);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == CODE_ADR_DUPLICATE_UID && f.severity == AdrHealthSeverity::Error),
        "expected ADR_DUPLICATE_UID: {:?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.code == CODE_ADR_BROKEN_STAMP
                && f.path.as_deref() == Some("docs/adr/DEC-AUTH-1-tampered.md")
        }),
        "expected tampered ADR_BROKEN_STAMP: {:?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.code == CODE_ADR_BROKEN_STAMP
                && f.path.is_none()
                && f.message.contains("ADR_SIZE_LIMIT_EXCEEDED")
        }),
        "expected redacted oversized ADR_BROKEN_STAMP under cloud_llm: {:?}",
        report.findings
    );
    let local_report = evaluate_adr_health(&base_config(&ws, "strictly_local")).expect("local eval");
    assert!(
        local_report.findings.iter().any(|f| {
            f.code == CODE_ADR_BROKEN_STAMP
                && f.path.as_deref() == Some("docs/adr/ADR-20260601-ABCDEF-huge.md")
        }),
        "expected full path on oversized ADR_BROKEN_STAMP under strictly_local: {:?}",
        local_report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.uid.as_deref() == Some("ADR-20260602-112233")),
        "PROVISIONAL draft must be skipped from drift warnings: {:?}",
        report.findings
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn dead_path_globs_and_polyglot_file_citations_with_secret_and_context_exclusions() {
    let ws = scratch_dir("polyglot");
    init_git_repo(&ws);
    for rel in [
        "services/auth/login.ts",
        "services/billing/charge.py",
        "pkg/net/dial.go",
        "db/migrations/001.sql",
        "api/v1/user.proto",
        "infra/main.tf",
        "Dockerfile",
        "docs/adr/README.md",
    ] {
        let p = ws.join(rel);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par).unwrap();
        }
        fs::write(&p, "// live\n").unwrap();
    }
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap();

    let adr = seal_adr_md(
        "uid: ADR-20260601-AA11BB\ntitle: \"Polyglot services\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\npath_globs:\n  - \"services/auth/\"\n  - \"services/{auth,billing}/**/*.ts\"\n  - \"services/{gone,missing}/**/*.go\"\n  - \"services/{nested,{a,b}}/*.ts\"\n  - \"services/{unclosed/*.ts\"",
        "# Polyglot\n\n\
         ## Context\n\n\
         Historical reference to `services/auth/old_context.ts` must NOT trigger.\n\n\
         ## Decision\n\n\
         - Keep `services/auth/login.ts`, `services/billing/charge.py`, `pkg/net/dial.go`, `db/migrations/001.sql`, `api/v1/user.proto`, `infra/main.tf`, and `Dockerfile`.\n\
         - Removed `services/auth/deleted.ts` and `pkg/net/missing.go` should trigger.\n\
         - Secret `.env` and `.git/config` and unanchored `ghost/nowhere.ts` must NOT trigger.\n\n\
         | Column | Path |\n\
         | :--- | :--- |\n\
         | Table | `services/auth/in_table_ignored.ts` |\n\n\
         ```ts\n\
         // `services/auth/in_fence_ignored.ts`\n\
         ```\n",
    );
    fs::write(ws.join("docs/adr/ADR-20260601-AA11BB-polyglot.md"), adr).unwrap();

    git_ok(&ws, &["add", "services", "pkg", "db", "api", "infra", "Dockerfile", "docs"]);
    git_ok(&ws, &["commit", "-m", "polyglot seed"]);

    let report = evaluate_adr_health(&base_config(&ws, "cloud_llm")).expect("evaluate");
    assert_eq!(report.summary.error_count, 0, "{:?}", report.findings);

    let dead_glob = report
        .findings
        .iter()
        .find(|f| f.code == CODE_ADR_DEAD_PATH_GLOBS)
        .expect("expected ADR_DEAD_PATH_GLOBS");
    assert!(dead_glob.message.contains("services/{gone,missing}/**/*.go"));
    assert!(!dead_glob.message.contains("services/auth/"));
    assert!(!dead_glob.message.contains("services/{auth,billing}/**/*.ts"));
    assert!(!dead_glob.message.contains("nested"));
    assert!(!dead_glob.message.contains("unclosed"));

    let broken_cite = report
        .findings
        .iter()
        .find(|f| f.code == CODE_ADR_BROKEN_FILE_CITATION)
        .expect("expected ADR_BROKEN_FILE_CITATION");
    assert!(broken_cite.message.contains("services/auth/deleted.ts"));
    assert!(broken_cite.message.contains("pkg/net/missing.go"));
    for excluded in [
        "old_context.ts",
        "in_table_ignored.ts",
        "in_fence_ignored.ts",
        "ghost/nowhere.ts",
        ".env",
        ".git/config",
        "login.ts",
        "Dockerfile",
    ] {
        assert!(
            !broken_cite.message.contains(excluded),
            "unexpected citation `{excluded}` in: {}",
            broken_cite.message
        );
    }

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn dangling_links_db_sync_drift_and_active_superseded_with_h12_redaction() {
    let ws = scratch_dir("db-sync");
    init_git_repo(&ws);
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::write(
        ws.join("_genesis/constitution.yaml"),
        crate::exocortex::Constitution::default_profile().to_yaml_string(),
    )
    .unwrap();
    fs::write(
        ws.join("_cortex/decisions/EXT-001.md"),
        "---\nuid: EXT-001\ntitle: \"External\"\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n# Ext\n",
    )
    .unwrap();
    fs::write(
        ws.join("_cortex/decisions/EXT-LOCAL-SECRET.md"),
        "---\nuid: EXT-LOCAL-SECRET\ntitle: \"Private External\"\nepistemic_status: PROVISIONAL\nsensitivity: local_only\n---\n# Private Ext\n",
    )
    .unwrap();
    fs::write(
        ws.join("_cortex/decisions/EXT-OMITTED-SENS.md"),
        "---\nuid: EXT-OMITTED-SENS\ntitle: \"Omitted External\"\nepistemic_status: PROVISIONAL\n---\n# Omitted Ext\n",
    )
    .unwrap();

    let adr_synced = seal_adr_md(
        "uid: ADR-0001\ntitle: \"Synced\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-01\nsupersedes:\n  - EXT-001\n  - AX-001",
        "# ADR-0001\n\n## Decision\n\nSynced body text.",
    );
    let adr_drifted = seal_adr_md(
        "uid: ADR-0002\ntitle: \"Drifted\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-01\nsupersedes:\n  - MISSING-999\n  - EXT-LOCAL-SECRET\n  - EXT-OMITTED-SENS",
        "# ADR-0002\n\n## Decision\n\nUpdated on-disk body.",
    );
    let adr_superseded = seal_adr_md(
        "uid: ADR-0003\ntitle: \"Old\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-01",
        "# ADR-0003\n\n## Decision\n\nOld decision.",
    );
    let adr_local_repl = seal_adr_md(
        "uid: ADR-LOCAL-9\ntitle: \"Private Replacement\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: local_only\nvalid_from: 2026-06-01",
        "# ADR-LOCAL-9\n\n## Decision\n\nTop secret replacement.",
    );
    fs::write(ws.join("docs/adr/ADR-0001-synced.md"), &adr_synced).unwrap();
    fs::write(ws.join("docs/adr/ADR-0002-drifted.md"), &adr_drifted).unwrap();
    fs::write(ws.join("docs/adr/ADR-0003-old.md"), &adr_superseded).unwrap();
    fs::write(ws.join("docs/adr/ADR-LOCAL-9-priv.md"), &adr_local_repl).unwrap();

    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "seed"]);

    let db_path = ws.join("cortex.sqlite");
    {
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open engine");
        let parsed1 = parse_markdown_adr(&adr_synced).unwrap();
        let parsed3 = parse_markdown_adr(&adr_superseded).unwrap();
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "test-reviewer".into(),
        };
        let nodes = [
            NewNode {
                uid: "ADR-0001".into(),
                namespace: "ws:test".into(),
                node_type: NodeType::Decision,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                reversibility: Reversibility::OneWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                title: "Synced".into(),
                body: parsed1.body,
                valid_from: "2026-06-01T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-06-01T00:00:00Z".into(),
            },
            NewNode {
                uid: "ADR-0002".into(),
                namespace: "ws:test".into(),
                node_type: NodeType::Decision,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                reversibility: Reversibility::OneWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                title: "Drifted".into(),
                body: "SECRET_OLD_SQLITE_BODY_DO_NOT_ECHO".into(),
                valid_from: "2026-06-01T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-06-01T00:00:00Z".into(),
            },
            NewNode {
                uid: "ADR-0003".into(),
                namespace: "ws:test".into(),
                node_type: NodeType::Decision,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                reversibility: Reversibility::OneWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                title: "Old".into(),
                body: parsed3.body,
                valid_from: "2026-06-01T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-06-01T00:00:00Z".into(),
            },
            NewNode {
                uid: "ADR-LOCAL-9".into(),
                namespace: "ws:test".into(),
                node_type: NodeType::Decision,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                reversibility: Reversibility::OneWayDoor,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                title: "Private Replacement".into(),
                body: "Top secret replacement.".into(),
                valid_from: "2026-06-01T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-06-01T00:00:00Z".into(),
            },
        ];
        for n in &nodes {
            engine.insert_node_attested(n, &att).expect("insert node");
        }
        drop(engine);
        // Record SUPERSEDES edge: ADR-LOCAL-9 supersedes ADR-0003.
        let conn = Connection::open(&db_path).expect("reopen sqlite");
        insert_edge_for_namespace(
            &conn,
            "ws:test",
            &NewEdge {
                edge_id: "E-1".into(),
                src_uid: "ADR-LOCAL-9".into(),
                dst_uid: "ADR-0003".into(),
                relation: EdgeRelation::Supersedes,
                weight: 1.0,
                stage_status: StageStatus::Active,
                valid_from: "2026-06-02T00:00:00Z".into(),
                updated_at: "2026-06-02T00:00:00Z".into(),
            },
        )
        .expect("insert supersedes edge");
    }

    // 1. Under `cloud_llm`: ADR-0001 synced, ADR-0002 dangling + sync drift (no raw DB body!),
    //    and ADR-LOCAL-9 -> ADR-0003 SUPERSEDES edge MUST NOT leak ADR-LOCAL-9!
    let mut cfg = base_config(&ws, "cloud_llm");
    cfg.db_path = Some(db_path.clone());
    let rep_cloud = evaluate_adr_health(&cfg).expect("evaluate cloud");
    assert_eq!(rep_cloud.summary.db_sync_status, DbSyncStatus::Checked);
    assert_eq!(rep_cloud.summary.local_only_skipped_adrs, 1);
    assert!(
        rep_cloud.findings.iter().any(|f| f.code == CODE_ADR_DANGLING_LINK && f.related_uid.as_deref() == Some("MISSING-999")),
        "{:?}",
        rep_cloud.findings
    );
    // H12 anti-oracle: local_only & omitted-sensitivity `_cortex/decisions/` files MUST NOT resolve under cloud_llm!
    for hidden_ext in ["EXT-LOCAL-SECRET", "EXT-OMITTED-SENS"] {
        assert!(
            rep_cloud.findings.iter().any(|f| f.code == CODE_ADR_DANGLING_LINK && f.related_uid.as_deref() == Some(hidden_ext)),
            "cloud_llm must NOT resolve `{hidden_ext}` from `_cortex/decisions/`: {:?}",
            rep_cloud.findings
        );
    }
    assert!(
        !rep_cloud.findings.iter().any(|f| f.code == CODE_ADR_DANGLING_LINK && matches!(f.related_uid.as_deref(), Some("EXT-001" | "AX-001"))),
        "valid external/axiom links must not be flagged: {:?}",
        rep_cloud.findings
    );
    assert!(
        rep_cloud.findings.iter().any(|f| f.code == CODE_ADR_SYNC_DRIFT && f.uid.as_deref() == Some("ADR-0002")),
        "{:?}",
        rep_cloud.findings
    );
    assert!(
        !rep_cloud.findings.iter().any(|f| f.code == CODE_ADR_SYNC_DRIFT && f.uid.as_deref() == Some("ADR-0001")),
        "synced ADR-0001 must not trigger drift: {:?}",
        rep_cloud.findings
    );
    let serialized = serde_json::to_string(&rep_cloud).unwrap();
    assert!(!serialized.contains("SECRET_OLD_SQLITE_BODY_DO_NOT_ECHO"));
    assert!(
        !serialized.contains("ADR-LOCAL-9"),
        "local_only src_uid must NEVER leak under cloud_llm: {serialized}"
    );

    // 2. Under `strictly_local`: ADR-LOCAL-9 -> ADR-0003 surfaces as ADR_ACTIVE_SUPERSEDED,
    //    and local_only/omitted `_cortex/decisions/` UIDs resolve cleanly!
    cfg.effective_egress = "strictly_local".to_string();
    let rep_local = evaluate_adr_health(&cfg).expect("evaluate local");
    assert!(
        rep_local.findings.iter().any(|f| {
            f.code == CODE_ADR_ACTIVE_SUPERSEDED
                && f.uid.as_deref() == Some("ADR-0003")
                && f.related_uid.as_deref() == Some("ADR-LOCAL-9")
        }),
        "strictly_local must surface ADR_ACTIVE_SUPERSEDED: {:?}",
        rep_local.findings
    );
    for hidden_ext in ["EXT-LOCAL-SECRET", "EXT-OMITTED-SENS"] {
        assert!(
            !rep_local.findings.iter().any(|f| f.code == CODE_ADR_DANGLING_LINK && f.related_uid.as_deref() == Some(hidden_ext)),
            "strictly_local must resolve `{hidden_ext}`: {:?}",
            rep_local.findings
        );
    }

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn scip_symbol_drift_freshness_indexed_plan_and_h12_local_only_isolation() {
    let ws = scratch_dir("scip-drift");
    init_git_repo(&ws);
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/auth.rs"), "pub struct AuthService;\n").unwrap();
    fs::write(ws.join("src/task.rs"), "// local module named task\n").unwrap();
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"app\"\n").unwrap();

    let adr = seal_adr_md(
        "uid: ADR-20260601-CC22DD\ntitle: \"Auth symbols\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/auth.rs\"",
        "# Auth\n\n## Decision\n\n\
         - Call `AuthService::verify_token`, `AuthService::impl_method`, and `AuthService::removed_method`.\n\
         - In `src/auth.rs`, call `check_session()` and `deleted_helper()` while honoring `cloud_llm` and `Cargo.toml`.\n\
         - Local vars `body.trim()`, `Path::is_absolute`, unanchored `starts_with()`, `std::fs::read_to_string`, and `tokio::task::spawn_blocking` must not trigger.\n",
    );
    fs::write(ws.join("docs/adr/ADR-20260601-CC22DD-auth.md"), adr).unwrap();
    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "scip seed"]);
    let head_sha = git_ok(&ws, &["rev-parse", "HEAD"]);

    let db_path = ws.join("cortex.sqlite");
    let code_db = ws.join("cortex_code.sqlite");
    let engine = CortexEngine::open(&db_path, Some(&code_db), None, None, 2).expect("open");

    // Verify EXPLAIN QUERY PLAN uses `idx_scip_sym_ns_kind_lower_dn` (indexed seek, zero full scan)
    // for BOTH member lookup and Type/Module owner lookup.
    {
        let conn = Connection::open(&code_db).unwrap();
        for sql in [
            super::scip_drift::SQL_FIND_SCIP_DEF_BY_LOWER_DN,
            super::scip_drift::SQL_HAS_SCIP_OWNER_DEF,
        ] {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let plans: Vec<String> = stmt
                .query_map(params!["ws:test", "verify_token", "cloud_llm"], |r| {
                    r.get::<_, String>(3)
                })
                .unwrap()
                .filter_map(Result::ok)
                .collect();
            let joined = plans.join(" | ");
            assert!(
                joined.contains("idx_scip_sym_ns_kind_lower_dn"),
                "SCIP drift lookup must use 3-column B-tree index, got: {joined}"
            );
        }
    }

    let scip_json = r#"{
        "documents": [{
            "relative_path": "src/auth.rs",
            "language": "rust",
            "symbols": [
                { "symbol": "rust-analyzer cargo app 0.1.0 auth/AuthService#", "kind": "Struct", "display_name": "AuthService" },
                { "symbol": "rust-analyzer cargo app 0.1.0 auth/AuthService#verify_token().", "kind": "Method", "display_name": "verify_token" },
                { "symbol": "rust-analyzer cargo app 0.1.0 auth/impl#[AuthService]impl_method().", "kind": "Method", "display_name": "impl_method" },
                { "symbol": "rust-analyzer cargo app 0.1.0 auth/AuthService#body.", "kind": "Field", "display_name": "body" },
                { "symbol": "rust-analyzer cargo app 0.1.0 auth/AuthService#path.", "kind": "Field", "display_name": "path" },
                { "symbol": "rust-analyzer cargo app 0.1.0 auth/OtherService#removed_method().", "kind": "Method", "display_name": "removed_method" },
                { "symbol": "rust-analyzer cargo app 0.1.0 auth/check_session().", "kind": "Function", "display_name": "check_session" }
            ],
            "relationships": []
        }]
    }"#;

    // 1. Stale commit_sha != HEAD -> ScipHealthStatus::StaleSkipped, 0 drifted symbols!
    engine
        .ingest_scip_json_for_namespace(
            "ws:test",
            Sensitivity::Shareable,
            scip_json,
            "0000000000000000000000000000000000000000",
            "2026-06-01T00:00:00Z",
        )
        .unwrap();
    let mut cfg = base_config(&ws, "cloud_llm");
    cfg.code_db_path = Some(code_db.clone());
    let rep_stale = evaluate_adr_health(&cfg).unwrap();
    assert_eq!(rep_stale.summary.scip_status, ScipHealthStatus::StaleSkipped);
    assert!(!rep_stale.findings.iter().any(|f| f.code == CODE_ADR_DRIFTED_SYMBOLS));

    // 2. Fresh commit_sha == HEAD + all Shareable -> catches `AuthService::removed_method` & `deleted_helper`.
    engine
        .ingest_scip_json_for_namespace(
            "ws:test",
            Sensitivity::Shareable,
            scip_json,
            &head_sha,
            "2026-06-15T00:00:00Z",
        )
        .unwrap();
    let rep_fresh = evaluate_adr_health(&cfg).unwrap();
    assert_eq!(rep_fresh.summary.scip_status, ScipHealthStatus::Fresh);
    let drifted = rep_fresh
        .findings
        .iter()
        .find(|f| f.code == CODE_ADR_DRIFTED_SYMBOLS)
        .expect("expected ADR_DRIFTED_SYMBOLS");
    assert!(drifted.message.contains("AuthService::removed_method"), "{}", drifted.message);
    assert!(drifted.message.contains("deleted_helper"), "{}", drifted.message);
    for clean in [
        "verify_token",
        "impl_method",
        "check_session",
        "cloud_llm",
        "Cargo.toml",
        "body.trim",
        "is_absolute",
        "starts_with",
        "read_to_string",
        "spawn_blocking",
    ] {
        assert!(
            !drifted.message.contains(clean),
            "unexpected false positive `{clean}` in: {}",
            drifted.message
        );
    }

    // 3. Mixed shareable + local_only SCIP rows under cloud_llm -> PartialLocalOnlySkipped (0 findings!).
    let local_scip = r#"{
        "documents": [{
            "relative_path": "src/secret_mod.rs",
            "language": "rust",
            "symbols": [
                { "symbol": "rust-analyzer cargo app 0.1.0 secret_mod/hidden_fn().", "kind": "Function", "display_name": "hidden_fn" }
            ],
            "relationships": []
        }]
    }"#;
    engine
        .ingest_scip_json_for_namespace(
            "ws:test",
            Sensitivity::LocalOnly,
            local_scip,
            &head_sha,
            "2026-06-15T00:00:00Z",
        )
        .unwrap();
    let rep_partial = evaluate_adr_health(&cfg).unwrap();
    assert_eq!(
        rep_partial.summary.scip_status,
        ScipHealthStatus::PartialLocalOnlySkipped
    );
    assert!(!rep_partial.findings.iter().any(|f| f.code == CODE_ADR_DRIFTED_SYMBOLS));

    // 4. Under strictly_local -> Fresh even with local_only rows!
    cfg.effective_egress = "strictly_local".to_string();
    let rep_local = evaluate_adr_health(&cfg).unwrap();
    assert_eq!(rep_local.summary.scip_status, ScipHealthStatus::Fresh);
    assert!(rep_local.findings.iter().any(|f| f.code == CODE_ADR_DRIFTED_SYMBOLS));

    drop(engine);
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn review_due_churn_stale_and_unborn_head() {
    let ws = scratch_dir("churn");
    init_git_repo(&ws);
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/core.rs"), "pub fn v() -> u32 { 0 }\n").unwrap();

    // Unborn HEAD (no commits yet) degrades cleanly with 0 churn findings.
    let adr_due = seal_adr_md(
        "uid: ADR-0010\ntitle: \"Due\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2025-01-01\nreview_horizon_days: 30\npath_globs:\n  - \"src/**\"",
        "# Due\n\n## Decision\n\nKeep `src/core.rs` stable.",
    );
    let adr_disabled = seal_adr_md(
        "uid: ADR-0011\ntitle: \"Disabled Horizon\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2020-01-01\nreview_horizon_days: 0",
        "# Disabled\n\n## Decision\n\nNever expires.",
    );
    fs::write(ws.join("docs/adr/ADR-0010-due.md"), adr_due).unwrap();
    fs::write(ws.join("docs/adr/ADR-0011-disabled.md"), adr_disabled).unwrap();

    let rep_unborn = evaluate_adr_health(&base_config(&ws, "cloud_llm")).unwrap();
    assert!(rep_unborn.findings.iter().any(|f| f.code == CODE_ADR_REVIEW_DUE && f.uid.as_deref() == Some("ADR-0010")));
    assert!(!rep_unborn.findings.iter().any(|f| f.code == CODE_ADR_REVIEW_DUE && f.uid.as_deref() == Some("ADR-0011")));
    assert!(!rep_unborn.findings.iter().any(|f| f.code == CODE_ADR_CHURN_STALE));

    // Commit and create 3 non-merge commits touching `src/core.rs`.
    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "init"]);
    for i in 1..=3 {
        fs::write(ws.join("src/core.rs"), format!("pub fn v() -> u32 {{ {i} }}\n")).unwrap();
        git_ok(&ws, &["add", "src/core.rs"]);
        git_ok(&ws, &["commit", "-m", &format!("bump {i}")]);
    }
    let mut cfg = base_config(&ws, "cloud_llm");
    cfg.churn_min_age_days = 30;
    cfg.churn_commit_threshold = 3;
    let rep_churn = evaluate_adr_health(&cfg).unwrap();
    assert!(
        rep_churn
            .findings
            .iter()
            .any(|f| f.code == CODE_ADR_CHURN_STALE && f.uid.as_deref() == Some("ADR-0010")),
        "expected ADR_CHURN_STALE: {:?}",
        rep_churn.findings
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn unit_param_conflict_precision_camel_case_disjoint_sets_and_si_iec() {
    let ws = scratch_dir("unit-conflicts");
    init_git_repo(&ws);
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/rpc.rs"), "// rpc\n").unwrap();

    // True conflict: same path_glob, overlapping subject, disjoint durations (500 ms vs 5 s).
    let a = seal_adr_md(
        "uid: ADR-0100\ntitle: \"RPC timeout A\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/rpc.rs\"",
        "# A\n\n## Decision\n\n- Enforce `verifyTokenTimeout` RPC handshake timeout of 500 ms across sessions.\n\
         - Maintain buffer payload ceiling at 64 KB or 128 KB.\n\
         - Enforce streaming chunk limit of 1.5 MB.\n\
         - Support retry backoffs of 5 s or 15 s under saturation.\n\
         - Preserve identifier `timeout_500ms` and range 15-20ms in telemetry.\n",
    );
    let b = seal_adr_md(
        "uid: ADR-0101\ntitle: \"RPC timeout B\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-02\npath_globs:\n  - \"src/rpc.rs\"",
        "# B\n\n## Decision\n\n- Enforce `verifyTokenTimeout` RPC handshake timeout of 5 s across sessions.\n\
         - Maintain buffer payload ceiling at 64 KiB or 128 KiB.\n\
         - Enforce streaming chunk limit of 1.5 MiB.\n\
         - Support retry backoffs of 5 s under saturation.\n\
         - Render 3D scene graphs with `parseSessionTimeout` at 900 ms.\n",
    );
    fs::write(ws.join("docs/adr/ADR-0100-a.md"), a).unwrap();
    fs::write(ws.join("docs/adr/ADR-0101-b.md"), b).unwrap();

    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "unit conflict seed"]);

    let report = evaluate_adr_health(&base_config(&ws, "cloud_llm")).unwrap();
    let conflicts: Vec<&AdrHealthFinding> = report
        .findings
        .iter()
        .filter(|f| f.code == CODE_ADR_UNIT_PARAM_CONFLICT)
        .collect();
    assert_eq!(
        conflicts.len(),
        1,
        "expected exactly 1 true unit conflict (500ms vs 5s; zero FP on 64KB/64KiB, [5s,15s]vs[5s], 3D/camelCase/timeout_500ms): {conflicts:?}"
    );
    assert_eq!(conflicts[0].uid.as_deref(), Some("ADR-0100"));
    assert_eq!(conflicts[0].related_uid.as_deref(), Some("ADR-0101"));

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn h12_omitted_sensitivity_and_local_only_redaction_and_anti_oracle() {
    let ws = scratch_dir("h12-redaction");
    init_git_repo(&ws);
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/live.rs"), "// live\n").unwrap();

    // 1. Omitted sensitivity ADR (defaults fail-closed to LocalOnly).
    let omitted = seal_adr_md(
        "uid: ADR-PRIV-OMITTED\ntitle: \"Omitted\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nvalid_from: 2026-06-01\npath_globs:\n  - \"deleted/secret/**\"",
        "# Omitted\n\n## Decision\n\nPrivate omitted sensitivity.\n",
    );
    // 2. Broken local_only ADR.
    let broken_local = "---\nuid: ADR-PRIV-BROKEN\ntitle: \"Broken Secret\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: local_only\nstamped_blake3: deadbeef\n---\n\n## Decision\n\nSecret text.\n";
    // 3. Duplicate UID where one copy is local_only.
    let pub_dup = seal_adr_md(
        "uid: ADR-COLLIDE-1\ntitle: \"Public copy\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-01",
        "# Pub\n\n## Decision\n\nPublic copy.\n",
    );
    let priv_dup = seal_adr_md(
        "uid: ADR-COLLIDE-1\ntitle: \"Private copy\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: local_only\nvalid_from: 2026-06-01",
        "# Priv\n\n## Decision\n\nPrivate copy.\n",
    );
    // 4. Public ADR superseding a local_only ADR (must emit ADR_DANGLING_LINK under cloud_llm to avoid oracle!).
    let probe_link = seal_adr_md(
        "uid: ADR-PROBE-LINK\ntitle: \"Probe\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-01\nsupersedes:\n  - ADR-PRIV-OMITTED",
        "# Probe\n\n## Decision\n\nProbe link.\n",
    );

    // 5. Unparseable YAML ADR (duplicate key embedding sensitive token) must redact raw parse error under cloud_llm.
    fs::write(
        ws.join("docs/adr/unparseable-secret.md"),
        "---\nuid: ADR-BAD-YAML\nsecret_SECRET_LEAK_TOKEN: 1\nsecret_SECRET_LEAK_TOKEN: 2\n---\n# Bad\n",
    )
    .unwrap();

    fs::write(ws.join("docs/adr/ADR-PRIV-OMITTED.md"), omitted).unwrap();
    fs::write(ws.join("docs/adr/ADR-PRIV-BROKEN.md"), broken_local).unwrap();
    fs::write(ws.join("docs/adr/ADR-COLLIDE-1-pub.md"), pub_dup).unwrap();
    fs::write(ws.join("docs/adr/secret-private-dup.md"), priv_dup).unwrap();
    fs::write(ws.join("docs/adr/ADR-PROBE-LINK.md"), probe_link).unwrap();

    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "h12 seed"]);

    let report = evaluate_adr_health(&base_config(&ws, "cloud_llm")).unwrap();
    assert!(report.summary.local_only_skipped_adrs >= 2);
    let redacted_broken: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.code == CODE_ADR_BROKEN_STAMP)
        .collect();
    assert_eq!(
        redacted_broken.len(),
        2,
        "expected 2 redacted broken-stamp findings under cloud_llm: {redacted_broken:?}"
    );
    for f in &redacted_broken {
        assert!(f.uid.is_none(), "must redact uid under cloud_llm: {f:?}");
        assert!(f.path.is_none(), "must redact path under cloud_llm: {f:?}");
        assert!(!f.message.contains("SECRET_LEAK_TOKEN"), "{f:?}");
        assert!(!f.message.contains("ADR-PRIV-BROKEN"), "{f:?}");
        assert!(!f.message.contains("unparseable-secret.md"), "{f:?}");
    }
    let local_report = evaluate_adr_health(&base_config(&ws, "strictly_local")).unwrap();
    assert!(
        local_report.findings.iter().any(|f| {
            f.code == CODE_ADR_BROKEN_STAMP
                && f.path.as_deref() == Some("docs/adr/unparseable-secret.md")
        }),
        "strictly_local must retain unparseable path: {:?}",
        local_report.findings
    );
    assert!(
        local_report.findings.iter().any(|f| {
            f.code == CODE_ADR_BROKEN_STAMP
                && f.path.as_deref() == Some("docs/adr/ADR-PRIV-BROKEN.md")
        }),
        "strictly_local must retain local_only broken path: {:?}",
        local_report.findings
    );

    // Duplicate UID involving local_only must redact BOTH uid and local_only path.
    let dup_f = report
        .findings
        .iter()
        .find(|f| f.code == CODE_ADR_DUPLICATE_UID)
        .expect("duplicate finding");
    assert!(dup_f.uid.is_none(), "must redact duplicate uid: {dup_f:?}");
    assert!(!dup_f.message.contains("ADR-COLLIDE-1"), "{}", dup_f.message);
    assert!(!dup_f.message.contains("secret-private-dup.md"), "{}", dup_f.message);

    // Dangling-link anti-oracle: public ADR superseding local_only ADR still reports dangling under cloud_llm.
    assert!(
        report.findings.iter().any(|f| {
            f.code == CODE_ADR_DANGLING_LINK
                && f.uid.as_deref() == Some("ADR-PROBE-LINK")
                && f.related_uid.as_deref() == Some("ADR-PRIV-OMITTED")
        }),
        "cloud_llm must exclude local_only UIDs from link resolution: {:?}",
        report.findings
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn wal_safe_ro_sqlite_sidecars_symlinks_worktree_and_parent_symlink() {
    let base = scratch_dir("wal-and-symlinks");
    let euid = current_euid_for_test();

    // 1. Clean SQLite without -wal/-shm -> 0 sidecars created!
    let db_clean = base.join("clean.sqlite");
    {
        let conn = Connection::open(&db_clean).unwrap();
        conn.execute("CREATE TABLE t (x INT)", []).unwrap();
        conn.execute("INSERT INTO t VALUES (42)", []).unwrap();
    }
    let clean_wal = base.join("clean.sqlite-wal");
    let clean_shm = base.join("clean.sqlite-shm");
    assert!(!clean_wal.exists() && !clean_shm.exists());
    match super::sqlite_ro::open_sqlite_readonly_wal_safe(&db_clean, euid, false) {
        super::sqlite_ro::OpenRoOutcome::Opened(c) => {
            let v: i64 = c.query_row("SELECT x FROM t", [], |r| r.get(0)).unwrap();
            assert_eq!(v, 42);
        }
        other => panic!("expected Opened on clean DB, got {other:?}"),
    }
    assert!(!clean_wal.exists() && !clean_shm.exists(), "must create 0 sidecars");

    // 2. 0-byte -wal without -shm: allow_shm_create=false creates 0 files & returns Unreadable;
    //    allow_shm_create=true opens RO cleanly.
    fs::write(&clean_wal, b"").unwrap();
    match super::sqlite_ro::open_sqlite_readonly_wal_safe(&db_clean, euid, false) {
        super::sqlite_ro::OpenRoOutcome::Unreadable(_) => {}
        other => panic!("expected Unreadable when -wal exists without -shm and allow_shm_create=false, got {other:?}"),
    }
    assert!(!clean_shm.exists(), "DOC-14 mode must create 0 -shm sidecars");

    // 3. Live uncommitted/uncheckpointed WAL frames visible when allow_shm_create=true!
    let db_wal = base.join("live.sqlite");
    let writer = Connection::open(&db_wal).unwrap();
    writer
        .execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; CREATE TABLE t (x INT); INSERT INTO t VALUES (7);")
        .unwrap();
    match super::sqlite_ro::open_sqlite_readonly_wal_safe(&db_wal, euid, true) {
        super::sqlite_ro::OpenRoOutcome::Opened(c) => {
            let v: i64 = c.query_row("SELECT x FROM t", [], |r| r.get(0)).unwrap();
            assert_eq!(v, 7, "must see live WAL frame");
        }
        other => panic!("expected Opened on live WAL DB, got {other:?}"),
    }
    drop(writer);

    // 4. Read-only 0555 dir with genuine WAL-mode DB + `-wal` and no `-shm` -> Unreadable (never Tamper/crash).
    let ro_dir = base.join("ro_dir");
    fs::create_dir_all(&ro_dir).unwrap();
    let ro_db = ro_dir.join("ro.sqlite");
    {
        let c = Connection::open(&ro_db).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; CREATE TABLE t (x INT); INSERT INTO t VALUES (9);",
        )
        .unwrap();
    }
    // Ensure a WAL sidecar exists with zero `-shm` file before chmod 0555.
    let _ = fs::remove_file(ro_dir.join("ro.sqlite-shm"));
    if !ro_dir.join("ro.sqlite-wal").exists() {
        fs::write(ro_dir.join("ro.sqlite-wal"), b"").unwrap();
    }
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
    match super::sqlite_ro::open_sqlite_readonly_wal_safe(&ro_db, euid, true) {
        super::sqlite_ro::OpenRoOutcome::Unreadable(_)
        | super::sqlite_ro::OpenRoOutcome::SandboxRestricted(_) => {}
        other => panic!("expected Unreadable on 0555 dir with WAL DB + -wal and no -shm, got {other:?}"),
    }
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();

    // 5. Symlinked DB / -wal / -shm -> Tamper!
    let sym_db = base.join("sym.sqlite");
    std::os::unix::fs::symlink(&db_clean, &sym_db).unwrap();
    assert!(matches!(
        super::sqlite_ro::open_sqlite_readonly_wal_safe(&sym_db, euid, true),
        super::sqlite_ro::OpenRoOutcome::Tamper(_)
    ));
    let sym_wal_db = base.join("symwal.sqlite");
    fs::copy(&db_clean, &sym_wal_db).unwrap();
    std::os::unix::fs::symlink(&db_clean, base.join("symwal.sqlite-wal")).unwrap();
    assert!(matches!(
        super::sqlite_ro::open_sqlite_readonly_wal_safe(&sym_wal_db, euid, true),
        super::sqlite_ro::OpenRoOutcome::Tamper(_)
    ));

    let sym_shm_db = base.join("symshm.sqlite");
    fs::copy(&db_clean, &sym_shm_db).unwrap();
    std::os::unix::fs::symlink(&db_clean, base.join("symshm.sqlite-shm")).unwrap();
    assert!(matches!(
        super::sqlite_ro::open_sqlite_readonly_wal_safe(&sym_shm_db, euid, true),
        super::sqlite_ro::OpenRoOutcome::Tamper(_)
    ));

    let sym_parent = base.join("sym_db_parent");
    std::os::unix::fs::symlink(&base, &sym_parent).unwrap();
    assert!(matches!(
        super::sqlite_ro::open_sqlite_readonly_wal_safe(&sym_parent.join("clean.sqlite"), euid, true),
        super::sqlite_ro::OpenRoOutcome::Tamper(_)
    ));

    // 6. Symlinked workspace root & symlinked ADR inside docs/adr -> AdrHealthError::Tamper!
    let ws_sym = base.join("ws_sym");
    fs::create_dir_all(ws_sym.join("docs/adr")).unwrap();
    let ws_link = base.join("ws_root_link");
    std::os::unix::fs::symlink(&ws_sym, &ws_link).unwrap();
    assert!(matches!(
        evaluate_adr_health(&base_config(&ws_link, "cloud_llm")),
        Err(AdrHealthError::Tamper(_))
    ));
    let outside = base.join("outside.md");
    fs::write(&outside, "# Outside\n").unwrap();
    std::os::unix::fs::symlink(&outside, ws_sym.join("docs/adr/ADR-0001.md")).unwrap();
    assert!(matches!(
        evaluate_adr_health(&base_config(&ws_sym, "cloud_llm")),
        Err(AdrHealthError::Tamper(_))
    ));

    // 7. Linked `git worktree` (.git regular file) + parent symlink strictly above ws_root -> OK!
    let real_parent = base.join("real_parent");
    let main_repo = real_parent.join("main_repo");
    fs::create_dir_all(main_repo.join("docs/adr")).unwrap();
    fs::create_dir_all(main_repo.join("src")).unwrap();
    fs::write(main_repo.join("src/ok.rs"), "// ok\n").unwrap();
    let ok_adr = seal_adr_md(
        "uid: ADR-20260601-123456\ntitle: \"Worktree OK\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/ok.rs\"",
        "# OK\n\n## Decision\n\nUse `src/ok.rs`.\n",
    );
    fs::write(main_repo.join("docs/adr/ADR-20260601-123456-ok.md"), ok_adr).unwrap();
    init_git_repo(&main_repo);
    git_ok(&main_repo, &["add", "."]);
    git_ok(&main_repo, &["commit", "-m", "main seed"]);

    let wt_path = real_parent.join("wt_linked");
    git_ok(&main_repo, &["worktree", "add", "-q", "-b", "wt-branch", wt_path.to_str().unwrap()]);
    assert!(wt_path.join(".git").is_file(), "worktree .git must be regular file");

    let parent_link = base.join("mount_link");
    std::os::unix::fs::symlink(&real_parent, &parent_link).unwrap();
    let wt_via_parent_symlink = parent_link.join("wt_linked");
    let wt_report = evaluate_adr_health(&base_config(&wt_via_parent_symlink, "cloud_llm"))
        .expect("linked worktree under parent symlink must succeed");
    assert!(wt_report.ok, "expected clean worktree report: {:?}", wt_report.findings);
    assert_eq!(wt_report.summary.active_sealed_adrs, 1);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn real_repo_docs_adr_has_zero_integrity_or_unit_conflict_false_positives() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let mut cfg = base_config(repo_root, "cloud_llm");
    cfg.now_iso = "2026-12-22T18:00:00Z".to_string();
    let report = evaluate_adr_health(&cfg).expect("evaluate real repo docs/adr");
    assert!(report.summary.docs_adr_present);
    assert!(report.summary.total_files >= 30);
    assert_eq!(
        report.summary.error_count, 0,
        "real repo must have 0 integrity errors: {:?}",
        report
            .findings
            .iter()
            .filter(|f| f.severity == AdrHealthSeverity::Error)
            .collect::<Vec<_>>()
    );
    let unit_conflicts: Vec<&AdrHealthFinding> = report
        .findings
        .iter()
        .filter(|f| f.code == CODE_ADR_UNIT_PARAM_CONFLICT)
        .collect();
    assert!(
        unit_conflicts.is_empty(),
        "real repo should have 0 spurious ADR_UNIT_PARAM_CONFLICT findings: {unit_conflicts:?}"
    );
    let maintainers_fp: Vec<&AdrHealthFinding> = report
        .findings
        .iter()
        .filter(|f| {
            f.code == CODE_ADR_BROKEN_FILE_CITATION
                && f.message.contains("_genesis/maintainers.toml")
        })
        .collect();
    assert!(
        maintainers_fp.is_empty(),
        "real repo must have 0 optional _genesis/maintainers.toml broken-citation false positives: {maintainers_fp:?}"
    );
}

#[test]
fn optional_cortex_governance_manifests_are_excluded_while_other_missing_paths_still_flag() {
    let ws = scratch_dir("opt-gov-citations");
    init_git_repo(&ws);
    for rel in [
        "_genesis/constitution.yaml",
        "_cortex/decisions/existing.md",
        ".cortex/rules/existing.yml",
        "scripts/existing.sh",
    ] {
        let p = ws.join(rel);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par).unwrap();
        }
        fs::write(&p, "# live\n").unwrap();
    }

    let adr_body = "# Governance References\n\n\
        ## Decision\n\n\
        - Optional manifests `_genesis/maintainers.toml`, `_GENESIS/Maintainers.toml:12`, \
          `././_genesis/maintainers.toml#L4-L8`, `_cortex/adr_lifecycle.json`, \
          `./_cortex/adr.lock`, `_cortex/pack-receipt.json`, and `././.cortex/managed.lock.json` \
          are absent by design in solo workspaces and must not trigger broken citations.\n\
        - Missing non-manifest files `_genesis/custom_missing.rs`, `_cortex/decisions/deleted.md`, \
          `.cortex/rules/gone.yml`, and `scripts/cortex-toolchain-install.sh` MUST still flag.\n";
    let adr = seal_adr_md(
        "uid: ADR-20260601-AA22CC\ntitle: \"Optional governance manifests\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\npath_globs:\n  - \"scripts/existing.sh\"",
        adr_body,
    );
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::write(ws.join("docs/adr/ADR-20260601-AA22CC-opt-gov.md"), adr).unwrap();
    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "optional gov seed"]);

    let report = evaluate_adr_health(&base_config(&ws, "cloud_llm")).expect("evaluate");
    assert_eq!(report.summary.error_count, 0, "{:?}", report.findings);

    let broken = report
        .findings
        .iter()
        .find(|f| f.code == CODE_ADR_BROKEN_FILE_CITATION)
        .expect("expected broken citations for non-optional missing files");
    for expected in [
        "_genesis/custom_missing.rs",
        "_cortex/decisions/deleted.md",
        ".cortex/rules/gone.yml",
        "scripts/cortex-toolchain-install.sh",
    ] {
        assert!(
            broken.message.contains(expected),
            "expected missing `{expected}` in: {}",
            broken.message
        );
    }
    for ignored in [
        "maintainers.toml",
        "adr_lifecycle.json",
        "adr.lock",
        "pack-receipt.json",
        "managed.lock.json",
    ] {
        assert!(
            !broken.message.contains(ignored),
            "optional governance manifest `{ignored}` must not trigger: {}",
            broken.message
        );
    }

    // Steelman drift bridge shares the same extractor: ADR citing ONLY optional manifests produces 0 bullets.
    let clean_only_body = "# Solo Contract\n\n## Decision\n\n\
        - Enforce `_genesis/maintainers.toml`, `_cortex/adr_lifecycle.json`, `_cortex/adr.lock`, \
          `_cortex/pack-receipt.json`, and `././.cortex/managed.lock.json` when present.\n";
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let git_snap = super::steelman_drift::collect_git_tracked_files_bounded(&ws, deadline);
    let globs = vec!["scripts/existing.sh".to_string()];
    let target = super::steelman_drift::SteelmanDriftTarget {
        uid: "ADR-20260601-AA22CC",
        body: clean_only_body,
        valid_from: "2026-06-01",
        last_reviewed_at: None,
        path_globs: &globs,
        exclude_path_globs: &[],
    };
    let drift = super::steelman_drift::evaluate_steelman_drift_bounded(
        &ws,
        &git_snap,
        None,
        "ws:test",
        "cloud_llm",
        "2026-06-02T00:00:00Z",
        current_euid_for_test(),
        &[target],
        deadline,
    );
    assert!(
        drift.bullets.is_empty(),
        "optional governance manifests must not inject Steelman drift bullets: {:?}",
        drift.bullets
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn broad_path_globs_honors_small_repo_floor_per_glob_union_exclude_and_h12() {
    // 1. Pure unit checks: small repo (< 25 files) never triggers even at 100% coverage.
    let small: Vec<String> = (0..20).map(|i| format!("src/f{i:02}.rs")).collect();
    assert!(
        super::glob_hygiene::evaluate_glob_fanout(&["src/**".to_string()], &[], &small).is_none()
    );

    // 2. Per-glob > 10% && >= 25 triggers; exclude_path_globs carving clears it.
    let mut large: Vec<String> = (0..30).map(|i| format!("src/core/f{i:02}.rs")).collect();
    large.extend((0..70).map(|i| format!("src/other/f{i:02}.rs")));
    let per_glob =
        super::glob_hygiene::evaluate_glob_fanout(&["src/core/**".to_string()], &[], &large)
            .expect("30/100 single glob must trigger");
    assert_eq!(per_glob.broad_single_globs.len(), 1);
    assert_eq!(per_glob.broad_single_globs[0].1, 30);
    assert!(per_glob.union_exceeds_threshold);

    let carved = super::glob_hygiene::evaluate_glob_fanout(
        &["src/core/**".to_string()],
        &["src/core/f{1,2}*.rs".to_string()],
        &large,
    );
    assert!(
        carved.is_none(),
        "exclude_path_globs carving to 10/100 must clear broad glob warning: {carved:?}"
    );

    // 3. Union > 20% with narrow per-globs (<= 10% each) triggers union check, while 15% stays clean.
    let mut union_15: Vec<String> = Vec::new();
    for i in 0..15 {
        union_15.push(format!("src/core/f{i:02}.rs"));
    }
    assert!(super::glob_hygiene::evaluate_glob_fanout(&union_15, &[], &large).is_none());

    let mut union_26: Vec<String> = Vec::new();
    for i in 0..26 {
        union_26.push(format!("src/core/f{i:02}.rs"));
    }
    let rep_union = super::glob_hygiene::evaluate_glob_fanout(&union_26, &[], &large)
        .expect("26/100 union must trigger > 20% threshold");
    assert!(rep_union.broad_single_globs.is_empty());
    assert!(rep_union.union_exceeds_threshold);
    assert_eq!(rep_union.union_matched_files, 26);

    // 4. End-to-end `evaluate_adr_health` emits ADR_BROAD_PATH_GLOBS for public ADR and skips local_only under cloud_llm.
    let ws = scratch_dir("broad-globs");
    init_git_repo(&ws);
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    for i in 0..40 {
        fs::write(ws.join(format!("src/m{i:02}.rs")), "pub fn x() {}\n").unwrap();
    }
    let pub_adr = seal_adr_md(
        "uid: ADR-20260601-BB1101\ntitle: \"Public broad\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/**\"",
        "# Public Broad\n\n## Decision\n\nApplies broadly.\n",
    );
    let local_adr = seal_adr_md(
        "uid: ADR-20260601-BB1102\ntitle: \"Secret broad\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: local_only\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/**\"",
        "# Secret Broad\n\n## Decision\n\nApplies secretly.\n",
    );
    fs::write(ws.join("docs/adr/ADR-20260601-BB1101-pub.md"), pub_adr).unwrap();
    fs::write(ws.join("docs/adr/ADR-20260601-BB1102-sec.md"), local_adr).unwrap();
    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "broad seed"]);

    let cloud_rep = evaluate_adr_health(&base_config(&ws, "cloud_llm")).expect("cloud eval");
    let broad_cloud: Vec<&AdrHealthFinding> = cloud_rep
        .findings
        .iter()
        .filter(|f| f.code == CODE_ADR_BROAD_PATH_GLOBS)
        .collect();
    assert_eq!(broad_cloud.len(), 1, "{broad_cloud:?}");
    assert_eq!(broad_cloud[0].uid.as_deref(), Some("ADR-20260601-BB1101"));

    let local_rep = evaluate_adr_health(&base_config(&ws, "strictly_local")).expect("local eval");
    let broad_local: Vec<&AdrHealthFinding> = local_rep
        .findings
        .iter()
        .filter(|f| f.code == CODE_ADR_BROAD_PATH_GLOBS)
        .collect();
    assert_eq!(broad_local.len(), 2, "{broad_local:?}");

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn file_anchored_scip_drift_checks_file_scope_outgoing_edges_cap_fallback_and_query_plans() {
    let ws = scratch_dir("scip-file-anchored");
    init_git_repo(&ws);
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/auth.rs"), "pub struct AuthService;\n").unwrap();
    fs::write(ws.join("src/orchestrate.rs"), "pub fn run_session() {}\n").unwrap();
    fs::write(ws.join("src/pi.rs"), "pub fn verify_pi_layout() {}\n").unwrap();
    fs::write(ws.join("src/other.rs"), "pub fn helper() {}\n").unwrap();

    let adr_body = "# Orchestrate Anchored Symbols\n\n\
        ## Decision\n\n\
        - Anchored same-file def `src/auth.rs::check_session` and owner-qualified `./src/auth.rs::AuthService::verify_token` must pass.\n\
        - Anchored wrong-owner `./src/auth.rs::AuthService::removed_method` must drift.\n\
        - Anchored phantom `src/orchestrate.rs::verify_pi_layout` must drift when `src/pi.rs` defines it with no outgoing edge from `src/orchestrate.rs`.\n\
        - Anchored ubiquitous def `src/other.rs::common_fn` and ubiquitous outgoing edge `src/orchestrate.rs::common_fn` must pass past the 64-row cache cap.\n";
    let adr = seal_adr_md(
        "uid: ADR-20260601-CC33EE\ntitle: \"File-anchored SCIP\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/orchestrate.rs\"\n  - \"src/auth.rs\"",
        adr_body,
    );
    fs::write(ws.join("docs/adr/ADR-20260601-CC33EE-anchored.md"), adr).unwrap();
    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "file anchored scip seed"]);
    let head_sha = git_ok(&ws, &["rev-parse", "HEAD"]);

    let db_path = ws.join("cortex.sqlite");
    let code_db = ws.join("cortex_code.sqlite");
    let engine = CortexEngine::open(&db_path, Some(&code_db), None, None, 2).expect("open");

    // 1. Verify EXPLAIN QUERY PLAN uses indexed seeks (zero table SCAN) on all file-anchored SQLs
    //    both before and after ANALYZE.
    let assert_indexed_plans = |conn: &Connection| {
        let checks: [(&str, [&str; 5], &[&str]); 2] = [
            (
                super::scip_drift::SQL_FIND_SCIP_DEF_IN_FILE_BY_LOWER_DN,
                ["ws:test", "src/auth.rs", "check_session", "cloud_llm", ""],
                &["sqlite_autoindex_scip_symbols_1", "idx_scip_sym_ns_kind_lower_dn"],
            ),
            (
                super::scip_drift::SQL_FIND_SCIP_OUTGOING_REL_BY_LOWER_DN,
                ["ws:test", "src/orchestrate.rs", "common_fn", "cloud_llm", ""],
                &["sqlite_autoindex_scip_relationships_1", "idx_scip_sym_ns_kind_lower_dn"],
            ),
        ];
        for (sql, bind, expected_idxs) in checks {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let plans: Vec<String> = stmt
                .query_map(params![bind[0], bind[1], bind[2], bind[3], bind[4]], |r| {
                    r.get::<_, String>(3)
                })
                .unwrap()
                .filter_map(Result::ok)
                .collect();
            let joined = plans.join(" | ");
            assert!(
                expected_idxs.iter().any(|idx| joined.contains(idx)) && !joined.contains("SCAN "),
                "expected indexed seek ({expected_idxs:?}) with zero SCAN, got: {joined}"
            );
        }
    };
    {
        let conn = Connection::open(&code_db).unwrap();
        assert_indexed_plans(&conn);
    }

    // 2. Build a fresh SCIP index where:
    //    - `src/pi.rs` defines `verify_pi_layout` AND even calls `src/orchestrate.rs::run_session` (reverse edge must NOT satisfy `src/orchestrate.rs::verify_pi_layout`!).
    //    - 70 files define `common_fn` (> SCIP_DN_CACHE_LIMIT = 64), with `src/other.rs` at the end, and `src/orchestrate.rs` calls `src/other.rs::common_fn`.
    let mut docs = vec![
        serde_json::json!({
            "relative_path": "src/auth.rs",
            "language": "rust",
            "symbols": [
                { "symbol": "rust-analyzer cargo app 0.1.0 auth/AuthService#", "kind": "Struct", "display_name": "AuthService" },
                { "symbol": "rust-analyzer cargo app 0.1.0 auth/AuthService#verify_token().", "kind": "Method", "display_name": "verify_token" },
                { "symbol": "rust-analyzer cargo app 0.1.0 auth/OtherService#removed_method().", "kind": "Method", "display_name": "removed_method" },
                { "symbol": "rust-analyzer cargo app 0.1.0 auth/check_session().", "kind": "Function", "display_name": "check_session" }
            ],
            "relationships": []
        }),
        serde_json::json!({
            "relative_path": "src/pi.rs",
            "language": "rust",
            "symbols": [
                { "symbol": "rust-analyzer cargo app 0.1.0 pi/verify_pi_layout().", "kind": "Function", "display_name": "verify_pi_layout" }
            ],
            "relationships": [
                {
                    "src_symbol": "rust-analyzer cargo app 0.1.0 pi/verify_pi_layout().",
                    "dst_file_path": "src/orchestrate.rs",
                    "dst_symbol": "rust-analyzer cargo app 0.1.0 orchestrate/run_session().",
                    "rel_kind": "CALLS"
                }
            ]
        }),
    ];
    for i in 0..70 {
        docs.push(serde_json::json!({
            "relative_path": format!("src/gen_{i:02}.rs"),
            "language": "rust",
            "symbols": [
                {
                    "symbol": format!("rust-analyzer cargo app 0.1.0 gen_{i:02}/common_fn()."),
                    "kind": "Function",
                    "display_name": "common_fn"
                }
            ],
            "relationships": [
                {
                    "src_symbol": format!("rust-analyzer cargo app 0.1.0 gen_{i:02}/common_fn()."),
                    "dst_file_path": "src/auth.rs",
                    "dst_symbol": "rust-analyzer cargo app 0.1.0 auth/check_session().",
                    "rel_kind": "CALLS"
                }
            ]
        }));
    }
    docs.push(serde_json::json!({
        "relative_path": "src/other.rs",
        "language": "rust",
        "symbols": [
            { "symbol": "rust-analyzer cargo app 0.1.0 other/common_fn().", "kind": "Function", "display_name": "common_fn" }
        ],
        "relationships": []
    }));
    docs.push(serde_json::json!({
        "relative_path": "src/orchestrate.rs",
        "language": "rust",
        "symbols": [
            { "symbol": "rust-analyzer cargo app 0.1.0 orchestrate/run_session().", "kind": "Function", "display_name": "run_session" }
        ],
        "relationships": [
            {
                "src_symbol": "rust-analyzer cargo app 0.1.0 orchestrate/run_session().",
                "dst_file_path": "src/other.rs",
                "dst_symbol": "rust-analyzer cargo app 0.1.0 other/common_fn().",
                "rel_kind": "CALLS"
            }
        ]
    }));

    let scip_json_before = serde_json::json!({ "documents": docs }).to_string();
    engine
        .ingest_scip_json_for_namespace(
            "ws:test",
            Sensitivity::Shareable,
            &scip_json_before,
            &head_sha,
            "2026-06-15T00:00:00Z",
        )
        .unwrap();

    let mut cfg = base_config(&ws, "cloud_llm");
    cfg.code_db_path = Some(code_db.clone());
    let rep_before = evaluate_adr_health(&cfg).unwrap();
    assert_eq!(rep_before.summary.scip_status, ScipHealthStatus::Fresh);
    let drifted = rep_before
        .findings
        .iter()
        .find(|f| f.code == CODE_ADR_DRIFTED_SYMBOLS)
        .expect("expected drifted file-anchored symbols");
    assert!(
        drifted.message.contains("src/orchestrate.rs::verify_pi_layout"),
        "phantom cross-file symbol must drift: {}",
        drifted.message
    );
    assert!(
        drifted
            .message
            .contains("src/auth.rs::AuthService::removed_method"),
        "wrong-owner file-anchored symbol must drift: {}",
        drifted.message
    );
    for clean in [
        "src/auth.rs::check_session",
        "src/auth.rs::AuthService::verify_token",
        "src/other.rs::common_fn",
        "src/orchestrate.rs::common_fn",
    ] {
        assert!(
            !drifted.message.contains(clean),
            "valid file-anchored symbol `{clean}` false-positived in: {}",
            drifted.message
        );
    }

    // Steelman drift parity check before adding outgoing CALLS edge.
    {
        let code_pool = crate::db::SqlitePool::open_code(&code_db, 1).expect("open code pool");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let git_snap = super::steelman_drift::collect_git_tracked_files_bounded(&ws, deadline);
        let globs = vec![
            "src/orchestrate.rs".to_string(),
            "src/auth.rs".to_string(),
        ];
        let target = super::steelman_drift::SteelmanDriftTarget {
            uid: "ADR-20260601-CC33EE",
            body: adr_body,
            valid_from: "2026-06-01",
            last_reviewed_at: None,
            path_globs: &globs,
            exclude_path_globs: &[],
        };
        let sdrift = super::steelman_drift::evaluate_steelman_drift_bounded(
            &ws,
            &git_snap,
            Some(&code_pool),
            "ws:test",
            "cloud_llm",
            "2026-06-02T00:00:00Z",
            current_euid_for_test(),
            &[target],
            deadline,
        );
        let sum = sdrift
            .by_uid
            .get("ADR-20260601-CC33EE")
            .expect("expected steelman drift summary");
        assert!(
            sum.drifted_symbols
                .iter()
                .any(|s| s == "src/orchestrate.rs::verify_pi_layout"),
            "steelman_drift must flag phantom cross-file symbol: {:?}",
            sum.drifted_symbols
        );
        assert!(
            !sum.drifted_symbols
                .iter()
                .any(|s| s == "src/other.rs::common_fn" || s == "src/orchestrate.rs::common_fn"),
            "steelman_drift must respect >64 cap fallback: {:?}",
            sum.drifted_symbols
        );
    }

    // 3. Once `src/orchestrate.rs` gains a real outgoing CALLS edge to `verify_pi_layout`,
    //    `src/orchestrate.rs::verify_pi_layout` clears in both `adr_health` and `steelman_drift`.
    let orch_doc = docs.last_mut().unwrap();
    orch_doc["relationships"].as_array_mut().unwrap().push(serde_json::json!({
        "src_symbol": "rust-analyzer cargo app 0.1.0 orchestrate/run_session().",
        "dst_file_path": "src/pi.rs",
        "dst_symbol": "rust-analyzer cargo app 0.1.0 pi/verify_pi_layout().",
        "rel_kind": "CALLS"
    }));
    let scip_json_after = serde_json::json!({ "documents": docs }).to_string();
    engine
        .ingest_scip_json_for_namespace(
            "ws:test",
            Sensitivity::Shareable,
            &scip_json_after,
            &head_sha,
            "2026-06-15T00:01:00Z",
        )
        .unwrap();

    let rep_after = evaluate_adr_health(&cfg).unwrap();
    let drifted_after = rep_after
        .findings
        .iter()
        .find(|f| f.code == CODE_ADR_DRIFTED_SYMBOLS)
        .expect("AuthService::removed_method still drifts");
    assert!(
        !drifted_after
            .message
            .contains("src/orchestrate.rs::verify_pi_layout"),
        "connected outgoing CALLS edge must clear drift: {}",
        drifted_after.message
    );
    assert!(
        drifted_after
            .message
            .contains("src/auth.rs::AuthService::removed_method"),
        "wrong-owner symbol must still drift: {}",
        drifted_after.message
    );

    // 4. Direct H12, Parameter-stub rejection, owner-pushdown (>16 types), and post-ANALYZE plan tests.
    {
        let conn = Connection::open(&code_db).unwrap();
        // Parameter stub must never satisfy outgoing definition lookup.
        conn.execute(
            "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, sensitivity)
             VALUES ('ws:test', 'src/pi.rs', 'rust-analyzer cargo app 0.1.0 pi/param_only.(cfg)', 'Parameter', 'param_only', 'shareable')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO scip_relationships (namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind)
             VALUES ('ws:test', 'src/orchestrate.rs', 'rust-analyzer cargo app 0.1.0 orchestrate/run_session().', 'src/pi.rs', 'rust-analyzer cargo app 0.1.0 pi/param_only.(cfg)', 'REFERENCES')",
            [],
        )
        .unwrap();
        // 20 types defining `make_item` in `src/auth.rs` + outgoing calls from `src/orchestrate.rs` (> LIMIT 16).
        for i in 0..20 {
            let sym = format!("rust-analyzer cargo app 0.1.0 auth/Type{i:02}#make_item().");
            conn.execute(
                "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, sensitivity)
                 VALUES ('ws:test', 'src/auth.rs', ?1, 'Method', 'make_item', 'shareable')",
                params![sym],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO scip_relationships (namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind)
                 VALUES ('ws:test', 'src/orchestrate.rs', 'rust-analyzer cargo app 0.1.0 orchestrate/run_session().', 'src/auth.rs', ?1, 'CALLS')",
                params![sym],
            )
            .unwrap();
        }
        conn.execute_batch("ANALYZE;").unwrap();
        assert_indexed_plans(&conn);

        {
            let mut cache = super::scip_drift::ScipLookupCache::new(&conn, "ws:test", "cloud_llm");
            assert!(
                !cache
                    .has_file_anchored_symbol("src/orchestrate.rs", None, "param_only")
                    .expect("param_only lookup"),
                "Parameter stub must never validate outgoing file-anchored symbol"
            );
            assert!(
                cache
                    .has_file_anchored_symbol("src/orchestrate.rs", Some("type19"), "make_item")
                    .expect("owner pushdown lookup"),
                "owner pushdown must resolve 20th type past LIMIT 16"
            );
        }

        conn.execute(
            "UPDATE scip_symbols SET sensitivity = 'local_only' WHERE namespace = 'ws:test' AND file_path = 'src/orchestrate.rs'",
            [],
        )
        .unwrap();
        let mut cloud_cache = super::scip_drift::ScipLookupCache::new(&conn, "ws:test", "cloud_llm");
        assert!(
            !cloud_cache
                .has_file_anchored_symbol("src/orchestrate.rs", None, "verify_pi_layout")
                .expect("cloud lookup"),
            "H12 violation: local_only src edge must not validate under cloud_llm"
        );
        let mut local_cache =
            super::scip_drift::ScipLookupCache::new(&conn, "ws:test", "strictly_local");
        assert!(
            local_cache
                .has_file_anchored_symbol("src/orchestrate.rs", None, "verify_pi_layout")
                .expect("local lookup"),
            "strictly_local must allow local_only src edge"
        );
    }

    drop(engine);
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn review_hardening_covers_probes_interior_dots_inline_fences_and_glob_dedup() {
    use std::collections::{BTreeSet, HashSet};

    // 1. `citations.rs`: interior `/./` rejected; line-leading ```inline``` code never opens a fence.
    let top: HashSet<String> = ["_genesis", "src"].into_iter().map(String::from).collect();
    let dirs: HashSet<String> = ["_genesis", "src"].into_iter().map(String::from).collect();
    assert!(
        super::citations::extract_anchored_file_citation_with_dirs(
            "_genesis/./maintainers.toml",
            &top,
            &dirs
        )
        .is_none()
    );
    let body = "## Decision\n\n```src/inline_code.rs``` is mentioned inline.\n- Missing `src/really_deleted.rs` must still be extracted.\n";
    let lines = super::citations::extract_decision_lines(body);
    assert!(
        lines.iter().any(|l| l.contains("src/really_deleted.rs")),
        "line-leading inline triple-backtick code must not swallow decision lines: {lines:?}"
    );

    // 2. `glob_hygiene.rs`: Unverifiable exclude fails safe (None); duplicate normalized globs dedup;
    //    fractional percentages format cleanly with 1 decimal place.
    let files_250: Vec<String> = (0..250).map(|i| format!("src/mod/f{i:03}.rs")).collect();
    assert!(
        super::glob_hygiene::evaluate_glob_fanout(
            &["src/mod/**".to_string()],
            &["src/mod/{a,{b,c}}/*.rs".to_string()],
            &files_250,
        )
        .is_none(),
        "unverifiable exclude_path_globs must fail safe to None"
    );
    let dup_rep = super::glob_hygiene::evaluate_glob_fanout(
        &[
            "src/mod/".to_string(),
            "././src/mod/**".to_string(),
            "src/mod/**".to_string(),
        ],
        &[],
        &files_250,
    )
    .expect("expected broad glob report");
    assert_eq!(
        dup_rep.broad_single_globs.len(),
        1,
        "equivalent normalized globs must dedup to 1 entry: {:?}",
        dup_rep.broad_single_globs
    );
    let mut files_250_split: Vec<String> = (0..26).map(|i| format!("src/hot/f{i:02}.rs")).collect();
    files_250_split.extend((0..224).map(|i| format!("src/cold/f{i:03}.rs")));
    let scope_msg = super::glob_hygiene::format_draft_scope_blind_spot(
        "ADR-20261223-FF0001",
        &["src/hot/**".to_string()],
        &[],
        &files_250_split,
        |g| g.to_string(),
    )
    .expect("26/250 = 10.4% > 10% must trigger");
    assert!(scope_msg.contains("10.4%"), "expected 10.4% in: {scope_msg}");

    // 3. `scip_probes.rs`: rejects prose parentheticals, compound expressions, and malformed owners;
    //    supports balanced generics, 2-char owners, and polyglot `Class.method`.
    let mut probes = BTreeSet::new();
    super::scip_probes::extract_symbol_probes_from_line_with_dirs(
        "In `src/auth.rs`, reject `bad_token (deprecated)`, `foo_bar() && baz_qux()`, \
         `src/auth.rs::foo bar::verify_token`, while keeping `src/auth.rs::AuthService<T>::verify_token()`, \
         `src/auth.rs::db::open_pool`, and `src/auth.ts::AuthService.verifyToken()`.",
        &top,
        &dirs,
        &mut probes,
    );
    let displays: Vec<String> = probes
        .iter()
        .map(|p| match p {
            super::scip_probes::SymbolProbe::Direct { display, .. }
            | super::scip_probes::SymbolProbe::Qualified { display, .. }
            | super::scip_probes::SymbolProbe::FileAnchored { display, .. } => display.clone(),
        })
        .collect();
    for bad in ["bad_token()", "foo_bar()", "foo bar"] {
        assert!(
            !displays.iter().any(|d| d.contains(bad)),
            "unexpected malformed probe `{bad}` in: {displays:?}"
        );
    }
    assert!(probes.iter().any(|p| matches!(
        p,
        super::scip_probes::SymbolProbe::FileAnchored {
            file_path,
            owner_lower: Some(o),
            ident_lower,
            ..
        } if file_path == "src/auth.rs" && o == "authservice" && ident_lower == "verify_token"
    )));
    assert!(probes.iter().any(|p| matches!(
        p,
        super::scip_probes::SymbolProbe::FileAnchored {
            file_path,
            owner_lower: Some(o),
            ident_lower,
            ..
        } if file_path == "src/auth.rs" && o == "db" && ident_lower == "open_pool"
    )));
    assert!(probes.iter().any(|p| matches!(
        p,
        super::scip_probes::SymbolProbe::FileAnchored {
            file_path,
            owner_lower: Some(o),
            ident_lower,
            ..
        } if file_path == "src/auth.ts" && o == "authservice" && ident_lower == "verifytoken"
    )));
}

#[test]
fn historical_amends_to_superseded_by_evolution_chronology_and_fail_closed_guards() {
    use crate::adr_lifecycle::solo_pin::write_solo_lifecycle_pin;
    use crate::adr_lifecycle::{
        AdrContestStatus, AdrLifecycleEntry, AdrLifecycleLedger, AdrLifecycleStatus,
        AdrRevocationKind, write_adr_lifecycle_ledger_atomic_nofollow,
    };
    use std::collections::BTreeMap;

    let ws = scratch_dir("historical-amends-evolution");
    init_git_repo(&ws);
    let ch = scratch_dir("historical-amends-ch");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/live.rs"), "pub fn live() {}\n").unwrap();

    let seal_custom_ts = |fm_extra: &str, stamped_at: Option<&str>, body: &str| -> String {
        let draft = format!("---\n{fm_extra}\n---\n\n{body}\n");
        let parsed = parse_markdown_adr(&draft).expect("parse draft");
        let body_hash = compute_adr_body_blake3(&draft);
        let bound_hash = adr_frontmatter_signing_digest(&parsed.frontmatter, &body_hash);
        let ts_line = stamped_at
            .map(|t| format!("stamped_at: {t}\n"))
            .unwrap_or_default();
        format!(
            "---\n{fm_extra}\ncortex_stamp: {body_hash}\nstamped_blake3: {body_hash}\n{ts_line}cortex_bound_blake3: {bound_hash}\n---\n\n{body}\n"
        )
    };

    let write_adr = |name: &str, content: &str| {
        fs::write(ws.join("docs/adr").join(name), content).unwrap();
    };

    let target_body = "# Target\n\n## Decision\n\n- Keep `src/live.rs` intact.";
    let adr0005 = seal_custom_ts(
        "uid: ADR-0005\ntitle: \"Evolved Base\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-05-01\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-05-01T00:00:00Z"),
        target_body,
    );
    let adr0006 = seal_custom_ts(
        "uid: ADR-0006\ntitle: \"Failed Base\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-05-01\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-05-01T00:00:00Z"),
        target_body,
    );
    let adr0007 = seal_custom_ts(
        "uid: ADR-0007\ntitle: \"Dangling Successor Base\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-05-01\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-05-01T00:00:00Z"),
        target_body,
    );
    let adr0008 = seal_custom_ts(
        "uid: ADR-0008\ntitle: \"Local Only Base\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: local_only\nvalid_from: 2026-05-01\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-05-01T00:00:00Z"),
        target_body,
    );
    let adr0010 = seal_custom_ts(
        "uid: ADR-0010\ntitle: \"Replacement\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-10\nsupersedes:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-06-10T11:59:00Z"),
        target_body,
    );
    let adr0011 = seal_custom_ts(
        "uid: ADR-0011\ntitle: \"Missing Superseded By Field\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-05-01\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-05-01T00:00:00Z"),
        target_body,
    );
    let adr0012 = seal_custom_ts(
        "uid: ADR-0012\ntitle: \"Provisional Successor Base\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-05-01\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-05-01T00:00:00Z"),
        target_body,
    );
    let adr0013 = seal_custom_ts(
        "uid: ADR-0013\ntitle: \"Cycle A\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-05-01\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-05-01T00:00:00Z"),
        target_body,
    );
    let adr0014 = seal_custom_ts(
        "uid: ADR-0014\ntitle: \"Cycle B\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-05-01\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-05-01T00:00:00Z"),
        target_body,
    );
    let adr0015 = seal_custom_ts(
        "uid: ADR-0015\ntitle: \"Two Hop Base\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-05-01\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-05-01T00:00:00Z"),
        target_body,
    );
    let adr0016 = seal_custom_ts(
        "uid: ADR-0016\ntitle: \"Local Successor Base\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-05-01\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-05-01T00:00:00Z"),
        target_body,
    );
    let adr0017 = seal_custom_ts(
        "uid: ADR-0017\ntitle: \"Local Only Successor\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: local_only\nvalid_from: 2026-06-10\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-06-10T11:59:00Z"),
        target_body,
    );
    let adr0018 = seal_custom_ts(
        "uid: ADR-0018\ntitle: \"Amender Is Successor Base\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-05-01\npath_globs:\n  - \"src/live.rs\"",
        Some("2026-05-01T00:00:00Z"),
        target_body,
    );

    write_adr("ADR-0005-evolved.md", &adr0005);
    write_adr("ADR-0006-failed.md", &adr0006);
    write_adr("ADR-0007-dangling.md", &adr0007);
    write_adr("ADR-0008-local.md", &adr0008);
    write_adr("ADR-0010-replacement.md", &adr0010);
    write_adr("ADR-0011-no-sup.md", &adr0011);
    write_adr("ADR-0012-prov-sup-base.md", &adr0012);
    write_adr("ADR-0013-cycle-a.md", &adr0013);
    write_adr("ADR-0014-cycle-b.md", &adr0014);
    write_adr("ADR-0015-two-hop-base.md", &adr0015);
    write_adr("ADR-0016-local-sup-base.md", &adr0016);
    write_adr("ADR-0017-local-sup.md", &adr0017);
    write_adr("ADR-0018-amender-is-sup-base.md", &adr0018);
    // Unsealed PROVISIONAL target used as a bogus successor for ADR-0012.
    write_adr(
        "ADR-0099-prov-successor.md",
        "---\nuid: ADR-0099\ntitle: \"Unsealed Successor\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-06-10\npath_globs:\n  - \"src/live.rs\"\n---\n\n# Draft\n\n## Decision\n\n- Unsealed replacement.\n",
    );

    // Historical sealed ADR stamped same day strictly before deprecation -> exempt.
    write_adr(
        "ADR-2001-hist-stamped.md",
        &seal_custom_ts(
            "uid: ADR-2001\ntitle: \"Historical Stamped\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-10\namends:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-10T11:59:59Z"),
            target_body,
        ),
    );
    // Sealed ADR stamped AFTER deprecation -> must warn.
    write_adr(
        "ADR-2002-post-stamped.md",
        &seal_custom_ts(
            "uid: ADR-2002\ntitle: \"Post Deprecation Stamped\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-09\namends:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-10T12:00:01Z"),
            target_body,
        ),
    );
    // Sealed ADR without stamped_at, strictly prior date-only valid_from -> exempt.
    write_adr(
        "ADR-2003-prior-date.md",
        &seal_custom_ts(
            "uid: ADR-2003\ntitle: \"Prior Date Fallback\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-09\namends:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"",
            None,
            target_body,
        ),
    );
    // Sealed ADR without stamped_at, same-day date-only valid_from -> must fail closed and warn.
    write_adr(
        "ADR-2004-sameday-date.md",
        &seal_custom_ts(
            "uid: ADR-2004\ntitle: \"Same Day Date Fallback\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-10\namends:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"",
            None,
            target_body,
        ),
    );
    // Sealed ADR with malformed stamped_at (must fail closed, never falling back to valid_from).
    write_adr(
        "ADR-2005-bad-stamped.md",
        &seal_custom_ts(
            "uid: ADR-2005\ntitle: \"Bad Stamped At\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"",
            Some("not-a-utc-timestamp"),
            target_body,
        ),
    );
    // Sealed ADR missing both stamped_at and valid_from -> must fail closed and warn.
    write_adr(
        "ADR-2006-no-timestamps.md",
        &seal_custom_ts(
            "uid: ADR-2006\ntitle: \"No Timestamps\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\namends:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"",
            None,
            target_body,
        ),
    );
    // PROVISIONAL draft amending evolved ADR -> must always warn.
    write_adr(
        "ADR-2007-provisional.md",
        "---\nuid: ADR-2007\ntitle: \"Provisional Draft\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"\n---\n\n# Draft\n\n## Decision\n\n- Draft amendment.\n",
    );
    // Historical sealed ADR amending a `failed_in_production` ADR -> must still warn.
    write_adr(
        "ADR-2008-amends-failed.md",
        &seal_custom_ts(
            "uid: ADR-2008\ntitle: \"Amends Failed\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0006\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-01T00:00:00Z"),
            target_body,
        ),
    );
    // Historical sealed ADR amending a target whose `superseded_by` does not resolve -> must still warn.
    write_adr(
        "ADR-2009-amends-unresolved-sup.md",
        &seal_custom_ts(
            "uid: ADR-2009\ntitle: \"Amends Unresolved Successor\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0007\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-01T00:00:00Z"),
            target_body,
        ),
    );
    // Retired sealed ADR (superseded by ADR-2011) amending a failed ADR -> retired ADRs stay silent.
    write_adr(
        "ADR-2010-retired-amender.md",
        &seal_custom_ts(
            "uid: ADR-2010\ntitle: \"Retired Amender\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0006\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-01T00:00:00Z"),
            target_body,
        ),
    );
    write_adr(
        "ADR-2011-supersedes-retired.md",
        &seal_custom_ts(
            "uid: ADR-2011\ntitle: \"Supersedes Retired Amender\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-05\nsupersedes:\n  - ADR-2010\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-05T00:00:00Z"),
            target_body,
        ),
    );
    // Public ADR amending a local_only ledger-deprecated target -> under cloud_llm must emit
    // unresolved-target warning (zero H12 deprecation oracle); under strictly_local exempts.
    write_adr(
        "ADR-2012-amends-local.md",
        &seal_custom_ts(
            "uid: ADR-2012\ntitle: \"Amends Local Target\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0008\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-01T00:00:00Z"),
            target_body,
        ),
    );
    // Exact-equal UTC timestamp -> fails closed and warns.
    write_adr(
        "ADR-2013-equal-ts.md",
        &seal_custom_ts(
            "uid: ADR-2013\ntitle: \"Exact Equal Timestamp\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-10\namends:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-10T12:00:00Z"),
            target_body,
        ),
    );
    // Timezone-naive datetime -> must fail closed and warn.
    write_adr(
        "ADR-2014-naive-ts.md",
        &seal_custom_ts(
            "uid: ADR-2014\ntitle: \"Naive Datetime\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-10T11:30:00"),
            target_body,
        ),
    );
    // Explicit non-UTC offset -> must fail closed and warn.
    write_adr(
        "ADR-2015-non-utc-offset.md",
        &seal_custom_ts(
            "uid: ADR-2015\ntitle: \"Non UTC Offset\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-10T08:00:00-05:00"),
            target_body,
        ),
    );
    // PROVISIONAL draft whose UID is superseded on disk -> must STILL warn (never treated as retired).
    write_adr(
        "ADR-2016-prov-superseded.md",
        "---\nuid: ADR-2016\ntitle: \"Provisional Superseded Draft\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0005\npath_globs:\n  - \"src/live.rs\"\n---\n\n# Draft\n\n## Decision\n\n- Provisional draft.\n",
    );
    write_adr(
        "ADR-2017-supersedes-prov.md",
        &seal_custom_ts(
            "uid: ADR-2017\ntitle: \"Supersedes Provisional UID\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-05\nsupersedes:\n  - ADR-2016\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-05T00:00:00Z"),
            target_body,
        ),
    );
    // Historical sealed ADR amending ADR-0011 (superseded_by: None) -> must warn.
    write_adr(
        "ADR-2018-amends-no-sup.md",
        &seal_custom_ts(
            "uid: ADR-2018\ntitle: \"Amends Missing Superseded By\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0011\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-01T00:00:00Z"),
            target_body,
        ),
    );
    // Historical sealed ADR amending ADR-0012 (PROVISIONAL successor ADR-0099) -> must warn.
    write_adr(
        "ADR-2019-amends-prov-sup.md",
        &seal_custom_ts(
            "uid: ADR-2019\ntitle: \"Amends Provisional Successor\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0012\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-01T00:00:00Z"),
            target_body,
        ),
    );
    // Historical sealed ADR amending ADR-0013 (2-node cycle ADR-0013 <-> ADR-0014) -> must warn.
    write_adr(
        "ADR-2020-amends-cycle.md",
        &seal_custom_ts(
            "uid: ADR-2020\ntitle: \"Amends Cycle\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0013\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-01T00:00:00Z"),
            target_body,
        ),
    );
    // Historical sealed ADR amending ADR-0015 (valid 2-hop chain ADR-0015 -> ADR-0005 -> ADR-0010) -> exempt.
    write_adr(
        "ADR-2021-amends-two-hop.md",
        &seal_custom_ts(
            "uid: ADR-2021\ntitle: \"Amends Two Hop Chain\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0015\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-01T00:00:00Z"),
            target_body,
        ),
    );
    // Post-deprecation sealed ADR amending local_only ADR-0008 -> warns "is deprecated" under strictly_local.
    write_adr(
        "ADR-2022-post-amends-local.md",
        &seal_custom_ts(
            "uid: ADR-2022\ntitle: \"Post Amends Local\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-11\namends:\n  - ADR-0008\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-11T00:00:00Z"),
            target_body,
        ),
    );
    // Historical sealed ADR amending public ADR-0016 whose successor is local_only ADR-0017 ->
    // warns under cloud_llm (zero H12 oracle), exempts under strictly_local.
    write_adr(
        "ADR-2023-amends-local-sup.md",
        &seal_custom_ts(
            "uid: ADR-2023\ntitle: \"Amends Local Successor\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0016\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-01T00:00:00Z"),
            target_body,
        ),
    );
    // Historical sealed ADR that is itself designated as ADR-0018's `superseded_by` -> must warn.
    write_adr(
        "ADR-2024-amender-is-sup.md",
        &seal_custom_ts(
            "uid: ADR-2024\ntitle: \"Amender Is Successor\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\namends:\n  - ADR-0018\npath_globs:\n  - \"src/live.rs\"",
            Some("2026-06-01T00:00:00Z"),
            target_body,
        ),
    );

    let bound_for = |raw: &str| -> String {
        let parsed = parse_markdown_adr(raw).unwrap();
        parsed.frontmatter.cortex_bound_blake3.unwrap()
    };
    let mut entries = BTreeMap::new();
    entries.insert(
        "ADR-0005".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_for(&adr0005),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-0010".to_string()),
            reason: Some("evolved".to_string()),
            updated_at: "2026-06-10T12:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-0006".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_for(&adr0006),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::FailedInProduction),
            superseded_by: Some("ADR-0010".to_string()),
            reason: Some("failed".to_string()),
            updated_at: "2026-06-10T12:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-0007".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_for(&adr0007),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-9999-MISSING".to_string()),
            reason: Some("missing successor".to_string()),
            updated_at: "2026-06-10T12:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-0008".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_for(&adr0008),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-0010".to_string()),
            reason: Some("local evolved".to_string()),
            updated_at: "2026-06-10T12:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-0011".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_for(&adr0011),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: None,
            reason: Some("no successor recorded".to_string()),
            updated_at: "2026-06-10T12:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-0012".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_for(&adr0012),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-0099".to_string()),
            reason: Some("provisional successor".to_string()),
            updated_at: "2026-06-10T12:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-0013".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_for(&adr0013),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-0014".to_string()),
            reason: Some("cycle a".to_string()),
            updated_at: "2026-06-10T12:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-0014".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_for(&adr0014),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-0013".to_string()),
            reason: Some("cycle b".to_string()),
            updated_at: "2026-06-10T12:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-0015".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_for(&adr0015),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-0005".to_string()),
            reason: Some("hop 1".to_string()),
            updated_at: "2026-06-08T12:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-0016".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_for(&adr0016),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-0017".to_string()),
            reason: Some("local_only successor".to_string()),
            updated_at: "2026-06-10T12:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    entries.insert(
        "ADR-0018".to_string(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound_for(&adr0018),
            status: AdrLifecycleStatus::Deprecated,
            last_reviewed_at: None,
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
            superseded_by: Some("ADR-2024".to_string()),
            reason: Some("superseded by amender".to_string()),
            updated_at: "2026-06-10T12:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    let ledger = AdrLifecycleLedger {
        schema_version: "1.0".to_string(),
        ledger_id: "0123456789abcdef0123456789abcdef".to_string(),
        revision: 1,
        entries,
    };
    let (raw_ledger, _) = write_adr_lifecycle_ledger_atomic_nofollow(&ws, &ledger).unwrap();
    let canon_ws = fs::canonicalize(&ws).unwrap();
    write_solo_lifecycle_pin(&ch, &canon_ws, &raw_ledger, 1).unwrap();

    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "seed historical amends matrix"]);

    let mut cfg = base_config(&ws, "cloud_llm");
    cfg.cortex_home = Some(ch.clone());
    let rep = evaluate_adr_health(&cfg).expect("evaluate");
    assert_eq!(rep.summary.error_count, 0, "{:?}", rep.findings);

    let has_dep_warn_in = |report: &AdrHealthReport, uid: &str, target: &str| {
        report.findings.iter().any(|f| {
            f.code == CODE_ADR_DANGLING_LINK
                && f.uid.as_deref() == Some(uid)
                && f.related_uid.as_deref() == Some(target)
                && f.message.contains("is deprecated in `_cortex/adr_lifecycle.json`")
        })
    };

    // Exempt cases under cloud_llm:
    assert!(
        !has_dep_warn_in(&rep, "ADR-2001", "ADR-0005"),
        "same-day strictly earlier UTC stamped_at must exempt"
    );
    assert!(
        !has_dep_warn_in(&rep, "ADR-2003", "ADR-0005"),
        "strictly prior date-only valid_from must exempt"
    );
    assert!(
        !has_dep_warn_in(&rep, "ADR-2010", "ADR-0006"),
        "retired sealed amender must not warn"
    );
    assert!(
        !has_dep_warn_in(&rep, "ADR-2021", "ADR-0015"),
        "valid 2-hop evolution chain ADR-0015 -> ADR-0005 -> ADR-0010 must exempt"
    );

    // Must-warn fail-closed cases under cloud_llm:
    for (uid, target, reason) in [
        ("ADR-2002", "ADR-0005", "post-deprecation stamped_at"),
        ("ADR-2004", "ADR-0005", "same-day date-only valid_from"),
        ("ADR-2005", "ADR-0005", "malformed stamped_at"),
        ("ADR-2006", "ADR-0005", "missing stamped_at and valid_from"),
        ("ADR-2007", "ADR-0005", "PROVISIONAL draft"),
        ("ADR-2008", "ADR-0006", "failed_in_production target"),
        ("ADR-2009", "ADR-0007", "unresolved superseded_by target"),
        ("ADR-2013", "ADR-0005", "exact-equal UTC timestamp"),
        ("ADR-2014", "ADR-0005", "timezone-naive datetime"),
        ("ADR-2015", "ADR-0005", "non-UTC timezone offset"),
        ("ADR-2016", "ADR-0005", "PROVISIONAL draft superseded on disk"),
        ("ADR-2018", "ADR-0011", "superseded_by absent"),
        ("ADR-2019", "ADR-0012", "unsealed PROVISIONAL successor"),
        ("ADR-2020", "ADR-0013", "2-node superseded_by cycle"),
        ("ADR-2023", "ADR-0016", "local_only successor invisible under cloud_llm"),
        ("ADR-2024", "ADR-0018", "amender is itself designated successor"),
    ] {
        assert!(
            has_dep_warn_in(&rep, uid, target),
            "expected deprecated-target ADR_DANGLING_LINK for {uid} -> {target} ({reason}): {:?}",
            rep.findings
        );
    }

    // H12 check under cloud_llm: ADR-2012 -> local_only ADR-0008 must NOT reveal deprecation.
    assert!(
        !has_dep_warn_in(&rep, "ADR-2012", "ADR-0008"),
        "cloud_llm must not leak local_only ledger deprecation status"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.code == CODE_ADR_DANGLING_LINK
                && f.uid.as_deref() == Some("ADR-2012")
                && f.related_uid.as_deref() == Some("ADR-0008")
                && f.message.contains("does not resolve")
        }),
        "expected unresolved target warning for ADR-2012 -> ADR-0008 under cloud_llm: {:?}",
        rep.findings
    );

    // strictly_local parity: local_only evolved targets and successors are visible.
    let mut local_cfg = base_config(&ws, "strictly_local");
    local_cfg.cortex_home = Some(ch.clone());
    let local_rep = evaluate_adr_health(&local_cfg).expect("evaluate strictly_local");
    assert_eq!(local_rep.summary.error_count, 0, "{:?}", local_rep.findings);
    assert!(
        !has_dep_warn_in(&local_rep, "ADR-2012", "ADR-0008"),
        "historical amendment to local_only evolved ADR-0008 must exempt under strictly_local"
    );
    assert!(
        has_dep_warn_in(&local_rep, "ADR-2022", "ADR-0008"),
        "post-deprecation amendment to local_only ADR-0008 must warn under strictly_local"
    );
    assert!(
        !has_dep_warn_in(&local_rep, "ADR-2023", "ADR-0016"),
        "public target with local_only sealed successor ADR-0017 must exempt under strictly_local"
    );

    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&ch);
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn polyglot_module_splits_parity_across_citations_glob_hygiene_and_steelman_drift() {
    use std::os::unix::fs::symlink;

    let ws = scratch_dir("polyglot-module-splits");
    init_git_repo(&ws);

    // Tracked module-directory entrypoints across Rust, Python, and JS/TS.
    for rel in [
        "src/live.rs",
        "src/maintainers/mod.rs",
        "src/path_policy_glob/mod.rs",
        "src/rule_packs/mod.rs",
        "src/rule_packs/helper.rs",
        "src/mod/mod.rs",
        "src/lib/mod.rs",
        "pkg/auth/__init__.py",
        "pkg/__init__/__init__.py",
        "web/router/index.tsx",
        "web/untracked_mod/sibling.mjs",
        "web/html_only/index.html",
        "web/index/index.ts",
        "web/types.d/index.ts",
        "scripts/keep.sh",
    ] {
        let p = ws.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "// live\n").unwrap();
    }

    // ADR-3001: Covered Rust, Python, and JS/TS module splits + valid citations (all clear)
    //           plus untracked regular-file JS split (added post-commit for O_NOFOLLOW parity).
    let adr_covered_body = "# Covered Polyglot Splits\n\n\
        ## Decision\n\n\
        - Split citations `src/maintainers.rs`, `src/path_policy_glob.rs`, `pkg/auth.py`, \
          `web/router.ts`, and `web/untracked_mod.js` must resolve.\n";
    let adr_covered = seal_adr_md(
        "uid: ADR-3001\ntitle: \"Covered Polyglot Splits\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/rule_packs.rs\"\n  - \"src/rule_packs/**\"\n  - \"pkg/auth.py\"\n  - \"pkg/auth/**\"\n  - \"web/router.ts\"\n  - \"web/router/**\"\n  - \"web/untracked_mod.js\"\n  - \"web/untracked_mod/**\"",
        adr_covered_body,
    );

    // ADR-3002: Uncovered Rust split (no sibling `src/path_policy_glob/**`) -> dead glob MUST flag,
    //           while citation to `src/path_policy_glob.rs` clears.
    let adr_uncovered_body = "# Uncovered Split\n\n\
        ## Decision\n\n\
        - Enforce `src/path_policy_glob.rs`.\n";
    let adr_uncovered = seal_adr_md(
        "uid: ADR-3002\ntitle: \"Uncovered Split\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/path_policy_glob.rs\"\n  - \"src/live.rs\"",
        adr_uncovered_body,
    );

    // ADR-3003: Sibling glob exists, but `exclude_path_globs` excludes `src/rule_packs/mod.rs` ->
    //           dead glob MUST still flag.
    let adr_excluded_body = "# Excluded Split\n\n## Decision\n\n- Keep `src/live.rs`.\n";
    let adr_excluded = seal_adr_md(
        "uid: ADR-3003\ntitle: \"Excluded Split\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/rule_packs.rs\"\n  - \"src/rule_packs/**\"\nexclude_path_globs:\n  - \"src/rule_packs/mod.rs\"",
        adr_excluded_body,
    );

    // ADR-3004: Unverifiable `exclude_path_globs` -> fails closed, dead glob MUST still flag.
    let adr_unverif_exc = seal_adr_md(
        "uid: ADR-3004\ntitle: \"Unverifiable Exclude\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/rule_packs.rs\"\n  - \"src/rule_packs/**\"\nexclude_path_globs:\n  - \"src/{a,{b,c}}/*.rs\"",
        adr_excluded_body,
    );

    // ADR-3005: Negative cases — entrypoint roots, `.d.ts`, non-JS `index.html`, deleted `.sh`,
    //           and symlinked untracked `src/symlink_mod/mod.rs` MUST all still flag.
    let adr_negative_body = "# Negative Cases\n\n\
        ## Decision\n\n\
        - Reject `src/mod.rs`, `src/lib.rs`, `pkg/__init__.py`, `web/index.ts`, \
          `web/types.d.ts`, `web/html_only.ts`, `src/symlink_mod.rs`, and \
          `scripts/cortex-toolchain-install.sh`.\n";
    let adr_negative = seal_adr_md(
        "uid: ADR-3005\ntitle: \"Negative Cases\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nvalid_from: 2026-06-01\npath_globs:\n  - \"src/symlink_mod.rs\"\n  - \"src/symlink_mod/**\"\n  - \"scripts/cortex-toolchain-install.sh\"\n  - \"src/live.rs\"",
        adr_negative_body,
    );

    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::write(ws.join("docs/adr/ADR-3001-covered.md"), &adr_covered).unwrap();
    fs::write(ws.join("docs/adr/ADR-3002-uncovered.md"), &adr_uncovered).unwrap();
    fs::write(ws.join("docs/adr/ADR-3003-excluded.md"), &adr_excluded).unwrap();
    fs::write(ws.join("docs/adr/ADR-3004-unverif-exc.md"), &adr_unverif_exc).unwrap();
    fs::write(ws.join("docs/adr/ADR-3005-negative.md"), &adr_negative).unwrap();

    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-m", "seed polyglot module splits"]);

    // Untracked working-tree regular file (should resolve via O_NOFOLLOW) and untracked symlink
    // (must fail closed via O_NOFOLLOW).
    fs::create_dir_all(ws.join("web/untracked_mod")).unwrap();
    fs::write(ws.join("web/untracked_mod/index.mjs"), "export {};\n").unwrap();
    fs::create_dir_all(ws.join("src/symlink_mod")).unwrap();
    symlink(ws.join("src/live.rs"), ws.join("src/symlink_mod/mod.rs")).unwrap();

    let rep = evaluate_adr_health(&base_config(&ws, "cloud_llm")).expect("evaluate");
    assert_eq!(rep.summary.error_count, 0, "{:?}", rep.findings);

    let findings_for = |uid: &str, code: &str| -> Vec<&AdrHealthFinding> {
        rep.findings
            .iter()
            .filter(|f| f.uid.as_deref() == Some(uid) && f.code == code)
            .collect()
    };

    // ADR-3001: 0 dead globs, 0 broken citations.
    assert!(
        findings_for("ADR-3001", CODE_ADR_DEAD_PATH_GLOBS).is_empty(),
        "covered polyglot splits must clear ADR_DEAD_PATH_GLOBS: {:?}",
        rep.findings
    );
    assert!(
        findings_for("ADR-3001", CODE_ADR_BROKEN_FILE_CITATION).is_empty(),
        "polyglot split citations must clear ADR_BROKEN_FILE_CITATION: {:?}",
        rep.findings
    );

    // ADR-3002: dead glob STILL fires (no sibling `path_policy_glob/**`), citation clears.
    let f3002_dead = findings_for("ADR-3002", CODE_ADR_DEAD_PATH_GLOBS);
    assert_eq!(f3002_dead.len(), 1, "{:?}", rep.findings);
    assert!(f3002_dead[0].message.contains("src/path_policy_glob.rs"));
    assert!(findings_for("ADR-3002", CODE_ADR_BROKEN_FILE_CITATION).is_empty());

    // ADR-3003 & ADR-3004: excluded or unverifiable exclude -> only `src/rule_packs.rs` flags dead
    // while sibling `src/rule_packs/**` stays alive via `src/rule_packs/helper.rs`.
    let f3003_dead = findings_for("ADR-3003", CODE_ADR_DEAD_PATH_GLOBS);
    assert_eq!(f3003_dead.len(), 1, "{:?}", rep.findings);
    assert!(f3003_dead[0].message.contains("src/rule_packs.rs"));
    assert!(!f3003_dead[0].message.contains("src/rule_packs/**"));
    let f3004_dead = findings_for("ADR-3004", CODE_ADR_DEAD_PATH_GLOBS);
    assert_eq!(f3004_dead.len(), 1, "{:?}", rep.findings);
    assert!(f3004_dead[0].message.contains("src/rule_packs.rs"));
    assert!(!f3004_dead[0].message.contains("src/rule_packs/**"));

    // ADR-3005: all negative citations and symlinked/deleted dead globs MUST still flag.
    let f3005_cit = findings_for("ADR-3005", CODE_ADR_BROKEN_FILE_CITATION);
    assert_eq!(f3005_cit.len(), 1, "{:?}", rep.findings);
    for expected in [
        "src/mod.rs",
        "src/lib.rs",
        "pkg/__init__.py",
        "web/index.ts",
        "web/types.d.ts",
        "web/html_only.ts",
        "src/symlink_mod.rs",
        "scripts/cortex-toolchain-install.sh",
    ] {
        assert!(
            f3005_cit[0].message.contains(expected),
            "expected `{expected}` to remain broken in: {}",
            f3005_cit[0].message
        );
    }
    let f3005_dead = findings_for("ADR-3005", CODE_ADR_DEAD_PATH_GLOBS);
    assert_eq!(f3005_dead.len(), 1, "{:?}", rep.findings);
    assert!(f3005_dead[0].message.contains("src/symlink_mod.rs"));
    assert!(f3005_dead[0].message.contains("scripts/cortex-toolchain-install.sh"));

    // Steelman drift bridge parity across covered, uncovered, and excluded targets.
    let canon_ws = fs::canonicalize(&ws).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let git_snap = super::steelman_drift::collect_git_tracked_files_bounded(&canon_ws, deadline);

    let g3001: Vec<String> = [
        "src/rule_packs.rs",
        "src/rule_packs/**",
        "pkg/auth.py",
        "pkg/auth/**",
        "web/router.ts",
        "web/router/**",
        "web/untracked_mod.js",
        "web/untracked_mod/**",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let g3002: Vec<String> = ["src/path_policy_glob.rs", "src/live.rs"]
        .into_iter()
        .map(String::from)
        .collect();
    let g3003: Vec<String> = ["src/rule_packs.rs", "src/rule_packs/**"]
        .into_iter()
        .map(String::from)
        .collect();
    let exc3003: Vec<String> = vec!["src/rule_packs/mod.rs".to_string()];

    let sdrift = super::steelman_drift::evaluate_steelman_drift_bounded(
        &canon_ws,
        &git_snap,
        None,
        "ws:test",
        "cloud_llm",
        "2026-06-15T12:00:00Z",
        current_euid_for_test(),
        &[
            super::steelman_drift::SteelmanDriftTarget {
                uid: "ADR-3001",
                body: adr_covered_body,
                valid_from: "2026-06-01",
                last_reviewed_at: None,
                path_globs: &g3001,
                exclude_path_globs: &[],
            },
            super::steelman_drift::SteelmanDriftTarget {
                uid: "ADR-3002",
                body: adr_uncovered_body,
                valid_from: "2026-06-01",
                last_reviewed_at: None,
                path_globs: &g3002,
                exclude_path_globs: &[],
            },
            super::steelman_drift::SteelmanDriftTarget {
                uid: "ADR-3003",
                body: adr_excluded_body,
                valid_from: "2026-06-01",
                last_reviewed_at: None,
                path_globs: &g3003,
                exclude_path_globs: &exc3003,
            },
        ],
        deadline,
    );
    assert!(
        !sdrift.by_uid.contains_key("ADR-3001"),
        "steelman_drift must clear ADR-3001: {:?}",
        sdrift.by_uid
    );
    let s3002 = sdrift.by_uid.get("ADR-3002").expect("ADR-3002 dead glob");
    assert_eq!(s3002.dead_globs, vec!["src/path_policy_glob.rs".to_string()]);
    assert!(s3002.broken_citations.is_empty());
    let s3003 = sdrift.by_uid.get("ADR-3003").expect("ADR-3003 excluded split");
    assert_eq!(s3003.dead_globs, vec!["src/rule_packs.rs".to_string()]);

    // Steelman drift parity for ADR-3004 (unverifiable exclude), ADR-3005 (negative + symlinked
    // leaf), plus symlinked intermediate directory (`src/sym_dir -> src/rule_packs`), brace
    // expansion (`src/{rule_packs,missing}.rs`), and JS/TS sibling extension mismatch.
    symlink(ws.join("src/rule_packs"), ws.join("src/sym_dir")).unwrap();
    let exc3004: Vec<String> = vec!["src/{a,{b,c}}/*.rs".to_string()];
    let g3005: Vec<String> = [
        "src/symlink_mod.rs",
        "src/symlink_mod/**",
        "src/sym_dir.rs",
        "src/sym_dir/**",
        "scripts/cortex-toolchain-install.sh",
        "src/live.rs",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let g_edge: Vec<String> = [
        "src/{rule_packs,missing}.rs",
        "src/rule_packs/**",
        "web/router.ts",
        "web/router/*.ts",
        "web/router/index.tsx",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let adr_symdir_body = "# Symlink Dir\n\n## Decision\n\n- Reject `src/sym_dir.rs` and `src/symlink_mod.rs`.\n";
    let sdrift_extra = super::steelman_drift::evaluate_steelman_drift_bounded(
        &canon_ws,
        &git_snap,
        None,
        "ws:test",
        "cloud_llm",
        "2026-06-15T12:00:00Z",
        current_euid_for_test(),
        &[
            super::steelman_drift::SteelmanDriftTarget {
                uid: "ADR-3004",
                body: adr_excluded_body,
                valid_from: "2026-06-01",
                last_reviewed_at: None,
                path_globs: &g3003,
                exclude_path_globs: &exc3004,
            },
            super::steelman_drift::SteelmanDriftTarget {
                uid: "ADR-3005",
                body: adr_symdir_body,
                valid_from: "2026-06-01",
                last_reviewed_at: None,
                path_globs: &g3005,
                exclude_path_globs: &[],
            },
            super::steelman_drift::SteelmanDriftTarget {
                uid: "ADR-3006",
                body: adr_excluded_body,
                valid_from: "2026-06-01",
                last_reviewed_at: None,
                path_globs: &g_edge,
                exclude_path_globs: &[],
            },
        ],
        deadline,
    );
    let s3004 = sdrift_extra.by_uid.get("ADR-3004").expect("ADR-3004 unverifiable exclude");
    assert_eq!(s3004.dead_globs, vec!["src/rule_packs.rs".to_string()]);
    let s3005 = sdrift_extra.by_uid.get("ADR-3005").expect("ADR-3005 symlinks");
    assert!(s3005.dead_globs.contains(&"src/symlink_mod.rs".to_string()));
    assert!(s3005.dead_globs.contains(&"src/sym_dir.rs".to_string()));
    assert!(s3005.dead_globs.contains(&"scripts/cortex-toolchain-install.sh".to_string()));
    assert!(s3005.broken_citations.contains(&"src/sym_dir.rs".to_string()));
    assert!(s3005.broken_citations.contains(&"src/symlink_mod.rs".to_string()));
    let s3006 = sdrift_extra.by_uid.get("ADR-3006").expect("ADR-3006 js/ts mismatch");
    // Brace expansion `src/{rule_packs,missing}.rs` resolves via covered `rule_packs/mod.rs`,
    // whereas `web/router.ts` has sibling `web/router/*.ts` which does NOT match `index.tsx`
    // (sibling `web/router/index.tsx` DOES match, so test mismatch cleanly without `index.tsx`).
    assert!(
        !s3006.dead_globs.contains(&"src/{rule_packs,missing}.rs".to_string()),
        "brace-expanded covered split must clear: {:?}",
        s3006.dead_globs
    );
    let dead_js_mismatch = super::glob_hygiene::find_dead_path_globs(
        &[
            "web/router.ts".to_string(),
            "web/router/*.ts".to_string(),
        ],
        &[],
        &git_snap.tracked_files,
        &canon_ws,
        current_euid_for_test(),
    );
    assert!(
        dead_js_mismatch.contains("web/router.ts"),
        "sibling `web/router/*.ts` does not cover `index.tsx`, so `web/router.ts` must stay dead: {dead_js_mismatch:?}"
    );

    // Unstaged working-tree deletion (reusing stale pre-deletion `git_snap` to simulate 30s cache):
    // both direct file (`src/live.rs`) and split entrypoint (`src/rule_packs/mod.rs`) MUST flag
    // immediately across both `evaluate_adr_health` and `evaluate_steelman_drift_bounded`.
    fs::remove_file(ws.join("src/live.rs")).unwrap();
    fs::remove_file(ws.join("src/rule_packs/mod.rs")).unwrap();
    let rep_deleted = evaluate_adr_health(&base_config(&ws, "cloud_llm")).expect("eval deleted");
    assert!(
        rep_deleted.findings.iter().any(|f| {
            f.uid.as_deref() == Some("ADR-3001")
                && f.code == CODE_ADR_DEAD_PATH_GLOBS
                && f.message.contains("src/rule_packs.rs")
        }),
        "unstaged deletion of src/rule_packs/mod.rs must flag ADR-3001 dead glob: {:?}",
        rep_deleted.findings
    );
    assert!(
        rep_deleted.findings.iter().any(|f| {
            f.uid.as_deref() == Some("ADR-3003")
                && f.code == CODE_ADR_BROKEN_FILE_CITATION
                && f.message.contains("src/live.rs")
        }),
        "unstaged deletion of src/live.rs must flag ADR-3003 broken citation: {:?}",
        rep_deleted.findings
    );
    let sdrift_deleted = super::steelman_drift::evaluate_steelman_drift_bounded(
        &canon_ws,
        &git_snap,
        None,
        "ws:test",
        "cloud_llm",
        "2026-06-15T12:00:00Z",
        current_euid_for_test(),
        &[
            super::steelman_drift::SteelmanDriftTarget {
                uid: "ADR-3001",
                body: adr_covered_body,
                valid_from: "2026-06-01",
                last_reviewed_at: None,
                path_globs: &g3001,
                exclude_path_globs: &[],
            },
            super::steelman_drift::SteelmanDriftTarget {
                uid: "ADR-3003",
                body: adr_excluded_body,
                valid_from: "2026-06-01",
                last_reviewed_at: None,
                path_globs: &["src/live.rs".to_string()],
                exclude_path_globs: &[],
            },
        ],
        std::time::Instant::now() + std::time::Duration::from_secs(2),
    );
    let sd_3001 = sdrift_deleted.by_uid.get("ADR-3001").expect("stale cache must catch deletion");
    assert!(sd_3001.dead_globs.contains(&"src/rule_packs.rs".to_string()));
    let sd_3003 = sdrift_deleted.by_uid.get("ADR-3003").expect("stale cache must catch deleted live.rs");
    assert!(sd_3003.dead_globs.contains(&"src/live.rs".to_string()));
    assert!(sd_3003.broken_citations.contains(&"src/live.rs".to_string()));

    // Tracked file replaced by a symlink in the working tree: must fail closed via O_NOFOLLOW
    // even when `git_snap` still lists it as a `100644` tracked blob.
    symlink(
        ws.join("src/rule_packs/helper.rs"),
        ws.join("src/rule_packs/mod.rs"),
    )
    .unwrap();
    let rep_sym_replace =
        evaluate_adr_health(&base_config(&ws, "cloud_llm")).expect("eval symlink replacement");
    assert!(
        rep_sym_replace.findings.iter().any(|f| {
            f.uid.as_deref() == Some("ADR-3001")
                && f.code == CODE_ADR_DEAD_PATH_GLOBS
                && f.message.contains("src/rule_packs.rs")
        }),
        "tracked file replaced by symlink must fail O_NOFOLLOW in adr_health: {:?}",
        rep_sym_replace.findings
    );
    let sdrift_sym_replace = super::steelman_drift::evaluate_steelman_drift_bounded(
        &canon_ws,
        &git_snap,
        None,
        "ws:test",
        "cloud_llm",
        "2026-06-15T12:00:00Z",
        current_euid_for_test(),
        &[super::steelman_drift::SteelmanDriftTarget {
            uid: "ADR-3001",
            body: "# Replaced\n\n## Decision\n\n- Keep `src/rule_packs.rs`.\n",
            valid_from: "2026-06-01",
            last_reviewed_at: None,
            path_globs: &g3001,
            exclude_path_globs: &[],
        }],
        std::time::Instant::now() + std::time::Duration::from_secs(2),
    );
    let ssr_3001 = sdrift_sym_replace
        .by_uid
        .get("ADR-3001")
        .expect("symlink replacement must fail closed in steelman_drift");
    assert!(ssr_3001.dead_globs.contains(&"src/rule_packs.rs".to_string()));
    assert!(ssr_3001.broken_citations.contains(&"src/rule_packs.rs".to_string()));

    // Direct unit checks on `module_split_candidates` edge cases.
    assert_eq!(
        super::citations::module_split_candidates("./src/foo.rs"),
        vec!["src/foo/mod.rs".to_string()]
    );
    assert_eq!(
        super::citations::module_split_candidates("./pkg/auth.py"),
        vec!["pkg/auth/__init__.py".to_string()]
    );
    let ts_cands = super::citations::module_split_candidates("web/router.tsx");
    assert_eq!(ts_cands.first().map(String::as_str), Some("web/router/index.tsx"));
    assert_eq!(ts_cands.len(), 8);
    assert!(!ts_cands.iter().any(|c| c.ends_with(".html") || c.ends_with(".md")));
    for rejected in [
        "src/mod.rs",
        "src/MOD.rs",
        "src/lib.rs",
        "src/main.rs",
        "build.rs",
        "src/build.rs",
        "pkg/__init__.py",
        "pkg/__main__.py",
        "web/index.ts",
        "web/INDEX.ts",
        "web/types.d.ts",
        "web/types.D.ts",
        "web/types.d.mts",
        "web/types.d.cts",
        "../src/foo.rs",
        "src/../foo.rs",
        "src/./foo.rs",
        ".git/config.rs",
        ".env.ts",
        "scripts/install.sh",
    ] {
        assert!(
            super::citations::module_split_candidates(rejected).is_empty(),
            "expected empty module_split_candidates for `{rejected}`"
        );
    }

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn scip_lookup_cache_propagates_interrupt_without_caching_false_and_aborts_adr_health_honestly() {
    let ws = scratch_dir("scip-abort-honest");
    init_git_repo(&ws);
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::write(ws.join("src/auth.rs"), "pub struct AuthSvc; impl AuthSvc { pub fn open() {} }\n")
        .unwrap();
    fs::write(ws.join("src/orch.rs"), "pub fn run() { AuthSvc::open(); }\n").unwrap();

    let adr_body = "## Decision\n\nAlways invoke `AuthSvc::open` from `src/orch.rs::open` and `verify_guard`.\n";
    let adr_md = seal_adr_md(
        "uid: ADR-20261225-AA11BB\ntitle: \"SCIP Abort Honesty\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: 2026-12-25\npath_globs:\n  - \"src/**\"",
        adr_body,
    );
    let adr_rel = "docs/adr/ADR-20261225-AA11BB-scip-abort.md";
    fs::write(ws.join(adr_rel), &adr_md).unwrap();
    git_ok(&ws, &["add", "."]);
    git_ok(&ws, &["commit", "-q", "-m", "init"]);
    let head_after = super::scip_drift::resolve_git_head_sha(&ws).expect("head sha");

    let code_db = ws.join("cortex_code.sqlite");
    let pool = crate::db::SqlitePool::open_code(&code_db, 1).expect("open code pool");
    {
        let conn = pool.acquire().expect("seed conn");
        crate::db::code_search_store::upsert_scip_meta_for_namespace(
            &conn,
            "ws:abort",
            "0.4.0",
            &head_after,
            "2026-12-25T10:00:00Z",
        )
        .unwrap();
        // Seed >64 rows named `open` so `has_qualified_member` and `has_file_anchored_symbol`
        // both exercise their secondary cap-overflow SQL queries.
        for i in 0..70 {
            let sym = format!("rust-analyzer cargo app 0.1.0 mod{i}/Other{i}#open().");
            conn.execute(
                "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, sensitivity)
                 VALUES ('ws:abort', 'src/other.rs', ?1, 'Method', 'open', 'shareable')",
                params![sym],
            )
            .unwrap();
        }
        for (fp, sym, kind, dn) in [
            ("src/auth.rs", "rust-analyzer cargo app 0.1.0 auth/AuthSvc#", "Struct", "AuthSvc"),
            ("src/auth.rs", "rust-analyzer cargo app 0.1.0 auth/AuthSvc#open().", "Method", "open"),
            ("src/auth.rs", "rust-analyzer cargo app 0.1.0 auth/verify_guard().", "Function", "verify_guard"),
            ("src/orch.rs", "rust-analyzer cargo app 0.1.0 orch/run().", "Function", "run"),
        ] {
            conn.execute(
                "INSERT INTO scip_symbols (namespace, file_path, symbol, kind, display_name, sensitivity)
                 VALUES ('ws:abort', ?1, ?2, ?3, ?4, 'shareable')",
                params![fp, sym, kind, dn],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO scip_relationships (namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind)
             VALUES ('ws:abort', 'src/orch.rs', 'rust-analyzer cargo app 0.1.0 orch/run().', 'src/auth.rs', 'rust-analyzer cargo app 0.1.0 auth/AuthSvc#open().', 'CALLS')",
            [],
        )
        .unwrap();

        // 1. Under active SQLITE_INTERRUPT, ALL ScipLookupCache query methods must return
        //    Err(Timeout) without poisoning the cache with false/empty entries.
        conn.progress_handler(1, Some(|| true));
        let mut cache = super::scip_drift::ScipLookupCache::new(&conn, "ws:abort", "cloud_llm");
        assert_eq!(
            cache.has_owner_def("authsvc"),
            Err(super::scip_drift::ScipProbeAborted::Timeout)
        );
        assert_eq!(
            cache.has_symbol("verify_guard"),
            Err(super::scip_drift::ScipProbeAborted::Timeout)
        );
        assert_eq!(
            cache.has_qualified_member("authsvc", "open"),
            Err(super::scip_drift::ScipProbeAborted::Timeout)
        );
        assert_eq!(
            cache.has_file_anchored_symbol("src/orch.rs", Some("authsvc"), "open"),
            Err(super::scip_drift::ScipProbeAborted::Timeout)
        );

        // Clearing interrupt must immediately resolve Ok(true) on the SAME cache instance.
        conn.progress_handler(0, None::<fn() -> bool>);
        assert_eq!(cache.has_owner_def("authsvc"), Ok(true));
        assert_eq!(cache.has_symbol("verify_guard"), Ok(true));
        assert_eq!(cache.has_qualified_member("authsvc", "open"), Ok(true));
        assert_eq!(
            cache.has_file_anchored_symbol("src/orch.rs", Some("authsvc"), "open"),
            Ok(true)
        );
    }

    // 2. Expired deadline in check_scip_symbol_drift_with_deadline returns Unreadable +
    //    ADR_SCIP_CHECK_INCOMPLETE warning with ZERO false ADR_DRIFTED_SYMBOLS.
    let mut cfg = base_config(&ws, "cloud_llm");
    cfg.namespace = "ws:abort".to_string();
    cfg.code_db_path = Some(code_db.clone());
    cfg.strict = true;
    let ws_ctx =
        super::workspace_files::collect_workspace_context(&ws, cfg.expected_euid, false, None, false)
            .expect("ws ctx");
    let parsed_md = parse_markdown_adr(&adr_md).expect("parse adr");
    let parsed_adrs = vec![ParsedLocalAdr {
        raw_file_idx: None,
        rel_path: adr_rel.to_string(),
        uid: "ADR-20261225-AA11BB".to_string(),
        title: "SCIP Abort Honesty".to_string(),
        parsed_body: parsed_md.body,
        frontmatter: parsed_md.frontmatter,
        path_globs: vec!["src/**".to_string()],
        effective_sensitivity: Sensitivity::Shareable,
        is_active_sealed: true,
        is_retired: false,
        has_broken_stamp: false,
    }];
    let outcome = super::scip_drift::check_scip_symbol_drift_with_deadline(
        &parsed_adrs,
        &ws_ctx,
        &cfg,
        std::time::Instant::now(),
    )
    .expect("aborted drift check ok");
    assert_eq!(outcome.status, ScipHealthStatus::Unreadable);
    assert!(outcome.scip_timed_out);
    assert_eq!(
        outcome.scip_timeout_cause.as_deref(),
        Some("adr_health_scip_timeout")
    );
    assert!(
        outcome
            .findings
            .iter()
            .any(|f| f.code == CODE_ADR_SCIP_CHECK_INCOMPLETE && f.severity == AdrHealthSeverity::Warning),
        "must emit ADR_SCIP_CHECK_INCOMPLETE warning: {:?}",
        outcome.findings
    );
    assert!(
        outcome
            .findings
            .iter()
            .all(|f| f.code != CODE_ADR_DRIFTED_SYMBOLS),
        "aborted check must never emit false ADR_DRIFTED_SYMBOLS: {:?}",
        outcome.findings
    );

    // 3. Steelman Stage C marks steelman_drift_busy when 1-slot pool is held, and
    //    steelman_drift_timeout when deadline is already expired.
    let git_snap = super::steelman_drift::GitTrackedFilesSnapshot::from_tracked_files(
        true,
        Some(head_after),
        vec!["src/auth.rs".to_string(), "src/orch.rs".to_string()],
    );
    let target = super::steelman_drift::SteelmanDriftTarget {
        uid: "ADR-20261225-AA11BB",
        body: adr_body,
        valid_from: "2026-12-25T10:00:00Z",
        last_reviewed_at: None,
        path_globs: &[],
        exclude_path_globs: &[],
    };
    let held_conn = pool.acquire().expect("hold sole pool slot");
    let busy_rep = super::steelman_drift::evaluate_steelman_drift_bounded(
        &ws,
        &git_snap,
        Some(&pool),
        "ws:abort",
        "cloud_llm",
        "2026-12-25T12:00:00Z",
        current_euid_for_test(),
        &[target],
        std::time::Instant::now() + std::time::Duration::from_millis(200),
    );
    drop(held_conn);
    assert!(busy_rep.scip_timed_out);
    assert_eq!(
        busy_rep.scip_timeout_cause.as_deref(),
        Some("steelman_drift_busy")
    );

    let timeout_rep = super::steelman_drift::evaluate_steelman_drift_bounded(
        &ws,
        &git_snap,
        Some(&pool),
        "ws:abort",
        "cloud_llm",
        "2026-12-25T12:00:00Z",
        current_euid_for_test(),
        &[super::steelman_drift::SteelmanDriftTarget {
            uid: "ADR-20261225-AA11BB",
            body: adr_body,
            valid_from: "2026-12-25T10:00:00Z",
            last_reviewed_at: None,
            path_globs: &[],
            exclude_path_globs: &[],
        }],
        std::time::Instant::now(),
    );
    assert!(timeout_rep.scip_timed_out);
    assert_eq!(
        timeout_rep.scip_timeout_cause.as_deref(),
        Some("steelman_drift_timeout")
    );

    // 4. Steelman Stage C with zero symbol probes in ADR body + expired deadline stays clean.
    let no_probe_rep = super::steelman_drift::evaluate_steelman_drift_bounded(
        &ws,
        &git_snap,
        Some(&pool),
        "ws:abort",
        "cloud_llm",
        "2026-12-25T12:00:00Z",
        current_euid_for_test(),
        &[super::steelman_drift::SteelmanDriftTarget {
            uid: "ADR-20261225-NOPROBE",
            body: "## Decision\n\nKeep deployment documentation concise and factual.\n",
            valid_from: "2026-12-25T10:00:00Z",
            last_reviewed_at: None,
            path_globs: &[],
            exclude_path_globs: &[],
        }],
        std::time::Instant::now(),
    );
    assert!(
        !no_probe_rep.scip_timed_out,
        "zero-probe ADR must not report scip_timed_out even when deadline has expired: {no_probe_rep:?}"
    );
    assert!(no_probe_rep.scip_timeout_cause.is_none());

    // 5. Zero active sealed ADRs suppresses ADR_SCIP_CHECK_INCOMPLETE and scip_timed_out on timeout.
    let no_active_outcome = super::scip_drift::check_scip_symbol_drift_with_deadline(
        &[],
        &ws_ctx,
        &cfg,
        std::time::Instant::now(),
    )
    .expect("no-active drift check ok");
    assert_eq!(no_active_outcome.status, ScipHealthStatus::Unreadable);
    assert!(
        !no_active_outcome.scip_timed_out,
        "zero active sealed ADRs must not mark scip_timed_out: {:?}",
        no_active_outcome.findings
    );
    assert!(no_active_outcome.findings.is_empty());

    // 6. Missing scip_symbols table aborts ScipLookupCache as Unreadable without false drift.
    let broken_db = ws.join("broken_code.sqlite");
    {
        let bconn = Connection::open(&broken_db).expect("open broken db");
        bconn
            .execute_batch(
                "CREATE TABLE scip_meta (namespace TEXT PRIMARY KEY, scip_version TEXT, commit_sha TEXT, indexed_at TEXT);",
            )
            .unwrap();
        let mut bad_cache = super::scip_drift::ScipLookupCache::new(&bconn, "ws:abort", "cloud_llm");
        assert!(matches!(
            bad_cache.has_symbol("verify_guard"),
            Err(super::scip_drift::ScipProbeAborted::Unreadable(_))
        ));
        assert!(matches!(
            bad_cache.has_owner_def("authsvc"),
            Err(super::scip_drift::ScipProbeAborted::Unreadable(_))
        ));
    }

    // 7. open_sqlite_readonly_wal_safe_bounded returns TimedOut on expired deadline and fails fast
    //    (<< 5000ms) with Busy under an external BEGIN EXCLUSIVE lock.
    let expired_ro = super::sqlite_ro::open_sqlite_readonly_wal_safe_bounded(
        &code_db,
        current_euid_for_test(),
        true,
        Some(std::time::Instant::now()),
    );
    assert!(matches!(
        expired_ro,
        super::sqlite_ro::OpenRoBoundedOutcome::TimedOut(_)
    ));

    let lock_db = ws.join("exclusive_lock.sqlite");
    {
        let lock_conn = Connection::open(&lock_db).expect("open lock db");
        lock_conn
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE t (id INTEGER PRIMARY KEY);
                 INSERT INTO t VALUES (1);
                 PRAGMA locking_mode = EXCLUSIVE;
                 BEGIN EXCLUSIVE;
                 INSERT INTO t VALUES (2);",
            )
            .unwrap();
        let t0 = std::time::Instant::now();
        let busy_ro = super::sqlite_ro::open_sqlite_readonly_wal_safe_bounded(
            &lock_db,
            current_euid_for_test(),
            true,
            Some(std::time::Instant::now() + std::time::Duration::from_millis(80)),
        );
        let elapsed = t0.elapsed();
        lock_conn.execute_batch("ROLLBACK;").unwrap();
        assert!(
            matches!(
                busy_ro,
                super::sqlite_ro::OpenRoBoundedOutcome::Busy(_)
                    | super::sqlite_ro::OpenRoBoundedOutcome::TimedOut(_)
            ),
            "expected fast Busy/TimedOut under BEGIN EXCLUSIVE, got {busy_ro:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1000),
            "bounded RO open must fail fast under external exclusive lock, took {elapsed:?}"
        );
    }

    drop(pool);
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn tracked_files_index_handles_case_collisions_braces_and_preserves_nofollow_disk_checks() {
    let ws = std::env::temp_dir().join(format!(
        "cortex-tracked-index-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/live.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(ws.join("src/target.rs"), "pub fn target() {}\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(ws.join("src/target.rs"), ws.join("src/link.rs")).unwrap();
    let canon_ws = fs::canonicalize(&ws).unwrap();

    // Case-colliding tracked paths (`src/Foo.rs` and `src/foo.rs`) must BOTH match a literal glob,
    // brace expansion `src/{Foo.rs,foo.rs}` must deduplicate matched indices, and trailing slashes
    // must normalize identically.
    let mut tracked: Vec<String> = vec![
        "src/Foo.rs".to_string(),
        "src/foo.rs".to_string(),
        "src/live.rs".to_string(),
        "src/deleted_unstaged.rs".to_string(),
        "src/link.rs".to_string(),
        "a/b/file.rs".to_string(),
        "a/c".to_string(),
        "src/αΣ/x.rs".to_string(),
    ];
    for i in 0..20 {
        tracked.push(format!("pkg/other_{i:02}.rs"));
    }
    let index = super::glob_hygiene::TrackedFilesIndex::build(&tracked);

    // Greek Final_Sigma (`Σ` at end of segment) must fold identically to `glob_matches_path`.
    let sigma_hits = index.matched_indices_for_adr(&["src/ασ/x.rs".to_string()], &[]);
    assert!(
        sigma_hits.contains(&7),
        "Greek Final_Sigma literal lookup must match `glob_matches_path` semantics: {sigma_hits:?}"
    );

    // Literal glob `src/foo.rs` matches both `src/Foo.rs` and `src/foo.rs` (2 distinct indices).
    let fanout = super::glob_hygiene::evaluate_glob_fanout_indexed(
        &["src/{Foo.rs,foo.rs}".to_string()],
        &[],
        &index,
    );
    assert!(
        fanout.is_none(),
        "2/27 files must stay well below broad-glob threshold"
    );

    // Verify `matched_indices_for_adr` returns both case-colliding entries without double counting.
    let matched = index.matched_indices_for_adr(&["src/{Foo.rs,foo.rs}".to_string()], &[]);
    assert_eq!(matched.len(), 2, "both case-colliding tracked entries must match: {matched:?}");
    assert!(matched.contains(&0) && matched.contains(&1));

    // Trailing-slash brace literal `a/{b/,c}` matches `a/c`.
    let brace_hits = index.matched_indices_for_adr(&["a/{b/,c}".to_string()], &[]);
    assert!(brace_hits.contains(&6), "expected literal `a/c` match: {brace_hits:?}");

    // `find_dead_path_globs_indexed` MUST still inspect the filesystem with `O_NOFOLLOW`:
    // `src/deleted_unstaged.rs` is in `tracked_files` but absent on disk, and `src/link.rs` is a
    // symlink on Unix — both must be reported dead while `src/live.rs` passes.
    let dead = super::glob_hygiene::find_dead_path_globs_indexed(
        &[
            "src/live.rs".to_string(),
            "src/deleted_unstaged.rs".to_string(),
            #[cfg(unix)]
            "src/link.rs".to_string(),
        ],
        &[],
        &index,
        &canon_ws,
        current_euid_for_test(),
    );
    assert!(
        !dead.contains("src/live.rs"),
        "existing regular file must not be flagged dead: {dead:?}"
    );
    assert!(
        dead.contains("src/deleted_unstaged.rs"),
        "unstaged deleted literal file must still be flagged dead via disk check: {dead:?}"
    );
    #[cfg(unix)]
    assert!(
        dead.contains("src/link.rs"),
        "symlink literal must still be flagged dead via O_NOFOLLOW disk check: {dead:?}"
    );

    let _ = fs::remove_dir_all(&ws);
}
