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
}
