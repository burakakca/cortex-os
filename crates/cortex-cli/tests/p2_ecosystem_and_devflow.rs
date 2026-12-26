//! Integration suite covering ecosystem & developer workflows:
//! 1. `adr site` static portal (`local_only` exclusion, XSS escaping, `O_NOFOLLOW` `EXIT 78`).
//! 2. `consolidate` (cosine duplicate + expired horizon + stale provisional detection,
//!    dry-run zero-write, `--stage` HITL queue & subagent block).
//! 3. `secret_proxy` (`SecretEnvSanitizer` stripping & output redaction,
//!    `OrchestrateResumeCheckpoint` `0600` `O_NOFOLLOW` persistence & `--resume` hint formatting).
//! 4. `git_hooks` (managed hook installation, foreign-hook refusal, Cursor ADR `.mdc`,
//!    and consolidated rule lifecycle in `SKILL_CORTEX_WORKFLOW_MD`).
//! 5. `mcp_prompts` (`prompts/list` 6 workflows & `prompts/get` rendering).

#![forbid(unsafe_code)]

use cortex_cli::commands::adr_site_cmd::*;
use cortex_cli::commands::consolidate_cmd::*;
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK};
use cortex_cli::harnesses::git_hooks::*;
use cortex_cli::harnesses::skills_templates::SKILL_CORTEX_WORKFLOW_MD;
use cortex_cli::mcp_prompts::*;
use cortex_cli::orchestrate::secret_proxy::*;
use cortex_core::db::{SqlitePool, insert_node, list_pending_hitl_mutations, read_cortex_meta};
use cortex_core::schema::{
    EpistemicStatus, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity, StageStatus,
};
use serde_json::{Value, json};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir(PathBuf);

impl ScopedTempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "cx_p2_eco_{prefix}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_node_record(
    uid: &str,
    title: &str,
    body: &str,
    epistemic: EpistemicStatus,
    valid_from: &str,
    review_horizon_days: i64,
) -> NodeRecord {
    NodeRecord {
        rowid_id: 1,
        uid: uid.to_string(),
        namespace: "ns-p2".to_string(),
        node_type: NodeType::Decision,
        title: title.to_string(),
        body: body.to_string(),
        reversibility: Reversibility::OneWayDoor,
        epistemic_status: epistemic,
        stage_status: StageStatus::Active,
        sensitivity: Sensitivity::Shareable,
        model_id: "multilingual-e5-small-v1-ort-qint8".to_string(),
        rev_seq: 1,
        wal_seq: 1,
        valid_from: valid_from.to_string(),
        valid_until: None,
        origin_trace_id: None,
        review_horizon_days,
        change_reason: None,
        created_at: valid_from.to_string(),
        updated_at: valid_from.to_string(),
    }
}

#[test]
fn adr_site_excludes_local_only_escapes_xss_and_blocks_symlinks() {
    let tmp = ScopedTempDir::new("adr_site");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(ws.join("docs/adr")).expect("mkdir docs/adr");

    fs::write(
        ws.join("_genesis/constitution.yaml"),
        "version: \"3.3\"\nproject_id: \"proj-p2\"\nidentity:\n  profile: \"Principal\"\n  primary_language: \"en\"\n  preserve_english_terms: true\naxioms:\n  - id: \"AX-001\"\n    statement: \"Always validate session tenant_id.\"\n    reversibility: \"one_way_door\"\n",
    )
    .expect("write constitution");

    fs::write(
        ws.join("docs/adr/ADR-0001-public.md"),
        "---\nuid: ADR-0001\ntitle: \"Public <script>alert(1)</script> Choice\"\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: \"2026-05-01T00:00:00Z\"\n---\nUse parameterized SQL and avoid <script>alert('xss')</script>.\n",
    )
    .expect("write public adr");

    fs::write(
        ws.join("docs/adr/ADR-0002-secret.md"),
        "---\nuid: ADR-0002\ntitle: \"Top Secret Internal Key\"\nepistemic_status: HUMAN_VERIFIED\nsensitivity: local_only\nvalid_from: \"2026-05-02T00:00:00Z\"\n---\nPRIVATE_LOCAL_ONLY_SECRET_PAYLOAD\n",
    )
    .expect("write local_only adr");

    fs::write(
        ws.join("docs/adr/ADR-0003-unsigned-spoof.md"),
        "---\nuid: ADR-0003\ntitle: \"Unsigned Spoofed ADR\"\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nvalid_from: \"2026-05-02T00:00:00Z\"\n---\nUNSIGNED_ADR_SPOOF_PAYLOAD\n",
    )
    .expect("write unsigned spoof adr");

    let db_path = tmp.path().join("cortex.sqlite");
    let ws_ns = cortex_cli::commands::common::resolve_workspace_namespace(&ws, None);
    {
        let pool = SqlitePool::open_cortex(&db_path, 1).expect("open db");
        let conn = pool.acquire().expect("conn");
        let test_att = cortex_core::ApprovalAttestation::TestSynthetic {
            reviewer_id: "cli-p2-eco-test".to_string(),
        };
        cortex_core::db::insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-0001".to_string(),
                namespace: ws_ns.clone(),
                node_type: NodeType::Decision,
                title: "Public <script>alert(1)</script> Choice".to_string(),
                body: "Use parameterized SQL and avoid <script>alert('xss')</script>.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-05-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-05-01T00:00:00Z".to_string(),
            },
            &test_att,
        )
        .expect("insert ADR-0001");
        cortex_core::db::insert_node_attested(
            &conn,
            &NewNode {
                uid: "DB-LOCAL-01".to_string(),
                namespace: ws_ns.clone(),
                node_type: NodeType::Gotcha,
                title: "Private SQLite LocalOnly".to_string(),
                body: "SQLITE_LOCAL_ONLY_DO_NOT_EXPORT".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2026-05-03T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-05-03T00:00:00Z".to_string(),
            },
            &test_att,
        )
        .expect("insert local_only");
        cortex_core::db::insert_node_attested(
            &conn,
            &NewNode {
                uid: "DB-SHARE-01".to_string(),
                namespace: ws_ns.clone(),
                node_type: NodeType::Rule,
                title: "Shareable SQLite Rule".to_string(),
                body: "Enforce O_NOFOLLOW across all file writes.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-05-04T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-05-04T00:00:00Z".to_string(),
            },
            &test_att,
        )
        .expect("insert shareable");
        // `#38`: Foreign-namespace & PROVISIONAL nodes MUST NEVER leak into static portal!
        cortex_core::db::insert_node_attested(
            &conn,
            &NewNode {
                uid: "DB-FOREIGN-01".to_string(),
                namespace: "proj:unrelated-foreign-ws".to_string(),
                node_type: NodeType::Decision,
                title: "Foreign Workspace Secret".to_string(),
                body: "FOREIGN_WORKSPACE_CROSS_NS_LEAK".to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-05-05T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-05-05T00:00:00Z".to_string(),
            },
            &test_att,
        )
        .expect("insert foreign");
        insert_node(
            &conn,
            &NewNode {
                uid: "DB-PROV-01".to_string(),
                namespace: ws_ns,
                node_type: NodeType::Decision,
                title: "Unverified Draft Decision".to_string(),
                body: "PROVISIONAL_NODE_MUST_NOT_EXPORT".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-05-06T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-05-06T00:00:00Z".to_string(),
            },
        )
        .expect("insert provisional");
    }

    // `#38`: local_only / PROVISIONAL rules in `.cortex/rules/` MUST be excluded; normal rules kept.
    fs::create_dir_all(ws.join(".cortex/rules")).expect("mkdir rules");
    fs::write(
        ws.join(".cortex/rules/draft-local.yml"),
        "id: draft-local-rule\nstatus: PROVISIONAL\nsensitivity: local_only\nseverity: error\nmessage: LOCAL_ONLY_PROVISIONAL_RULE_LEAK\n",
    )
    .expect("write local rule");
    fs::write(
        ws.join(".cortex/rules/public-rule.yml"),
        "id: team-public-rule\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nseverity: error\nmessage: Enforce parameterized SQL\n",
    )
    .expect("write public rule");
    fs::write(
        ws.join(".cortex/rules/omitted-meta.yml"),
        "id: omitted-meta-rule\nseverity: error\nmessage: OMITTED_META_LEAK\n",
    )
    .expect("write omitted meta rule");
    fs::write(
        ws.join(".cortex/rules/wrapped-local.yml"),
        "sensitivity: local_only\nepistemic_status: PROVISIONAL\nrules:\n  - id: wrapped-local-rule\n    severity: error\n    message: WRAPPED_LOCAL_LEAK\n",
    )
    .expect("write wrapped local rule");

    let out_dir = ws.join("site");
    let code = run_adr_site_cli_impl(out_dir.clone(), Some(ws.clone()), Some(db_path.clone()), true);
    assert_eq!(code, ExitCode::from(EXIT_OK));

    let html = fs::read_to_string(out_dir.join("index.html")).expect("read index.html");
    let json_raw = fs::read_to_string(out_dir.join("portal-data.json")).expect("read portal-data.json");

    // Privacy, namespace, and epistemic walls: local_only, foreign namespace, PROVISIONAL excluded.
    for forbidden in [
        "ADR-0002",
        "ADR-0003",
        "UNSIGNED_ADR_SPOOF_PAYLOAD",
        "DB-LOCAL-01",
        "PRIVATE_LOCAL_ONLY_SECRET_PAYLOAD",
        "SQLITE_LOCAL_ONLY_DO_NOT_EXPORT",
        "DB-FOREIGN-01",
        "FOREIGN_WORKSPACE_CROSS_NS_LEAK",
        "DB-PROV-01",
        "PROVISIONAL_NODE_MUST_NOT_EXPORT",
        "draft-local-rule",
        "LOCAL_ONLY_PROVISIONAL_RULE_LEAK",
        "omitted-meta-rule",
        "OMITTED_META_LEAK",
        "wrapped-local-rule",
        "WRAPPED_LOCAL_LEAK",
    ] {
        assert!(!html.contains(forbidden), "HTML leaked forbidden token: {forbidden}");
        assert!(!json_raw.contains(forbidden), "JSON leaked forbidden token: {forbidden}");
    }

    // Shareable verified workspace items & public rules included.
    assert!(html.contains("ADR-0001"));
    assert!(html.contains("DB-SHARE-01"));
    assert!(json_raw.contains("team-public-rule"));

    // Stored XSS escaped.
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(!json_raw.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    let parsed: Value = serde_json::from_str(&json_raw).expect("valid JSON");
    assert_eq!(parsed["adrs"].as_array().map(Vec::len), Some(2));
    assert_eq!(parsed["rules"].as_array().map(Vec::len), Some(1));

    // `#72`: Protected governance output directories MUST fail closed with EXIT 78!
    for bad_out in [
        ws.join("_genesis"),
        ws.join(".cortex"),
        ws.join(".cortex-pack"),
        ws.join(".container-use"),
        ws.join(".github/workflows"),
        ws.join("../escape"),
    ] {
        assert_eq!(
            run_adr_site_cli_impl(bad_out.clone(), Some(ws.clone()), None, false),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "adr site must reject protected output dir {}",
            bad_out.display()
        );
    }

    // Symlinked out_dir must fail closed with EXIT 78.
    let real_target = tmp.path().join("real_target");
    fs::create_dir_all(&real_target).expect("mkdir real_target");
    let sym_out = ws.join("sym_site");
    symlink(&real_target, &sym_out).expect("symlink out dir");
    let sym_dir_code = run_adr_site_cli_impl(sym_out, Some(ws.clone()), None, false);
    assert_eq!(sym_dir_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

    // Symlinked target index.html must fail closed with EXIT 78.
    let out_file_sym = ws.join("site_file_sym");
    fs::create_dir_all(&out_file_sym).expect("mkdir");
    let decoy = tmp.path().join("decoy.html");
    fs::write(&decoy, "decoy").expect("write decoy");
    symlink(&decoy, out_file_sym.join("index.html")).expect("symlink index.html");
    let sym_file_code = run_adr_site_cli_impl(out_file_sym, Some(ws), Some(db_path), false);
    assert_eq!(sym_file_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
}

#[test]
fn consolidate_detects_duplicates_expired_horizons_dry_run_zero_writes_and_stages_hitl() {
    let n1 = make_node_record(
        "DEC-001",
        "Use parameterized SQL queries at auth boundaries",
        "All authentication and payment SQL queries must use parameterized bindings.",
        EpistemicStatus::HumanVerified,
        "2026-01-01T00:00:00Z",
        180,
    );
    let n2 = make_node_record(
        "DEC-002",
        "Use parameterized SQL queries at auth boundaries",
        "All authentication and payment SQL queries must use parameterized bindings.",
        EpistemicStatus::HumanVerified,
        "2026-10-01T00:00:00Z",
        180,
    );
    let n3 = make_node_record(
        "PROV-003",
        "Tentative cache TTL note",
        "Consider 60 second TTL for ephemeral edge cache.",
        EpistemicStatus::Provisional,
        "2026-01-01T00:00:00Z",
        180,
    );

    let candidates = analyze_consolidation_candidates(&[n1, n2, n3], "2026-11-19T00:00:00Z", 0.85);
    assert!(candidates.iter().any(|c| c.kind == "duplicate_pair" && c.primary_uid == "DEC-001" && c.secondary_uid.as_deref() == Some("DEC-002") && c.similarity.unwrap_or(0.0) >= 0.85));
    assert!(candidates.iter().any(|c| c.kind == "expired_review_horizon" && c.primary_uid == "DEC-001"));
    assert!(candidates.iter().any(|c| c.kind == "stale_provisional" && c.primary_uid == "PROV-003"));

    let tmp = ScopedTempDir::new("consolidate");
    let ws_ns = cortex_cli::commands::common::resolve_workspace_namespace(tmp.path(), None);
    let db_path = tmp.path().join("cortex.sqlite");
    {
        let pool = SqlitePool::open_cortex(&db_path, 1).expect("open db");
        let conn = pool.acquire().expect("conn");
        for (uid, ep, vf) in [
            ("CONSOL-01", EpistemicStatus::HumanVerified, "2020-01-01T00:00:00Z"),
            ("CONSOL-02", EpistemicStatus::HumanVerified, "2020-02-01T00:00:00Z"),
            ("CONSOL-PROV", EpistemicStatus::Provisional, "2020-01-01T00:00:00Z"),
        ] {
            cortex_core::db::insert_node_attested(
                &conn,
                &NewNode {
                    uid: uid.to_string(),
                    namespace: ws_ns.clone(),
                    node_type: NodeType::Rule,
                    title: if uid == "CONSOL-PROV" {
                        "Old provisional note".to_string()
                    } else {
                        "Enforce strict tenant isolation on API routes".to_string()
                    },
                    body: if uid == "CONSOL-PROV" {
                        "Temporary rule awaiting review.".to_string()
                    } else {
                        "Read tenant_id strictly from verified auth session context.".to_string()
                    },
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: ep,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: vf.to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: vf.to_string(),
                },
                &cortex_core::ApprovalAttestation::TestSynthetic {
                    reviewer_id: "cli-p2-consol-test".to_string(),
                },
            )
            .expect("insert node");
        }
        // Foreign-workspace stale node must NEVER be scanned or staged by `consolidate` (`C4`).
        cortex_core::db::insert_node(
            &conn,
            &NewNode {
                uid: "FOREIGN-STALE-PROV".to_string(),
                namespace: "ws:foreign-other".to_string(),
                node_type: NodeType::Rule,
                title: "Foreign workspace stale provisional".to_string(),
                body: "Must never leak into active workspace consolidation.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::LocalOnly),
                model_id: None,
                valid_from: "2020-01-01T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(90),
                created_at: "2020-01-01T00:00:00Z".to_string(),
            },
        )
        .expect("insert foreign node");
    }

    let before_wal = {
        let pool = SqlitePool::open_cortex_readonly(&db_path, 1).expect("ro");
        let conn = pool.acquire().expect("conn");
        assert!(list_pending_hitl_mutations(&conn, 50).expect("list").is_empty());
        read_cortex_meta(&conn).expect("meta").next_wal_seq
    };

    // Dry-run (`stage_hitl = false`): strictly 0 writes.
    let dry_code = run_consolidate_cli_with_origin(
        Some(tmp.path().to_path_buf()),
        Some(db_path.clone()),
        Some(0.85),
        false,
        &[],
        None,
        true,
    );
    assert_eq!(dry_code, ExitCode::from(EXIT_OK));
    {
        let pool = SqlitePool::open_cortex_readonly(&db_path, 1).expect("ro");
        let conn = pool.acquire().expect("conn");
        assert!(list_pending_hitl_mutations(&conn, 50).expect("list").is_empty());
        assert_eq!(read_cortex_meta(&conn).expect("meta").next_wal_seq, before_wal);
    }

    // Subagent session blocked with EXIT 78 on `--stage` and `--stage-shadow`.
    let subagent_code = run_consolidate_cli_with_origin(
        Some(tmp.path().to_path_buf()),
        Some(db_path.clone()),
        Some(0.85),
        true,
        &[],
        Some("orch-trace-subagent-1"),
        true,
    );
    assert_eq!(subagent_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    let subagent_shadow_code = run_consolidate_cli_with_origin(
        Some(tmp.path().to_path_buf()),
        Some(db_path.clone()),
        Some(0.85),
        false,
        &["SHAD-ANY".to_string()],
        Some("orch-trace-subagent-1"),
        true,
    );
    assert_eq!(
        subagent_shadow_code,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );

    // Human `--stage`: queues PENDING HITL mutations without modifying `nodes`.
    let stage_code = run_consolidate_cli_with_origin(
        Some(tmp.path().to_path_buf()),
        Some(db_path.clone()),
        Some(0.85),
        true,
        &[],
        None,
        true,
    );
    assert_eq!(stage_code, ExitCode::from(EXIT_OK));
    {
        let pool = SqlitePool::open_cortex_readonly(&db_path, 1).expect("ro");
        let conn = pool.acquire().expect("conn");
        let pending = list_pending_hitl_mutations(&conn, 50).expect("list pending");
        assert!(!pending.is_empty());
        assert!(pending.iter().all(|m| m.status == "PENDING"));
        assert!(
            pending.iter().all(|m| m.target_uid != "FOREIGN-STALE-PROV"),
            "consolidate must filter strictly by active workspace namespace: {pending:?}"
        );
    }
}

#[test]
fn secret_proxy_sanitizes_env_redacts_output_and_persists_0600_resume_checkpoint() {
    let env_pairs = [
        ("PATH", "/usr/bin:/bin"),
        ("HOME", "/home/alice"),
        ("CORTEX_HOME", "/home/alice/.cortex"),
        ("CORTEX_ORIGIN_TRACE_ID", "trace-xyz-123"),
        ("CORTEX_RELAY_TOKEN", "relay-super-secret-token-99"),
        ("ANTHROPIC_API_KEY", "sk-ant-api03-verysecretvalue"),
        ("OPENAI_API_KEY", "sk-openai-999888777"),
        ("GEMINI_API_KEY", "AIzaSySecretGeminiValue"),
        ("GH_TOKEN", "ghp_1234567890abcdef"),
        ("DATABASE_URL", "postgres://user:pass@localhost/db"),
        ("AWS_SECRET_ACCESS_KEY", "aws-secret-key-abcdef"),
        ("ALLOWED_SERVICE_TOKEN", "allowed-token-value-123"),
        ("SHORT_KEY", "12345"),
    ];
    let allow = vec!["ALLOWED_SERVICE_TOKEN".to_string()];
    let sanitizer = SecretEnvSanitizer::capture_and_filter_env(env_pairs, &allow);

    assert!(sanitizer.vars_to_remove.contains(&"ANTHROPIC_API_KEY".to_string()));
    assert!(sanitizer.vars_to_remove.contains(&"OPENAI_API_KEY".to_string()));
    assert!(sanitizer.vars_to_remove.contains(&"GEMINI_API_KEY".to_string()));
    assert!(sanitizer.vars_to_remove.contains(&"GH_TOKEN".to_string()));
    assert!(sanitizer.vars_to_remove.contains(&"DATABASE_URL".to_string()));
    assert!(sanitizer.vars_to_remove.contains(&"AWS_SECRET_ACCESS_KEY".to_string()));
    assert!(sanitizer.vars_to_remove.contains(&"CORTEX_RELAY_TOKEN".to_string()));
    assert!(!sanitizer.vars_to_remove.contains(&"PATH".to_string()));
    assert!(!sanitizer.vars_to_remove.contains(&"CORTEX_HOME".to_string()));
    assert!(!sanitizer.vars_to_remove.contains(&"CORTEX_ORIGIN_TRACE_ID".to_string()));
    assert!(!sanitizer.vars_to_remove.contains(&"ALLOWED_SERVICE_TOKEN".to_string()));

    let mut cmd = Command::new("echo");
    sanitizer.apply_to_command(&mut cmd);

    let dirty = "leaked sk-ant-api03-verysecretvalue and relay-super-secret-token-99 and 12345";
    let clean = sanitizer.redact_secrets_in_text(dirty);
    assert!(!clean.contains("sk-ant-api03-verysecretvalue"));
    assert!(!clean.contains("relay-super-secret-token-99"));
    assert!(clean.contains(REDACTED_SECRET_PLACEHOLDER));
    assert!(clean.contains("12345"));

    let tmp = ScopedTempDir::new("resume");
    let run_dir = tmp.path().join("run");
    let cp = OrchestrateResumeCheckpoint {
        trace_id: "orch-trace-p2-001".to_string(),
        task_base_oid: "deadbeef".repeat(5),
        runner: "srt".to_string(),
        agent: None,
        attempt: 2,
        last_feedback: "fix route guard".to_string(),
        last_tree_oid: Some("cafebabe".repeat(5)),
        agent_session_id: Some("sess-abc-42".to_string()),
        updated_at: "2026-11-19T12:00:00Z".to_string(),
    };
    let saved_path = cp.save_nofollow(&run_dir).expect("save checkpoint");
    let mode = fs::symlink_metadata(&saved_path).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let loaded = OrchestrateResumeCheckpoint::load_nofollow(&run_dir, "orch-trace-p2-001")
        .expect("load checkpoint");
    assert_eq!(loaded, cp);

    assert_eq!(
        append_resume_hint_to_cmd("claude -p \"fix\" --output-format json", "sess-abc-42"),
        "claude -p \"fix\" --output-format json --resume sess-abc-42"
    );
    assert_eq!(
        append_resume_hint_to_cmd("gemini -p \"fix\"", "sess-abc-42"),
        "gemini -p \"fix\" --resume sess-abc-42"
    );
    assert_eq!(
        append_resume_hint_to_cmd("echo hello", "sess-abc-42"),
        "echo hello"
    );
}

#[test]
fn git_hooks_installs_managed_hooks_refuses_foreign_and_renders_templates() {
    let tmp = ScopedTempDir::new("githooks");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join(".git/hooks")).expect("mkdir .git/hooks");

    let installed = install_managed_git_hooks(&ws, false).expect("install hooks");
    assert_eq!(installed.len(), 2);

    let pre_commit = fs::read_to_string(ws.join(".git/hooks/pre-commit")).expect("read pre-commit");
    let pre_push = fs::read_to_string(ws.join(".git/hooks/pre-push")).expect("read pre-push");
    assert!(pre_commit.contains(MANAGED_HOOK_MARKER));
    assert!(pre_commit.contains("cortex ci-check --tier 1 --no-ignore"));
    assert!(pre_push.contains(MANAGED_HOOK_MARKER));
    assert!(pre_push.contains("if [ -e _cortex/adr.lock ] || [ -L _cortex/adr.lock ]; then"));
    assert!(pre_push.contains("cortex adr audit"));
    assert!(!pre_push.contains("cortex adr audit || true"));
    let pc_mode = fs::symlink_metadata(ws.join(".git/hooks/pre-commit"))
        .expect("stat")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(pc_mode, 0o755);

    // Idempotent overwrite when managed marker is present.
    assert!(install_managed_git_hooks(&ws, false).is_ok());

    // Refuse overwriting foreign custom hook without marker unless force=true.
    fs::write(ws.join(".git/hooks/pre-commit"), "#!/bin/sh\necho custom\n").expect("write custom");
    let err = install_managed_git_hooks(&ws, false).expect_err("must refuse foreign hook");
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    assert!(install_managed_git_hooks(&ws, true).is_ok());

    // Cursor .mdc & consolidated rule-lifecycle skill assertions.
    let mdc = render_cursor_adr_mdc();
    assert!(mdc.len() <= 2048);
    assert!(mdc.contains("docs/adr/**/*.md"));
    assert!(mdc.contains("*routes*"));
    assert!(mdc.contains("**/route.*"));
    assert!(mdc.contains(".cursor/skills/cortex-adr-and-decisions/SKILL.md"));

    assert!(SKILL_CORTEX_WORKFLOW_MD.contains("cortex_teach_rule"));
    assert!(SKILL_CORTEX_WORKFLOW_MD.contains("cortex rules lint"));
    assert!(SKILL_CORTEX_WORKFLOW_MD.contains("cortex export-rule"));
    assert!(SKILL_CORTEX_WORKFLOW_MD.contains("enforces: [ADR-UID]"));
    assert!(SKILL_CORTEX_WORKFLOW_MD.contains("cortex policy reseal"));
    assert!(
        !SKILL_CORTEX_WORKFLOW_MD.contains("--lang")
            && !SKILL_CORTEX_WORKFLOW_MD.contains("--title")
    );
}

#[test]
fn mcp_prompts_manifest_and_get_cover_all_six_workflows() {
    let manifest = mcp_prompts_manifest();
    let prompts = manifest["prompts"].as_array().expect("prompts array");
    assert_eq!(prompts.len(), 6);
    let names: Vec<&str> = prompts.iter().filter_map(|p| p["name"].as_str()).collect();
    for expected in [
        "cortex-steelman",
        "cortex-teach-rule",
        "cortex-adr-draft",
        "cortex-socratic",
        "cortex-consolidate-review",
        "cortex-adr-adversarial-review",
    ] {
        assert!(names.contains(&expected), "missing prompt {expected}");
    }

    let r1 = render_mcp_prompt("cortex-steelman", &json!({ "decision_summary": "Switch to JWT" }))
        .expect("steelman prompt");
    assert_eq!(r1["messages"][0]["role"].as_str(), Some("user"));
    assert!(r1["messages"][0]["content"]["text"].as_str().unwrap().contains("Switch to JWT"));

    let r2 = render_mcp_prompt(
        "cortex-teach-rule",
        &json!({ "rule_title": "No raw SQL", "rule_body": "Always parameterize." }),
    )
    .expect("teach rule prompt");
    assert!(r2["messages"][0]["content"]["text"].as_str().unwrap().contains("No raw SQL"));

    let r3 = render_mcp_prompt("cortex-adr-draft", &json!({ "topic": "Auth boundary" }))
        .expect("adr draft prompt");
    assert!(r3["messages"][0]["content"]["text"].as_str().unwrap().contains("PROVISIONAL"));

    let r4 = render_mcp_prompt("cortex-socratic", &json!({ "concept": "RCU snapshot" }))
        .expect("socratic prompt");
    assert!(r4["messages"][0]["content"]["text"].as_str().unwrap().contains("RCU snapshot"));

    let r5 = render_mcp_prompt("cortex-consolidate-review", &json!({}))
        .expect("consolidate review prompt");
    let r5_text = r5["messages"][0]["content"]["text"].as_str().unwrap();
    assert!(r5_text.contains("cortex consolidate"));
    assert!(r5_text.contains("/dev/tty"));

    let r6 = render_mcp_prompt(
        "cortex-adr-adversarial-review",
        &json!({
            "draft_adr_path": "docs/adr/ADR-20261223-4A6AF8-draft.md",
            "uid": "ADR-20261223-4A6AF8"
        }),
    )
    .expect("adversarial review prompt");
    let r6_text = r6["messages"][0]["content"]["text"].as_str().unwrap();
    assert!(r6_text.contains("docs/adr/ADR-20261223-4A6AF8-draft.md"));
    assert!(r6_text.contains("cortex_steelman_challenge"));

    let missing_arg = render_mcp_prompt("cortex-steelman", &json!({})).expect_err("missing arg");
    assert_eq!(missing_arg.0, -32602);
    let unknown = render_mcp_prompt("nonexistent-prompt", &json!({})).expect_err("unknown");
    assert_eq!(unknown.0, -32602);
}
