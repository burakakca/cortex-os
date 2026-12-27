//! Comprehensive integration tests for epistemic ADR frontmatter, `yaml_lite` hardening,
//! Schema v6 (`adr_amendments`, `adr_amendment_revisions`, `adr_epistemic_meta`), `CXSNAP36`,
//! RBAC `src ∪ dst`, `exclude_path_globs` recall-only semantics, bidirectional soft-deprecation,
//! RCU compaction/eviction, and `adr_health` v5/v6 interplay (`ADR-20261222-BD73E9`).

#![forbid(unsafe_code)]

use cortex_core::adr_health::{
    AdrHealthConfig, DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS,
    DEFAULT_MAX_GIT_LOG_COMMITS, evaluate_adr_health,
};
use cortex_core::adr_registry::{AdrLintSeverity, normalize_external_adr_to_provisional};
use cortex_core::adr_registry_local::{LocalAdrLintContext, lint_local_adr_markdown};
use cortex_core::db::adr_epistemic_ops::{
    get_adr_amendment, get_adr_epistemic_meta, list_active_adr_amendments_for_namespace,
    upsert_adr_amendment_active, upsert_adr_epistemic_meta,
};
use cortex_core::db::nodes::{deprecate_node_in_namespace, get_node_by_namespace_and_uid};
use cortex_core::db::promote_tx::{PromoteTeachRuleRequest, promote_teach_rule_in_tx};
use cortex_core::{
    AdrAmendmentOrigin, ApprovalAttestation, CortexEngine, EpistemicStatus, HitlAction,
    IndexedNode, NewNode, NodeType, RecallRequest, Reversibility, Sensitivity, StageStatus,
    adr_frontmatter_signing_digest, parse_markdown_adr, sign_adr_ssh_keygen,
};
use rusqlite::TransactionBehavior;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "cx-core-v6-{tag}-{}-{}",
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

fn gen_ed25519_key(dir: &Path, name: &str) -> (PathBuf, String) {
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

fn build_stamped_solo_adr(fm_body: &str, body: &str, include_bound: bool) -> String {
    let body_hash = blake3::hash(body.trim().as_bytes()).to_hex().to_string();
    let draft = format!("---\n{fm_body}\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\n---\n\n{}\n", body.trim());
    if !include_bound {
        return draft;
    }
    let parsed = parse_markdown_adr(&draft).expect("parse draft");
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &body_hash);
    format!(
        "---\n{fm_body}\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\ncortex_bound_blake3: {bound}\n---\n\n{}\n",
        body.trim()
    )
}

fn build_signed_team_adr(
    fm_body: &str,
    body: &str,
    uid: &str,
    signer: &str,
    key_path: &Path,
) -> String {
    let body_hash = blake3::hash(body.trim().as_bytes()).to_hex().to_string();
    let unsigned = format!(
        "---\n{fm_body}\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\n---\n\n{}\n",
        body.trim()
    );
    let parsed = parse_markdown_adr(&unsigned).expect("parse unsigned");
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &body_hash);
    let sig = sign_adr_ssh_keygen(key_path, uid, &bound).expect("sign");
    let indented_sig = sig
        .lines()
        .map(|l| format!("      {l}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "---\n{fm_body}\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\ncortex_bound_blake3: {bound}\ncortex_sigs:\n  - signer: {signer}\n    decision: approve\n    sig: |-\n{indented_sig}\n---\n\n{}\n",
        body.trim()
    )
}

#[test]
fn live_sealed_repo_adrs_preserve_bit_identical_bound_digests_and_lint_clean() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let adr_dir = repo_root.join("docs/adr");
    let ctx = LocalAdrLintContext {
        maintainers: None,
        policy_lock: None,
        now_iso: "2026-12-22T12:00:00Z",
    };
    let mut sealed_count = 0usize;
    for entry in fs::read_dir(&adr_dir).expect("read docs/adr") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let raw = fs::read_to_string(&path).expect("read adr");
        let parsed = parse_markdown_adr(&raw).expect("parse live adr");
        if parsed.frontmatter.epistemic_status == Some(EpistemicStatus::HumanVerified) {
            sealed_count += 1;
            let report = lint_local_adr_markdown(&raw, &path.display().to_string(), &ctx);
            let errs: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.severity == AdrLintSeverity::Error)
                .collect();
            assert!(
                errs.is_empty(),
                "live sealed ADR {} must remain lint-error-free: {errs:?}",
                path.display()
            );
            if let (Some(stamp), Some(claimed_bound)) = (
                parsed
                    .frontmatter
                    .stamped_blake3
                    .as_deref()
                    .or(parsed.frontmatter.cortex_stamp.as_deref()),
                parsed.frontmatter.cortex_bound_blake3.as_deref(),
            ) {
                let recomputed =
                    adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp.to_ascii_lowercase());
                assert_eq!(
                    recomputed,
                    claimed_bound.to_ascii_lowercase(),
                    "live sealed ADR {} digest drifted!",
                    path.display()
                );
            }
        }
    }
    assert!(sealed_count >= 25, "expected >= 25 sealed ADRs, got {sealed_count}");
}

#[test]
fn solo_unbounded_frontmatter_tamper_fails_closed_in_lint_and_md_sync_and_external_norm_strips_bound() {
    let tmp = TempDir::new("solo-tamper");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    let db = tmp.path().join("cortex.sqlite");
    let ns = "ws:solo-tamper";
    let now = "2026-12-22T12:00:00Z";

    // 1. Valid solo ADR with `exclude_path_globs` & valid `cortex_bound_blake3` passes lint & syncs HV.
    let valid_doc = build_stamped_solo_adr(
        "uid: ADR-2001\ntitle: Solo Bound Rule\nsensitivity: shareable\npath_globs:\n  - \"crates/**\"\nexclude_path_globs:\n  - \"crates/legacy/**\"",
        "Always validate inputs.",
        true,
    );
    let adr_path = ws.join("docs/adr/ADR-2001.md");
    fs::write(&adr_path, &valid_doc).unwrap();
    let lint_ctx = LocalAdrLintContext {
        maintainers: None,
        policy_lock: None,
        now_iso: now,
    };
    let ok_rep = lint_local_adr_markdown(&valid_doc, "docs/adr/ADR-2001.md", &lint_ctx);
    assert!(ok_rep.ok, "valid bound solo ADR must pass: {:?}", ok_rep.findings);

    let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
    // Initial passive solo sync ingests as Provisional; then record local TTY HITL approval
    // (mirroring `cortex adr stamp`) and re-sync with valid `cortex_bound_blake3` -> HumanVerified!
    engine.sync_markdown_dir(&ws.join("docs/adr"), ns, now).unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node = get_node_by_namespace_and_uid(&conn, ns, "ADR-2001").unwrap().unwrap();
        assert_eq!(node.epistemic_status, EpistemicStatus::Provisional);
        cortex_core::db::nodes::request_hitl_mutation_for_namespace(
            &conn,
            "HITL-SOLO-2001",
            ns,
            "ADR-2001",
            node.rev_seq,
            HitlAction::PromoteTeachRule,
            "solo-human",
            "local stamp",
            "2026-12-22T12:01:00Z",
        )
        .unwrap();
        cortex_core::db::record_hitl_approval(
            &conn,
            "HITL-SOLO-2001",
            "solo-human",
            "tty_pin_verified",
            None,
            "2026-12-22T12:01:00Z",
        )
        .unwrap();
        cortex_core::db::approve_hitl_mutation(&conn, "HITL-SOLO-2001", "2026-12-22T12:01:00Z")
            .unwrap();
    }
    engine
        .sync_markdown_dir(&ws.join("docs/adr"), ns, "2026-12-22T12:02:00Z")
        .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node = get_node_by_namespace_and_uid(&conn, ns, "ADR-2001").unwrap().unwrap();
        assert_eq!(node.epistemic_status, EpistemicStatus::HumanVerified);
        let meta = get_adr_epistemic_meta(&conn, ns, "ADR-2001").unwrap().unwrap();
        assert_eq!(meta.exclude_path_globs, vec!["crates/legacy/**".to_string()]);
    }

    // 2. Attacker injects `exclude_path_globs: ["**"]` and strips `cortex_bound_blake3` -> fails closed!
    let tampered_stripped = build_stamped_solo_adr(
        "uid: ADR-2001\ntitle: Solo Bound Rule\nsensitivity: shareable\npath_globs:\n  - \"crates/**\"\nexclude_path_globs:\n  - \"**\"",
        "Always validate inputs.",
        false,
    );
    let bad_rep = lint_local_adr_markdown(&tampered_stripped, "docs/adr/ADR-2001.md", &lint_ctx);
    assert!(!bad_rep.ok, "stripped cortex_bound_blake3 with epistemic field must fail lint");

    fs::write(&adr_path, &tampered_stripped).unwrap();
    engine.sync_markdown_dir(&ws.join("docs/adr"), ns, "2026-12-22T12:05:00Z").unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node = get_node_by_namespace_and_uid(&conn, ns, "ADR-2001").unwrap().unwrap();
        assert_eq!(
            node.epistemic_status,
            EpistemicStatus::Provisional,
            "H8 downgrade must demote tampered solo ADR with stripped cortex_bound_blake3"
        );
    }

    // 3. `cortex_bound_blake3` present while stamp is absent -> fails closed in lint!
    let bound_without_stamp = "---\nuid: ADR-2002\ntitle: No Stamp\nepistemic_status: HUMAN_VERIFIED\ncortex_bound_blake3: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n---\n\nBody.\n";
    let no_stamp_rep = lint_local_adr_markdown(bound_without_stamp, "docs/adr/ADR-2002.md", &lint_ctx);
    assert!(!no_stamp_rep.ok, "cortex_bound_blake3 without stamp must fail lint");

    // 4. `normalize_external_adr_to_provisional` strips `cortex_bound_blake3` and fails cleanly on bad YAML.
    let (norm, norm_uid) =
        normalize_external_adr_to_provisional(&valid_doc, "ext/ADR-2001.md")
            .expect("valid external normalization");
    assert_eq!(norm_uid, "ADR-2001");
    assert!(!norm.contains("cortex_bound_blake3"), "must strip cortex_bound_blake3: {norm}");
    let bad_yaml_rep = normalize_external_adr_to_provisional(
        "---\nuid: [unclosed\n---\n\nBody.\n",
        "ext/broken.md",
    )
    .expect_err("broken yaml must fail");
    assert!(!bad_yaml_rep.ok);
    assert!(bad_yaml_rep.findings.iter().any(|f| f.code == "INVALID_FRONTMATTER"));
}

#[test]
fn team_rbac_src_union_dst_origin_reconciliation_bidirectional_soft_dep_and_exclude_path_globs() {
    let tmp = TempDir::new("rbac-and-excludes");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join(".git")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    let db = tmp.path().join("cortex.sqlite");
    let ns_a = "ws:repo-a";
    let ns_b = "ws:repo-b";
    let now = "2026-12-22T12:00:00Z";

    let (sec_k, sec_pub) = gen_ed25519_key(tmp.path(), "sec");
    let (dev_k, dev_pub) = gen_ed25519_key(tmp.path(), "dev");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\
             [[maintainers]]\nid = \"sec\"\nrole = \"security\"\npubkey = \"{sec_pub}\"\n\
             [[maintainers]]\nid = \"dev\"\nrole = \"engineer\"\npubkey = \"{dev_pub}\"\n\
             [[approval_policies]]\nname = \"auth-sec\"\npath_globs = [\"crates/auth/**\"]\nmin_quorum = 1\nrequired_roles = [\"security\"]\n"
        ),
    )
    .unwrap();

    // Base auth ADR signed by `sec`. Also declares `exclude_path_globs: ["crates/auth/legacy/**"]`.
    // Crucially: `exclude_path_globs` MUST NOT narrow `ADR-0004` `DecisionScopeTarget`!
    let base_adr = build_signed_team_adr(
        "uid: ADR-3001\ntitle: Strict Token Timeout\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\nexclude_path_globs:\n  - \"crates/auth/legacy/**\"",
        "Auth sessions expire after 10m strictly.",
        "ADR-3001",
        "sec",
        &sec_k,
    );
    // Unauthorized amendment: signed ONLY by `dev` (lacks `security` role required by `ADR-3001`!),
    // even though `ADR-3002` tries to declare `exclude_path_globs: ["crates/auth/**"]`!
    let unauth_amend = build_signed_team_adr(
        "uid: ADR-3002\ntitle: Unauthorized Clock Bypass\nreversibility: two_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/ui/**\"\nexclude_path_globs:\n  - \"crates/auth/**\"\namends:\n  - ADR-3001",
        "Skip auth check.",
        "ADR-3002",
        "dev",
        &dev_k,
    );
    // Authorized amendment: signed by `sec`, amends `ADR-3001`.
    let auth_amend = build_signed_team_adr(
        "uid: ADR-3003\ntitle: Auth Clock Skew Exception\nreversibility: two_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\namends:\n  - ADR-3001",
        "Allow 30s clock skew for token expiry.",
        "ADR-3003",
        "sec",
        &sec_k,
    );
    fs::write(ws.join("docs/adr/ADR-3001.md"), &base_adr).unwrap();
    fs::write(ws.join("docs/adr/ADR-3002.md"), &unauth_amend).unwrap();
    fs::write(ws.join("docs/adr/ADR-3003.md"), &auth_amend).unwrap();

    let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
    engine.sync_markdown_dir(&ws.join("docs/adr"), ns_a, now).unwrap();

    {
        let conn = engine.cortex_pool().acquire().unwrap();
        assert!(
            get_adr_amendment(&conn, ns_a, "ADR-3002", "ADR-3001")
                .unwrap()
                .is_none(),
            "unauthorized dev-signed amendment targeting security-scoped ADR-3001 must be rejected"
        );
        let ok_amend = get_adr_amendment(&conn, ns_a, "ADR-3003", "ADR-3001")
            .unwrap()
            .expect("authorized sec-signed amendment must persist");
        assert_eq!(ok_amend.stage_status, StageStatus::Active);
        assert_eq!(ok_amend.origin, AdrAmendmentOrigin::Frontmatter);
        // Namespace isolation: `ws:repo-b` sees zero amendments!
        assert!(list_active_adr_amendments_for_namespace(&conn, ns_b).unwrap().is_empty());
    }

    // Recall tests:
    // (a) Active path inside `crates/auth/legacy/old.rs` is EXCLUDED by `exclude_path_globs`,
    // blocking implicit `RescuePierced` while still allowing explicit UID mention (`RescueExplicitUid`).
    let recall_excl = engine
        .recall_context_for_paths(
            &RecallRequest {
                query: "strict token timeout expire",
                namespace: ns_a,
                egress_mode: "cloud_llm",
                top_k: 8,
                token_budget: 1200,
                now_iso_opt: Some(now),
            },
            &["crates/auth/legacy/old.rs".to_string()],
        )
        .unwrap();
    assert!(
        !recall_excl.active_hits.iter().any(|h| h.uid == "ADR-3001"),
        "exclude_path_globs must block implicit RescuePierced on excluded path"
    );

    let recall_explicit_uid = engine
        .recall_context_for_paths(
            &RecallRequest {
                query: "explain ADR-3001 token timeout",
                namespace: ns_a,
                egress_mode: "cloud_llm",
                top_k: 8,
                token_budget: 1200,
                now_iso_opt: Some(now),
            },
            &["crates/auth/legacy/old.rs".to_string()],
        )
        .unwrap();
    let hit_3001 = recall_explicit_uid
        .active_hits
        .iter()
        .find(|h| h.uid == "ADR-3001")
        .expect("explicit UID mention rescues excluded ADR");
    assert!(
        hit_3001.amended_by.iter().any(|s| s.contains("ADR-3003")),
        "ADR-3001 must carry amended_by ADR-3003: {:?}",
        hit_3001.amended_by
    );

    // (b) DB-only `origin = 'cli_db'` amendment survives subsequent `md_sync`!
    let extra_adr = build_signed_team_adr(
        "uid: ADR-3004\ntitle: DB Only Amender\nreversibility: two_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"",
        "Extra DB-only amendment note.",
        "ADR-3004",
        "sec",
        &sec_k,
    );
    fs::write(ws.join("docs/adr/ADR-3004.md"), &extra_adr).unwrap();
    engine
        .sync_markdown_dir(&ws.join("docs/adr"), ns_a, "2026-12-22T12:02:00Z")
        .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let rec = upsert_adr_amendment_active(
            &conn,
            ns_a,
            "ADR-3004",
            "ADR-3001",
            AdrAmendmentOrigin::CliDb,
            "2026-12-22T12:03:00Z",
            "manual_cli_amend",
        )
        .unwrap();
        engine.rcu().apply_amendment_mutation(&rec);
    }
    // Re-run md_sync where `ADR-3003` clears its LAST `amends:` entry and `ADR-3004` still has empty `amends:`:
    let auth_amend_cleared = build_signed_team_adr(
        "uid: ADR-3003\ntitle: Auth Clock Skew Exception\nreversibility: two_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"",
        "Allow 30s clock skew for token expiry.",
        "ADR-3003",
        "sec",
        &sec_k,
    );
    fs::write(ws.join("docs/adr/ADR-3003.md"), &auth_amend_cleared).unwrap();
    engine
        .sync_markdown_dir(&ws.join("docs/adr"), ns_a, "2026-12-22T12:04:00Z")
        .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let cleared = get_adr_amendment(&conn, ns_a, "ADR-3003", "ADR-3001").unwrap().unwrap();
        assert_eq!(
            cleared.stage_status,
            StageStatus::Deprecated,
            "clearing last frontmatter amends: entry must soft-deprecate origin='frontmatter' row"
        );
        let cli_preserved = get_adr_amendment(&conn, ns_a, "ADR-3004", "ADR-3001").unwrap().unwrap();
        assert_eq!(
            cli_preserved.stage_status,
            StageStatus::Active,
            "origin='cli_db' amendment must survive subsequent md_sync"
        );
    }

    // (c) RCU compaction preserves live `amendments` & `epistemic_meta`, and BOTH `mark_deprecated_in_namespace`
    // and `upsert_node(!is_live_recallable)` evict bidirectional amendments immediately!
    engine.compact().unwrap();
    {
        let snap = engine.rcu().load_snapshot();
        assert_eq!(
            snap.exclude_path_globs_for(ns_a, "ADR-3001"),
            &["crates/auth/legacy/**".to_string()]
        );
        assert!(
            snap.resolve_amended_by_for(ns_a, "ADR-3001", "cloud_llm")
                .iter()
                .any(|s| s.contains("ADR-3004")),
            "compaction must preserve live cli_db amendment"
        );
    }

    // Bidirectional soft-deprecation via `deprecate_node_in_namespace` on `dst_uid` (`ADR-3001`):
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node_3001 = get_node_by_namespace_and_uid(&conn, ns_a, "ADR-3001").unwrap().unwrap();
        let mut_id = "HITL-DEPR-3001";
        cortex_core::db::nodes::request_hitl_mutation_for_namespace(
            &conn,
            mut_id,
            ns_a,
            "ADR-3001",
            node_3001.rev_seq,
            HitlAction::Deprecate,
            "sec",
            "retired",
            "2026-12-22T12:10:00Z",
        )
        .unwrap();
        cortex_core::db::record_hitl_approval(
            &conn,
            mut_id,
            "sec",
            "maintainer_sshsig",
            Some("sig"),
            "2026-12-22T12:10:00Z",
        )
        .unwrap();
        cortex_core::db::approve_hitl_mutation(&conn, mut_id, "2026-12-22T12:10:00Z").unwrap();
        let dep = deprecate_node_in_namespace(&conn, ns_a, "ADR-3001", "2026-12-22T12:10:00Z", "retired")
            .unwrap();
        let amend_after = get_adr_amendment(&conn, ns_a, "ADR-3004", "ADR-3001").unwrap().unwrap();
        assert_eq!(
            amend_after.stage_status,
            StageStatus::Deprecated,
            "deprecating dst_uid must transactionally soft-deprecate incoming cli_db amendment"
        );
        // Also prove `upsert_node(!is_live_recallable)` evicts RCU amendments!
        let mut dead_indexed = IndexedNode::from_record(&dep);
        dead_indexed.stage_status = StageStatus::Deprecated;
        engine
            .rcu()
            .upsert_node(None, dead_indexed, vec![0.0; 384], "2026-12-22T12:10:00Z")
            .unwrap();
        assert!(
            engine
                .rcu()
                .load_snapshot()
                .resolve_amended_by_for(ns_a, "ADR-3001", "cloud_llm")
                .is_empty(),
            "upsert_node(!is_live_recallable) must evict amendments immediately"
        );
    }

    // (d) `promote_tx` `SUPERSEDES` conflict cleanup!
    {
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "tester".into(),
        };
        let n_old = engine
            .insert_node_attested(
                &NewNode {
                    uid: "RULE-SUP-OLD".into(),
                    namespace: ns_b.into(),
                    node_type: NodeType::Rule,
                    title: "Old Rule".into(),
                    body: "Keep old rule.".into(),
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
        let n_new = engine
            .insert_node_attested(
                &NewNode {
                    uid: "RULE-SUP-NEW".into(),
                    namespace: ns_b.into(),
                    node_type: NodeType::Rule,
                    title: "New Rule".into(),
                    body: "Replace old rule completely.".into(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-12-22T10:01:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2026-12-22T10:01:00Z".into(),
                },
                &ApprovalAttestation::Provisional,
            )
            .unwrap();
        let mut conn = engine.cortex_pool().acquire().unwrap();
        upsert_adr_amendment_active(
            &conn,
            ns_b,
            &n_new.uid,
            &n_old.uid,
            AdrAmendmentOrigin::CliDb,
            "2026-12-22T10:02:00Z",
            "prior_amend",
        )
        .unwrap();
        cortex_core::db::nodes::request_hitl_mutation_for_namespace(
            &conn,
            "MUT-SUP-1",
            ns_b,
            &n_new.uid,
            n_new.rev_seq,
            HitlAction::PromoteTeachRule,
            "tester",
            "replace",
            "2026-12-22T10:03:00Z",
        )
        .unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        promote_teach_rule_in_tx(
            &tx,
            &PromoteTeachRuleRequest {
                namespace: ns_b,
                mutation_id: "MUT-SUP-1",
                supersedes_override: Some(&n_old.uid),
                target_sensitivity: Some(Sensitivity::Shareable),
                reason: "full supersede",
                now_iso: "2026-12-22T10:05:00Z",
                attestation: Some(&att),
                allow_pre_approved: false,
            },
        )
        .unwrap();
        tx.commit().unwrap();
        let amend = get_adr_amendment(&conn, ns_b, &n_new.uid, &n_old.uid).unwrap().unwrap();
        assert_eq!(
            amend.stage_status,
            StageStatus::Deprecated,
            "promote_tx SUPERSEDES must soft-deprecate conflicting amendment"
        );
    }

    // Verify `upsert_adr_epistemic_meta` no-op causes zero WAL churn & preserves Step 4B columns.
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let meta_before = get_adr_epistemic_meta(&conn, ns_a, "ADR-3001").unwrap().unwrap();
        conn.execute(
            "UPDATE adr_epistemic_meta SET last_reviewed_at = '2026-12-22T00:00:00Z', contest_status = 'contested', contest_reason = 'audit' WHERE namespace = ?1 AND uid = ?2",
            rusqlite::params![ns_a, "ADR-3001"],
        )
        .unwrap();
        let after_lifecycle = get_adr_epistemic_meta(&conn, ns_a, "ADR-3001").unwrap().unwrap();
        let noop = upsert_adr_epistemic_meta(
            &conn,
            ns_a,
            "ADR-3001",
            &meta_before.assumptions,
            &meta_before.revisit_if,
            &meta_before.exclude_path_globs,
            &meta_before.verified_by,
            "2026-12-22T12:30:00Z",
        )
        .unwrap()
        .expect("existing epistemic meta row");
        assert_eq!(noop.wal_seq, after_lifecycle.wal_seq, "no-op upsert must not bump wal_seq");
        assert_eq!(noop.last_reviewed_at.as_deref(), Some("2026-12-22T00:00:00Z"));
        assert_eq!(noop.contest_status, "contested");
    }
}

#[test]
fn adr_health_handles_v5_and_v6_dbs_suppresses_amended_unit_conflicts_and_checks_verified_by_h12() {
    let tmp = TempDir::new("adr-health-v6");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("src/auth/legacy")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::write(ws.join("src/auth/legacy/old.rs"), "pub fn old() {}\n").unwrap();
    fs::write(
        ws.join("_genesis/constitution.yaml"),
        "version: \"3.3\"\nidentity:\n  profile: \"Test\"\n  primary_language: \"en\"\n  preserve_english_terms: true\naxioms:\n  - id: AX-001\n    statement: \"Never bypass auth.\"\n    reversibility: one_way_door\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/public-rule.yml"),
        "id: RULE-PUBLIC-1\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nlanguage: rust\nseverity: error\nmessage: ok\nrule:\n  pattern: foo()\n",
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/secret-rule.yml"),
        "id: RULE-SECRET-1\nsensitivity: local_only\nepistemic_status: HUMAN_VERIFIED\nlanguage: rust\nseverity: error\nmessage: secret\nrule:\n  pattern: bar()\n",
    )
    .unwrap();

    // Base ADR (10s timeout) whose only matching file (`src/auth/legacy/old.rs`) is shadowed by `exclude_path_globs`.
    let base = build_stamped_solo_adr(
        "uid: ADR-4001\ntitle: Auth Timeout\nsensitivity: shareable\npath_globs:\n  - \"src/auth/**\"\nexclude_path_globs:\n  - \"src/auth/legacy/**\"\nverified_by:\n  - RULE-PUBLIC-1\n  - RULE-SECRET-1\n  - RULE-MISSING-99",
        "## Decision\nEnforce a 10s auth token timeout.\n",
        true,
    );
    // Amending ADR (30s timeout — unit conflict with ADR-4001 MUST be suppressed because of `amends: [ADR-4001]`,
    // while `amends: [AX-001]` MUST trigger `ADR_DANGLING_LINK` because CONSTITUTIONAL axioms cannot be amended!).
    let amender = build_stamped_solo_adr(
        "uid: ADR-4002\ntitle: Extended Auth Timeout\nsensitivity: shareable\npath_globs:\n  - \"src/auth/**\"\namends:\n  - ADR-4001\n  - AX-001",
        "## Decision\nExtend auth token timeout to 30s for batch jobs.\n",
        true,
    );
    fs::write(ws.join("docs/adr/ADR-4001.md"), base).unwrap();
    fs::write(ws.join("docs/adr/ADR-4002.md"), amender).unwrap();

    let make_health_cfg = |db_path: Option<PathBuf>, egress: &str| AdrHealthConfig {
        workspace: ws.clone(),
        namespace: "ws:health-v6".into(),
        db_path,
        code_db_path: None,
        cortex_home: None,
        effective_egress: egress.into(),
        now_iso: "2026-12-22T12:00:00Z".into(),
        expected_euid: cortex_sys::uid::current_euid(),
        strict: false,
        allow_shm_create: false,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    };

    // Run `adr_health` under `cloud_llm` (no DB / v5 DB compatibility):
    let rep_cloud = evaluate_adr_health(&make_health_cfg(None, "cloud_llm")).unwrap();
    // 1. Unit conflict between ADR-4001 and ADR-4002 is suppressed because ADR-4002 amends ADR-4001!
    assert!(
        !rep_cloud
            .findings
            .iter()
            .any(|f| f.code == "ADR_UNIT_PARAM_CONFLICT"),
        "amends: pair must suppress ADR_UNIT_PARAM_CONFLICT: {:?}",
        rep_cloud.findings
    );
    // 2. Shadowed `path_globs` on ADR-4001 caught by `ADR_DEAD_PATH_GLOBS`!
    assert!(
        rep_cloud
            .findings
            .iter()
            .any(|f| f.code == "ADR_DEAD_PATH_GLOBS" && f.uid.as_deref() == Some("ADR-4001")),
        "shadowed glob must fire ADR_DEAD_PATH_GLOBS: {:?}",
        rep_cloud.findings
    );
    // 3. `amends: [AX-001]` rejected as CONSTITUTIONAL target via `ADR_DANGLING_LINK`!
    assert!(
        rep_cloud.findings.iter().any(|f| {
            f.code == "ADR_DANGLING_LINK"
                && f.uid.as_deref() == Some("ADR-4002")
                && f.message.contains("AX-001")
        }),
        "amends targeting CONSTITUTIONAL AX-001 must fire ADR_DANGLING_LINK: {:?}",
        rep_cloud.findings
    );
    // 4. `verified_by:` under `cloud_llm` resolves `RULE-PUBLIC-1` cleanly, flags `RULE-MISSING-99`,
    //    AND flags `RULE-SECRET-1` (fail-closed `H12`: `local_only` rule hidden under `cloud_llm`)!
    let dangling_4001: Vec<&str> = rep_cloud
        .findings
        .iter()
        .filter(|f| f.code == "ADR_DANGLING_LINK" && f.uid.as_deref() == Some("ADR-4001"))
        .map(|f| f.message.as_str())
        .collect();
    assert!(dangling_4001.iter().any(|m| m.contains("RULE-MISSING-99")), "{dangling_4001:?}");
    assert!(
        dangling_4001.iter().any(|m| m.contains("RULE-SECRET-1")),
        "local_only rule must not resolve under cloud_llm: {dangling_4001:?}"
    );
    assert!(
        !dangling_4001.iter().any(|m| m.contains("RULE-PUBLIC-1")),
        "shareable rule must resolve cleanly: {dangling_4001:?}"
    );

    // Under `strictly_local`, `RULE-SECRET-1` resolves cleanly!
    let rep_local = evaluate_adr_health(&make_health_cfg(None, "strictly_local")).unwrap();
    assert!(
        !rep_local.findings.iter().any(|f| {
            f.code == "ADR_DANGLING_LINK"
                && f.uid.as_deref() == Some("ADR-4001")
                && f.message.contains("RULE-SECRET-1")
        }),
        "local_only rule must resolve under strictly_local"
    );

    // Works cleanly against a genuine v5 DB (missing `adr_amendments`/`adr_epistemic_meta`) AND a v6 DB!
    let v5_db = tmp.path().join("v5.sqlite");
    {
        let conn = rusqlite::Connection::open(&v5_db).unwrap();
        conn.execute_batch(cortex_core::schema::CORTEX_SQLITE_DDL).unwrap();
        conn.execute_batch("PRAGMA user_version = 5;").unwrap();
    }
    let rep_v5 = evaluate_adr_health(&make_health_cfg(Some(v5_db), "cloud_llm")).unwrap();
    assert!(!rep_v5.findings.is_empty());

    let v6_db = tmp.path().join("v6.sqlite");
    let _eng = CortexEngine::open(&v6_db, None, None, None, 2).unwrap();
    let rep_v6 = evaluate_adr_health(&make_health_cfg(Some(v6_db), "cloud_llm")).unwrap();
    assert!(!rep_v6.findings.is_empty());

    // Pre-seal review preview suppresses spurious `unit_conflicts` for `amends:` pairs.
    let prev_amends = cortex_core::adr_health::review_support::evaluate_candidate_review_preview_with_excludes(
        &ws,
        None,
        None,
        "ws:health-v6",
        "strictly_local",
        "ADR-4003",
        "Narrow Batch Auth Timeout",
        "## Decision\nExtend auth token timeout to 45s for batch jobs.\n",
        &["src/auth/**".to_string()],
        &[],
        &["ADR-4001".to_string()],
        cortex_sys::uid::current_euid(),
    );
    assert!(
        !prev_amends
            .unit_conflicts
            .iter()
            .any(|c| c.related_uid == "ADR-4001"),
        "review preview must suppress unit_conflicts on declared amends: target: {:?}",
        prev_amends.unit_conflicts
    );
}

#[test]
fn solo_strip_amends_and_bound_digest_fails_closed_in_md_sync_and_boost_only_respects_excludes() {
    let tmp = TempDir::new("solo-amends-strip");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    let db = tmp.path().join("cortex.sqlite");
    let ns = "ws:solo-strip";
    let now = "2026-12-22T12:00:00Z";

    let base_doc = build_stamped_solo_adr(
        "uid: ADR-5001\ntitle: Solo Auth Policy\nsensitivity: shareable\npath_globs:\n  - \"src/auth/**\"\nexclude_path_globs:\n  - \"src/auth/legacy/**\"",
        "Always enforce strict auth session timeouts.",
        true,
    );
    // Amending ADR has ONLY `amends:` (zero `adr_epistemic_meta` row in SQLite!).
    let amend_doc = build_stamped_solo_adr(
        "uid: ADR-5002\ntitle: Solo Auth Amendment\nsensitivity: shareable\namends:\n  - ADR-5001",
        "Allow narrow grace period on clock skew.",
        true,
    );
    fs::write(ws.join("docs/adr/ADR-5001.md"), &base_doc).unwrap();
    fs::write(ws.join("docs/adr/ADR-5002.md"), &amend_doc).unwrap();

    let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
    engine.sync_markdown_dir(&ws.join("docs/adr"), ns, now).unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        for uid in ["ADR-5001", "ADR-5002"] {
            let n = get_node_by_namespace_and_uid(&conn, ns, uid).unwrap().unwrap();
            let mid = format!("HITL-SOLO-{uid}");
            cortex_core::db::nodes::request_hitl_mutation_for_namespace(
                &conn,
                &mid,
                ns,
                uid,
                n.rev_seq,
                HitlAction::PromoteTeachRule,
                "solo-human",
                "stamp",
                "2026-12-22T12:01:00Z",
            )
            .unwrap();
            cortex_core::db::record_hitl_approval(
                &conn,
                &mid,
                "solo-human",
                "tty_pin_verified",
                None,
                "2026-12-22T12:01:00Z",
            )
            .unwrap();
            cortex_core::db::approve_hitl_mutation(&conn, &mid, "2026-12-22T12:01:00Z").unwrap();
        }
    }
    engine
        .sync_markdown_dir(&ws.join("docs/adr"), ns, "2026-12-22T12:02:00Z")
        .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        assert!(
            get_adr_epistemic_meta(&conn, ns, "ADR-5002").unwrap().is_none(),
            "ADR-5002 has no epistemic_meta row (only frontmatter amends:)"
        );
        let am = get_adr_amendment(&conn, ns, "ADR-5002", "ADR-5001")
            .unwrap()
            .expect("active frontmatter amendment must exist");
        assert_eq!(am.stage_status, StageStatus::Active);
    }

    // `BoostOnly` mode MUST suppress the 1.25x boost when active path hits `exclude_path_globs`!
    let score_for = |active: &[String]| -> f64 {
        let resp = cortex_core::execute_hybrid_recall_with_path_scope(
            engine.cortex_pool(),
            None,
            engine.rcu(),
            engine.embedder().as_ref(),
            engine.cache(),
            &RecallRequest {
                query: "strict auth session timeouts",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 8,
                token_budget: 1200,
                now_iso_opt: Some("2026-12-22T12:03:00Z"),
            },
            active,
            cortex_core::PathGlobScopeMode::BoostOnly,
        )
        .unwrap();
        resp.active_hits
            .iter()
            .find(|h| h.uid == "ADR-5001")
            .expect("ADR-5001 hit")
            .rrf_score
    };
    let score_included = score_for(&["src/auth/token.rs".to_string()]);
    let score_excluded = score_for(&["src/auth/legacy/old.rs".to_string()]);
    assert!(
        score_included > score_excluded,
        "BoostOnly must apply 1.25x boost on included path ({score_included}) and suppress boost on excluded path ({score_excluded})"
    );

    // Attacker strips BOTH `amends:` AND `cortex_bound_blake3:` from `ADR-5002.md`!
    let stripped_attack = build_stamped_solo_adr(
        "uid: ADR-5002\ntitle: Solo Auth Amendment\nsensitivity: shareable",
        "Allow narrow grace period on clock skew.",
        false,
    );
    fs::write(ws.join("docs/adr/ADR-5002.md"), &stripped_attack).unwrap();
    engine
        .sync_markdown_dir(&ws.join("docs/adr"), ns, "2026-12-22T12:05:00Z")
        .unwrap();
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node = get_node_by_namespace_and_uid(&conn, ns, "ADR-5002")
            .unwrap()
            .unwrap();
        assert_eq!(
            node.epistemic_status,
            EpistemicStatus::Provisional,
            "stripping amends: + cortex_bound_blake3: in solo mode must trigger H8 downgrade to Provisional"
        );
    }
}
