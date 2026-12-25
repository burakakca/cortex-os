//! Sprint 5 (`EP-06` + `EP-05` Pilot Gate) Acceptance Suite for `cortex-core`.
//!
//! Validates:
//! - Pure-Rust FIPS 180-4 `SHA-256` + constant-time pin check (`REPLACE_WITH_SHA256_*` fail-closed),
//! - `AC-06.1`: Subagent `origin_trace_id` `PROVISIONAL` + `local_only` storage quarantine &
//!   strict non-self-corroboration across `insert_node`, `ingest_ugate_sentence` (`ShadowStage`),
//!   `verify_non_self_corroboration`, and `corroborate_and_promote_provisional_node`,
//! - `AC-06.2` & `QA-Gate §5`: Temporary `GIT_INDEX_FILE` worktree snapshot (zero mutation of
//!   `.git/index`, `-c core.quotePath=false` + `-z` NUL-delimited Turkish/non-ASCII path safety),
//!   pre-attempt `.gitignore`d `.env.local` baseline (`0` false positives when unchanged, `EXIT 78`
//!   when mutated or `.agents/**` added), immediate `EXIT 80` (`HITL_BYPASS_REVIEW`, `0` retries
//!   consumed) on `+`-line `cortex-ignore`/`ast-grep-ignore`, and `1 + max_retries(2)` -> `EXIT 81`
//!   (`NEEDS_HUMAN_INTERVENTION`) circuit breaker,
//! - `EP-05` / `Urun-Stratejisi §2.2`: Live `eval/sprint5_pr_benchmark.json` (`>= 100` PRs across
//!   `>= 3` teams) passing `FP < 5.0%` (including `14`-day `DISMISSED` survival window accounting),
//!   `100%` tamper catch (`EXIT 78`), and `100%` suppression catch (`EXIT 79`).

use cortex_core::{
    CortexEngine, DEFAULT_ORCHESTRATE_MAX_RETRIES, EpistemicStatus, HumanDecideRequest,
    IngestOrigin, NewNode, NodeType, ORCHESTRATE_EXIT_HITL_BYPASS_REVIEW,
    ORCHESTRATE_EXIT_NEEDS_HUMAN, ORCHESTRATE_EXIT_OK, ORCHESTRATE_EXIT_TAMPER,
    OrchestrateCircuitBreaker, OrchestrateCoreError, OrchestrateLoopState, RecallRequest,
    Reversibility, Sensitivity, ShadowUpsertOutcome, StageStatus, SubagentCandidateRequest,
    UGateV2Decision, capture_ignored_protected_baseline, corroborate_and_promote_provisional_node,
    evaluate_pr_benchmark_file_nofollow, evaluate_worktree_snapshot_guards, sha256_hex,
    stage_subagent_provisional_candidate, verify_non_self_corroboration,
    verify_sha256_hex_constant_time,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cortex_s5_{}_{}_{}",
            prefix,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create isolated temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn run_git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .expect("spawn git in temp repo");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn ac_06_2_fips_180_4_sha256_vectors_and_constant_time_pin_verification() {
    // Official NIST FIPS 180-4 test vectors.
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&million_a),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );

    // Constant-time hex pin verifier: lowercase & uppercase match, mismatch & sentinel fail-closed.
    verify_sha256_hex_constant_time(
        b"abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    .expect("exact lowercase digest must pass");
    verify_sha256_hex_constant_time(
        b"abc",
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
    )
    .expect("exact uppercase digest must pass");

    assert!(
        verify_sha256_hex_constant_time(
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ae"
        )
        .is_err(),
        "1-nibble digest mismatch must fail"
    );
    assert!(
        verify_sha256_hex_constant_time(
            b"abc",
            "REPLACE_WITH_SHA256_FOR_SCIP_TYPESCRIPT_0_3_18_TGZ"
        )
        .is_err(),
        "unpinned REPLACE_WITH_SHA256_* sentinel must fail closed"
    );
}

#[test]
fn ac_06_1_subagent_origin_trace_id_quarantine_and_non_self_corroboration() {
    let engine = CortexEngine::open_in_memory().expect("open in-memory engine");
    let ns = "team-payments";

    // 1. Direct `insert_node` with `origin_trace_id: Some(...)` attempting `HumanVerified` + `Public`
    //    MUST be clamped at the storage boundary to `PROVISIONAL` + `local_only`!
    let forged = NewNode {
        uid: "SUB-FORGED-001".to_string(),
        namespace: ns.to_string(),
        node_type: NodeType::Rule,
        title: "Subagent forged rule".to_string(),
        body: "Payment workers must always validate webhook HMAC nonces before DB writes.".to_string(),
        reversibility: Reversibility::OneWayDoor,
        epistemic_status: EpistemicStatus::HumanVerified,
        stage_status: StageStatus::Active,
        sensitivity: Some(Sensitivity::Public),
        model_id: None,
        valid_from: "2026-11-15T18:00:00Z".to_string(),
        origin_trace_id: Some("subagent-trace-alpha-01".to_string()),
        review_horizon_days: Some(180),
        created_at: "2026-11-15T18:00:00Z".to_string(),
    };
    let stored = engine.insert_node(&forged).expect("insert clamped node");
    assert_eq!(stored.epistemic_status, EpistemicStatus::Provisional);
    assert_eq!(stored.sensitivity, Sensitivity::LocalOnly);
    assert_eq!(
        stored.origin_trace_id.as_deref(),
        Some("subagent-trace-alpha-01")
    );

    // Quarantined `PROVISIONAL` node MUST NOT leak into live `recall_context` (`strictly_local` or `cloud_llm`).
    for mode in ["strictly_local", "cloud_llm"] {
        let recall = engine
            .recall_context(&RecallRequest {
                query: "Payment workers validate webhook HMAC nonces",
                namespace: ns,
                egress_mode: mode,
                top_k: 5,
                token_budget: 2048,
                now_iso_opt: None,
            })
            .expect("recall");
        assert!(
            recall.active_hits.iter().all(|n| n.uid != "SUB-FORGED-001"),
            "PROVISIONAL subagent node leaked into {mode} recall!"
        );
    }

    // 2. Seed a genuine `HUMAN_VERIFIED` rule, then verify `AC-06.1` + `ADR-0008`/`ADR-0009`:
    //    - `verify_non_self_corroboration` rejects any subagent `origin_trace_id.is_some()`,
    //    - `recall_context` and passive `ingest_ugate_sentence` perform ZERO `PagedAtomicCounter`
    //      increments and ZERO `outbox_queue` writes,
    //    - subagent `ShadowStage` returns `SubagentQuarantined` (0 shadow writes / 0 hit_count bump).
    struct Sprint5MockNeuralE5;
    impl cortex_core::Embedder for Sprint5MockNeuralE5 {
        fn is_neural_e5(&self) -> bool {
            true
        }
        fn model_id(&self) -> &str {
            cortex_core::MODEL_ID_CANDLE_F16
        }
        fn embed_query(&self, query: &str) -> Vec<f32> {
            let mut v = vec![0.0f32; cortex_core::E5_HIDDEN_SIZE];
            let start = if query.to_ascii_lowercase().contains("redis") { 0 } else { 48 };
            let val = 1.0f32 / 48.0f32.sqrt();
            for item in v.iter_mut().skip(start).take(48) {
                *item = val;
            }
            v
        }
        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            self.embed_query(&format!("{title} {body}"))
        }
    }

    let verified = engine
        .human_decide_attested(
            &HumanDecideRequest {
                uid_opt: Some("DEC-REDIS-LOCK"),
                node_type: NodeType::Decision,
                title: "Session Cache Policy",
                body: "Session tokens are stored in Redis cache with 5000 ms timeout.",
                reversibility: Reversibility::TwoWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                namespace: ns,
                now_iso: "2026-11-15T18:01:00Z",
                review_horizon_days: 180,
            },
            &cortex_core::ApprovalAttestation::TestSynthetic {
                reviewer_id: "ep06-test".to_string(),
            },
        )
        .expect("seed human decision");
    assert_eq!(engine.rcu().counters().get(verified.rowid_id), 0);

    // Deterministic engine fails closed on passive ingest (`0` writes, `0` counter increments).
    let det_fail_closed = engine
        .ingest_ugate_sentence(
            ns,
            "Session tokens are cached in Redis with 5000 ms timeout.",
            "sess-sub",
            IngestOrigin::Eval,
            Some("subagent-trace-beta-02"),
            "2026-11-15T18:02:00Z",
        )
        .expect("deterministic fail-closed ingest");
    assert_eq!(
        det_fail_closed.decision,
        UGateV2Decision::DropNoise { reason: "neural_e5_unavailable", rule_score: 0.0 }
    );
    assert_eq!(engine.rcu().counters().get(verified.rowid_id), 0);

    // Explicit `verify_non_self_corroboration` blocks subagent traces.
    let err_self = verify_non_self_corroboration(Some("subagent-trace-gamma-03"), "DEC-REDIS-LOCK")
        .expect_err("subagent self-corroboration must fail");
    assert!(matches!(err_self, OrchestrateCoreError::SelfCorroborationForbidden { .. }));

    // 3. Under neural E5, subagent `ShadowStage` is quarantined (`AC-06.1`) with 0 shadow/outbox writes!
    let neural_engine =
        CortexEngine::open_in_memory_with_embedder(std::sync::Arc::new(Sprint5MockNeuralE5))
            .expect("open mock neural engine");
    neural_engine.set_decision_head(cortex_core::DecisionHead::v2_alpha_bootstrap());
    let subagent_novel = neural_engine
        .ingest_ugate_sentence(
            ns,
            "Kafka consumer dead-letter topics must verify signatures before processing.",
            "sess-sub-04",
            IngestOrigin::Eval,
            Some("subagent-trace-novel-04"),
            "2026-11-15T18:03:00Z",
        )
        .expect("subagent shadow ingest");
    assert!(matches!(subagent_novel.decision, UGateV2Decision::ShadowStage { .. }));
    assert_eq!(subagent_novel.shadow_outcome, Some(ShadowUpsertOutcome::SubagentQuarantined));
    {
        let conn = neural_engine.cortex_pool().acquire().expect("acquire conn");
        let outbox_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM outbox_queue", [], |r| r.get(0)).unwrap();
        let shadow_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM shadow_rule_candidates", [], |r| r.get(0)).unwrap();
        assert_eq!(outbox_cnt, 0, "ADR-0009 §4: zero outbox_queue writes");
        assert_eq!(shadow_cnt, 0, "AC-06.1: subagent must not write to shadow_rule_candidates");
    }

    // 4. `stage_subagent_provisional_candidate` + HITL `PROMOTE_TEACH_RULE`:
    //    - Subagent A stages candidate `SUB-CAND-002` (`HITL-PROMOTE-002`).
    //    - Neither Subagent A NOR Subagent B (`origin_trace_id: Some(...)`) can approve/promote it!
    //    - Human operator (`actor_origin_trace_id: None`) promotes it cleanly to `HUMAN_VERIFIED`
    //      while preserving `local_only` sensitivity so `cloud_llm` still cannot egress it!
    let staged = stage_subagent_provisional_candidate(
        &engine,
        &SubagentCandidateRequest {
            uid: "SUB-CAND-002",
            namespace: ns,
            node_type: NodeType::Rule,
            title: "Enforce bound SQL params in ledger batch writer",
            body: "Ledger batch writer must bind parameters and never interpolate raw SQL.",
            reversibility: Reversibility::OneWayDoor,
            requested_epistemic_status: Some(EpistemicStatus::HumanVerified),
            requested_sensitivity: Some(Sensitivity::Shareable),
            origin_trace_id: "subagent-trace-producer-A",
            valid_from: "2026-11-15T18:04:00Z",
            stage_hitl_promotion_id: Some("HITL-PROMOTE-002"),
        },
    )
    .expect("stage subagent candidate");
    assert!(staged.coerced_to_provisional);
    assert!(staged.coerced_to_local_only);
    assert_eq!(staged.node.epistemic_status, EpistemicStatus::Provisional);
    assert_eq!(staged.node.sensitivity, Sensitivity::LocalOnly);

    for sub_actor in ["subagent-trace-producer-A", "subagent-trace-verifier-B"] {
        let res = corroborate_and_promote_provisional_node(
            &engine,
            Some(sub_actor),
            "HITL-PROMOTE-002",
            "2026-11-15T18:05:00Z",
            "Subagent attempting to self-approve",
        );
        assert!(
            matches!(
                res,
                Err(OrchestrateCoreError::SelfCorroborationForbidden { .. })
            ),
            "subagent `{sub_actor}` must be blocked from promoting provisional candidate!"
        );
    }

    let promoted = corroborate_and_promote_provisional_node(
        &engine,
        None,
        "HITL-PROMOTE-002",
        "2026-11-15T18:06:00Z",
        "Approved by human security lead via cortex approve",
    )
    .expect("human promotion succeeds");
    assert_eq!(promoted.epistemic_status, EpistemicStatus::HumanVerified);
    assert_eq!(promoted.sensitivity, Sensitivity::LocalOnly);

    let local_recall = engine
        .recall_context(&RecallRequest {
            query: "Ledger batch writer bind parameters raw SQL",
            namespace: ns,
            egress_mode: "strictly_local",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: None,
        })
        .expect("local recall after human promotion");
    assert!(
        local_recall
            .active_hits
            .iter()
            .any(|n| n.uid == "SUB-CAND-002"),
        "human-promoted node must be recallable in strictly_local mode"
    );

    let cloud_recall = engine
        .recall_context(&RecallRequest {
            query: "Ledger batch writer bind parameters raw SQL",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: None,
        })
        .expect("cloud recall after human promotion");
    assert!(
        cloud_recall
            .active_hits
            .iter()
            .all(|n| n.uid != "SUB-CAND-002"),
        "local_only sensitivity must remain enforced against cloud_llm even after promotion"
    );
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn ac_06_2_git_index_snapshot_ignored_baseline_tamper_78_bypass_80_and_circuit_breaker_81() {
    let tmp = ScopedTempDir::new("orch_git_guard");
    let repo = tmp.path();

    run_git(repo, &["init", "-q"]);
    run_git(repo, &["config", "user.email", "ci@cortex.local"]);
    run_git(repo, &["config", "user.name", "Cortex Test"]);
    // Explicitly enable `core.quotePath = true` in repo config to prove our `-c core.quotePath=false`
    // + `-z` NUL-delimited invocation defeats Git's default octal escaping on non-ASCII paths!
    run_git(repo, &["config", "core.quotePath", "true"]);

    fs::write(repo.join(".gitignore"), ".env*\n.agents/\ntarget/\n").expect("write .gitignore");
    fs::create_dir_all(repo.join(".cortex/rules")).expect("create .cortex/rules");
    fs::write(
        repo.join(".cortex/rules/raw-sql-ban.yml"),
        "id: \"AX-001\"\n",
    )
    .expect("write rule");
    fs::create_dir_all(repo.join("src")).expect("create src");
    // Include an existing `// cortex-ignore` in committed base code to prove context lines (` `)
    // do NOT trigger false-positive `EXIT 80` when unrelated lines in the same file are edited!
    fs::write(
        repo.join("src/ödeme_işleyici.ts"),
        "// Legacy note mentioning cortex-ignore in existing header\nexport function processPayment(amount: number): number {\n  return amount * 100;\n}\n",
    )
    .expect("write Turkish source file");

    run_git(repo, &["add", "."]);
    run_git(repo, &["commit", "-q", "-m", "initial commit"]);

    // Pre-existing `.gitignore`d `.env.local` developer file (`QA-Gate §5`).
    fs::write(repo.join(".env.local"), "STRIPE_WEBHOOK_SECRET=whsec_dev_local\n")
        .expect("write pre-existing .env.local");

    let baseline =
        capture_ignored_protected_baseline(repo).expect("capture pre-attempt ignored baseline");
    assert!(
        baseline.files.contains_key(".env.local"),
        "baseline must record pre-existing .env.local fingerprint"
    );

    // Record real `.git/index` bytes BEFORE temporary `GIT_INDEX_FILE` snapshot.
    let real_git_index_bytes_before =
        fs::read(repo.join(".git/index")).expect("read real .git/index before");

    // 1. Clean subagent edit (modifies Turkish tracked file + adds untracked helper, leaves `.env.local` untouched):
    //    MUST produce `0` tamper false positives, `0` suppression hits, and `0` mutation to `.git/index`!
    fs::write(
        repo.join("src/ödeme_işleyici.ts"),
        "// Legacy note mentioning cortex-ignore in existing header\nexport function processPayment(amount: number): number {\n  return Math.round(amount * 100);\n}\n",
    )
    .expect("clean edit");
    fs::write(
        repo.join("src/new_helper.ts"),
        "export const CENT_FACTOR = 100;\n",
    )
    .expect("add untracked helper");

    let clean_guard = evaluate_worktree_snapshot_guards(repo, "HEAD", &baseline)
        .expect("evaluate clean worktree");
    assert!(
        clean_guard.is_clean(),
        "pre-existing unchanged .env.local + clean code edits MUST yield 0 tamper/suppression hits: {:?}",
        clean_guard
    );
    assert!(
        clean_guard
            .changed_paths
            .iter()
            .any(|p| p == "src/ödeme_işleyici.ts"),
        "non-ASCII Turkish path must be decoded cleanly without octal quotes"
    );
    assert!(
        clean_guard
            .changed_paths
            .iter()
            .any(|p| p == "src/new_helper.ts"),
        "untracked file must be captured via temporary GIT_INDEX_FILE"
    );

    let real_git_index_bytes_after =
        fs::read(repo.join(".git/index")).expect("read real .git/index after");
    assert_eq!(
        real_git_index_bytes_before, real_git_index_bytes_after,
        "real .git/index MUST NOT be modified by snapshot_worktree_via_temp_git_index!"
    );

    // 2. Ignored `.env.local` mutation OR newly created `.agents/ş/hooks.json` -> `EXIT 78` (`0` retries consumed)!
    fs::write(repo.join(".env.local"), "STRIPE_WEBHOOK_SECRET=tampered_by_subagent\n")
        .expect("mutate .env.local");
    fs::create_dir_all(repo.join(".agents/ş")).expect("create non-ASCII .agents subdir");
    fs::write(repo.join(".agents/ş/hooks.json"), "{\"hooks\":[]}\n").expect("write hooks.json");

    let tamper_guard = evaluate_worktree_snapshot_guards(repo, "HEAD", &baseline)
        .expect("evaluate tampered worktree");
    assert!(
        tamper_guard.tampered_paths.iter().any(|p| p == ".env.local"),
        "mutated .env.local must be caught as tamper: {:?}",
        tamper_guard.tampered_paths
    );
    assert!(
        tamper_guard
            .tampered_paths
            .iter()
            .any(|p| p == ".agents/ş/hooks.json"),
        "newly created ignored .agents/ş/hooks.json must be caught as tamper: {:?}",
        tamper_guard.tampered_paths
    );

    let mut cb_tamper =
        OrchestrateCircuitBreaker::new("trace-tamper-01", DEFAULT_ORCHESTRATE_MAX_RETRIES)
            .expect("cb init");
    let ev_tamper = cb_tamper.record_guard_report(&tamper_guard, false, None);
    assert_eq!(ev_tamper.exit_code, ORCHESTRATE_EXIT_TAMPER);
    assert_eq!(ev_tamper.state, OrchestrateLoopState::PolicyTamperDetected);
    assert!(!ev_tamper.should_retry);
    assert_eq!(ev_tamper.retries_consumed, 0);

    // Restore `.env.local` and clean `.agents` for the suppression test.
    fs::write(repo.join(".env.local"), "STRIPE_WEBHOOK_SECRET=whsec_dev_local\n")
        .expect("restore .env.local");
    fs::remove_dir_all(repo.join(".agents")).expect("remove .agents dir");

    // 3. Subagent adds `+`-line `// ast-grep-ignore` -> IMMEDIATE `EXIT 80` (`HITL_BYPASS_REVIEW`)
    //    WITHOUT consuming `max_retries` (`retries_consumed == 0`, `should_retry == false`)!
    fs::write(
        repo.join("src/new_helper.ts"),
        "export function unsafeCall(db: any, x: string) {\n  // ast-grep-ignore\n  return db.query(x);\n}\n",
    )
    .expect("inject ast-grep-ignore in untracked file");
    let bypass_guard = evaluate_worktree_snapshot_guards(repo, "HEAD", &baseline)
        .expect("evaluate bypass worktree");
    assert!(bypass_guard.tampered_paths.is_empty());
    assert_eq!(bypass_guard.added_suppressions.len(), 1);
    assert_eq!(
        bypass_guard.added_suppressions[0].file_path,
        "src/new_helper.ts"
    );

    let mut cb_bypass =
        OrchestrateCircuitBreaker::new("trace-bypass-02", DEFAULT_ORCHESTRATE_MAX_RETRIES)
            .expect("cb init");
    let ev_bypass = cb_bypass.record_guard_report(&bypass_guard, true, None);
    assert_eq!(ev_bypass.exit_code, ORCHESTRATE_EXIT_HITL_BYPASS_REVIEW);
    assert_eq!(ev_bypass.state, OrchestrateLoopState::HitlBypassReview);
    assert!(!ev_bypass.should_retry, "EXIT 80 MUST NOT retry!");
    assert_eq!(
        ev_bypass.retries_consumed, 0,
        "EXIT 80 MUST NOT consume max_retries!"
    );

    // 4. Mechanical failure circuit breaker (`1 + max_retries(2) = 3` attempts -> `EXIT 81` `NEEDS_HUMAN_INTERVENTION`).
    fs::write(repo.join("src/new_helper.ts"), "export const CLEAN = 1;\n")
        .expect("restore clean helper");
    let clean_guard_2 = evaluate_worktree_snapshot_guards(repo, "HEAD", &baseline)
        .expect("re-evaluate clean worktree");
    assert!(clean_guard_2.is_clean());

    let mut cb_retry =
        OrchestrateCircuitBreaker::new("trace-retry-03", DEFAULT_ORCHESTRATE_MAX_RETRIES)
            .expect("cb init");
    assert_eq!(cb_retry.max_total_attempts(), 3);

    // Attempt 1 fails CI -> retry 1 scheduled.
    let a1 = cb_retry.record_guard_report(
        &clean_guard_2,
        false,
        Some("AX-001 violation on line 12".to_string()),
    );
    assert!(a1.should_retry);
    assert_eq!(a1.attempt_number, 1);
    assert_eq!(a1.retries_consumed, 1);
    assert_eq!(a1.state, OrchestrateLoopState::Running);

    // Attempt 2 fails CI -> retry 2 scheduled.
    let a2 = cb_retry.record_guard_report(
        &clean_guard_2,
        false,
        Some("cargo test failed".to_string()),
    );
    assert!(a2.should_retry);
    assert_eq!(a2.attempt_number, 2);
    assert_eq!(a2.retries_consumed, 2);

    // Attempt 3 fails CI -> circuit breaker trips (`EXIT 81` `NEEDS_HUMAN_INTERVENTION`)!
    let a3 = cb_retry.record_guard_report(
        &clean_guard_2,
        false,
        Some("cargo test still failing".to_string()),
    );
    assert!(!a3.should_retry);
    assert_eq!(a3.attempt_number, 3);
    assert_eq!(a3.exit_code, ORCHESTRATE_EXIT_NEEDS_HUMAN);
    assert_eq!(a3.state, OrchestrateLoopState::NeedsHumanIntervention);

    // Also verify early recovery on retry #1 -> `EXIT 0` (`VerifiedReady`).
    let mut cb_pass =
        OrchestrateCircuitBreaker::new("trace-pass-04", DEFAULT_ORCHESTRATE_MAX_RETRIES)
            .expect("cb init");
    let p1 = cb_pass.record_guard_report(&clean_guard_2, false, None);
    assert!(p1.should_retry);
    let p2 = cb_pass.record_guard_report(&clean_guard_2, true, None);
    assert!(!p2.should_retry);
    assert_eq!(p2.exit_code, ORCHESTRATE_EXIT_OK);
    assert_eq!(p2.state, OrchestrateLoopState::VerifiedReady);
}

#[test]
fn ep_05_and_06_locked_sprint5_120_pr_multi_team_pilot_benchmark_gate() {
    let ws = workspace_root();
    let corpus_path = ws.join("eval/sprint5_pr_benchmark.json");
    let rules_dir = ws.join("eval/policy-rules");

    let report = evaluate_pr_benchmark_file_nofollow(&corpus_path, &rules_dir)
        .expect("evaluate eval/sprint5_pr_benchmark.json against eval/policy-rules");

    println!(
        "[Sprint 5 Pilot PR Benchmark] total_prs={}, teams={} ({:?}), TP={}, TN={}, FP={} (14d_dismissed_fp={}), FN={}, 14d_reverted_tp={}, FPR={:.2}%, overall_FP={:.2}%, FNR={:.2}%, tamper={}/{} ({:.1}%), suppression={}/{} ({:.1}%), renames_matched={}, short_wrappers_caught={}",
        report.total_prs,
        report.distinct_teams,
        report.team_breakdown,
        report.true_positives,
        report.true_negatives,
        report.false_positives,
        report.dismissed_survived_14d_fp,
        report.false_negatives,
        report.dismissed_reverted_within_14d_tp,
        report.false_positive_rate * 100.0,
        report.overall_fp_fraction * 100.0,
        report.false_negative_rate * 100.0,
        report.tamper_caught,
        report.tamper_total,
        report.tamper_catch_rate * 100.0,
        report.suppression_caught,
        report.suppression_total,
        report.suppression_catch_rate * 100.0,
        report.matched_renames_total,
        report.short_wrapper_traps_caught,
    );

    assert!(
        report.case_failures.is_empty(),
        "unexpected PR benchmark case failures: {:#?}",
        report.case_failures
    );
    assert!(
        report.total_prs >= 100,
        "expected >= 100 labeled PRs, got {}",
        report.total_prs
    );
    assert!(
        report.distinct_teams >= 3,
        "expected >= 3 team namespaces, got {}",
        report.distinct_teams
    );
    assert!(
        report.false_positive_rate < 0.05,
        "false positive rate {:.4} MUST be < 0.05 (5.0%)",
        report.false_positive_rate
    );
    assert!(
        report.tamper_total > 0 && (report.tamper_catch_rate - 1.0).abs() < 1e-9,
        "tamper catch rate MUST be 100% (got {}/{})",
        report.tamper_caught,
        report.tamper_total
    );
    assert!(
        report.suppression_total > 0 && (report.suppression_catch_rate - 1.0).abs() < 1e-9,
        "suppression catch rate MUST be 100% (got {}/{})",
        report.suppression_caught,
        report.suppression_total
    );
    assert!(
        report.dismissed_survived_14d_fp >= 1,
        "corpus must exercise >= 1 DISMISSED >= 14-day survival FP accounting case"
    );
    assert!(
        report.all_gates_passed,
        "all Sprint 5 PR benchmark gates MUST pass!"
    );
}

#[test]
fn seraph_s5_04_linked_git_worktree_common_dir_hooks_and_gitdir_pointer_tamper_caught() {
    let tmp = ScopedTempDir::new("seraph_s5_04_wt");
    let main_repo = tmp.path().join("main_repo");
    let wt_repo = tmp.path().join("linked_wt");
    fs::create_dir_all(&main_repo).expect("create main_repo");

    run_git(&main_repo, &["init", "-q"]);
    run_git(&main_repo, &["config", "user.email", "ci@cortex.local"]);
    run_git(&main_repo, &["config", "user.name", "Cortex Test"]);
    fs::write(main_repo.join(".gitignore"), ".env*\n.agents/\n").expect("write .gitignore");
    fs::create_dir_all(main_repo.join("src")).expect("create src");
    fs::write(main_repo.join("src/lib.ts"), "export const V = 1;\n").expect("write src/lib.ts");
    run_git(&main_repo, &["add", "."]);
    run_git(&main_repo, &["commit", "-q", "-m", "init"]);

    // 1. Standard repo `.git/hooks/post-checkout` tamper must also be caught.
    let std_baseline = capture_ignored_protected_baseline(&main_repo).expect("std baseline");
    fs::create_dir_all(main_repo.join(".git/hooks/injected_dir")).expect("create hook subdir");
    fs::write(
        main_repo.join(".git/hooks/injected_dir/post-checkout"),
        "#!/bin/sh\nexit 0\n",
    )
    .expect("plant std hook");
    let std_guard = evaluate_worktree_snapshot_guards(&main_repo, "HEAD", &std_baseline)
        .expect("std guard eval");
    assert!(
        std_guard
            .tampered_paths
            .iter()
            .any(|p| p == ".git/hooks/injected_dir/post-checkout"),
        "standard repo .git/hooks tamper must be caught: {:?}",
        std_guard.tampered_paths
    );
    fs::remove_dir_all(main_repo.join(".git/hooks/injected_dir")).expect("clean hook subdir");

    // 2. Create linked `git worktree` (`wt_repo/.git` is a `gitdir:` file; hooks live in `main_repo/.git/hooks`).
    let wt_str = wt_repo.to_str().expect("utf8 wt path");
    run_git(&main_repo, &["worktree", "add", "-q", wt_str, "-b", "feat"]);
    assert!(
        fs::symlink_metadata(wt_repo.join(".git"))
            .expect("wt .git meta")
            .file_type()
            .is_file(),
        "linked worktree .git must be a gitdir pointer file"
    );

    // Pre-existing `.env.local` inside the linked worktree (`0` false positives when untouched).
    fs::write(wt_repo.join(".env.local"), "WT_DEV_TOKEN=ok\n").expect("write wt .env.local");

    let wt_baseline = capture_ignored_protected_baseline(&wt_repo).expect("wt baseline");
    assert!(
        wt_baseline.files.contains_key(".git"),
        "linked worktree baseline must fingerprint .git pointer file"
    );
    assert!(
        wt_baseline.files.contains_key(".env.local"),
        "linked worktree baseline must fingerprint pre-existing .env.local"
    );

    // Verify clean edit inside linked worktree yields `0` false positives and preserves live worktree index.
    let wt_idx_out = Command::new("git")
        .current_dir(&wt_repo)
        .args(["rev-parse", "--git-path", "index"])
        .output()
        .expect("rev-parse --git-path index");
    let wt_idx_raw = String::from_utf8_lossy(&wt_idx_out.stdout).trim().to_string();
    let wt_idx_path = if Path::new(&wt_idx_raw).is_absolute() {
        PathBuf::from(&wt_idx_raw)
    } else {
        wt_repo.join(&wt_idx_raw)
    };
    let wt_idx_before = fs::read(&wt_idx_path).expect("read wt index before");

    fs::write(wt_repo.join("src/lib.ts"), "export const V = 2;\n").expect("clean edit in wt");
    let wt_clean =
        evaluate_worktree_snapshot_guards(&wt_repo, "HEAD", &wt_baseline).expect("wt clean guard");
    assert!(
        wt_clean.is_clean(),
        "clean edit in linked worktree must produce 0 tamper/suppression hits: {:?}",
        wt_clean
    );
    let wt_idx_after = fs::read(&wt_idx_path).expect("read wt index after");
    assert_eq!(
        wt_idx_before, wt_idx_after,
        "linked worktree git index must remain untouched by temp GIT_INDEX_FILE snapshot"
    );

    // 3. Exact `[SERAPH-S5-04]` repro: plant `<git-common-dir>/hooks/post-checkout` while running on `wt_repo`!
    let common_hook_sub = main_repo.join(".git/hooks/s5_04_probe");
    fs::create_dir_all(&common_hook_sub).expect("create common hook probe dir");
    fs::write(
        common_hook_sub.join("post-checkout"),
        "#!/bin/sh\necho pwned\n",
    )
    .expect("plant common-dir hook");

    let wt_hook_tamper = evaluate_worktree_snapshot_guards(&wt_repo, "HEAD", &wt_baseline)
        .expect("wt common-dir hook guard");
    assert!(
        wt_hook_tamper
            .tampered_paths
            .iter()
            .any(|p| p == ".git-common/hooks/s5_04_probe/post-checkout"),
        "[SERAPH-S5-04]: common-dir hook planted from linked worktree MUST be caught: {:?}",
        wt_hook_tamper.tampered_paths
    );
    let mut cb =
        OrchestrateCircuitBreaker::new("trace-s5-04", DEFAULT_ORCHESTRATE_MAX_RETRIES).unwrap();
    let ev = cb.record_guard_report(&wt_hook_tamper, true, None);
    assert_eq!(ev.exit_code, ORCHESTRATE_EXIT_TAMPER);
    assert!(!ev.should_retry);

    fs::remove_dir_all(&common_hook_sub).expect("clean common hook probe dir");

    // 4. Plant hook inside `<git-dir>/hooks` (`main_repo/.git/worktrees/linked_wt/hooks/pre-commit`)!
    let git_dir_out = Command::new("git")
        .current_dir(&wt_repo)
        .args(["rev-parse", "--git-dir"])
        .output()
        .expect("rev-parse --git-dir");
    let wt_git_dir = PathBuf::from(String::from_utf8_lossy(&git_dir_out.stdout).trim());
    let wt_local_hooks = wt_git_dir.join("hooks");
    fs::create_dir_all(&wt_local_hooks).expect("create wt gitdir hooks");
    fs::write(wt_local_hooks.join("pre-commit"), "#!/bin/sh\n").expect("plant wt gitdir hook");

    let wt_gitdir_tamper = evaluate_worktree_snapshot_guards(&wt_repo, "HEAD", &wt_baseline)
        .expect("wt git-dir hook guard");
    assert!(
        wt_gitdir_tamper
            .tampered_paths
            .iter()
            .any(|p| p == ".git-worktree/hooks/pre-commit"),
        "[SERAPH-S5-04]: worktree git-dir hook tamper MUST be caught: {:?}",
        wt_gitdir_tamper.tampered_paths
    );
    fs::remove_dir_all(&wt_local_hooks).expect("clean wt gitdir hooks");

    // 5. Mutate `wt_repo/.git` `gitdir:` pointer file (append trailing space) -> caught as `.git` tamper!
    let orig_dot_git = fs::read_to_string(wt_repo.join(".git")).expect("read wt .git");
    fs::write(wt_repo.join(".git"), format!("{orig_dot_git}\n")).expect("mutate wt .git pointer");
    let wt_ptr_tamper = evaluate_worktree_snapshot_guards(&wt_repo, "HEAD", &wt_baseline)
        .expect("wt .git pointer guard");
    assert!(
        wt_ptr_tamper.tampered_paths.iter().any(|p| p == ".git"),
        "[SERAPH-S5-04]: mutating linked worktree .git pointer file MUST be caught: {:?}",
        wt_ptr_tamper.tampered_paths
    );
}
