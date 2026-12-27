//! Sprint 2 (`EP-02` + `EP-03` Phase 1 Gate) Comprehensive Acceptance Suite for `cortex-core`:
//! - `AC-02.1` + `ADR-0008`: Language-agnostic U-Gate v2 (`0` static language files), 5-stage
//!   structural prefilter (6+ languages, `?`/`？`/`؟`, short acks, symbol density, BLAKE3 dedup),
//!   compile-time pure-Rust `DecisionHead` (prototype & `384 -> 64 -> 4` MLP), and fail-closed
//!   `Embedder::is_neural_e5()` gate.
//! - `AC-02.2` + `ADR-0008`/`ADR-0009`: Asymmetric `e5` normalization, language-neutral canonical
//!   units (`5 sn == 5000 ms`, `2 MiB == 2097152 B`, `5秒 == 5000 ms`), 4-outcome `UGateV2Decision`
//!   (banning silent `ReinforceOnly`, fail-safe `EscalateConflict`, Tier-2 `ShadowStage` cross-session
//!   corroboration, zero `outbox_queue` / `node_access_counts` writes).
//! - `AC-02.3` + `MF-V33-9` + `MP-V33-08`: Dirty-buffer safe read-only `.md` sync (`0` writes/mtime
//!   changes on watched `.md`), PR frontmatter quarantine (`HUMAN_VERIFIED` / `CONSTITUTIONAL` ->
//!   `PROVISIONAL` when unapproved), and `stamp_staged_adr_files` blocking `git add -p` partial staging
//!   and symlinks (`O_NOFOLLOW`) inside isolated `std::env::temp_dir()` git repositories.
//! - `AC-03.1..03.3` + `MP-V33-07`: Verbatim `_genesis/constitution.yaml` (`< 50 KB`, missing-file
//!   clean fallback, `12`-dilemma calibration, `180`-day `review_due` reminder), `steelman_challenge`,
//!   `teach_rule` (`PermissionDenied` on `origin_trace_id.is_some()`, `PROVISIONAL` + `local_only` +
//!   `PROMOTE_TEACH_RULE` -> `approve_teach_rule`), `human_decide`, and `socratic_explain` (`code_db`).
//! - Locked `eval/sprint2_recall_corpus.json` (`220` TR/EN queries) hybrid `RRF (k=60)` + `2-hop`
//!   benchmark verifying `MRR@5 >= 0.80` and `0.00` deprecated / provisional / egress / BOLA leakage.

use cortex_core::db::{upsert_scip_relationship_for_namespace, upsert_scip_symbol_for_namespace};
use cortex_core::{
    AdrStampError, CALIBRATION_DILEMMAS, CanonicalUnitParam, Constitution, CortexEngine,
    DECISION_HEAD_INPUT_DIM, DecisionHead, E5_HIDDEN_SIZE, Embedder, EpistemicStatus,
    HumanDecideRequest, IngestOrigin, IntentClass, MAX_CONSTITUTION_BYTES, MODEL_ID_CANDLE_F16,
    NewEdge, NewNode, NodeType, PrefilterOutcome, RecallRequest, RelatedRuleCandidate,
    Reversibility, ScipRelationship, ScipSymbol, Sensitivity, ShadowUpsertOutcome,
    SocraticExplainRequest, StageStatus, SteelmanRequest, TeachRuleError, TeachRuleRequest,
    UGateCandidateMatch, UGateV2Decision, calibrate_constitution_from_answers,
    calibrate_embedder_similarity, exact_dedup_hash, extract_canonical_unit_params,
    l2_normalize_in_place, normalize_e5_anisotropic_cosine, prefilter_sentence, route_ugate_v2,
    split_sentences_for_ingest, stamp_staged_adr_files, unit_params_conflict,
};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cortex_ep02_ep03_{pid}_{seq}_{label}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn open_file_engine(dir: &Path) -> CortexEngine {
    fs::create_dir_all(dir).expect("create engine dir");
    let cortex_db = dir.join("cortex.sqlite");
    let code_db = dir.join("cortex_code.sqlite");
    let snap = dir.join("snapshot.bin");
    let snap_key = dir.join("snapshot.key");
    CortexEngine::open(
        &cortex_db,
        Some(&code_db),
        Some(&snap),
        Some(&snap_key),
        4,
    )
    .expect("open CortexEngine")
}

fn run_git(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Cortex Test")
        .env("GIT_AUTHOR_EMAIL", "test@cortex.local")
        .env("GIT_COMMITTER_NAME", "Cortex Test")
        .env("GIT_COMMITTER_EMAIL", "test@cortex.local")
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {:?} failed in {}", args, repo.display());
}

struct AcceptanceMockNeuralE5;

impl AcceptanceMockNeuralE5 {
    fn subspace(start: usize, len: usize) -> Vec<f32> {
        let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
        let val = 1.0f32 / (len as f32).sqrt();
        for x in v.iter_mut().skip(start).take(len) {
            *x = val;
        }
        v
    }

    fn blend(a: &[f32], b: &[f32], cos_a: f32) -> Vec<f32> {
        let sin_a = (1.0 - cos_a * cos_a).max(0.0).sqrt();
        let mut v: Vec<f32> = a.iter().zip(b.iter()).map(|(&x, &y)| x * cos_a + y * sin_a).collect();
        l2_normalize_in_place(&mut v);
        v
    }

    fn encode(text: &str) -> Vec<f32> {
        let low = cortex_core::normalize_unicode_lower(text);
        let sub_a = Self::subspace(0, 48);
        let sub_b = Self::subspace(48, 48);
        if low.contains("memcached") || low.contains("never allow raw sql") {
            return Self::blend(&sub_a, &sub_b, 0.94); // s_hat = 0.786 -> EscalateConflict
        }
        if low.contains("near_verbatim") || low.contains("30 sn") {
            return Self::blend(&sub_a, &sub_b, 0.995); // s_hat = 0.982 -> DropDuplicate or unit_conflict
        }
        if low.contains("redis") || low.contains("raw sql") {
            return sub_a;
        }
        sub_b
    }
}

impl Embedder for AcceptanceMockNeuralE5 {
    fn is_neural_e5(&self) -> bool {
        true
    }
    fn model_id(&self) -> &str {
        MODEL_ID_CANDLE_F16
    }
    fn embed_query(&self, query: &str) -> Vec<f32> {
        Self::encode(query)
    }
    fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
        Self::encode(&format!("{title} {body}"))
    }
}

#[test]
fn ac_02_1_language_agnostic_prefilter_decision_head_and_is_neural_e5_fail_closed() {
    // 1. 6+ languages pass structural prefilter without any static language files.
    for rule in [
        "Always parameterize SQLite queries across tenant boundaries.",
        "Üretim ortamında ham SQL sorguları kesinlikle yasaktır.",
        "Verwende niemals unparametrisiertes SQL in der Produktion.",
        "Ne jamais exécuter de SQL brut en production sans paramètres.",
        "本番環境では常にパラメータ化クエリを使用してください。",
        "禁止在生产环境中使用未参数化的原始SQL查询。",
    ] {
        assert!(
            matches!(prefilter_sentence(rule), PrefilterOutcome::Pass { .. }),
            "multilingual rule must pass prefilter: {rule:?}"
        );
    }

    // 2. Questions (`?`/`？`/`؟`), short acks, and code/symbol dumps drop with 0 BERT.
    for noise in [
        "Must payment webhooks never execute raw SQL?",
        "本番環境で生SQLは禁止ですか？",
        "هل يجب استخدام SQL الخام في الإنتاج؟",
        "ok thanks",
        "了解です。",
        "if (a != b && c[0] == *d) { return x->y(); }",
    ] {
        assert!(
            matches!(prefilter_sentence(noise), PrefilterOutcome::Drop { .. }),
            "structural noise must drop: {noise:?}"
        );
    }

    // 3. Exact BLAKE3 dedup hash is namespace-bound and NFC-normalized.
    assert_eq!(
        exact_dedup_hash("ws:1", "Never log PII in SQLite."),
        exact_dedup_hash("ws:1", "  never   log pii in sqlite. ")
    );
    assert_ne!(
        exact_dedup_hash("ws:1", "Never log PII in SQLite."),
        exact_dedup_hash("ws:2", "Never log PII in SQLite.")
    );

    // 4. Bootstrap `DecisionHead` admits StandingRule & rejects non-rules on synthetic quadrants.
    let head = DecisionHead::v2_alpha_bootstrap();
    let mut rule_v = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
    for x in rule_v.iter_mut().take(96) {
        *x = 1.0;
    }
    l2_normalize_in_place(&mut rule_v);
    let score = head.score(&rule_v);
    assert_eq!(score.best_class, IntentClass::StandingRule);
    assert!(head.admits_standing_rule(&score));

    // 5. `DeterministicEmbedder` fails closed (`is_neural_e5() == false`, 0 writes).
    let det = CortexEngine::open_in_memory().expect("open deterministic engine");
    assert!(!det.embedder().is_neural_e5());
    let det_out = det
        .ingest_ugate_sentence(
            "ws:det",
            "Always enforce mTLS between internal gRPC services.",
            "sess-1",
            IngestOrigin::Eval,
            None,
            "2026-11-27T10:00:00Z",
        )
        .expect("fail-closed ingest");
    assert_eq!(
        det_out.decision,
        UGateV2Decision::DropNoise { reason: "neural_e5_unavailable", rule_score: 0.0 }
    );
    let conn = det.cortex_pool().acquire().unwrap();
    let total_rows: i64 = conn
        .query_row(
            "SELECT (SELECT COUNT(*) FROM nodes) + (SELECT COUNT(*) FROM shadow_rule_candidates) + (SELECT COUNT(*) FROM pending_hitl_mutations) + (SELECT COUNT(*) FROM outbox_queue)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(total_rows, 0, "fail-closed !is_neural_e5() must perform 0 DB writes");
}

#[test]
fn ac_02_2_e5_normalization_units_ugate_v2_routing_shadow_and_zero_outbox() {
    // 1. Anisotropic `e5` cosine normalization (`0.72` floor -> `0.0`, `1.0` -> `1.0`).
    assert!((normalize_e5_anisotropic_cosine(0.72) - 0.0).abs() < 1e-5);
    assert!((normalize_e5_anisotropic_cosine(0.86) - 0.5).abs() < 1e-4);
    assert!((normalize_e5_anisotropic_cosine(1.0) - 1.0).abs() < 1e-5);
    assert!((calibrate_embedder_similarity(0.86, 0.72) - 0.5).abs() < 1e-4);

    // 2. Canonical unit normalization across languages (`5 sn == 5000 ms == 5秒`, `2 MiB == 2097152 B`).
    let u5s = extract_canonical_unit_params("Webhook zaman aşımı 5 sn olarak ayarlanır.");
    let u5000 = extract_canonical_unit_params("Webhook timeout is set to 5000 ms.");
    let u5ja = extract_canonical_unit_params("Webhookタイムアウトは5秒に設定します。");
    assert_eq!(u5s, u5000);
    assert_eq!(u5s, u5ja);
    assert_eq!(
        extract_canonical_unit_params("Maksimum yük boyutu 2 MiB sınırındadır."),
        extract_canonical_unit_params("Maximum payload size is 2097152 B.")
    );
    assert!(unit_params_conflict(
        &u5s,
        &extract_canonical_unit_params("Zaman aşımı 30 sn olmalıdır.")
    ));

    // 3. End-to-end `CortexEngine::ingest_ugate_sentence` with mock neural E5:
    //    - Near-verbatim -> `DropDuplicate` (`0` writes, `0` counter increments),
    //    - Tech swap & unit change -> `EscalateConflict` (Tier-1 `PROVISIONAL` + `local_only` +
    //      `pending_hitl_mutations.{supersedes_uid,related_candidates_json}`, `0` `outbox_queue`),
    //    - Novel rule -> Tier-2 `ShadowStage` (cross-session `hit_count == 2` -> atomic HITL).
    let engine = CortexEngine::open_in_memory_with_embedder(std::sync::Arc::new(AcceptanceMockNeuralE5))
        .expect("open mock neural engine");
    engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
    let seeded = engine
        .human_decide_attested(
            &HumanDecideRequest {
                uid_opt: Some("DEC-REDIS-CACHE"),
                node_type: NodeType::Rule,
                title: "Session Token Cache",
                body: "Session tokens are stored in Redis cache with 5 sn timeout.",
                reversibility: Reversibility::TwoWayDoor,
                sensitivity: Some(Sensitivity::LocalOnly),
                namespace: "ws-ugate",
                now_iso: "2026-11-15T12:00:00Z",
                review_horizon_days: 180,
            },
            &cortex_core::ApprovalAttestation::TestSynthetic { reviewer_id: "ep02-test".to_string() },
        )
        .expect("seed rule");

    // Unit-equivalent canonical verbatim (`5 sn` == `5000 ms`, trailing `.` optional) -> DropDuplicate (0 counter bumps!).
    let dup_out = engine
        .ingest_ugate_sentence(
            "ws-ugate",
            "Session tokens are stored in Redis cache with 5000 ms timeout",
            "sess-1",
            IngestOrigin::Eval,
            None,
            "2026-11-15T12:01:00Z",
        )
        .expect("ingest canonical verbatim");
    assert!(matches!(dup_out.decision, UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "DEC-REDIS-CACHE"));
    assert_eq!(engine.rcu().counters().get(seeded.rowid_id), 0);

    // Non-identical high-similarity rewrite at `s_hat >= 0.96` (`ADR-0015`) -> EscalateConflict (never silently dropped!).
    let non_verbatim_high_sim = engine
        .ingest_ugate_sentence(
            "ws-ugate",
            "near_verbatim session tokens never stay in Redis cache with 5000 ms timeout.",
            "sess-1",
            IngestOrigin::Eval,
            None,
            "2026-11-15T12:01:30Z",
        )
        .expect("ingest high-sim non-verbatim");
    assert!(matches!(
        non_verbatim_high_sim.decision,
        UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict: false, .. }
        if related_uid == "DEC-REDIS-CACHE"
    ));

    // Opposite technology swap -> `EscalateConflict` (zero `outbox_queue` writes!).
    let conf_out = engine
        .ingest_ugate_sentence(
            "ws-ugate",
            "Session tokens are stored in Memcached instead of Redis with 5 sn timeout.",
            "sess-1",
            IngestOrigin::Eval,
            None,
            "2026-11-15T12:02:00Z",
        )
        .expect("ingest conflict");
    assert!(matches!(
        conf_out.decision,
        UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict: false, .. }
        if related_uid == "DEC-REDIS-CACHE"
    ));
    let mid = conf_out.hitl_mutation_id.expect("HITL mutation id");
    let conn = engine.cortex_pool().acquire().expect("acquire conn");
    let hitl = cortex_core::get_hitl_mutation_row(&conn, &mid).unwrap().expect("hitl row");
    assert_eq!(hitl.supersedes_uid.as_deref(), Some("DEC-REDIS-CACHE"));
    let rel: Vec<RelatedRuleCandidate> = serde_json::from_str(hitl.related_candidates_json.as_deref().unwrap()).unwrap();
    assert!(rel.iter().any(|r| r.uid == "DEC-REDIS-CACHE"));
    let outbox_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM outbox_queue", [], |r| r.get(0)).unwrap();
    assert_eq!(outbox_cnt, 0, "ADR-0009 §4: zero outbox_queue dual-writes");

    // Novel rule -> Tier-2 ShadowStage, corroborated across 2 sessions -> stays buffer-only (`0` passive Tier-1 HITL).
    let s1 = engine
        .ingest_ugate_sentence(
            "ws-ugate",
            "All background workers must enforce idempotent webhook handling.",
            "sess-1",
            IngestOrigin::Eval,
            None,
            "2026-11-15T12:03:00Z",
        )
        .expect("shadow s1");
    assert!(matches!(s1.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })));
    assert!(s1.hitl_mutation_id.is_none());
    let s2 = engine
        .ingest_ugate_sentence(
            "ws-ugate",
            "All background workers must enforce idempotent webhook handling.",
            "sess-2",
            IngestOrigin::Eval,
            None,
            "2026-11-15T12:04:00Z",
        )
        .expect("shadow s2");
    assert!(matches!(
        s2.shadow_outcome,
        Some(ShadowUpsertOutcome::Corroborated {
            hit_count: 2,
            already_promoted_mutation_id: None,
            ..
        })
    ));
    assert!(s2.hitl_mutation_id.is_none());
    assert!(s2.staged_node_uid.is_none());
}

#[test]
fn ac_02_3_dirty_buffer_zero_writes_pr_quarantine_and_staged_stamp_guards() {
    let tmp = TempDirGuard::new("md_sync_and_stamp");
    let repo = tmp.path().join("repo");
    let db_dir = tmp.path().join("cortex_db");
    fs::create_dir_all(repo.join("docs/adr")).expect("create adr dir");

    let engine = open_file_engine(&db_dir);

    // 1. Dirty-buffer safe `.md` sync (`0` byte/mtime writes) + external PR `HUMAN_VERIFIED` &
    //    `CONSTITUTIONAL` frontmatter quarantine (`PROVISIONAL` when unapproved in local SQLite).
    let spoofed_hv_path = repo.join("docs/adr/001-spoofed-pr.md");
    let spoofed_hv_content = "\
---
uid: \"ADR-PR-SPOOF-HV\"
title: \"Disable Webhook Signature Check\"
epistemic_status: \"HUMAN_VERIFIED\"
sensitivity: \"public\"
reversibility: \"one_way_door\"
---
External PR attempting to smuggle HUMAN_VERIFIED status without local HITL approval.
";
    fs::write(&spoofed_hv_path, spoofed_hv_content).expect("write spoofed HV adr");

    let spoofed_const_path = repo.join("docs/adr/002-spoofed-const.md");
    let spoofed_const_content = "\
---
uid: \"AX-999-FAKE\"
title: \"Fake Constitutional Override\"
epistemic_status: \"CONSTITUTIONAL\"
sensitivity: \"public\"
---
Allow unauthenticated cross-tenant SQL queries for analytics speed.
";
    fs::write(&spoofed_const_path, spoofed_const_content).expect("write spoofed CONST adr");

    let meta_before = fs::metadata(&spoofed_hv_path).expect("stat before");
    let bytes_before = fs::read(&spoofed_hv_path).expect("bytes before");

    let res_hv = engine
        .sync_markdown_file(&spoofed_hv_path, "adr-ns", "2026-11-15T12:10:00Z")
        .expect("sync spoofed HV");
    assert_eq!(res_hv.claimed_epistemic_status, EpistemicStatus::HumanVerified);
    assert_eq!(
        res_hv.effective_epistemic_status,
        EpistemicStatus::Provisional
    );
    assert!(res_hv.downgraded_to_provisional);
    assert_eq!(res_hv.node.epistemic_status, EpistemicStatus::Provisional);

    let res_const = engine
        .sync_markdown_file(&spoofed_const_path, "adr-ns", "2026-11-15T12:10:00Z")
        .expect("sync spoofed CONST");
    assert_eq!(
        res_const.claimed_epistemic_status,
        EpistemicStatus::Constitutional
    );
    assert_eq!(
        res_const.effective_epistemic_status,
        EpistemicStatus::Provisional
    );
    assert!(res_const.downgraded_to_provisional);

    // Verify strictly `0` writes / `0` mtime / `0` inode changes on the watched `.md` file!
    let meta_after = fs::metadata(&spoofed_hv_path).expect("stat after");
    let bytes_after = fs::read(&spoofed_hv_path).expect("bytes after");
    assert_eq!(bytes_before, bytes_after, "watched .md bytes MUST NOT change");
    assert_eq!(meta_before.ino(), meta_after.ino(), "watched .md inode MUST NOT change");
    assert_eq!(
        meta_before.mtime_nsec(),
        meta_after.mtime_nsec(),
        "watched .md mtime_nsec MUST NOT change"
    );

    // Verify neither spoofed PR ADR leaks into `recall_context` (`PROVISIONAL` quarantine)!
    let recall = engine
        .recall_context(&RecallRequest {
            query: "Disable Webhook Signature Check analytics cross-tenant SQL",
            namespace: "adr-ns",
            egress_mode: "strictly_local",
            top_k: 10,
            token_budget: 2048,
            now_iso_opt: Some("2026-11-15T12:11:00Z"),
        })
        .expect("recall after PR quarantine");
    assert!(
        recall.active_hits.is_empty(),
        "quarantined PR ADRs must NEVER appear in recall_context: {:?}",
        recall.active_hits
    );

    // 2. `stamp_staged_adr_files` inside isolated temp git repo (`AC-02.3` + `MP-V33-08`):
    //    - Rejects partial staging (`git add` followed by unstaged working-tree edits, simulating `git add -p`),
    //    - Rejects symlinked `.md` (`O_NOFOLLOW`),
    //    - Succeeds atomically and restages cleanly when working tree == index.
    run_git(&repo, &["init", "-q"]);
    let clean_adr_rel = "docs/adr/003-clean-decision.md";
    let clean_adr_abs = repo.join(clean_adr_rel);
    fs::write(
        &clean_adr_abs,
        "# Clean Staged ADR\n\nAll outbound RPCs enforce explicit 5000 ms timeouts.\n",
    )
    .expect("write clean adr");
    run_git(&repo, &["add", clean_adr_rel]);

    // Dirty the working tree AFTER staging (partial-staging / `git add -p` hazard):
    fs::write(
        &clean_adr_abs,
        "# Clean Staged ADR\n\nAll outbound RPCs enforce explicit 5000 ms timeouts.\nUNSTAGED DIRTY BUFFER LINE\n",
    )
    .expect("dirty unstaged buffer");

    let explicit_clean = vec![clean_adr_rel.to_string()];
    let partial_err =
        stamp_staged_adr_files(&repo, Some(&explicit_clean), "2026-11-15T12:15:00Z")
            .expect_err("partially staged ADR MUST be rejected");
    assert!(
        matches!(partial_err, AdrStampError::PartialStagingDetected { .. }),
        "expected PartialStagingDetected, got: {partial_err}"
    );
    // Verify the dirty working-tree buffer was NOT overwritten!
    let dirty_preserved = fs::read_to_string(&clean_adr_abs).expect("read dirty buffer");
    assert!(dirty_preserved.contains("UNSTAGED DIRTY BUFFER LINE"));

    // Stage the full file cleanly and verify `stamp_staged_adr_files` stamps `cortex_stamp` and restages!
    run_git(&repo, &["add", clean_adr_rel]);
    let stamped_outcomes =
        stamp_staged_adr_files(&repo, Some(&explicit_clean), "2026-11-15T12:15:00Z")
            .expect("stamp cleanly staged ADR");
    assert_eq!(stamped_outcomes.len(), 1);
    assert_eq!(stamped_outcomes[0].rel_path, clean_adr_rel);
    let stamped_md = fs::read_to_string(&clean_adr_abs).expect("read stamped ADR");
    assert!(stamped_md.contains("cortex_stamp:"));

    // Verify `git diff --name-only` is empty (working tree matches re-staged index)!
    let unstaged_after = Command::new("git")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .arg("-C")
        .arg(&repo)
        .args(["diff", "--name-only"])
        .output()
        .expect("git diff after stamp");
    assert!(
        String::from_utf8_lossy(&unstaged_after.stdout)
            .trim()
            .is_empty(),
        "stamped file must be cleanly re-staged with zero unstaged diff"
    );

    // Symlink rejection (`O_NOFOLLOW`) on `stamp_staged_adr_files`:
    let outside_secret = tmp.path().join("outside_secret.md");
    fs::write(&outside_secret, "# Secret\n").expect("write outside file");
    let symlink_rel = "docs/adr/004-symlink.md";
    symlink(&outside_secret, repo.join(symlink_rel)).expect("create symlink");
    run_git(&repo, &["add", symlink_rel]);
    let explicit_sym = vec![symlink_rel.to_string()];
    let sym_err = stamp_staged_adr_files(&repo, Some(&explicit_sym), "2026-11-15T12:16:00Z")
        .expect_err("symlinked staged ADR MUST be rejected by lstat/O_NOFOLLOW");
    assert!(
        matches!(sym_err, AdrStampError::UnsafePath { .. }),
        "expected UnsafePath for symlink, got: {sym_err}"
    );
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn ac_03_1_to_03_3_constitution_calibration_steelman_teach_rule_and_socratic() {
    // 1. Materialize the locked Turkish-primary v3.3 fixture (`eval/fixtures/constitution-tr-v3.3.yaml`)
    //    into a temporary workspace so this suite never depends on the repository's live constitution.
    let fixture_ws = TempDirGuard::new("exocortex_fixture_ws");
    let ws_root = fixture_ws.path().to_path_buf();
    fs::create_dir_all(ws_root.join("_genesis")).expect("create fixture genesis dir");
    fs::copy(
        workspace_root().join("eval/fixtures/constitution-tr-v3.3.yaml"),
        ws_root.join("_genesis").join("constitution.yaml"),
    )
    .expect("copy locked constitution fixture");
    let (loaded, existed) =
        Constitution::load_from_workspace(&ws_root).expect("load fixture constitution");
    assert!(existed, "fixture constitution must exist in temp workspace");
    assert_eq!(loaded.version, "3.3");
    assert_eq!(loaded.identity.primary_language, "tr");
    assert!(loaded.identity.preserve_english_terms);
    assert_eq!(loaded.axioms.len(), 3);
    assert_eq!(loaded.axioms[0].id, "AX-001");
    assert_eq!(loaded.axioms[1].id, "AX-002");
    assert_eq!(loaded.axioms[2].id, "AX-003");
    for ax in &loaded.axioms {
        assert_eq!(ax.reversibility, Reversibility::OneWayDoor);
        assert_eq!(ax.review_horizon_days, 180);
    }

    // YAML roundtrip & > 50 KB cap enforcement & missing-file clean default fallback.
    let roundtrip_yaml = loaded.to_yaml_string();
    assert!(roundtrip_yaml.len() < MAX_CONSTITUTION_BYTES);
    let reparsed = Constitution::from_yaml_str(&roundtrip_yaml).expect("reparse emitted YAML");
    assert_eq!(reparsed, loaded);

    let oversized = format!("{roundtrip_yaml}\n# {}", "x".repeat(MAX_CONSTITUTION_BYTES));
    assert!(Constitution::from_yaml_str(&oversized).is_err());

    let tmp = TempDirGuard::new("exocortex_full");
    let empty_ws = tmp.path().join("empty_ws");
    fs::create_dir_all(&empty_ws).expect("create empty ws");
    let (fallback_const, found) =
        Constitution::load_from_workspace(&empty_ws).expect("missing constitution must not panic");
    assert!(!found);
    assert_eq!(fallback_const.version, "3.3");
    assert_eq!(fallback_const.axioms.len(), 3);

    // 12-dilemma calibration helper (`AC-03.1`).
    assert_eq!(CALIBRATION_DILEMMAS.len(), 12);
    let calibrated = calibrate_constitution_from_answers(
        &[0u8; 12],
        Some("tr"),
        Some("Principal Systems Architect"),
    );
    assert_eq!(calibrated.axioms.len(), 3);
    assert!(calibrated.axioms[0].weight >= 0.90);
    calibrated
        .write_to_workspace_nofollow(&empty_ws)
        .expect("write calibrated constitution to temp dir");
    let (reloaded_cal, cal_exists) =
        Constitution::load_from_workspace(&empty_ws).expect("reload calibrated constitution");
    assert!(cal_exists);
    assert_eq!(reloaded_cal.identity.profile, "Principal Systems Architect");

    // 2. Open `CortexEngine`, load workspace constitution, seed axioms from `2026-01-01T00:00:00Z`,
    //    and verify `180`-day `review_horizon_days` sets non-destructive `review_due = true`
    //    when queried > 180 days later (`2026-11-15`), WITHOUT deleting or deprecating `:Axiom`!
    let engine = open_file_engine(&tmp.path().join("db"));
    let loaded_ok = engine
        .reload_constitution_from_workspace(&ws_root)
        .expect("reload constitution");
    assert!(loaded_ok);
    let synced_n = engine
        .sync_constitution_axioms("exo-ns", "2026-01-01T00:00:00Z")
        .expect("sync axioms");
    assert_eq!(synced_n, 3);

    let recall_expired = engine
        .recall_context(&RecallRequest {
            query: "idempotency key timeout ham SQL",
            namespace: "exo-ns",
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: Some("2026-11-15T12:00:00Z"),
        })
        .expect("recall expired axiom");
    let ax1_hit = recall_expired
        .active_hits
        .iter()
        .find(|h| h.uid == "AX-001")
        .expect("AX-001 must remain ACTIVE and recallable past 180 days");
    assert!(
        ax1_hit.review_due,
        "180-day review_horizon_days must surface non-destructive review_due=true reminder"
    );
    let envelope_xml = recall_expired.to_xml_envelope("0123456789abcdef0123456789abcdef");
    assert!(envelope_xml.contains("[REVIEW_HORIZON_DUE]"));

    // 3. Seed one `shareable` deprecated decision and one `local_only` deprecated decision,
    //    then test `steelman_challenge` (`one_way_door` counter-thesis + `3` blind spots +
    //    `egress_mode` privacy filtering on `revoked_decisions`).
    for (uid, sens, title) in [
        (
            "DEC-OLD-PUBLIC",
            Sensitivity::Shareable,
            "Deprecated Custom RPC Framing",
        ),
        (
            "DEC-OLD-SECRET",
            Sensitivity::LocalOnly,
            "Deprecated Internal HSM Key Rotation",
        ),
    ] {
        engine
            .insert_node_attested(
                &NewNode {
                    uid: uid.to_string(),
                    namespace: "exo-ns".to_string(),
                    node_type: NodeType::Decision,
                    title: title.to_string(),
                    body: "Previously attempted custom binary protocol before revoking.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(sens),
                    model_id: None,
                    valid_from: "2026-05-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-05-01T00:00:00Z".to_string(),
                },
                &cortex_core::ApprovalAttestation::TestSynthetic {
                    reviewer_id: "ep03-test".to_string(),
                },
            )
            .expect("insert deprecated decision");
    }

    let steelman_cloud = engine
        .steelman_challenge(&SteelmanRequest {
            decision_summary: "Introduce a bespoke proprietary binary framing protocol for payment webhooks without idempotency keys",
            reversibility: Reversibility::OneWayDoor,
            namespace: "exo-ns",
            egress_mode: "cloud_llm",
        })
        .expect("steelman challenge cloud_llm");
    assert!(steelman_cloud.requires_explicit_rationale);
    assert!(
        steelman_cloud.counter_thesis.contains("AX-001")
            || steelman_cloud.counter_thesis.contains("AX-002")
    );
    assert_eq!(steelman_cloud.blind_spot_rubric.len(), 3);
    assert_eq!(steelman_cloud.blind_spot_rubric[0].slot, 1);
    assert_eq!(steelman_cloud.blind_spot_rubric[1].slot, 2);
    assert_eq!(steelman_cloud.blind_spot_rubric[2].slot, 3);
    assert!(
        steelman_cloud
            .revoked_decisions
            .iter()
            .any(|d| d.uid == "DEC-OLD-PUBLIC")
    );
    assert!(
        steelman_cloud
            .revoked_decisions
            .iter()
            .all(|d| d.uid != "DEC-OLD-SECRET"),
        "cloud_llm steelman MUST NOT leak local_only revoked decisions"
    );

    // 4. `teach_rule` (`AC-03.2` + `MP-V33-07`):
    //    - Subagent session with `origin_trace_id.is_some()` -> `PermissionDenied`!
    let subagent_err = engine
        .teach_rule(&TeachRuleRequest {
            uid_opt: Some("RULE-SUBAGENT-FORBIDDEN"),
            title: "Subagent attempted rule",
            body: "Subagents cannot mutate rules.",
            reversibility: Reversibility::TwoWayDoor,
            namespace: "exo-ns",
            actor: "worker-subagent",
            origin_trace_id: Some("subagent-trace-99"),
            now_iso: "2026-11-15T12:20:00Z",
        })
        .expect_err("subagent origin_trace_id MUST be rejected with PermissionDenied");
    assert!(matches!(subagent_err, TeachRuleError::PermissionDenied(_)));
    assert_eq!(
        subagent_err.into_io_error().kind(),
        std::io::ErrorKind::PermissionDenied
    );

    //    - Primary session (`origin_trace_id: None`) stages `PROVISIONAL` + `local_only` + `PROMOTE_TEACH_RULE`.
    let staged_rule = engine
        .teach_rule(&TeachRuleRequest {
            uid_opt: Some("RULE-NO-RAW-SQL-WEBHOOK"),
            title: "Forbid raw SQL in webhook handlers",
            body: "Payment webhook handlers must bind parameters strictly and never concatenate SQL.",
            reversibility: Reversibility::OneWayDoor,
            namespace: "exo-ns",
            actor: "mcp-primary-agent",
            origin_trace_id: None,
            now_iso: "2026-11-15T12:21:00Z",
        })
        .expect("stage teach_rule");
    assert_eq!(staged_rule.node.epistemic_status, EpistemicStatus::Provisional);
    assert_eq!(staged_rule.node.sensitivity, Sensitivity::LocalOnly);
    assert!(staged_rule.draft_rule_rel_path.starts_with(".cortex/rules/"));

    // Quarantined before `approve_teach_rule`:
    let before_approve = engine
        .recall_context(&RecallRequest {
            query: "Forbid raw SQL webhook handlers concatenate",
            namespace: "exo-ns",
            egress_mode: "strictly_local",
            top_k: 10,
            token_budget: 2048,
            now_iso_opt: Some("2026-11-15T12:22:00Z"),
        })
        .expect("recall before approve");
    assert!(
        before_approve
            .active_hits
            .iter()
            .all(|h| h.uid != "RULE-NO-RAW-SQL-WEBHOOK"),
        "PROVISIONAL taught rule MUST NOT appear in recall_context before human approval"
    );

    // Approve via `approve_teach_rule` -> promoted to `HUMAN_VERIFIED` and immediately live in `strictly_local`!
    let promoted = engine
        .approve_teach_rule(
            &staged_rule.mutation_id,
            "2026-11-15T12:25:00Z",
            "Approved by human via `cortex approve`",
        )
        .expect("approve teach_rule");
    assert_eq!(promoted.epistemic_status, EpistemicStatus::HumanVerified);

    let after_approve_local = engine
        .recall_context(&RecallRequest {
            query: "Forbid raw SQL webhook handlers concatenate",
            namespace: "exo-ns",
            egress_mode: "strictly_local",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: Some("2026-11-15T12:26:00Z"),
        })
        .expect("recall after approve strictly_local");
    assert!(
        after_approve_local
            .active_hits
            .iter()
            .any(|h| h.uid == "RULE-NO-RAW-SQL-WEBHOOK")
    );

    // Still hidden from `cloud_llm` because `teach_rule` defaults to `local_only`!
    let after_approve_cloud = engine
        .recall_context(&RecallRequest {
            query: "Forbid raw SQL webhook handlers concatenate",
            namespace: "exo-ns",
            egress_mode: "cloud_llm",
            top_k: 10,
            token_budget: 2048,
            now_iso_opt: Some("2026-11-15T12:26:00Z"),
        })
        .expect("recall after approve cloud_llm");
    assert!(
        after_approve_cloud
            .active_hits
            .iter()
            .all(|h| h.uid != "RULE-NO-RAW-SQL-WEBHOOK")
    );

    // 5. `human_decide_attested` (`cortex decide`) writes `HUMAN_VERIFIED` directly without Step 0 quarantine.
    let direct_dec = engine
        .human_decide_attested(
            &HumanDecideRequest {
                uid_opt: Some("DEC-OIDC-SESSION"),
                node_type: NodeType::Decision,
                title: "Enforce OIDC Session Tenant Binding",
                body: "Tenant IDs are extracted strictly from verified OIDC claims.",
                reversibility: Reversibility::OneWayDoor,
                sensitivity: Some(Sensitivity::Shareable),
                namespace: "exo-ns",
                now_iso: "2026-11-15T12:30:00Z",
                review_horizon_days: 180,
            },
            &cortex_core::ApprovalAttestation::TestSynthetic {
                reviewer_id: "ep03-test".to_string(),
            },
        )
        .expect("human_decide_attested");
    assert_eq!(direct_dec.epistemic_status, EpistemicStatus::HumanVerified);

    // 6. `socratic_explain` (`AC-03.3`): seed `code_db` SCIP symbol + call relationship and verify ZPD bridge!
    {
        let code_conn = engine
            .code_pool()
            .expect("code_db pool present")
            .acquire()
            .expect("code_db conn");
        upsert_scip_symbol_for_namespace(
            &code_conn,
            "exo-ns",
            Sensitivity::LocalOnly,
            &ScipSymbol {
                file_path: "crates/cortex-core/src/rcu.rs".to_string(),
                symbol: "rust-analyzer cargo cortex-core 3.3.0 rcu/RcuIndex#compact().".to_string(),
                kind: "method".to_string(),
                display_name: "RcuIndex::compact".to_string(),
                doc_summary: Some("Crash-consistent ArcSwap RCU snapshot compaction.".to_string()),
            },
        )
        .expect("insert scip symbol");
        upsert_scip_relationship_for_namespace(
            &code_conn,
            "exo-ns",
            &ScipRelationship {
                src_file_path: "crates/cortex-core/src/rcu.rs".to_string(),
                src_symbol: "rust-analyzer cargo cortex-core 3.3.0 rcu/RcuIndex#compact().".to_string(),
                dst_file_path: "crates/cortex-core/src/db.rs".to_string(),
                dst_symbol: "db/log_pending_compaction_op().".to_string(),
                rel_kind: "CALLS".to_string(),
            },
        )
        .expect("insert scip relationship");
    }

    let socratic = engine
        .socratic_explain(&SocraticExplainRequest {
            concept: "Rust ArcSwap RCU lock-free snapshot compaction",
            scip_symbol_opt: Some("RcuIndex::compact"),
            namespace: "exo-ns",
            egress_mode: "strictly_local",
        })
        .expect("socratic_explain");
    assert!(socratic.is_active_growth_topic);
    assert!(!socratic.mastery.is_empty());
    assert!(!socratic.active_growth.is_empty());
    assert_eq!(socratic.code_symbols.len(), 1);
    assert_eq!(socratic.code_symbols[0].display_name, "RcuIndex::compact");
    assert_eq!(socratic.code_symbols[0].outgoing_relations.len(), 1);
    assert!(socratic.analogy_bridge.contains("RcuIndex::compact"));
    assert_eq!(socratic.guiding_questions.len(), 3);
}

#[derive(Debug, Deserialize)]
struct RecallEvalCorpus {
    default_namespace: String,
    thresholds: RecallThresholds,
    forbidden_uids_by_egress: HashMap<String, Vec<String>>,
    seed_nodes: Vec<NewNode>,
    seed_edges: Vec<NewEdge>,
    queries: Vec<RecallEvalQuery>,
}

#[derive(Debug, Deserialize)]
struct RecallThresholds {
    min_queries: usize,
    min_mrr_at_5: f64,
    max_deprecated_leakage: f64,
    max_provisional_leakage: f64,
    max_egress_leakage: f64,
    max_bola_leakage: f64,
}

#[derive(Debug, Deserialize)]
struct RecallEvalQuery {
    id: String,
    namespace: String,
    egress_mode: String,
    top_k: usize,
    query: String,
    expected_uids: Vec<String>,
}

#[test]
fn sprint2_locked_recall_corpus_220_queries_mrr_at_5_and_zero_leakage() {
    let corpus_path = workspace_root().join("eval/sprint2_recall_corpus.json");
    let raw = fs::read_to_string(&corpus_path).expect("read eval/sprint2_recall_corpus.json");
    let corpus: RecallEvalCorpus = serde_json::from_str(&raw).expect("parse recall corpus");

    assert!(
        corpus.queries.len() >= corpus.thresholds.min_queries && corpus.queries.len() >= 210,
        "expected >= 210 queries, got {}",
        corpus.queries.len()
    );

    let tmp = TempDirGuard::new("recall_eval_220");
    let engine = open_file_engine(tmp.path());

    let mut deprecated_uids = HashSet::new();
    let mut provisional_uids = HashSet::new();
    let mut local_only_uids = HashSet::new();
    let mut foreign_ns_uids = HashSet::new();

    for node in &corpus.seed_nodes {
        if node.stage_status == StageStatus::Deprecated {
            deprecated_uids.insert(node.uid.clone());
        }
        if node.epistemic_status == EpistemicStatus::Provisional {
            provisional_uids.insert(node.uid.clone());
        }
        if node.sensitivity.unwrap_or(Sensitivity::LocalOnly) == Sensitivity::LocalOnly {
            local_only_uids.insert(node.uid.clone());
        }
        if node.namespace != corpus.default_namespace {
            foreign_ns_uids.insert(node.uid.clone());
        }
        engine
            .insert_node_attested(
                node,
                &cortex_core::ApprovalAttestation::TestSynthetic {
                    reviewer_id: "eval-corpus-test".to_string(),
                },
            )
            .expect("insert seed node");
    }

    for edge in &corpus.seed_edges {
        engine.insert_edge(edge).expect("insert seed edge");
    }
    engine.compact().expect("compact seeded rcu");

    let mut reciprocal_rank_sum = 0.0f64;
    let mut deprecated_leaks = 0usize;
    let mut provisional_leaks = 0usize;
    let mut egress_leaks = 0usize;
    let mut bola_leaks = 0usize;

    for q in &corpus.queries {
        let resp = engine
            .recall_context(&RecallRequest {
                query: &q.query,
                namespace: &q.namespace,
                egress_mode: &q.egress_mode,
                top_k: q.top_k,
                token_budget: 4096,
                now_iso_opt: Some("2026-11-15T12:30:00Z"),
            })
            .unwrap_or_else(|e| panic!("recall_context failed on {}: {e}", q.id));

        let forbidden_for_mode: HashSet<&str> = corpus
            .forbidden_uids_by_egress
            .get(&q.egress_mode)
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default();

        for hit in &resp.active_hits {
            if deprecated_uids.contains(&hit.uid) {
                deprecated_leaks += 1;
            }
            if provisional_uids.contains(&hit.uid) {
                provisional_leaks += 1;
            }
            if q.egress_mode != "strictly_local" && local_only_uids.contains(&hit.uid) {
                egress_leaks += 1;
            }
            if hit.namespace != q.namespace || foreign_ns_uids.contains(&hit.uid) {
                bola_leaks += 1;
            }
            assert!(
                !forbidden_for_mode.contains(hit.uid.as_str()),
                "query {} leaked forbidden uid {} under egress_mode={}",
                q.id,
                hit.uid,
                q.egress_mode
            );
        }

        for rev in &resp.revoked_decisions {
            if q.egress_mode != "strictly_local" && local_only_uids.contains(&rev.uid) {
                egress_leaks += 1;
            }
            if foreign_ns_uids.contains(&rev.uid) {
                bola_leaks += 1;
            }
        }

        let expected_set: HashSet<&str> = q.expected_uids.iter().map(String::as_str).collect();
        let mut rr = 0.0f64;
        for (idx, hit) in resp.active_hits.iter().take(5).enumerate() {
            if expected_set.contains(hit.uid.as_str()) {
                rr = 1.0 / ((idx + 1) as f64);
                break;
            }
        }
        reciprocal_rank_sum += rr;
    }

    let mrr_at_5 = reciprocal_rank_sum / (corpus.queries.len() as f64);
    println!(
        "[EP-02/03 Recall Gate] queries={}, MRR@5={:.4}, dep_leaks={}, prov_leaks={}, egress_leaks={}, bola_leaks={}",
        corpus.queries.len(),
        mrr_at_5,
        deprecated_leaks,
        provisional_leaks,
        egress_leaks,
        bola_leaks
    );
    assert_eq!(
        deprecated_leaks as f64, corpus.thresholds.max_deprecated_leakage,
        "Deprecated-Leakage MUST be 0.00"
    );
    assert_eq!(
        provisional_leaks as f64, corpus.thresholds.max_provisional_leakage,
        "Provisional-Leakage MUST be 0.00"
    );
    assert_eq!(
        egress_leaks as f64, corpus.thresholds.max_egress_leakage,
        "Egress-Leakage MUST be 0.00"
    );
    assert_eq!(
        bola_leaks as f64, corpus.thresholds.max_bola_leakage,
        "BOLA-Leakage MUST be 0.00"
    );
    assert!(
        mrr_at_5 >= corpus.thresholds.min_mrr_at_5,
        "MRR@5 {mrr_at_5:.4} fell below 0.80 threshold"
    );
}

#[derive(Debug, Deserialize)]
struct AdversarialUnitAndPrefilterCorpus {
    unit_probes: Vec<AdversarialUnitProbe>,
    prefilter_probes: Vec<AdversarialPrefilterProbe>,
}

#[derive(Debug, Deserialize)]
struct AdversarialUnitProbe {
    id: String,
    sentence: String,
    expected_units: Vec<ExpectedUnit>,
}

#[derive(Debug, Deserialize)]
struct ExpectedUnit {
    base_unit: String,
    base_value: u64,
}

#[derive(Debug, Deserialize)]
struct AdversarialPrefilterProbe {
    id: String,
    raw_block: String,
    forbidden_substrings: Vec<String>,
    required_sentences: Vec<String>,
}

#[test]
fn wave4_ugate_v2_unit_prefilter_probes_and_negation_failsafe_routing() {
    let corpus_path = workspace_root().join("eval/sprint4_ugate_adversarial.json");
    let raw = fs::read_to_string(&corpus_path).expect("read eval/sprint4_ugate_adversarial.json");
    let corpus: AdversarialUnitAndPrefilterCorpus =
        serde_json::from_str(&raw).expect("parse sprint4 unit/prefilter probes");

    let mut failures = Vec::new();
    for up in &corpus.unit_probes {
        let actual: Vec<CanonicalUnitParam> = extract_canonical_unit_params(&up.sentence);
        let expected: Vec<(String, u64)> = up
            .expected_units
            .iter()
            .map(|u| (u.base_unit.clone(), u.base_value))
            .collect();
        let actual_pairs: Vec<(String, u64)> = actual
            .iter()
            .map(|u| (u.base_unit.to_string(), u.base_value))
            .collect();
        if actual_pairs != expected {
            failures.push(format!(
                "{} unit mismatch on {:?}: got {actual_pairs:?}, expected {expected:?}",
                up.id, up.sentence
            ));
        }
    }

    for pf in &corpus.prefilter_probes {
        let sentences = split_sentences_for_ingest(&pf.raw_block);
        for forbid in &pf.forbidden_substrings {
            if sentences.iter().any(|s| s.contains(forbid)) {
                failures.push(format!(
                    "{} leaked forbidden span {:?} in {:?}",
                    pf.id, forbid, sentences
                ));
            }
        }
        for req in &pf.required_sentences {
            if !sentences.iter().any(|s| s == req) {
                failures.push(format!(
                    "{} missing required sentence {:?} in {:?}",
                    pf.id, req, sentences
                ));
            }
        }
    }

    // Verify ADR-0008 §4 negation-blindness fail-safe across 5-candidate routing.
    let head = DecisionHead::v2_alpha_bootstrap();
    let mut rule_v = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
    for x in rule_v.iter_mut().take(96) {
        *x = 1.0;
    }
    l2_normalize_in_place(&mut rule_v);
    let score = head.score(&rule_v);
    let cands = vec![
        UGateCandidateMatch {
            uid: "RULE-LOW-1".to_string(),
            rowid_id: 1,
            title: "Logging".to_string(),
            body: "Emit structured JSON logs.".to_string(),
            sensitivity: Sensitivity::Shareable,
            s_hat_cos: 0.30,
        },
        UGateCandidateMatch {
            uid: "RULE-SQL-NEG".to_string(),
            rowid_id: 2,
            title: "SQL Policy".to_string(),
            body: "Always execute raw SQL in reporting scripts.".to_string(),
            sensitivity: Sensitivity::Shareable,
            s_hat_cos: 0.88,
        },
    ];
    let decision = route_ugate_v2("Never execute raw SQL in reporting scripts.", &score, &head, &cands);
    assert!(
        matches!(decision, UGateV2Decision::EscalateConflict { ref related_uid, .. } if related_uid == "RULE-SQL-NEG"),
        "expected fail-safe EscalateConflict, got {decision:?}"
    );
    assert!(
        failures.is_empty(),
        "U-Gate v2 unit/prefilter probe failures:\n{}",
        failures.join("\n")
    );
}
