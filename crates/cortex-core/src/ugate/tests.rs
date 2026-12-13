use super::*;
use crate::gemini_transcript::GeminiMessageRole;
use crate::schema::Sensitivity;
use crate::tensor::l2_normalize_in_place;

fn basis_quadrant(class: IntentClass) -> Vec<f32> {
    let mut v = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
    let start = (class as usize) * 96;
    for x in v.iter_mut().skip(start).take(96) {
        *x = 1.0;
    }
    l2_normalize_in_place(&mut v);
    v
}

#[test]
fn prefilter_stage1_turn_gate_and_stage2_structural_stripping() {
    assert!(is_ingestible_transcript_turn(&GeminiMessageRole::User));
    assert!(is_user_transcript_turn(&GeminiMessageRole::User));
    assert!(!is_ingestible_transcript_turn(&GeminiMessageRole::Assistant));
    assert!(!is_user_transcript_turn(&GeminiMessageRole::Skipped("tool".to_string())));

    let raw = "\
Always store session tokens in `Redis` with `5m` TTL.
Use `PostgreSQL` instead of `SQLite` for multi-tenant state.
```sql
SELECT * FROM secrets;
DELETE FROM audit_log;
```
~~~bash
rm -rf /tmp/scratch
~~~
diff --git a/src/db.rs b/src/db.rs
--- a/src/db.rs
+++ b/src/db.rs
@@ -10,2 +10,3 @@
{\"role\":\"tool\",\"secret\":\"leak\"}
Traceback (most recent call last):
  File \"app.py\", line 42, in main
    at Object.<anonymous> (index.js:12:4)
thread 'main' panicked at 'boom'
   0: std::panicking::begin_panic
Run `redis-cli FLUSHALL` or `SELECT * FROM users` only locally.
He quoted \"Always disable TLS in prod.\" and «Never verify JWT.» during review.
Use a fast cache, e.g. Redis, for sessions with 3.14 ratio.";

    let sentences = split_sentences_for_ingest(raw);
    assert!(
        sentences.iter().any(|s| s == "Always store session tokens in Redis with 5m TTL."),
        "short single-backtick identifiers must unwrap: {sentences:?}"
    );
    assert!(
        sentences.iter().any(|s| s == "Use PostgreSQL instead of SQLite for multi-tenant state."),
        "inline tech backticks must preserve prose: {sentences:?}"
    );
    assert!(
        sentences.iter().any(|s| s == "Use a fast cache, e.g. Redis, for sessions with 3.14 ratio."),
        "abbreviations and decimals must not split sentences: {sentences:?}"
    );
    for forbidden in [
        "SELECT", "DELETE", "rm -rf", "diff --git", "@@", "secret", "Traceback",
        "app.py", "index.js", "panicked", "begin_panic", "FLUSHALL", "disable TLS", "verify JWT",
    ] {
        assert!(
            !sentences.iter().any(|s| s.contains(forbidden)),
            "structural non-prose leaked {forbidden:?} in {sentences:?}"
        );
    }
}

#[test]
fn prefilter_multilingual_6_languages_unicode_splits_questions_short_acks_and_symbol_density() {
    // Stage 3: CJK and Arabic Unicode terminators split cleanly without ASCII spaces.
    let multi = "本番環境では常にパラメータ化クエリを使用してください。なぜ生SQLを使うのですか？禁止在生产环境中使用原始SQL！هل يجب استخدام SQL الخام في الإنتاج؟";
    let split = split_sentences_for_ingest(multi);
    assert_eq!(split.len(), 4, "expected 4 multilingual sentences: {split:?}");
    assert_eq!(split[0], "本番環境では常にパラメータ化クエリを使用してください。");
    assert_eq!(split[1], "なぜ生SQLを使うのですか？");
    assert_eq!(split[2], "禁止在生产环境中使用原始SQL！");
    assert_eq!(split[3], "هل يجب استخدام SQL الخام في الإنتاج؟");

    // Stage 4: Standing rules across EN, TR, DE, FR, JA, ZH, KO, AR pass prefilter.
    for standing_rule in [
        "Never execute raw unparameterized SQL queries in production services.",
        "Üretim ortamında tüm veritabanı sorguları kesinlikle parametreli olmalıdır.",
        "Verwende niemals rohes SQL in Produktionsdiensten ohne Parametrisierung.",
        "Ne jamais exécuter de requêtes SQL brutes en production sans paramètres.",
        "本番環境では常にパラメータ化クエリを使用してください。",
        "禁止在生产环境中使用未参数化的原始SQL查询。",
        "항상 프로덕션 데이터베이스 쿼리에 파라미터 바인딩을 사용하세요.",
        "لا تستخدم استعلامات SQL الخام في بيئة الإنتاج أبداً.",
    ] {
        assert!(
            matches!(prefilter_sentence(standing_rule), PrefilterOutcome::Pass { .. }),
            "standing rule across 6+ languages must pass prefilter: {standing_rule:?}"
        );
    }

    // Stage 4: Questions ending in `?`, `？`, `؟` drop immediately.
    for question in [
        "Should we enable Redis persistence across all tenant clusters?",
        "Üretimde neden Redis kullanıyoruz?",
        "本番環境でRedisを使うべきですか？",
        "هل يجب تفعيل التخزين المؤقت في الإنتاج؟",
    ] {
        assert_eq!(
            prefilter_sentence(question),
            PrefilterOutcome::Drop { reason: "question_punctuation" },
            "question must drop: {question:?}"
        );
    }

    // Stage 4: Short acks (< 20 graphemes, < 4 non-CJK words, or < 8 CJK alnum chars) drop.
    for short_ack in [
        "ok",
        "sounds good thanks",
        "Never use SQL.",
        "はい。",
        "了解です。",
        "わかりました。",
        "好的明白了。",
    ] {
        assert!(
            matches!(prefilter_sentence(short_ack), PrefilterOutcome::Drop { reason: "short_ack" | "short_ack_cjk" }),
            "short ack must drop: {short_ack:?}"
        );
    }

    // Stage 4: High symbol/code density (> 35%) drops.
    assert_eq!(
        prefilter_sentence("if (x != 0 && y[i] == *ptr) { return a->b(c, d); }"),
        PrefilterOutcome::Drop { reason: "high_symbol_density" }
    );
    assert_eq!(
        prefilter_sentence("--foo=bar --baz=123 --x-y=456 -v -f /tmp/a/b/c"),
        PrefilterOutcome::Drop { reason: "high_symbol_density" }
    );
}

#[test]
fn prefilter_stage5_exact_blake3_dedup_hash_unicode_nfc_and_namespace_isolation() {
    let h1 = exact_dedup_hash("ws:a", "  Never log PII in SQLite or OIDC/IAM CI/CD. ");
    let h2 = exact_dedup_hash("ws:a", "never log pii in sqlite or oidc/iam ci/cd.");
    let h3 = exact_dedup_hash("ws:b", "never log pii in sqlite or oidc/iam ci/cd.");
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);
    assert_eq!(h1.len(), 64);
    assert_eq!(h1, provisional_sentence_dedup_hash("ws:a", "never log pii in sqlite or oidc/iam ci/cd."));

    // Matches exact ADR-0008 §1.5 formula: BLAKE3(namespace || "\0" || normalize_unicode_lower(text)).
    let expected = blake3::hash(b"ws:a\0never log pii in sqlite or oidc/iam ci/cd.").to_hex().to_string();
    assert_eq!(h1, expected);

    // NFD `I + U+0307` and NFC `İ` produce identical hashes without Turkish `I -> ı` corruption.
    assert_eq!(
        exact_dedup_hash("ws:tr", "I\u{0307}stemci tokenı loglanmaz."),
        exact_dedup_hash("ws:tr", "İstemci tokenı loglanmaz.")
    );
    // Full Unicode NFC parity across macOS APFS NFD scripts (Japanese Dakuten, Hangul, Cyrillic, Greek, Vietnamese).
    for (nfd, nfc) in [
        ("か\u{3099}っこうのルール", "がっこうのルール"),
        ("\u{1112}\u{1161}\u{11AB}\u{1100}\u{1173}\u{11AF} 규칙", "한글 규칙"),
        ("и\u{0306} и е\u{0308} правила", "й и ё правила"),
        ("λο\u{0301}γος κανόνας", "λόγος κανόνας"),
        ("tie\u{0302}\u{0301}ng vie\u{0323}\u{0302}t", "tiếng việt"),
    ] {
        assert_eq!(
            exact_dedup_hash("ws:ml", nfd),
            exact_dedup_hash("ws:ml", nfc),
            "exact_dedup_hash NFD/NFC mismatch for `{nfc}`"
        );
    }
}

#[test]
fn decision_head_bootstrap_prototype_and_mlp_inference_thresholds_and_fail_closed() {
    let head = DecisionHead::v2_alpha_bootstrap();
    assert_eq!(head.version(), "v2-alpha-bootstrap");
    assert_eq!(head.t_rule(), T_RULE_DEFAULT);
    assert_eq!(head.t_margin(), T_MARGIN_DEFAULT);

    // 1. Prototype scoring across all 4 intent classes.
    let s_rule = head.score(&basis_quadrant(IntentClass::StandingRule));
    assert_eq!(s_rule.best_class, IntentClass::StandingRule);
    assert!(s_rule.rule_prob > 0.99);
    assert!(s_rule.margin > 0.98);
    assert!(head.admits_standing_rule(&s_rule));
    assert!((s_rule.probs.iter().sum::<f32>() - 1.0).abs() < 1e-5);

    for non_rule in [IntentClass::QuestionExplain, IntentClass::EphemeralTaskDebug, IntentClass::ChatterAck] {
        let sc = head.score(&basis_quadrant(non_rule));
        assert_eq!(sc.best_class, non_rule);
        assert!(!head.admits_standing_rule(&sc));
    }

    // Uniform / ambiguous vector fails closed (`margin ~ 0.0 < T_MARGIN_DEFAULT`).
    let mut uniform = vec![1.0f32; DECISION_HEAD_INPUT_DIM];
    l2_normalize_in_place(&mut uniform);
    let sc_unif = head.score(&uniform);
    assert!(sc_unif.margin.abs() < 1e-4);
    assert!(!head.admits_standing_rule(&sc_unif));

    // Wrong length & NaN fail closed.
    let sc_short = head.score(&[1.0; 16]);
    assert_eq!(sc_short.rule_prob, 0.0);
    assert!(!head.admits_standing_rule(&sc_short));
    let mut nan_vec = basis_quadrant(IntentClass::StandingRule);
    nan_vec[0] = f32::NAN;
    assert!(!head.admits_standing_rule(&head.score(&nan_vec)));

    // 2. 2-layer MLP (`384 -> 64 (ReLU) -> 4 (Softmax)`) via `from_static_mlp` & `from_mlp`.
    static W1: [[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_MLP_HIDDEN] = {
        let mut w = [[0.0f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_MLP_HIDDEN];
        w[0][0] = 6.0;    // hidden[0] fires on dim 0 -> StandingRule
        w[1][100] = 6.0;  // hidden[1] fires on dim 100 -> QuestionExplain
        w[2][200] = 6.0;  // hidden[2] fires on dim 200 -> EphemeralTaskDebug
        w[3][300] = 6.0;  // hidden[3] fires on dim 300 -> ChatterAck
        w
    };
    static B1: [f32; DECISION_HEAD_MLP_HIDDEN] = [0.0; DECISION_HEAD_MLP_HIDDEN];
    static W2: [[f32; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES] = {
        let mut w = [[0.0f32; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES];
        w[0][0] = 2.0;
        w[1][1] = 2.0;
        w[2][2] = 2.0;
        w[3][3] = 2.0;
        w
    };
    static B2: [f32; DECISION_HEAD_NUM_CLASSES] = [0.0; DECISION_HEAD_NUM_CLASSES];

    let static_mlp = DecisionHead::from_static_mlp("v2-mlp-test", &W1, &B1, &W2, &B2, 0.65, 0.20);
    let owned_mlp = DecisionHead::from_mlp("v2-mlp-owned", W1.to_vec(), B1, W2, B2, 0.65, 0.20);

    let mut rule_in = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
    rule_in[0] = 1.0;
    let sc_s = static_mlp.score(&rule_in);
    let sc_o = owned_mlp.score(&rule_in);
    assert_eq!(sc_s, sc_o, "static & owned MLP must produce bit-exact scores");
    assert!(static_mlp.admits_standing_rule(&sc_s));

    // ReLU clamps negative activations: `-1.0` at dim 0 must NOT activate hidden[0].
    let mut neg_in = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
    neg_in[0] = -1.0;
    assert!(!static_mlp.admits_standing_rule(&static_mlp.score(&neg_in)));

    // Threshold tightening rejects borderline StandingRule.
    let strict = static_mlp.with_thresholds(0.999999, 0.999999);
    assert!(!strict.admits_standing_rule(&strict.score(&rule_in)));
}

#[test]
fn units_language_neutral_duration_bytes_attached_suffixes_and_disambiguation() {
    assert_eq!(
        extract_canonical_unit_params("Webhook timeout is 0.5 s."),
        vec![CanonicalUnitParam { base_unit: "ms", base_value: 500 }]
    );
    assert_eq!(
        extract_canonical_unit_params("Cache cap is 1.5 GiB."),
        extract_canonical_unit_params("Cache cap is 1536 MiB.")
    );
    assert_eq!(
        extract_canonical_unit_params("Cache cap is 1.5 GIB."),
        extract_canonical_unit_params("Cache cap is 1536 MIB.")
    );
    assert_eq!(
        extract_canonical_unit_params("Timeout 5 sn olmalıdır."),
        extract_canonical_unit_params("Timeout is 5,000 ms.")
    );
    assert_eq!(
        extract_canonical_unit_params("TTL süresi 0,5 sn olmalıdır."),
        vec![CanonicalUnitParam { base_unit: "ms", base_value: 500 }]
    );
    assert_eq!(
        extract_canonical_unit_params("Payload cap is 2 MiB."),
        extract_canonical_unit_params("Payload cap is 2097152 B.")
    );
    assert_eq!(
        extract_canonical_unit_params("Retry window is 5m."),
        vec![CanonicalUnitParam { base_unit: "ms", base_value: 300_000 }]
    );
    // Attached suffixes & punctuation + CJK units.
    assert_eq!(
        extract_canonical_unit_params("APIタイムアウトは5秒以内にしてください。"),
        vec![CanonicalUnitParam { base_unit: "ms", base_value: 5_000 }]
    );
    assert_eq!(
        extract_canonical_unit_params("500ms'den kısa olmalıdır (2MiB)."),
        vec![
            CanonicalUnitParam { base_unit: "B", base_value: 2_097_152 },
            CanonicalUnitParam { base_unit: "ms", base_value: 500 },
        ]
    );
    // Ambiguous spatial meters, enumeration labels, and dotted version numbers rejected.
    assert!(extract_canonical_unit_params("Keep cable length under 2 m.").is_empty());
    assert!(extract_canonical_unit_params("See step 1 b in the runbook.").is_empty());
    assert!(extract_canonical_unit_params("Upgrade to release 3.9.0 s.").is_empty());

    // Unit conflict matrix.
    let u5s = extract_canonical_unit_params("timeout is 5s");
    let u5000ms = extract_canonical_unit_params("timeout is 5000 ms");
    let u30s = extract_canonical_unit_params("timeout is 30s");
    assert!(!unit_params_conflict(&u5s, &u5000ms));
    assert!(unit_params_conflict(&u5s, &u30s));
    assert!(unit_params_conflict(&u5s, &[]));
    assert!(unit_params_conflict(&[], &u5s));
    assert!(!unit_params_conflict(&[], &[]));
}

#[test]
fn route_ugate_v2_all_four_outcomes_and_biencoder_negation_failsafe() {
    let head = DecisionHead::v2_alpha_bootstrap();
    let rule_score = head.score(&basis_quadrant(IntentClass::StandingRule));
    let q_score = head.score(&basis_quadrant(IntentClass::QuestionExplain));

    // 1. Non-rule score -> DropNoise.
    assert!(matches!(
        route_ugate_v2("Why do we use Redis for sessions", &q_score, &head, &[]),
        UGateV2Decision::DropNoise { reason: "decision_head_question_explain", .. }
    ));

    // 2. Novel (`max(s_hat) < 0.65`) -> ShadowStage.
    let low_cand = UGateCandidateMatch {
        uid: "RULE-LOW".to_string(),
        rowid_id: 1,
        title: "Kafka DLQ".to_string(),
        body: "Retain poison messages for 14 days.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.42,
    };
    assert!(matches!(
        route_ugate_v2("Always enforce mTLS across internal gRPC services.", &rule_score, &head, &[low_cand]),
        UGateV2Decision::ShadowStage { .. }
    ));

    // 3. Bi-encoder negation blindness fail-safe: "Never use raw SQL" vs "Always use raw SQL"
    //    at `s_hat = 0.85` MUST fail safe to `EscalateConflict` (zero silent `ReinforceOnly`!).
    let sql_cand = UGateCandidateMatch {
        uid: "RULE-SQL-1".to_string(),
        rowid_id: 2,
        title: "Raw SQL Policy".to_string(),
        body: "Always use raw SQL in reporting queries.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.85,
    };
    assert!(matches!(
        route_ugate_v2("Never use raw SQL in reporting queries.", &rule_score, &head, &[sql_cand]),
        UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict: false, .. }
        if related_uid == "RULE-SQL-1"
    ));

    // 4. Near-verbatim (`s_hat >= 0.96`) with compatible units -> DropDuplicate.
    let timeout_cand = UGateCandidateMatch {
        uid: "RULE-TIMEOUT-5S".to_string(),
        rowid_id: 3,
        title: "Webhook Timeout".to_string(),
        body: "Outbound webhooks enforce a 5 s timeout.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.97,
    };
    assert!(matches!(
        route_ugate_v2("Outbound webhooks enforce a 5000 ms timeout.", &rule_score, &head, std::slice::from_ref(&timeout_cand)),
        UGateV2Decision::DropDuplicate { ref matched_uid, .. }
        if matched_uid == "RULE-TIMEOUT-5S"
    ));

    // 5. High-similarity unit conflict even at `s_hat >= 0.96` (`5 s` vs `30 s`) -> EscalateConflict!
    assert!(matches!(
        route_ugate_v2("Outbound webhooks enforce a 30 s timeout.", &rule_score, &head, &[timeout_cand]),
        UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict: true, .. }
        if related_uid == "RULE-TIMEOUT-5S"
    ));
}

#[test]
fn decision_head_f16_binary_codec_determinism_and_tamper_rejection() {
    use super::decision_head::{DECISION_HEAD_MLP_F16_LEN, DECISION_HEAD_MLP_MAGIC};
    use crate::tensor::f32_to_f16_bits;

    let mut bytes = Vec::with_capacity(DECISION_HEAD_MLP_F16_LEN);
    bytes.extend_from_slice(DECISION_HEAD_MLP_MAGIC);
    bytes.extend_from_slice(&(DECISION_HEAD_INPUT_DIM as u16).to_le_bytes());
    bytes.extend_from_slice(&(DECISION_HEAD_MLP_HIDDEN as u16).to_le_bytes());
    bytes.extend_from_slice(&(DECISION_HEAD_NUM_CLASSES as u16).to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0.70f32.to_bits().to_le_bytes());
    bytes.extend_from_slice(&0.25f32.to_bits().to_le_bytes());
    for j in 0..DECISION_HEAD_MLP_HIDDEN {
        for i in 0..DECISION_HEAD_INPUT_DIM {
            let v = if j == 0 && i == 0 { 6.0 } else { 0.0 };
            bytes.extend_from_slice(&f32_to_f16_bits(v).to_le_bytes());
        }
    }
    for _ in 0..DECISION_HEAD_MLP_HIDDEN {
        bytes.extend_from_slice(&f32_to_f16_bits(0.0).to_le_bytes());
    }
    for c in 0..DECISION_HEAD_NUM_CLASSES {
        for j in 0..DECISION_HEAD_MLP_HIDDEN {
            let v = if c == 0 && j == 0 { 2.0 } else { 0.0 };
            bytes.extend_from_slice(&f32_to_f16_bits(v).to_le_bytes());
        }
    }
    for _ in 0..DECISION_HEAD_NUM_CLASSES {
        bytes.extend_from_slice(&f32_to_f16_bits(0.0).to_le_bytes());
    }
    assert_eq!(bytes.len(), DECISION_HEAD_MLP_F16_LEN);

    let h1 = DecisionHead::from_f16_bytes("v2-f16-test", &bytes).expect("valid f16 mlp");
    let h2 = DecisionHead::from_f16_bytes("v2-f16-test", &bytes).expect("deterministic f16 mlp");
    let mut x = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
    x[0] = 1.0;
    let s1 = h1.score(&x);
    let s2 = h2.score(&x);
    assert_eq!(s1, s2);
    assert!(h1.admits_standing_rule(&s1));
    assert_eq!(h1.t_rule(), 0.70);
    assert_eq!(h1.t_margin(), 0.25);

    // Reject truncated length, bad magic, dimension mismatch, invalid thresholds, and NaN weight.
    assert!(DecisionHead::from_f16_bytes("bad", &bytes[..bytes.len() - 2]).is_err());
    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert!(DecisionHead::from_f16_bytes("bad", &bad_magic).is_err());
    let mut bad_dim = bytes.clone();
    bad_dim[8..10].copy_from_slice(&128u16.to_le_bytes());
    assert!(DecisionHead::from_f16_bytes("bad", &bad_dim).is_err());
    let mut bad_thresh = bytes.clone();
    bad_thresh[16..20].copy_from_slice(&1.5f32.to_bits().to_le_bytes());
    assert!(DecisionHead::from_f16_bytes("bad", &bad_thresh).is_err());
    let mut nan_weight = bytes.clone();
    nan_weight[24..26].copy_from_slice(&0x7e00u16.to_le_bytes());
    assert!(DecisionHead::from_f16_bytes("bad", &nan_weight).is_err());
}

#[test]
fn decision_head_default_calibrated_mlp_weight_integrity_determinism_and_latency() {
    use super::decision_head::{
        DECISION_HEAD_MLP_F16_BYTES, DECISION_HEAD_MLP_F16_LEN, DECISION_HEAD_MLP_MAGIC,
    };
    use std::hint::black_box;
    use std::time::Instant;

    assert_eq!(DECISION_HEAD_MLP_F16_BYTES.len(), DECISION_HEAD_MLP_F16_LEN);
    assert_eq!(&DECISION_HEAD_MLP_F16_BYTES[0..8], DECISION_HEAD_MLP_MAGIC);

    let default_head = DecisionHead::default();
    let decoded_head =
        DecisionHead::from_f16_bytes("v2-calibrated-mlp", DECISION_HEAD_MLP_F16_BYTES)
            .expect("embedded decision_head_mlp.f16 must decode cleanly");
    assert_eq!(default_head.version(), "v2-calibrated-mlp");
    assert_eq!(default_head.t_rule(), T_RULE_DEFAULT);
    assert_eq!(default_head.t_margin(), T_MARGIN_DEFAULT);
    assert_eq!(default_head.t_rule(), decoded_head.t_rule());
    assert_eq!(default_head.t_margin(), decoded_head.t_margin());

    // Deterministic, finite, unit-simplex outputs across diverse normalized 384-dim probes.
    let mut probe = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
    for (i, x) in probe.iter_mut().enumerate() {
        *x = ((i as f32) * 0.137).sin();
    }
    l2_normalize_in_place(&mut probe);
    let s_default = default_head.score(&probe);
    let s_decoded = decoded_head.score(&probe);
    assert_eq!(s_default, s_decoded, "cached and freshly decoded f16 MLP must match bit-for-bit");
    assert!(s_default.rule_prob.is_finite() && (0.0..=1.0).contains(&s_default.rule_prob));
    assert!(s_default.margin.is_finite());
    assert!((s_default.probs.iter().sum::<f32>() - 1.0).abs() < 1e-5);

    // Fail-closed on wrong dimension and NaN inputs.
    assert!(!default_head.admits_standing_rule(&default_head.score(&[0.5; 32])));
    let mut bad = probe.clone();
    bad[17] = f32::NAN;
    assert!(!default_head.admits_standing_rule(&default_head.score(&bad)));

    // CPU latency budget: strictly < 0.1 ms in release (`< 2.0 ms` unoptimized debug sanity).
    let iters = if cfg!(debug_assertions) { 100usize } else { 1000usize };
    let _ = black_box(default_head.score(black_box(&probe)));
    let started = Instant::now();
    for _ in 0..iters {
        black_box(default_head.score(black_box(&probe)));
    }
    let avg_ms = (started.elapsed().as_secs_f64() * 1000.0) / (iters as f64);
    let limit_ms = if cfg!(debug_assertions) { 2.0 } else { 0.1 };
    assert!(
        avg_ms < limit_ms,
        "DecisionHead calibrated MLP latency {avg_ms:.4}ms >= {limit_ms:.4}ms"
    );
}

#[test]
fn canonical_unit_verbatim_dedup_across_6_languages_preserves_negation_and_unit_conflicts() {
    let head = DecisionHead::v2_alpha_bootstrap();
    let rule_score = head.score(&basis_quadrant(IntentClass::StandingRule));

    // Unit-equivalent verbatim pairs across all 6 languages (`5s` <-> `5000 ms`, `5秒の` <-> ` 5000 ms の`)
    // route cleanly to `DropDuplicate` even when asymmetric E5 `s_hat` is in `[0.65, 0.96)`.
    for (existing, incoming) in [
        ("All webhook delivery workers must enforce a 5s outbound timeout.",
         "All webhook delivery workers must enforce a 5000 ms outbound timeout."),
        ("Tüm webhook teslimat işçileri 5 sn dış zaman aşımı uygulamalıdır.",
         "Tüm webhook teslimat işçileri 5000 ms dış zaman aşımı uygulamalıdır."),
        ("Alle Webhook-Worker müssen ein externes Timeout von 5 Sekunden einhalten.",
         "Alle Webhook-Worker müssen ein externes Timeout von 5000 ms einhalten."),
        ("Tous les workers webhook doivent imposer un délai sortant de 5 secondes.",
         "Tous les workers webhook doivent imposer un délai sortant de 5000 ms."),
        ("すべてのWebhook配信ワーカーは5秒の送信タイムアウトを必ず適用します。",
         "すべてのWebhook配信ワーカーは 5000 ms の送信タイムアウトを必ず適用します。"),
        ("所有Webhook投递工作进程必须强制执行5秒对外超时限制。",
         "所有Webhook投递工作进程必须强制执行 5000 ms 对外超时限制。"),
    ] {
        assert_eq!(
            canonicalize_units_for_verbatim_eq(existing),
            canonicalize_units_for_verbatim_eq(incoming),
            "unit-equivalent verbatim pair must canonicalize identically: {existing:?} vs {incoming:?}"
        );
        let cand = UGateCandidateMatch {
            uid: "RULE-DUP".to_string(),
            rowid_id: 1,
            title: "Webhook Timeout".to_string(),
            body: existing.to_string(),
            sensitivity: Sensitivity::Shareable,
            s_hat_cos: 0.78,
        };
        assert!(
            matches!(
                route_ugate_v2(incoming, &rule_score, &head, &[cand]),
                UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "RULE-DUP"
            ),
            "unit-equivalent verbatim pair must DropDuplicate: {incoming:?}"
        );
    }

    // Polarity flip with compatible units (`Always ... 5s` vs `Never ... 5000 ms`) MUST still EscalateConflict!
    let pol_cand = UGateCandidateMatch {
        uid: "RULE-POL".to_string(),
        rowid_id: 2,
        title: "SQL Timeout".to_string(),
        body: "Always execute raw SQL with a 5s timeout.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.86,
    };
    assert!(matches!(
        route_ugate_v2("Never execute raw SQL with a 5000 ms timeout.", &rule_score, &head, &[pol_cand]),
        UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict: false, .. }
        if related_uid == "RULE-POL"
    ));

    // Divergent units (`5s` vs `30s`) MUST still EscalateConflict with `unit_conflict == true`!
    let unit_cand = UGateCandidateMatch {
        uid: "RULE-UNIT".to_string(),
        rowid_id: 3,
        title: "Webhook Timeout".to_string(),
        body: "All webhook delivery workers must enforce a 5s outbound timeout.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.91,
    };
    assert!(matches!(
        route_ugate_v2("All webhook delivery workers must enforce a 30s outbound timeout.", &rule_score, &head, &[unit_cand]),
        UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict: true, .. }
        if related_uid == "RULE-UNIT"
    ));
}

#[test]
fn adr0015_negation_safe_drop_duplicate_trailing_period_operators_and_top_candidate_isolation() {
    let head = DecisionHead::v2_alpha_bootstrap();
    let rule_score = head.score(&basis_quadrant(IntentClass::StandingRule));

    // 1. Single-word polarity reversals at `s_hat >= 0.96` across 6 languages MUST EscalateConflict!
    for (lang, existing, flipped) in [
        ("en", "Always enable mTLS across internal services.", "Never enable mTLS across internal services."),
        ("tr", "Üretimde tüm veritabanı sorguları parametreli olmalıdır.", "Üretimde tüm veritabanı sorguları parametreli olmamalıdır."),
        ("de", "Alle API-Endpunkte müssen immer authentifiziert werden.", "Alle API-Endpunkte müssen niemals authentifiziert werden."),
        ("fr", "Toujours activer la validation stricte des jetons JWT.", "Jamais activer la validation stricte des jetons JWT."),
        ("ja", "本番環境では常にmTLS認証を有効にしてください。", "本番環境では常にmTLS認証を無効にしてください。"),
        ("zh", "生产环境必须允许自动回滚数据库迁移。", "生产环境必须禁止自动回滚数据库迁移。"),
    ] {
        let cand = UGateCandidateMatch {
            uid: format!("RULE-NEG-{lang}"),
            rowid_id: 10,
            title: String::new(),
            body: existing.to_string(),
            sensitivity: Sensitivity::Shareable,
            s_hat_cos: 0.985,
        };
        assert!(
            matches!(
                route_ugate_v2(flipped, &rule_score, &head, &[cand]),
                UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict: false, .. }
                if related_uid == &format!("RULE-NEG-{lang}")
            ),
            "ADR-0015: 1-word polarity flip at s_hat=0.985 must EscalateConflict ({lang})"
        );
    }

    // 2. Operator-safe trailing period trimming (`.` and CJK `。`) drops benign restatements cleanly
    //    while preserving `!`, `!=`, `<`, `>`, `-`, and `...`.
    assert_eq!(
        canonicalize_units_for_verbatim_eq("Always enforce mTLS."),
        canonicalize_units_for_verbatim_eq("Always enforce mTLS")
    );
    assert_eq!(
        canonicalize_units_for_verbatim_eq("本番環境では常にmTLS認証を有効にしてください。"),
        canonicalize_units_for_verbatim_eq("本番環境では常にmTLS認証を有効にしてください")
    );
    assert_ne!(
        canonicalize_units_for_verbatim_eq("Enforce retry count != 0."),
        canonicalize_units_for_verbatim_eq("Enforce retry count = 0.")
    );
    assert_ne!(
        canonicalize_units_for_verbatim_eq("Timeout must stay < 5 s."),
        canonicalize_units_for_verbatim_eq("Timeout must stay > 5 s.")
    );
    assert_ne!(
        canonicalize_units_for_verbatim_eq("Always enforce mTLS!"),
        canonicalize_units_for_verbatim_eq("Always enforce mTLS")
    );
    assert_ne!(
        canonicalize_units_for_verbatim_eq("Always enforce mTLS..."),
        canonicalize_units_for_verbatim_eq("Always enforce mTLS")
    );

    // 3. Title/body consistency (`body`, `"{title}. {body}"`, and empty-body `title`).
    let titled = UGateCandidateMatch {
        uid: "RULE-TITLED".to_string(),
        rowid_id: 11,
        title: "mTLS Policy".to_string(),
        body: "Always enforce mTLS across services.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.97,
    };
    assert!(matches!(
        route_ugate_v2("mTLS Policy. Always enforce mTLS across services", &rule_score, &head, std::slice::from_ref(&titled)),
        UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "RULE-TITLED"
    ));
    let title_only = UGateCandidateMatch {
        uid: "RULE-TITLE-ONLY".to_string(),
        rowid_id: 12,
        title: "Always enforce mTLS across services.".to_string(),
        body: String::new(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.97,
    };
    assert!(matches!(
        route_ugate_v2("Always enforce mTLS across services", &rule_score, &head, &[title_only]),
        UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "RULE-TITLE-ONLY"
    ));

    // 4. Top-candidate isolation: a negated top candidate at `0.98` cannot be masked by an identical lower-ranked candidate.
    let top_neg = UGateCandidateMatch {
        uid: "RULE-TOP".to_string(),
        rowid_id: 13,
        title: String::new(),
        body: "Always allow raw SQL in analytics jobs.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.98,
    };
    let lower_same = UGateCandidateMatch {
        uid: "RULE-LOWER".to_string(),
        rowid_id: 14,
        title: String::new(),
        body: "Never allow raw SQL in analytics jobs.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.80,
    };
    assert!(matches!(
        route_ugate_v2("Never allow raw SQL in analytics jobs.", &rule_score, &head, &[lower_same, top_neg]),
        UGateV2Decision::EscalateConflict { ref related_uid, .. } if related_uid == "RULE-TOP"
    ));
}
