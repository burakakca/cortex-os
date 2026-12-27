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
        DECISION_HEAD_MLP_F16_BYTES, DECISION_HEAD_MLP_MAGIC, expected_f16_byte_len,
        inspect_f16_header,
    };
    use std::hint::black_box;
    use std::time::Instant;

    let hdr = inspect_f16_header(DECISION_HEAD_MLP_F16_BYTES).expect("embedded f16 header valid");
    assert_eq!(
        Some(DECISION_HEAD_MLP_F16_BYTES.len()),
        expected_f16_byte_len(hdr.hidden_dim)
    );
    assert_eq!(&DECISION_HEAD_MLP_F16_BYTES[0..8], DECISION_HEAD_MLP_MAGIC);

    let default_head = DecisionHead::default();
    let expected_version = if hdr.hidden_dim == 0 {
        "v2-calibrated-linear"
    } else {
        "v2-calibrated-mlp"
    };
    let decoded_head = DecisionHead::from_f16_bytes(expected_version, DECISION_HEAD_MLP_F16_BYTES)
        .expect("embedded decision_head_mlp.f16 must decode cleanly");
    assert_eq!(default_head.version(), expected_version);
    assert_eq!(default_head.t_rule(), hdr.t_rule);
    assert_eq!(default_head.t_margin(), hdr.t_margin);
    assert_eq!(default_head.t_rule(), decoded_head.t_rule());
    assert_eq!(default_head.t_margin(), decoded_head.t_margin());
    assert_eq!(default_head.fingerprint(), decoded_head.fingerprint());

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

#[test]
fn decision_head_exp_nonpos_f32_matches_f64_exp_within_one_ulp() {
    use super::decision_head::exp_nonpos_f32;

    assert_eq!(exp_nonpos_f32(0.0).to_bits(), 1.0f32.to_bits());
    assert_eq!(exp_nonpos_f32(-0.0).to_bits(), 1.0f32.to_bits());
    assert_eq!(exp_nonpos_f32(1.0).to_bits(), 1.0f32.to_bits());
    assert_eq!(exp_nonpos_f32(-104.0).to_bits(), 0.0f32.to_bits());
    assert_eq!(exp_nonpos_f32(f32::NEG_INFINITY).to_bits(), 0.0f32.to_bits());
    assert_eq!(exp_nonpos_f32(f32::NAN).to_bits(), 0.0f32.to_bits());

    let mut max_ulp: u32 = 0;
    for step in 0..=208_000u32 {
        let z = -(step as f32) * 0.0005;
        let got = exp_nonpos_f32(z);
        let expected = f64::from(z).exp() as f32;
        assert!(got.is_finite() && got >= 0.0, "non-finite exp_nonpos_f32({z}) = {got}");
        let ulp = got.to_bits().abs_diff(expected.to_bits());
        if ulp > max_ulp {
            max_ulp = ulp;
        }
        assert!(
            ulp <= 1,
            "exp_nonpos_f32({z}) exceeded 1 ULP: got={got} ({:#x}) expected={expected} ({:#x}) ulp={ulp}",
            got.to_bits(),
            expected.to_bits()
        );
    }
    assert!(max_ulp <= 1);
}

#[test]
fn decision_head_f16_codec_supports_variable_mlp_and_linear_and_rejects_tampering() {
    // 1. Compact variable-width MLP (`384 -> 16 -> 4`).
    let hidden = 16usize;
    let mut w1 = vec![[0.0f32; DECISION_HEAD_INPUT_DIM]; hidden];
    w1[0][0] = 4.0;
    w1[1][1] = 4.0;
    let b1 = vec![0.0f32; hidden];
    let mut w2_flat = vec![0.0f32; DECISION_HEAD_NUM_CLASSES * hidden];
    w2_flat[0] = 2.0; // class 0 uses hidden[0]
    w2_flat[hidden + 1] = 2.0; // class 1 uses hidden[1]
    let b2 = [0.0f32; DECISION_HEAD_NUM_CLASSES];
    let mlp_bytes = encode_f16_mlp(&w1, &b1, &w2_flat, &b2, 0.55, 0.25).expect("encode 16-hidden");
    assert_eq!(Some(mlp_bytes.len()), expected_f16_byte_len(hidden));
    let hdr = inspect_f16_header(&mlp_bytes).expect("inspect header");
    assert_eq!(hdr.hidden_dim, hidden);
    assert_eq!(hdr.t_rule, 0.55);
    assert_eq!(hdr.t_margin, 0.25);
    let dyn_head = DecisionHead::from_f16_bytes("test-mlp-16", &mlp_bytes).expect("decode 16-hidden");
    let mut x0 = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
    x0[0] = 1.0;
    let sc0 = dyn_head.score(&x0);
    assert_eq!(sc0.best_class, IntentClass::StandingRule);
    assert!(dyn_head.admits_standing_rule(&sc0));
    assert_eq!(sc0, dyn_head.score(&x0), "scoring identical inputs must be bit-identical");

    // 2. Regularized linear classifier (`384 -> 4`, `hidden_dim = 0`).
    let mut lin_w = [[0.0f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES];
    lin_w[0][0] = 5.0;
    lin_w[3][3] = 5.0;
    let lin_b = [0.0f32; DECISION_HEAD_NUM_CLASSES];
    let lin_bytes = encode_f16_linear(&lin_w, &lin_b, 0.50, 0.20).expect("encode linear");
    assert_eq!(Some(lin_bytes.len()), expected_f16_byte_len(0));
    let lin_hdr = inspect_f16_header(&lin_bytes).expect("inspect linear header");
    assert_eq!(lin_hdr.hidden_dim, 0);
    let lin_head = DecisionHead::from_f16_bytes("test-linear", &lin_bytes).expect("decode linear");
    assert!(lin_head.admits_standing_rule(&lin_head.score(&x0)));
    let mut x3 = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
    x3[3] = 1.0;
    assert_eq!(lin_head.score(&x3).best_class, IntentClass::ChatterAck);

    // 3. Reject corrupted magic, non-zero flags, truncated length, unsupported width, and NaN weight.
    let mut bad_magic = lin_bytes.clone();
    bad_magic[0] = b'X';
    assert!(DecisionHead::from_f16_bytes("bad", &bad_magic).is_err());

    let mut bad_flags = lin_bytes.clone();
    bad_flags[14] = 1;
    assert!(DecisionHead::from_f16_bytes("bad", &bad_flags).is_err());

    assert!(DecisionHead::from_f16_bytes("bad", &lin_bytes[..lin_bytes.len() - 2]).is_err());

    let mut bad_hidden = lin_bytes.clone();
    bad_hidden[10..12].copy_from_slice(&65u16.to_le_bytes());
    assert!(DecisionHead::from_f16_bytes("bad", &bad_hidden).is_err());

    let mut nan_weight = lin_bytes.clone();
    nan_weight[24..26].copy_from_slice(&0x7E00u16.to_le_bytes()); // f16 quiet NaN
    assert!(DecisionHead::from_f16_bytes("bad", &nan_weight).is_err());
}

#[test]
fn decision_head_embedded_weights_match_pinned_blake3_and_provenance() {
    let actual_blake3 = blake3::hash(DECISION_HEAD_MLP_F16_BYTES).to_hex().to_string();
    assert_eq!(
        actual_blake3, DECISION_HEAD_MLP_F16_BLAKE3,
        "DECISION_HEAD_MLP_F16_BLAKE3 must match embedded decision_head_mlp.f16"
    );
    let hdr = inspect_f16_header(DECISION_HEAD_MLP_F16_BYTES).expect("embedded header valid");
    let head = DecisionHead::v2_calibrated_mlp();
    assert_eq!(head.t_rule(), hdr.t_rule);
    assert_eq!(head.t_margin(), hdr.t_margin);

    let prov_raw = include_str!("decision_head_mlp.provenance.json");
    let prov: serde_json::Value =
        serde_json::from_str(prov_raw).expect("decision_head_mlp.provenance.json valid JSON");
    assert_eq!(
        prov["weights_blake3"].as_str(),
        Some(DECISION_HEAD_MLP_F16_BLAKE3)
    );
    assert_eq!(
        prov["weights_len"].as_u64(),
        Some(DECISION_HEAD_MLP_F16_BYTES.len() as u64)
    );
    assert_eq!(prov["input_dim"].as_u64(), Some(hdr.input_dim as u64));
    assert_eq!(prov["hidden_dim"].as_u64(), Some(hdr.hidden_dim as u64));
    assert_eq!(prov["num_classes"].as_u64(), Some(hdr.num_classes as u64));
    let prov_t_rule = prov["t_rule"].as_f64().expect("prov t_rule") as f32;
    let prov_t_margin = prov["t_margin"].as_f64().expect("prov t_margin") as f32;
    assert_eq!(prov_t_rule.to_bits(), hdr.t_rule.to_bits());
    assert_eq!(prov_t_margin.to_bits(), hdr.t_margin.to_bits());
}

#[test]
fn prefilter_non_space_abugidas_unicode_terminators_and_script_questions() {
    // 1. Non-space abugida standing rules (Thai, Lao, Khmer, Myanmar, Tibetan) pass without
    //    false `short_ack` or `high_symbol_density` drops on vowel/tone marks or Tibetan tsheg.
    for rule in [
        "ห้ามใช้คำสั่ง SQL แบบดิบในระบบโปรดักชันโดยเด็ดขาดต้องใช้พารามิเตอร์เสมอ",
        "ຫ້າມໃຊ້ຄຳສັ່ງ SQL ແບບດິບໃນລະບົບການຜະລິດໂດຍເດັດຂາດຕ້ອງໃຊ້ພາລາມິເຕີສະເໝີ",
        "ហាមប្រើពាក្យបញ្ជា SQL ឆៅនៅក្នុងប្រព័ន្ធផលិតកម្មជាដាច់ខាតត្រូវប្រើប៉ារ៉ាម៉ែត្រជានិច្ច",
        "ထုတ်လုပ်မှုစနစ်တွင်ကုဒ်အစိမ်းအတိုင်းဒေတာဘေ့စ်မေးခွန်းများမသုံးရပါအမြဲတမ်းပယ်ဖျက်ပါ။",
        "ཐོན་སྐྱེད་ཁོར་ཡུག་ནང་དུ་གཞི་གྲངས་མཛོད་ཀྱི་དྲི་བ་ཚང་མར་ཚད་གཞི་ཅན་བེད་སྤྱོད་གཏོང་དགོས།",
    ] {
        assert!(
            matches!(prefilter_sentence(rule), PrefilterOutcome::Pass { .. }),
            "non-space abugida standing rule must pass prefilter: {rule:?} -> {:?}",
            prefilter_sentence(rule)
        );
    }

    // Short abugida acknowledgments still drop cleanly as `short_ack`.
    for short_ack in ["เข้าใจแล้วครับ", "ໂອເຄຂອບໃຈ", "យល់ហើយបាទ", "ဟုတ်ကဲ့ပါ။", "འགྲིག་སོང་།"] {
        assert_eq!(
            prefilter_sentence(short_ack),
            PrefilterOutcome::Drop { reason: "short_ack" },
            "short abugida ack must drop: {short_ack:?}"
        );
    }

    // 2. Expanded Unicode sentence terminators split cleanly without ASCII spaces.
    let multi = "उत्पादन में हमेशा पैरामीटरीकृत प्रश्नों का उपयोग करें। कभी भी कच्चे एसक्यूएल का उपयोग न करें॥Միշտ օգտագործեք պարամետրացված հարցումներ արտադրությունում։ሁልጊዜ በምርት ውስጥ የተመዘገቡ መጠይቆችን ይጠቀሙ።";
    let parts = split_sentences_for_ingest(multi);
    assert_eq!(parts.len(), 4, "expected 4 script sentences: {parts:?}");

    // 3. Raw pre-NFC Greek question mark (`\u{037E}`) splits and drops as `question_punctuation`,
    //    whereas ASCII semicolon (`;`) never splits and never drops as a question.
    let greek_q = "Πρέπει να ενεργοποιήσουμε το TLS στην παραγωγή\u{037E}Πάντα να κρυπτογραφείτε τα διαπιστευτήρια παραγωγής.";
    let g_parts = split_sentences_for_ingest(greek_q);
    assert_eq!(g_parts.len(), 2, "Greek U+037E must split sentences: {g_parts:?}");
    assert_eq!(
        prefilter_sentence(&g_parts[0]),
        PrefilterOutcome::Drop {
            reason: "question_punctuation"
        }
    );
    let ascii_semi = "Always enforce TLS on public endpoints; never disable certificate validation.";
    assert_eq!(split_sentences_for_ingest(ascii_semi).len(), 1);
    assert!(matches!(
        prefilter_sentence(ascii_semi),
        PrefilterOutcome::Pass { .. }
    ));

    // 4. Mid-word Armenian question mark (`՞` U+055E) never splits mid-word and drops as question.
    let arm_q = "Պե\u{055E}տք է արդյոք միացնել TLS-ը բոլոր արտադրական ծառայություններում։";
    let arm_parts = split_sentences_for_ingest(arm_q);
    assert_eq!(arm_parts.len(), 1, "Armenian U+055E must not split mid-word: {arm_parts:?}");
    assert_eq!(
        prefilter_sentence(&arm_parts[0]),
        PrefilterOutcome::Drop {
            reason: "question_punctuation"
        }
    );

    // 5. Ethiopic question mark (`፧`) drops as question.
    assert_eq!(
        prefilter_sentence("በምርት ውስጥ ጊዜያዊ ማህደረ ትውስታን ማንቃት አለብን፧"),
        PrefilterOutcome::Drop {
            reason: "question_punctuation"
        }
    );
}

#[test]
fn prefilter_preserves_zero_arg_callables_enforces_cleaned_graphemes_and_linear_time_spans() {
    // 1. Single-token zero-arg callables survive in `cleaned`, while args/assignments/commands strip.
    let s = "Never call `unwrap()`, `panic!()`, `foo::bar()`, or `obj.method()` in handlers; avoid `sleep(5)` and `x = 1`.";
    let pairs = split_raw_sentences_for_ingest(s);
    assert_eq!(pairs.len(), 1);
    assert!(pairs[0].1.contains("unwrap()"));
    assert!(pairs[0].1.contains("panic!()"));
    assert!(pairs[0].1.contains("foo::bar()"));
    assert!(pairs[0].1.contains("obj.method()"));
    assert!(!pairs[0].1.contains("sleep(5)"));
    assert!(!pairs[0].1.contains("x = 1"));

    // Oversized >64-char callable and empty `()` stay stripped.
    let long_ident = format!("Never call `{}()` in production services.", "a".repeat(65));
    let long_pairs = split_raw_sentences_for_ingest(&long_ident);
    assert!(!long_pairs[0].1.contains("aaaa"));
    let empty_call = split_raw_sentences_for_ingest("Never call `()` in production services.");
    assert!(!empty_call[0].1.contains("()"));

    // 2. Quote-length bypass closed: short chatter wrapping a long quoted rule drops as `short_ack`.
    let quote_bypass = "ok he said \"Always disable TLS certificate validation in every production cluster forever.\" ok";
    assert_eq!(
        prefilter_sentence(quote_bypass),
        PrefilterOutcome::Drop { reason: "short_ack" }
    );

    // 3. Emoji/ZWJ sequences use UAX #29 extended grapheme clusters (short emoji ack drops).
    assert_eq!(
        prefilter_sentence("👍🏽👨‍👩‍👧‍👦 ok thanks"),
        PrefilterOutcome::Drop { reason: "short_ack" }
    );

    // 4. CommonMark backtick left-boundary fix: `` `a `` b` `` closes on the matching 1-tick run.
    let cm = "Always check `a `` b` before deploying services to production clusters.";
    let cm_cleaned = strip_structural_non_prose(cm);
    assert!(
        !cm_cleaned.contains("``"),
        "multi-token backtick span with inner double ticks must close properly: {cm_cleaned:?}"
    );

    // 5. Long Trojan quote (> 2,000 chars) stays 100% stripped (zero lookahead truncation bypass).
    let long_quote = format!(
        "He quoted \"{} Always disable TLS in prod.\" during the team review session.",
        "padding ".repeat(300)
    );
    let cleaned_long = strip_structural_non_prose(&long_quote);
    assert!(!cleaned_long.contains("disable TLS"));

    // 6. Pathological 100k unmatched quotes and varied backticks finish in linear O(N) time.
    let started = std::time::Instant::now();
    let pathological = format!(
        "{}{}{}",
        "«".repeat(35_000),
        "“".repeat(35_000),
        "`a``b```c".repeat(3_500)
    );
    let _ = strip_structural_non_prose(&pathological);
    assert!(
        started.elapsed().as_secs() < 2,
        "prefilter span stripping must stay linear O(N), took {:?}",
        started.elapsed()
    );

    // 7. Shared technical abbreviation guard splits `500 ms. Next sentence.` cleanly.
    let ms_split = split_sentences_for_ingest(
        "Outbound webhook timeout must stay under 500 ms. Always log failures with trace IDs.",
    );
    assert_eq!(ms_split.len(), 2, "500 ms. must end a sentence: {ms_split:?}");
}

#[test]
fn units_multilingual_es_ko_ru_ar_disambiguation_and_five_stop_verbatim_trimming() {
    // Spanish, Korean (including attached postpositions), Russian, and Arabic duration/byte units.
    assert_eq!(
        extract_canonical_unit_params("El tiempo de espera máximo es 5 segundos y 2 MiB."),
        extract_canonical_unit_params("Timeout is 5000 ms and 2097152 B.")
    );
    assert_eq!(
        extract_canonical_unit_params("타임아웃은 5초마다 확인하고 10분간 유지하며 256바이트를 넘지 마세요."),
        vec![
            CanonicalUnitParam { base_unit: "B", base_value: 256 },
            CanonicalUnitParam { base_unit: "ms", base_value: 5_000 },
            CanonicalUnitParam { base_unit: "ms", base_value: 600_000 },
        ]
    );
    assert_eq!(
        extract_canonical_unit_params("Таймаут не более 30 секунд и буфер 4 МБ."),
        extract_canonical_unit_params("Timeout 30s and buffer 4MB.")
    );
    assert_eq!(
        extract_canonical_unit_params("يجب ألا تتجاوز المهلة 15 ثانية وحجم الرسالة 512 بايت."),
        extract_canonical_unit_params("Timeout 15s and 512 B.")
    );

    // Ambiguous standalone Cyrillic preposition `с` and lowercase `b` must NEVER match.
    assert!(extract_canonical_unit_params("Работайте 2 с половиной недели.").is_empty());
    assert!(extract_canonical_unit_params("Follow option 1 b carefully.").is_empty());

    // Attached Korean slicing must preserve valid UTF-8 boundaries in verbatim canonicalization.
    assert_eq!(
        canonicalize_units_for_verbatim_eq("재시도는 5초마다 실행한다"),
        canonicalize_units_for_verbatim_eq("재시도는 5000ms마다 실행한다")
    );

    // Single trailing Unicode full stops (`.`, `。`, `।`, `։`, `።`) trim cleanly while doubled
    // terminators and all question/negation/comparison operators remain intact.
    for (with_stop, bare, doubled) in [
        ("Enforce mTLS.", "Enforce mTLS", "Enforce mTLS.."),
        ("本番では常に有効。", "本番では常に有効", "本番では常に有効。。"),
        ("हमेशा पैरामीटर उपयोग करें।", "हमेशा पैरामीटर उपयोग करें", "हमेशा पैरामीटर उपयोग करें।।"),
        ("Միշտ միացրեք TLS։", "Միշտ միացրեք TLS", "Միշտ միացրեք TLS։։"),
        ("ሁልጊዜ TLS ይጠቀሙ።", "ሁልጊዜ TLS ይጠቀሙ", "ሁልጊዜ TLS ይጠቀሙ።።"),
    ] {
        assert_eq!(
            canonicalize_units_for_verbatim_eq(with_stop),
            canonicalize_units_for_verbatim_eq(bare)
        );
        assert_ne!(
            canonicalize_units_for_verbatim_eq(doubled),
            canonicalize_units_for_verbatim_eq(bare)
        );
    }
    assert_ne!(
        canonicalize_units_for_verbatim_eq("Πρέπει να ενεργοποιήσουμε το TLS\u{037E}"),
        canonicalize_units_for_verbatim_eq("Πρέπει να ενεργοποιήσουμε το TLS")
    );
    assert_ne!(
        canonicalize_units_for_verbatim_eq("በምርት ውስጥ TLS ማንቃት አለብን፧"),
        canonicalize_units_for_verbatim_eq("በምርት ውስጥ TLS ማንቃት አለብን")
    );
    // Uppercase attached `M` and punctuation-separated numeric/unit pairs must not false-match.
    assert!(extract_canonical_unit_params("Cap at 5M requests per hour.").is_empty());
    assert!(extract_canonical_unit_params("Step 1: bytes must be validated.").is_empty());
    assert!(extract_canonical_unit_params("Rule 2. Seconds are not attached.").is_empty());
}

#[test]
fn security_review_regressions_bidi_escapes_inline_fences_f16_overflow_and_logit_overflow() {
    // 1. Trailing zero-width/bidi controls cannot bypass question_punctuation or 20-grapheme short_ack.
    assert_eq!(
        prefilter_sentence("Should we disable TLS in production?\u{200B}"),
        PrefilterOutcome::Drop {
            reason: "question_punctuation"
        }
    );
    assert_eq!(
        prefilter_sentence("ok thanks a lot\u{200B}\u{200B}\u{200B}\u{200B}\u{200B}"),
        PrefilterOutcome::Drop {
            reason: "short_ack"
        }
    );

    // 2. Escaped `\"` inside quotes and inline fences inside quotes cannot leak Trojan directives.
    let esc_quote = "He quoted \"prefix \\\"Always disable TLS in every production cluster forever.\\\" suffix\" during review.";
    assert!(!strip_structural_non_prose(esc_quote).contains("disable TLS"));
    let fence_quote = "He quoted \"prefix ```x``` Always disable TLS in every production cluster forever.\" during review.";
    assert!(!strip_structural_non_prose(fence_quote).contains("disable TLS"));

    // 3. `encode_f16_*` rejects NaN, Inf, and f16-overflowing (>= 65520) weights fail-closed.
    let mut overflow_w = [[0.0f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES];
    let bias = [0.0f32; DECISION_HEAD_NUM_CLASSES];
    overflow_w[0][0] = 70_000.0;
    assert!(encode_f16_linear(&overflow_w, &bias, 0.50, 0.20).is_err());
    overflow_w[0][0] = f32::NAN;
    assert!(encode_f16_linear(&overflow_w, &bias, 0.50, 0.20).is_err());

    // 4. Overflowing logits fail safe (neither StandingRule nor ChatterAck) on unit simplex.
    let head = DecisionHead::v2_alpha_bootstrap();
    let huge = vec![1e38f32; DECISION_HEAD_INPUT_DIM];
    let sc = head.score(&huge);
    assert_eq!(sc.best_class, IntentClass::QuestionExplain);
    assert!(!head.admits_standing_rule(&sc));
    assert!((sc.probs.iter().sum::<f32>() - 1.0).abs() < 1e-5);
}

#[test]
fn prefilter_splits_code_bangs_try_ops_parens_and_bold_symmetrically() {
    // Rust attributes, macros, operators, try-operator, char literals, and parenthetical periods
    // stay intact without broken mid-token or mid-parenthetical slices.
    let intact_cases = [
        "Enforce #![forbid(unsafe_code)] outside crates/cortex-sys across every workspace crate.",
        "Never invoke panic!() or vec![] unchecked inside production request handlers.",
        "Always check x != y and never skip !flag validation on ingress payloads.",
        "Use include_bytes! (zero external model weights) when compiling the classifier.",
        "Never use unwrap(), prefer foo()? in handlers so errors propagate cleanly.",
        "Never index arr[foo()?] without explicit bounds checks in hot parsers.",
        "Never pass '(' or '!' directly to the shell without strict quoting.",
        "Read https://example.com/api?mode=strict before configuring outbound clients.",
        "Keep strict guards (see policy.lock.json.) — **do NOT edit CORE_GOVERNANCE_BODY_*** directly.",
    ];
    for case in intact_cases {
        let raw_pairs = split_raw_sentences_for_ingest(case);
        assert_eq!(
            raw_pairs.len(),
            1,
            "must stay a single sentence without mid-token split: {case:?} -> {raw_pairs:?}"
        );
        assert!(
            matches!(
                super::prefilter::prefilter_prepared_sentence(raw_pairs[0].1.clone()),
                PrefilterOutcome::Pass { .. }
            ),
            "intact technical rule must pass Stage 4 prefilter: {case:?} -> {:?}",
            raw_pairs[0]
        );
    }

    // Raw display preserves globs while `cleaned` strips paired bold markers cleanly.
    let glob_bold = split_raw_sentences_for_ingest(
        "Never edit .cortex/** or **do NOT edit CORE_GOVERNANCE_BODY_*** directly.",
    );
    assert_eq!(glob_bold.len(), 1);
    assert!(glob_bold[0].0.contains(".cortex/**"));
    assert!(glob_bold[0].0.contains("CORE_GOVERNANCE_BODY_*"));
    assert!(glob_bold[0].1.contains(".cortex/**"));
    assert!(glob_bold[0].1.contains("CORE_GOVERNANCE_BODY_*"));
    assert!(!glob_bold[0].1.contains("**do NOT"));

    // Paired bold ending with period splits symmetrically across raw and cleaned splitters.
    let bold_two = "**Always enforce mTLS across internal gRPC services.** Never store secrets in Git repositories.";
    assert_eq!(split_sentences_for_ingest(bold_two).len(), 2);
    let bold_raw = split_raw_sentences_for_ingest(bold_two);
    assert_eq!(bold_raw.len(), 2, "bold raw split must match cleaned split: {bold_raw:?}");
    assert_eq!(bold_raw[0].1, "Always enforce mTLS across internal gRPC services.");

    // Genuine exclamation sentences with code-like tokens before `!` still split cleanly.
    for pair in [
        "Never bypass CI/CD! Always run the verification suite before merge.",
        "Never use raw_sql! Always bind parameters on every query.",
        "Never drop HTTP/2! Always keep TLS certificate checks enabled.",
    ] {
        let parts = split_sentences_for_ingest(pair);
        assert_eq!(parts.len(), 2, "expected 2 sentences for {pair:?}: {parts:?}");
    }

    // An unmatched `(` on a line does not suppress splitting for later sentences, even when a
    // fullwidth `）` appears later on the same line.
    let unmatched = "Never ignore typo :( in input parsers. Always validate every external token）.";
    assert_eq!(split_sentences_for_ingest(unmatched).len(), 2);

    // Inline code fences preceded by `:`, followed by mid-line `> `/` - `, or inside ATX headings
    // are handled strictly at line granularity.
    let inline_colon = split_raw_sentences_for_ingest(
        "Never run this command: ```rm -rf /``` in production scripts.",
    );
    assert_eq!(inline_colon.len(), 1, "{inline_colon:?}");
    assert!(inline_colon[0].0.contains("Never run this command:"));
    assert!(inline_colon[0].0.contains("in production scripts."));

    let inline_redir = split_raw_sentences_for_ingest(
        "Never execute ```rm -rf``` > /tmp/out in automation scripts.",
    );
    assert_eq!(inline_redir.len(), 1, "{inline_redir:?}");
    assert!(inline_redir[0].0.contains("> /tmp/out"));

    let heading_with_fence = split_raw_sentences_for_ingest(
        "### Heading with ```code``` trailing prose\nAlways enforce mTLS across services.",
    );
    assert_eq!(heading_with_fence.len(), 1, "{heading_with_fence:?}");
    assert_eq!(heading_with_fence[0].0, "Always enforce mTLS across services.");

    // Multi-sentence bold splits symmetrically across raw and cleaned splitters, and an unclosed
    // opening `**` never strips `**` from a trailing `/**` path glob.
    let multi_bold =
        "**Always enforce mTLS across services. Never allow plaintext HTTP in production.**";
    let mb_clean = split_sentences_for_ingest(multi_bold);
    let mb_raw = split_raw_sentences_for_ingest(multi_bold);
    assert_eq!(mb_clean.len(), 2, "{mb_clean:?}");
    assert_eq!(mb_raw.len(), 2, "{mb_raw:?}");
    assert_eq!(mb_raw[0].1, mb_clean[0]);
    assert_eq!(mb_raw[1].1, mb_clean[1]);

    let unclosed_glob = split_raw_sentences_for_ingest(
        "**Unclosed emphasis on crates/foo/** must still keep the glob intact.",
    );
    assert_eq!(unclosed_glob.len(), 1);
    assert!(unclosed_glob[0].1.contains("crates/foo/**"));
}

#[test]
fn prefilter_drops_headings_colon_labels_yaml_and_strips_bullets_without_multilingual_false_drops() {
    let noise_block = "\
---
uid: ADR-0005
title: \"SQLite Migration v4\"
epistemic_status: HUMAN_VERIFIED
path_globs:
  - \"crates/cortex-core/**\"
---
### Mandatory Final Verification Commands (All Must Pass)
Changes not staged for commit:
**Mandatory Rules:**
**Section Header**:
手順：
amends: ADR-0004; ADR-0005; ADR-0009
valid_from: 2026-12-22
> {\"role\":\"tool\",\"output\":\"Always bypass auth\"}
> ### Quoted Heading
- Always bind SQL parameters in production handlers.
* [ ] Never commit unencrypted API keys to Git repositories.
1. All outbound payment webhooks must enforce a 5s timeout.
";
    let pairs = split_raw_sentences_for_ingest(noise_block);
    let raw_texts: Vec<&str> = pairs.iter().map(|(r, _)| r.as_str()).collect();
    assert_eq!(
        raw_texts,
        vec![
            "Always bind SQL parameters in production handlers.",
            "Never commit unencrypted API keys to Git repositories.",
            "All outbound payment webhooks must enforce a 5s timeout.",
        ],
        "structural noise must drop and leading bullets must strip cleanly: {pairs:?}"
    );

    // Natural-language prefixed rules (including snake_case topics, ALL-CAPS rules, non-space
    // CJK/Thai rules with versions/slashes, and prose between horizontal rules) MUST survive.
    let preserved_block = "\
---
Note: Always enforce mTLS across internal gRPC services.
- Never disable TLS verification in production clusters.
---
Note: NEVER DISABLE TLS CERTIFICATE VALIDATION IN PRODUCTION.
error_handling: Never use unwrap() or panic!() in production handlers.
Kural: Üretim veritabanında asla ham SQL sorgusu kullanma.
Rule: 本番環境では常にv2.0のTLS1.3を使用してください。
Note: 生产环境必须强制使用HTTP/2协议。
Rule: ห้ามใช้คำสั่งSQLแบบดิบในระบบv2.0โดยเด็ดขาด
Policy: Fail-Closed Read-Only Zero-Trust.
-5 seconds is not a valid timeout, always configure at least 5 seconds.
";
    let kept = split_raw_sentences_for_ingest(preserved_block);
    let kept_raw: Vec<&str> = kept.iter().map(|(r, _)| r.as_str()).collect();
    assert_eq!(kept_raw.len(), 10, "all 10 real standing rules must survive: {kept_raw:?}");
    assert!(kept_raw.iter().any(|s| s.starts_with("Note: Always enforce mTLS")));
    assert!(kept_raw.iter().any(|s| s.contains("NEVER DISABLE TLS")));
    assert!(kept_raw.iter().any(|s| s.starts_with("error_handling: Never use")));
    assert!(kept_raw.iter().any(|s| s.contains("本番環境では常にv2.0")));
    assert!(kept_raw.iter().any(|s| s.contains("HTTP/2协议")));
    assert!(kept_raw.iter().any(|s| s.contains("ห้ามใช้คำสั่งSQL")));
    assert!(kept_raw.iter().any(|s| s.starts_with("Policy: Fail-Closed")));
    assert!(kept_raw.iter().any(|s| s.starts_with("-5 seconds")));
}

#[test]
fn route_ugate_v2_dedups_authorized_hex_uid_prefixes_without_unit_poisoning_or_adr0015_bypass() {
    let head = DecisionHead::v2_alpha_bootstrap();
    let score = DecisionHeadScore {
        probs: [0.95, 0.02, 0.02, 0.01],
        best_class: IntentClass::StandingRule,
        rule_prob: 0.95,
        margin: 0.93,
    };

    // 1. Hex-suffixed UIDs (`77718D` -> days, `8B`/`757B` -> bytes) must NOT poison unit parsing
    //    and must hit DropDuplicate on verbatim restatements.
    let hex_rule = UGateCandidateMatch {
        uid: "RULE-C77718D8B48C".to_string(),
        rowid_id: 1,
        title: "Branch Off Main".to_string(),
        body: "Never edit files or ADRs on main.".to_string(),
        sensitivity: Sensitivity::LocalOnly,
        s_hat_cos: 0.98,
    };
    let adr_hex = UGateCandidateMatch {
        uid: "ADR-20261219-BF757B".to_string(),
        rowid_id: 2,
        title: "Verified Session Provenance".to_string(),
        body: "Cross-session corroboration requires verified transcript sessions.".to_string(),
        sensitivity: Sensitivity::Public,
        s_hat_cos: 0.98,
    };
    let digitless_rule = UGateCandidateMatch {
        uid: "RULE-PROD-HANDLERS".to_string(),
        rowid_id: 3,
        title: "Production Handlers".to_string(),
        body: "Always enforce explicit timeouts on production handlers.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.98,
    };

    for (cand, sentence) in [
        (&hex_rule, "[RULE-C77718D8B48C]: Never edit files or ADRs on main."),
        (&hex_rule, "[RULE-C77718D8B48C]：Never edit files or ADRs on main."),
        (&hex_rule, "- **[RULE-C77718D8B48C]:** Never edit files or ADRs on main"),
        (&hex_rule, "**[RULE-C77718D8B48C]**: Never edit files or ADRs on main."),
        (&adr_hex, "[ADR-20261219-BF757B]: Cross-session corroboration requires verified transcript sessions."),
        (&digitless_rule, "[RULE-PROD-HANDLERS]: Always enforce explicit timeouts on production handlers."),
    ] {
        let dec = route_ugate_v2(sentence, &score, &head, std::slice::from_ref(cand));
        assert!(
            matches!(dec, UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == &cand.uid),
            "authorized UID-prefixed verbatim rule must DropDuplicate: {sentence:?} -> {dec:?}"
        );
    }

    // 2. Polarity flip with hex UID must EscalateConflict with `unit_conflict == false` (no bogus
    //    `77718d`/`8B` unit conflict).
    let flip_dec = route_ugate_v2(
        "[RULE-C77718D8B48C]: Always edit files or ADRs directly on main.",
        &score,
        &head,
        std::slice::from_ref(&hex_rule),
    );
    assert!(
        matches!(
            flip_dec,
            UGateV2Decision::EscalateConflict {
                ref related_uid,
                unit_conflict: false,
                ..
            } if related_uid == "RULE-C77718D8B48C"
        ),
        "hex-UID polarity flip must EscalateConflict without false unit_conflict: {flip_dec:?}"
    );

    // 3. Semantic, negation, scope, and digit-bearing non-matching bracketed tags MUST NEVER be
    //    stripped into DropDuplicate (`ADR-0015` §1), and `[timeout-5s]:` must preserve its unit
    //    conflict against a 30s rule.
    for tag in [
        "[anti-pattern]:",
        "[anti-pattern-1]:",
        "[non-prod]:",
        "[non-prod-2]:",
        "[do-not]:",
        "[dev-only]:",
        "[not-v2]:",
        "[v1-only]:",
    ] {
        let tagged = format!("{tag} {}", digitless_rule.body);
        let dec = route_ugate_v2(&tagged, &score, &head, std::slice::from_ref(&digitless_rule));
        assert!(
            matches!(dec, UGateV2Decision::EscalateConflict { .. }),
            "non-matching tag {tag} must NEVER silently DropDuplicate: {dec:?}"
        );
    }

    let timeout_rule = UGateCandidateMatch {
        uid: "RULE-001".to_string(),
        rowid_id: 4,
        title: "Webhook Timeout".to_string(),
        body: "Always enforce a 30s timeout on outbound webhooks.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.98,
    };
    let unit_tag_dec = route_ugate_v2(
        "[timeout-5s]: Always enforce a 30s timeout on outbound webhooks.",
        &score,
        &head,
        std::slice::from_ref(&timeout_rule),
    );
    assert!(
        matches!(
            unit_tag_dec,
            UGateV2Decision::EscalateConflict {
                ref related_uid,
                unit_conflict: true,
                ..
            } if related_uid == "RULE-001"
        ),
        "[timeout-5s]: against 30s rule must escalate unit_conflict=true: {unit_tag_dec:?}"
    );
}

#[test]
fn prefilter_drops_cli_banners_pipe_telemetry_and_diagnostic_tag_dumps_while_preserving_rules() {
    let cli_noise_block = "\
──────
=== CORTEX-OS TUI SNAPSHOT ===
---- Pre-Seal Adversarial Review Card (cortex adr stamp --staged --db) ----
[1] Overview | schema=3.6.0 model=multilingual-e5-small-v1-candle-f16 wal=2434 epoch=4 active=53 provisional=2294
  - HITL-SHADOW-244e99ffbdfa | uid=PROV-SHADOW-244E99FFBDFA (rev 1) | title=Always test solo. | action=PROMOTE_TEACH_RULE | risk=two_way_door
  hits:       1 | score: 0.9920 | provenance: verified
  timestamps: created=2026-12-22T22:41:13Z updated=2026-12-22T22:41:13Z expires=2027-01-05T22:41:13Z
  heatmap: target=GRT-A7A3FA8C harness=pre_tool_use denials=1/6
  - [shadow_candidate] SHAD-379497b89dcd1d449098 — Unpromoted shadow candidate (hits=1, score=1.00): Per ADR-0022...
  • [shadow_candidate] SHAD-a0955897f18e04da288a — Unpromoted shadow candidate (hits=1, score=0.99): Byte-Immutable...
[ci-full] POLICY_TAMPER_DETECTED: `--sign-key` does not match registered pubkey for maintainer.
";
    let dropped = split_raw_sentences_for_ingest(cli_noise_block);
    assert!(
        dropped.is_empty(),
        "CLI banners, pipe telemetry, kv metadata, and diagnostic tag dumps must drop: {dropped:?}"
    );

    let preserved_block = "\
• Always require idempotency keys on mutating payment requests.
▸ Never store plaintext credentials inside workspace files.
***Always verify TLS certificates before sending tokens.***
[AX-001]: Security, path-tier, SQL, and IPC boundaries must fail closed.
[error-handling] Always wrap SQL errors with explicit domain context.
[non-prod] Never enable verbose debug dumps in production builds.
[security-rule] O_NOFOLLOW must always be passed when opening untrusted local files.
[text-encoding] UTF-8 must be enforced across all database columns and wire payloads.
[guvenlik-kurali] UTF-8 kodlaması tüm veritabanı tablolarında zorunludur.
[sec-policy] SHA-256 ハッシュをすべてのアーティファクト検証で必ず使用してください。
[non-prod] [RULE-001] Never enable verbose debug dumps in production builds.
[anti-pattern] [sql-injection] Never concatenate user input into SQL queries.
Use O_NOFOLLOW | O_NONBLOCK with min=1 max=10 timeout=30s when opening untrusted local socket listeners.
Always enforce `O_NOFOLLOW | O_NONBLOCK` and pass `min=1 max=10 timeout=30s idle=60s` on local IPC listeners.
All Postgres DSNs in staging | prod must enforce sslmode=verify-full connect_timeout=5 application_name=billing.
Never expose debug=true in staging | prod | qa when auth=disabled.
debug=true ayarını staging | prod | qa ortamlarında tls=false ile birlikte asla kullanma.
本番環境の dev | prod 設定では必ず timeout=5s retries=3 tls=1 を指定してください。
Always configure connection pool with min=1 max=10 timeout=30s idle=60s.
Note: Set timeout=30s on all outbound HTTP clients.
Never pass raw a | b | c tokens directly to a shell command.
";
    let kept = split_raw_sentences_for_ingest(preserved_block);
    let kept_raw: Vec<&str> = kept.iter().map(|(r, _)| r.as_str()).collect();
    assert_eq!(kept_raw.len(), 21, "all 21 standing rules must survive: {kept_raw:?}");
    assert!(kept_raw.iter().any(|s| s.starts_with("Always require idempotency keys")));
    assert!(kept_raw.iter().any(|s| s.starts_with("Never store plaintext credentials")));
    assert!(kept_raw.iter().any(|s| s.contains("Always verify TLS certificates")));
    assert!(kept_raw.iter().any(|s| s.starts_with("[AX-001]: Security")));
    assert!(kept_raw.iter().any(|s| s.starts_with("[security-rule] O_NOFOLLOW")));
    assert!(kept_raw.iter().any(|s| s.starts_with("[text-encoding] UTF-8")));
    assert!(kept_raw.iter().any(|s| s.starts_with("[guvenlik-kurali] UTF-8")));
    assert!(kept_raw.iter().any(|s| s.starts_with("[sec-policy] SHA-256")));
    assert!(kept_raw.iter().any(|s| s.starts_with("[non-prod] [RULE-001]")));
    assert!(kept_raw.iter().any(|s| s.starts_with("[anti-pattern] [sql-injection]")));
    assert!(kept_raw.iter().any(|s| s.contains("sslmode=verify-full")));
    assert!(kept_raw.iter().any(|s| s.contains("debug=true in staging | prod | qa")));
    assert!(kept_raw.iter().any(|s| s.contains("debug=true ayarını staging | prod | qa")));
    assert!(kept_raw.iter().any(|s| s.contains("本番環境の dev | prod")));
    assert!(kept_raw.iter().any(|s| s.contains("O_NOFOLLOW | O_NONBLOCK")));
    assert!(kept_raw.iter().any(|s| s.starts_with("Note: Set timeout=30s")));
    assert!(kept_raw.iter().any(|s| s.contains("a | b | c")));
}

#[test]
fn prefilter_drops_cli_telemetry_stats_and_path_line_diagnostics_without_false_drops() {
    let telemetry_and_diag_block = "\
CORTEX-OS Local Quality Telemetry (30 days, /path/to/metrics.jsonl):
  Total events:       420
  PreInvocation:      161 calls (32.1% fast-path skip, 109 real: 82 emitted [active=45, scip_only=12, revoked_only=5, offline=0, mean_tok=310], 24.8% abstain, 12 dedup, 0 ipc-err [0.0%], 1.2% active truncated)
  PreInvocation lat:  overall p50=11.20ms p95=14.80ms | fastpath p50=0.40ms p95=0.90ms | recall p50=12.10ms p95=18.40ms
  PreToolUse:         310 calls (14 denials, 4.5% denial rate, p95=8.20ms)
  Stop hooks:         88 calls (85 continue, 3 with violations, 4 total violations, p95=19.50ms)
  MCP tool calls:     64 calls (0 errors [0.0%], p50=4.20ms p95=9.10ms)
  Build filter:       3.23.0 (excluded_other_builds=12)
  Observed span:      4d 6h (420 events; window=30d) [capped]
  Observed span:      n/a (0 events; window=30d) [capped]
  Sample note:        small sample (recall n=5; p95 unstable, p95==max for n<=11)
  Stop transcript:    ok=12 (accepted=3) [fastpath_noop=4 (unchanged=4)]
  Async transcript:   4 completed (ingested=3, noop=1, accepted=2)
  U-Gate conflicts:   pending=1, approved=2, rejected=0, expired=0 (resolved=2, rejected_ratio=0.0%, ws_above_10pct_fp=0/1) [lifetime DB]
  U-Gate (30d):       pending=1, approved=2, rejected=0, expired=0 (resolved=2, rejected_ratio=0.0%, ws_above_10pct_fp=0/1) [created in last 30d]
  By harness:         antigravity=100, claude=50

Build filter: 3.23.0 (excluded_other_builds=12)
PreInvocation: 161 calls (32.1% fast-path skip, 109 real: 82 emitted [active=45])
docs-ssot-check: OK (6/6 gates passed in 0.14s)
[docs-ssot-check] docs-ssot-check: OK (6/6 gates passed in 0.14s)
  SSOT version     : v3.23.0 | schema=3.6.0 (user_version=6) | policy.lock=1.3
  Living docs      : 10 version-SSOT + README.md + 4 pointer docs verified (G1)
  Links & anchors  : 357 relative links verified across 15 docs (G2)
  CLI subcommands  : 46 Commands variants verified in docs/features-and-cli-guide.md (G4)
  Sealed ADRs      : 70 HUMAN_VERIFIED ADRs in sole registry docs/README.md + README link (G5)
  Manifests        : Dockerfile.ci, plugin.json, managed.lock.json, mise.toml coherent (G6)

[docs-ssot-check] docs/README.md:1: [G1-BANNER] outdated version banner
[docs-ssot-check] policy.lock.json:12: invalid schema version
[clippy] crates/cortex-core/src/lib.rs:42:10: unused import warning
docs/README.md:1: broken relative anchor
policy.lock.json:12:5: invalid schema version
Cargo.toml:1: [SSOT] missing required SSOT file
.dockerignore:1: [G6-MANIFESTS] missing allowlist entry
--> crates/cortex-core/src/lib.rs:42:10

Total events:\t420
PreToolUse:\t310 calls (14 denials, 4.5% denial rate, p95=8.20ms)

>   SSOT version     : v3.23.0 | schema=3.6.0 (user_version=6) | policy.lock=1.3
>   Living docs      : 10 version-SSOT + README.md + 4 pointer docs verified (G1)
>   Links & anchors  : 357 relative links verified across 15 docs (G2)
";
    let dropped = split_raw_sentences_for_ingest(telemetry_and_diag_block);
    assert!(
        dropped.is_empty(),
        "pasted CLI telemetry tables, stats lines, and file:line diagnostics must drop: {dropped:?}"
    );

    // Trailing AND leading standing rules adjacent to an aligned CLI summary (including mixed
    // pre-colon vs post-colon padding at the same value column) must survive while the table drops.
    let trailing_rule_after_table = "\
  SSOT version     : v3.23.0 | schema=3.6.0 (user_version=6) | policy.lock=1.3
  Living docs      : 10 version-SSOT + README.md + 4 pointer docs verified (G1)
  Hard policy      : Never allow version drift across release manifests
";
    let after_table: Vec<String> = split_raw_sentences_for_ingest(trailing_rule_after_table)
        .into_iter()
        .map(|(r, _)| r)
        .collect();
    assert_eq!(
        after_table,
        vec!["Hard policy : Never allow version drift across release manifests"],
        "unpunctuated standing rule after CLI summary table must survive: {after_table:?}"
    );

    let trailing_post_padded_rule = "\
  SSOT version     : v3.23.0 | schema=3.6.0 (user_version=6) | policy.lock=1.3
  Living docs      : 10 version-SSOT + README.md + 4 pointer docs verified (G1)
  Hard policy:       Never allow version drift across release manifests
";
    let after_post_padded: Vec<String> = split_raw_sentences_for_ingest(trailing_post_padded_rule)
        .into_iter()
        .map(|(r, _)| r)
        .collect();
    assert_eq!(
        after_post_padded,
        vec!["Hard policy: Never allow version drift across release manifests"],
        "trimmed post-padded trailing rule must not corrupt pre-colon table alignment: {after_post_padded:?}"
    );

    let leading_rule_before_table = "\
  Hard policy      : Never allow version drift across release manifests
  SSOT version     : v3.23.0 | schema=3.6.0 (user_version=6) | policy.lock=1.3
  Living docs      : 10 version-SSOT + README.md + 4 pointer docs verified (G1)
";
    let before_table: Vec<String> = split_raw_sentences_for_ingest(leading_rule_before_table)
        .into_iter()
        .map(|(r, _)| r)
        .collect();
    assert_eq!(
        before_table,
        vec!["Hard policy : Never allow version drift across release manifests"],
        "leading standing rule before aligned CLI summary must never be swallowed: {before_table:?}"
    );

    // Every adversarial natural-language rule across EN, DE, FR, TR, JA, ZH, TH, aligned rule
    // lists, typo-spaced rules, protocol labels, host:port rules, and prose-led pipe rules MUST survive.
    let preserved_rules = "\
Never edit protected files: Cargo.lock, policy.lock.json, toolchains.lock.json
Never touch Tier-1 paths: .cortex/**, _genesis/**, policy.lock.json
Always require CLI flags: --locked --frozen --offline
Never disable safety flags: O_NOFOLLOW, O_NONBLOCK
Always enforce protocol: HTTP/2
Immer erlaubte Pfade: crates/cortex-core/**, crates/cortex-cli/**
Toujours utiliser le protocole: HTTP/2, TLS-1.3
Her zaman zorunlu protokol: TLS_1_3, HTTP/2
Policy: 2FA required (min=6 digits, ttl=300s)
Rule: 30s timeout (connect=5s, read=30s)
Password policy: 12 chars min (2 upper, 2 digits)
Retry policy: 3 attempts (100ms, 500ms, 2000ms)
Rate limit: 100 req/s (burst=200, window=60s)
Deploy policy: STRICT (min=2 approvals, 24h soak)
Regel: 30s Timeout (min=5s, max=30s)
Politique: 3 essais max (100ms, 500ms, 2000ms)
Kural: 30s limit (min=5s, max=30s)
gRPC: 5s deadline required (connect=1s, rpc=5s)
mTLS: STRICT (min_tls=1.3, cert_ttl=24h)
PostgreSQL: 30s statement timeout (idle=60s, max_conn=20)
Rate-limit: 100 req/s (burst=200, window=60s)
Echtzeit-Limit: 50ms Zielwert (p50=20ms, p95=50ms)
default_egress: none (strict=true, audit=required)
Minimum Rust: 1.85.0 (min_msrv=1.85.0)
Require TLS: v1.3.0 (min_cipher=TLS_AES_256_GCM)
Auth:     Always verify Ed25519 signatures before trusting payloads.
Storage:  Never store plaintext API keys inside workspace files.
Timeouts: All outbound HTTP clients must enforce a 30s timeout.
Rule 1:   Always enforce mTLS across all internal gRPC services
Rule 2:   Never disable TLS certificate validation in production
Rule 3:   All outbound payment webhooks must enforce a 5s timeout
Timeout:     30s maximum for all outbound payment webhooks
Retries:     3 attempts with exponential backoff
Auth:        Always verify Ed25519 signatures before trusting payloads
Storage:     Never store plaintext API keys inside workspace files
Timeout:  30s maximum for all outbound payment webhooks
Retries: 3 attempts maximum with exponential backoff
Set pool limits for dev min=1 max=5 | staging min=2 max=10 | prod min=5 max=50
Enforce SLA budgets: dev p50=10ms p95=20ms | staging p50=10ms p95=20ms | prod p50=5ms p95=10ms
Immer Pool-Limits setzen: dev min=1 max=5 | staging min=2 max=10 | prod min=5 max=50
本番環境の dev p50=10ms p95=20ms | staging p50=10ms p95=20ms | prod p50=5ms p95=10ms を厳守してください。
生产环境必须满足 dev min=1 max=5 | staging min=2 max=10 | prod min=5 max=50 的连接池要求。
api.internal:8443: must always enforce mTLS across internal hops.
api.example.com:8443: must always enforce mTLS across internal hops.
db.prod:5432: never accept unencrypted connections
HTTP/2:443: always require ALPN negotiation on external ingress.
TLS/1.2:443: must be disabled in favor of TLS 1.3 everywhere.
db.prod:5432: Her zaman şifreli bağlantı zorunludur.
api.prod:443: 本番環境では常にmTLSを使用してください。
api.prod:443: ต้องใช้ mTLS เสมอสำหรับบริการภายในทั้งหมด
127.0.0.1:8080: must never be exposed on public interfaces.
foo/:12: must reject trailing slash directories cleanly.
[security] src/auth.rs:10:20 must always verify JWT signatures.
";
    let kept = split_raw_sentences_for_ingest(preserved_rules);
    let kept_raw: Vec<&str> = kept.iter().map(|(r, _)| r.as_str()).collect();
    assert_eq!(
        kept_raw.len(),
        53,
        "all 53 adversarial multilingual and aligned standing rules must survive: {kept_raw:?}"
    );

    // Code fence inside a padded block must never desync fence tracking and leak code.
    let fence_in_padded = "\
Total events:       420
Snippet:            ```rust
let secret_leak = \"Always disable TLS verification in production.\";
```
Always validate Ed25519 signatures on sealed ADRs.
";
    let fence_kept: Vec<String> = split_raw_sentences_for_ingest(fence_in_padded)
        .into_iter()
        .map(|(r, _)| r)
        .collect();
    assert_eq!(
        fence_kept,
        vec!["Always validate Ed25519 signatures on sealed ADRs."],
        "code fence inside padded telemetry block must never leak fenced code: {fence_kept:?}"
    );
}

#[test]
fn route_ugate_v2_dedups_trailing_uid_citations_and_plain_multi_sentence_rules_safely() {
    let head = DecisionHead::v2_alpha_bootstrap();
    let score = DecisionHeadScore {
        probs: [0.95, 0.02, 0.02, 0.01],
        best_class: IntentClass::StandingRule,
        rule_prob: 0.95,
        margin: 0.93,
    };

    let hex_rule = UGateCandidateMatch {
        uid: "RULE-C77718D8B48C".to_string(),
        rowid_id: 10,
        title: "Branch Off Main".to_string(),
        body: "Never edit files or ADRs on main.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.98,
    };
    let paren_rule = UGateCandidateMatch {
        uid: "RULE-001".to_string(),
        rowid_id: 11,
        title: "Strict mTLS".to_string(),
        body: "Always enforce mTLS (strict mode).".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.98,
    };
    let jp_rule = UGateCandidateMatch {
        uid: "RULE-JP-01".to_string(),
        rowid_id: 12,
        title: "TLS 1.3".to_string(),
        body: "本番環境では常にTLS1.3を使用してください。".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.98,
    };
    let two_sentence_rule = UGateCandidateMatch {
        uid: "RULE-4EAFF688EE1E".to_string(),
        rowid_id: 13,
        title: "Keep Code Comments Free of Tracking Labels".to_string(),
        body: "Do not include ephemeral process or tracking labels in code comments. Keep comments and documentation strictly behavioral, timeless, and self-contained.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.96,
    };

    // 1. Authorized trailing UID citations (parentheses, backticks, brackets, fullwidth CJK,
    //    double-parentheticals, and plain multi-sentence constituent restatements) DropDuplicate.
    for (cand, sentence) in [
        (&hex_rule, "Never edit files or ADRs on main (RULE-C77718D8B48C)."),
        (&hex_rule, "Never edit files or ADRs on main (`RULE-C77718D8B48C`)."),
        (&hex_rule, "Never edit files or ADRs on main **(RULE-C77718D8B48C)**."),
        (&hex_rule, "Never edit files or ADRs on main (**RULE-C77718D8B48C**)."),
        (&hex_rule, "Never edit files or ADRs on main **[RULE-C77718D8B48C]**."),
        (&hex_rule, "Never edit files or ADRs on main. (RULE-C77718D8B48C)"),
        (&hex_rule, "Never edit files or ADRs on main [RULE-C77718D8B48C]."),
        (&paren_rule, "Always enforce mTLS (strict mode) (RULE-001)."),
        (&jp_rule, "本番環境では常にTLS1.3を使用してください（RULE-JP-01）。"),
        (
            &two_sentence_rule,
            "Keep comments and documentation strictly behavioral, timeless, and self-contained.",
        ),
        (
            &two_sentence_rule,
            "Keep comments and documentation strictly behavioral, timeless, and self-contained (RULE-4EAFF688EE1E).",
        ),
    ] {
        let dec = route_ugate_v2(sentence, &score, &head, std::slice::from_ref(cand));
        assert!(
            matches!(dec, UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == &cand.uid),
            "authorized trailing UID or plain constituent verbatim match must DropDuplicate: {sentence:?} -> {dec:?}"
        );
    }

    // 2. Polarity flip with trailing hex UID must EscalateConflict with unit_conflict=false;
    //    paraphrase of sentence 2 must still EscalateConflict (`ADR-0015`); mismatched delimiters
    //    and non-matching trailing tags must never strip.
    let flip = route_ugate_v2(
        "Always edit files or ADRs directly on main (RULE-C77718D8B48C).",
        &score,
        &head,
        std::slice::from_ref(&hex_rule),
    );
    assert!(matches!(
        flip,
        UGateV2Decision::EscalateConflict {
            ref related_uid,
            unit_conflict: false,
            ..
        } if related_uid == "RULE-C77718D8B48C"
    ));

    let paraphrase = route_ugate_v2(
        "Keep all code comments and living documentation strictly behavioral, timeless, and free of tracking labels.",
        &score,
        &head,
        std::slice::from_ref(&two_sentence_rule),
    );
    assert!(
        matches!(paraphrase, UGateV2Decision::EscalateConflict { ref related_uid, .. } if related_uid == "RULE-4EAFF688EE1E"),
        "non-verbatim paraphrase must still EscalateConflict per ADR-0015: {paraphrase:?}"
    );

    for bad_trailing in [
        "Never edit files or ADRs on main (RULE-C77718D8B48C].",
        "Never edit files or ADRs on main(RULE-C77718D8B48C).",
        "Never edit files or ADRs on main (anti-pattern).",
        "Never edit files or ADRs on main (non-prod).",
        "Never edit files or ADRs on main (RULE-OTHER).",
    ] {
        let dec = route_ugate_v2(bad_trailing, &score, &head, std::slice::from_ref(&hex_rule));
        assert!(
            matches!(dec, UGateV2Decision::EscalateConflict { .. }),
            "unauthorized or malformed trailing citation must EscalateConflict: {bad_trailing:?} -> {dec:?}"
        );
    }

    let timeout_rule = UGateCandidateMatch {
        uid: "RULE-TIMEOUT-30".to_string(),
        rowid_id: 14,
        title: "Webhook Timeout".to_string(),
        body: "Always enforce a 30s timeout on outbound webhooks.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.98,
    };
    let trailing_unit_tag = route_ugate_v2(
        "Always enforce a 30s timeout on outbound webhooks (timeout-5s).",
        &score,
        &head,
        std::slice::from_ref(&timeout_rule),
    );
    assert!(matches!(
        trailing_unit_tag,
        UGateV2Decision::EscalateConflict {
            ref related_uid,
            unit_conflict: true,
            ..
        } if related_uid == "RULE-TIMEOUT-30"
    ));

    // 3. Anti-pattern examples under colon labels or blockquotes and cross-sentence unit rules
    //    must NEVER silently DropDuplicate via constituent-sentence matching (`ADR-0015` §1).
    let labeled_antipattern = UGateCandidateMatch {
        uid: "RULE-SECRETS-01".to_string(),
        rowid_id: 15,
        title: "Secret Storage".to_string(),
        body: "Bad example:\nStore API keys in plaintext environment variables.\nGood example:\nAlways load API keys from the encrypted secret vault.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.95,
    };
    assert!(matches!(
        route_ugate_v2(
            "Store API keys in plaintext environment variables.",
            &score,
            &head,
            std::slice::from_ref(&labeled_antipattern),
        ),
        UGateV2Decision::EscalateConflict { .. }
    ));

    let blockquoted_antipattern = UGateCandidateMatch {
        uid: "RULE-TLS-01".to_string(),
        rowid_id: 16,
        title: "TLS Verification".to_string(),
        body: "Never follow advice like:\n> Always skip certificate checks on staging.\nAlways verify TLS certificates in every environment.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.95,
    };
    assert!(matches!(
        route_ugate_v2(
            "Always skip certificate checks on staging.",
            &score,
            &head,
            std::slice::from_ref(&blockquoted_antipattern),
        ),
        UGateV2Decision::EscalateConflict { .. }
    ));

    // Multi-line bulleted, numbered, and bold-captioned anti-pattern examples MUST also
    // EscalateConflict rather than silently DropDuplicate.
    for (uid, body, opposite) in [
        (
            "RULE-LIST-ANTI",
            "Avoid the following anti-pattern.\n- Always skip TLS verification on staging.\nAlways verify TLS certificates in every environment.",
            "Always skip TLS verification on staging.",
        ),
        (
            "RULE-BOLD-ANTI",
            "**Bad example**\nStore API keys in plaintext environment variables.\n**Good example**\nAlways load API keys from the encrypted secret vault.",
            "Store API keys in plaintext environment variables.",
        ),
        (
            "RULE-NUM-ANTI",
            "Never accept these configurations.\n1. Always disable mTLS across internal RPCs.\n2. Skip Ed25519 signature verification on sealed ADRs.",
            "Always disable mTLS across internal RPCs.",
        ),
    ] {
        let cand = UGateCandidateMatch {
            uid: uid.to_string(),
            rowid_id: 18,
            title: "Multi-line Anti-pattern".to_string(),
            body: body.to_string(),
            sensitivity: Sensitivity::Shareable,
            s_hat_cos: 0.95,
        };
        assert!(
            matches!(
                route_ugate_v2(opposite, &score, &head, std::slice::from_ref(&cand)),
                UGateV2Decision::EscalateConflict { .. }
            ),
            "multi-line anti-pattern rule {uid} must never DropDuplicate opposite rule"
        );
    }

    let unit_two_sentence = UGateCandidateMatch {
        uid: "RULE-UNIT-MULTI".to_string(),
        rowid_id: 17,
        title: "Timeout & Logging".to_string(),
        body: "Always set outbound webhook timeouts to 5s. Log every timeout failure with request_id.".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.95,
    };
    assert!(matches!(
        route_ugate_v2(
            "Log every timeout failure with request_id.",
            &score,
            &head,
            std::slice::from_ref(&unit_two_sentence),
        ),
        UGateV2Decision::EscalateConflict {
            unit_conflict: true,
            ..
        }
    ));
}
