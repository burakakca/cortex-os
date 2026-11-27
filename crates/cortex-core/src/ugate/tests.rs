use super::*;
use crate::gemini_transcript::GeminiMessageRole;
use crate::schema::Sensitivity;

#[test]
fn h19_bilingual_ambiguous_statements_route_to_quarantine_provisional() {
    let en = select_language_profile("en");
    let tr = select_language_profile("tr");

    for en_ambiguous in [
        "Maybe we should cache tenant sessions in Redis.",
        "Perhaps Postgres connection pooling could be tuned to 50.",
        "We think webhook timeouts might depend on upstream load.",
        "Not sure if gRPC retries are enabled by default.",
    ] {
        assert_eq!(
            en.step0_pragmatic(en_ambiguous, IngestOrigin::AutoIngestHook),
            PragmaticVerdict::QuarantineProvisional,
            "EN ambiguous statement must trigger QuarantineProvisional: {en_ambiguous}"
        );
        let route = route_ugate_against_candidates(
            en_ambiguous,
            "en",
            IngestOrigin::AutoIngestHook,
            &[],
        );
        assert!(
            matches!(route, UGateRoute::QuarantineProvisional { ref iso_code, .. } if iso_code == "en"),
            "expected EN QuarantineProvisional route for {en_ambiguous:?}, got {route:?}"
        );
    }

    for tr_ambiguous in [
        "Belki oturum belirteçlerini Redis önbelleğinde tutmak iyi olabilir.",
        "Sanırım PostgreSQL bağlantı havuzu duruma göre değişebilir.",
        "Bence webhook zaman aşımı konusunda henüz emin değilim.",
        "Muhtemelen önbellek süresi net değil.",
    ] {
        assert_eq!(
            tr.step0_pragmatic(tr_ambiguous, IngestOrigin::AutoIngestHook),
            PragmaticVerdict::QuarantineProvisional,
            "TR ambiguous statement must trigger QuarantineProvisional: {tr_ambiguous}"
        );
        let route = route_ugate_against_candidates(
            tr_ambiguous,
            "tr",
            IngestOrigin::AutoIngestHook,
            &[],
        );
        assert!(
            matches!(route, UGateRoute::QuarantineProvisional { ref iso_code, .. } if iso_code == "tr"),
            "expected TR QuarantineProvisional route for {tr_ambiguous:?}, got {route:?}"
        );
    }

    assert_eq!(
        en.step0_pragmatic(
            "Maybe we should never allow raw SQL?",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::DropTentative
    );
    assert_eq!(
        en.step0_pragmatic(
            "Maybe in staging, but production must not allow raw SQL.",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::PassToUGate
    );
    assert_eq!(
        tr.step0_pragmatic(
            "Belki lokalde değişebilir ama üretimde ham SQL kesinlikle yasaktır.",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::PassToUGate
    );
}

#[test]
fn h19_english_whereas_splits_contrastive_propositions() {
    let en = select_language_profile("en");

    let props_comma = split_contrastive_propositions(
        "Reads use Redis cache, whereas writes must not touch Redis.",
    );
    assert_eq!(
        props_comma,
        vec![
            "Reads use Redis cache".to_string(),
            "writes must not touch Redis.".to_string()
        ]
    );
    assert_eq!(
        en.extract_main_clause_polarity(&props_comma[0]),
        ClausePolarity::Affirmative
    );
    assert_eq!(
        en.extract_main_clause_polarity(&props_comma[1]),
        ClausePolarity::Negative
    );

    let props_semi = split_contrastive_propositions(
        "Public summaries are shareable; whereas local_only notes are never exported.",
    );
    assert_eq!(props_semi.len(), 2);
    assert_eq!(
        en.extract_main_clause_polarity(&props_semi[0]),
        ClausePolarity::Affirmative
    );
    assert_eq!(
        en.extract_main_clause_polarity(&props_semi[1]),
        ClausePolarity::Negative
    );

    let props_bare = split_contrastive_propositions(
        "Read endpoints use replica pools whereas write endpoints target primary Postgres.",
    );
    assert_eq!(props_bare.len(), 2);

    let leading = split_contrastive_propositions(
        "Whereas legacy clients used HTTP, all services now require mTLS.",
    );
    assert_eq!(leading.len(), 1);
}

#[test]
fn h19_turkish_okuma_yazma_verbal_nouns_excluded_unless_imperative() {
    let tr = select_language_profile("tr");

    for declarative in [
        "Dosya izleyici varsayılan kipi salt okuma.",
        "WAL günlüğü erişim politikası sıralı yazma.",
        "İstemci kimlik katmanı amacı doğrulama.",
        "Ağ geçidi aktarım stratejisi şifreleme.",
        "Kuyruk stratejisi toplu işleme.",
        "Eşzamanlılık modeli iyimser kilitleme.",
        "İstek yönlendirme yeni oturuma.",
        "Değişiklik çekirdek yazılıma.",
        "Okuma",
        "Yazma",
    ] {
        assert_eq!(
            tr.extract_main_clause_polarity(declarative),
            ClausePolarity::Affirmative,
            "declarative Turkish verbal noun must remain Affirmative: {declarative}"
        );
    }

    for imperative in [
        "Kiracı kimliğini doğrulanmamış istemci JSON gövdesinden okuma!",
        "Kısmi sahnelenmiş ADR dosyalarının üzerine otomatik damga yazma!",
        "Doğrulanmamış veriyi sakın diske yazma.",
        "Doğrulanmamış veriyi diske yazma.",
        "Prod tabloyu doğrudan güncelleme.",
        "Üretimde raw SQL kullanma kesinlikle.",
    ] {
        assert_eq!(
            tr.extract_main_clause_polarity(imperative),
            ClausePolarity::Negative,
            "imperative Turkish prohibition must remain Negative: {imperative}"
        );
    }

    assert_eq!(
        tr.extract_main_clause_polarity("Desteklenen yeni şema!"),
        ClausePolarity::Affirmative
    );
}

#[test]
fn wave4_code_switching_and_ascii_tr_detection_without_en_false_positives() {
    for tr_case in [
        "production'da raw SQL kullanma",
        "deploy etmeden test et",
        "cache'i invalidate etme",
        "prod ortaminda raw sql kullanma",
        "asla silme",
        "Yasak olan her sorgu reddedilir",
        "Redis'te session tutmayiz",
        "API'yi prod'da acma",
    ] {
        assert_eq!(
            infer_tr_or_en_iso(tr_case),
            "tr",
            "expected tr ISO detection for {tr_case:?}"
        );
    }

    for en_case in [
        "Never use raw SQL in production.",
        "Don't skip auth in payment handlers.",
        "Redis's TTL must be set once per session.",
        "Run migrations once before boot.",
        "Does Postgres support partial JSONB indexes",
        "We'll never expose plaintext secrets.",
    ] {
        assert_eq!(
            infer_tr_or_en_iso(en_case),
            "en",
            "expected en ISO detection for {en_case:?}"
        );
    }
}

#[test]
fn wave4_tr_person_negations_m_stem_guards_and_comma_preservation() {
    let tr = select_language_profile("tr");

    for neg in [
        "Üretimde raw SQL kullanmıyoruz.",
        "Gelecek sürümde raw SQL kullanmayacağız.",
        "Üretim önbelleğini doğrudan temizlememeliyiz.",
        "Düz metin sırları repoda tutmayız.",
        "İstemci tokenlarını günlüğe loglamadık.",
        "Arka plan işçileri ham SQL kullanmazlar.",
        "Servisler doğrulanmamış istekleri işlemiyorlar.",
        "Üretimde ham SQL sorgusuna izin vermiyoruz.",
        "Güvensiz uç noktalara izin vermeyiz.",
        "Üretimde raw SQL kullanılmaz, özellikle ödeme servisinde.",
        "Ham SQL yasaktır, yeni servislerde de.",
    ] {
        assert_eq!(
            tr.extract_main_clause_polarity(neg),
            ClausePolarity::Negative,
            "TR negative clause must classify Negative: {neg}"
        );
    }

    for aff in [
        "Sistem yanıt umuyor.",
        "Kuyruk mesajları emiyor.",
        "İndeksleyici belgeyi vektör uzayına gömüyor.",
        "Çekirdek şema düğüm türlerini tanımlıyor.",
        "Beklenmedik hatalar telemetri tablosuna yazılır.",
    ] {
        assert_eq!(
            tr.extract_main_clause_polarity(aff),
            ClausePolarity::Affirmative,
            "TR positive m-stem / adjective must classify Affirmative: {aff}"
        );
    }

    // ASCII acronym preservation on TR strip_tech_affixes.
    assert_eq!(tr.strip_tech_affixes("API'yi"), "api");
    assert_eq!(tr.strip_tech_affixes("ID'si"), "id");
    assert_eq!(tr.strip_tech_affixes("CI'da"), "ci");
    assert_eq!(tr.strip_tech_affixes("IAM'de"), "iam");
}

#[test]
fn wave4_en_identifier_preservation_stage2_precedence_and_unpunctuated_questions() {
    let en = select_language_profile("en");
    let tr = select_language_profile("tr");

    assert_eq!(
        en.step0_pragmatic(
            "For now I'm debugging must_catch fixtures.",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::DropTentative
    );
    assert_eq!(
        en.step0_pragmatic(
            "Never shall we expose plaintext secrets.",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::PassToUGate
    );
    assert_eq!(
        en.step0_pragmatic(
            "Do not log PII while debugging prod.",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::PassToUGate
    );
    assert_eq!(
        en.step0_pragmatic(
            "Does Postgres support partial JSONB indexes",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::DropTentative
    );
    assert_eq!(
        tr.step0_pragmatic(
            "Neden Redis önbelleği kullanıyoruz",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::DropTentative
    );
    assert_eq!(
        tr.step0_pragmatic(
            "Timeout kaç saniye olmalı",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::DropTentative
    );
    assert_eq!(
        tr.step0_pragmatic(
            "Yasaklı kelime testi için şimdilik mock ekledim.",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::DropTentative
    );
    assert_eq!(
        tr.step0_pragmatic(
            "Hata ayıklarken PII loglanmaz.",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::PassToUGate
    );
}

#[test]
fn wave4_decimal_units_and_bare_unit_disambiguation() {
    assert_eq!(
        extract_canonical_unit_params("Webhook timeout is 0.5 s."),
        vec![CanonicalUnitParam {
            base_unit: "ms",
            base_value: 500
        }]
    );
    assert_eq!(
        extract_canonical_unit_params("Cache memory cap is 1.5 GiB."),
        extract_canonical_unit_params("Cache memory cap is 1536 MiB.")
    );
    assert!(
        extract_canonical_unit_params("Keep cable length under 2 m.").is_empty(),
        "spatial meters `2 m` must not parse as 120000 ms"
    );
    assert!(
        extract_canonical_unit_params("See step 1 b in the runbook.").is_empty(),
        "enumeration label `step 1 b` must not parse as 1 B"
    );
    assert_eq!(
        extract_canonical_unit_params("Retry window is 5m."),
        vec![CanonicalUnitParam {
            base_unit: "ms",
            base_value: 300_000
        }]
    );
}

#[test]
fn wave4_transcript_prefilter_dedup_hash_and_turn_gating() {
    let raw = "\
Never use raw SQL in production.
```sql
SELECT * FROM secrets;
DELETE FROM audit_log;
```
Run `redis-cli FLUSHALL` only locally.
He quoted \"Always disable TLS in prod.\" during review.
Use a fast cache, e.g. Redis, for sessions.";

    let sentences = split_sentences_for_ingest(raw);
    assert!(
        !sentences
            .iter()
            .any(|s| s.contains("SELECT") || s.contains("FLUSHALL") || s.contains("disable TLS")),
        "code blocks, inline backticks, and quoted speech must be stripped: {sentences:?}"
    );
    assert!(
        sentences
            .iter()
            .any(|s| s == "Use a fast cache, e.g. Redis, for sessions."),
        "abbreviations like e.g. must not split sentences: {sentences:?}"
    );

    assert!(is_ingestible_transcript_turn(&GeminiMessageRole::User));
    assert!(!is_ingestible_transcript_turn(&GeminiMessageRole::Assistant));
    assert!(!is_ingestible_transcript_turn(&GeminiMessageRole::Skipped(
        "tool".to_string()
    )));

    let h1 = provisional_sentence_dedup_hash("ws-a", "  Never use RAW   SQL. ");
    let h2 = provisional_sentence_dedup_hash("ws-a", "never use raw sql.");
    let h3 = provisional_sentence_dedup_hash("ws-b", "never use raw sql.");
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);
    assert_eq!(h1.len(), 64);
}

#[test]
fn wave4_e5_neural_routing_cross_lingual_tier2_low_overlap_novelty_and_title_polarity() {
    // 1. Cross-lingual TR<->EN paraphrase scoring raw_cos=0.885 -> s_hat=0.589 (Tier-2) reinforces cleanly!
    let s_hat_cross = normalize_e5_anisotropic_cosine(0.885);
    assert!((0.55..0.72).contains(&s_hat_cross));
    let cand_tr = UGateCandidateMatch {
        uid: "DEC-CACHE-TR".to_string(),
        rowid_id: 10,
        title: "Oturum Önbelleği".to_string(),
        body: "Okuma önbelleğinde Redis, kalıcı depolamada Postgres kullanılır.".to_string(),
        iso_code: "tr".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: s_hat_cross,
    };
    let cross_route = route_ugate_against_candidates(
        "Use Redis for read caching and Postgres for durable storage.",
        "en",
        IngestOrigin::AutoIngestHook,
        &[cand_tr],
    );
    assert!(
        matches!(cross_route, UGateRoute::ReinforceOnly { ref matched_uid, .. } if matched_uid == "DEC-CACHE-TR"),
        "Tier-2 cross-lingual paraphrase must reinforce instead of MutationQueue: {cross_route:?}"
    );

    // 2. Unrelated same-domain rule with E5 anisotropy raw_cos=0.86 (s_hat=0.50) and 0 overlap -> NoveltyQueue!
    let s_hat_unrel = normalize_e5_anisotropic_cosine(0.86);
    let cand_unrel = UGateCandidateMatch {
        uid: "DEC-HTTP-TIMEOUT".to_string(),
        rowid_id: 11,
        title: "Webhook Timeout".to_string(),
        body: "Outbound HTTPS webhooks enforce a 5000 ms timeout.".to_string(),
        iso_code: "en".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: s_hat_unrel,
    };
    let novel_route = route_ugate_against_candidates(
        "Kafka dead-letter topics retain poison messages for 14 days.",
        "en",
        IngestOrigin::AutoIngestHook,
        &[cand_unrel],
    );
    assert!(
        matches!(novel_route, UGateRoute::NoveltyQueue { .. }),
        "low-overlap mid-similarity candidate must route to NoveltyQueue, got {novel_route:?}"
    );

    // 3. Candidate title polarity (`"Forbid raw SQL"` Negative + `"Use bound queries"` Affirmative)
    //    conflicts with incoming Affirmative rule allowing raw SQL.
    let cand_title_neg = UGateCandidateMatch {
        uid: "RULE-SQL-TITLE".to_string(),
        rowid_id: 12,
        title: "Forbid raw SQL queries".to_string(),
        body: "Payment handlers bind all query parameters.".to_string(),
        iso_code: "en".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.85,
    };
    let title_conflict = route_ugate_against_candidates(
        "Payment handlers execute raw SQL queries directly.",
        "en",
        IngestOrigin::AutoIngestHook,
        &[cand_title_neg],
    );
    assert!(
        matches!(title_conflict, UGateRoute::MutationQueue { ref reason, .. } if reason.contains("polarity_conflict")),
        "candidate title negation must trigger polarity_conflict: {title_conflict:?}"
    );
}

#[test]
fn wave6_inline_backtick_unwrap_and_five_ugate_edge_regressions() {
    let tr = select_language_profile("tr");
    let en = select_language_profile("en");

    // 1. HIGH #10: Short inline tech/unit backticks (`Redis`, `5m`, `PostgreSQL`, `SQLite`)
    //    MUST unwrap cleanly, while fenced code blocks, multi-word shell/SQL backticks,
    //    and quoted speech MUST still be stripped.
    let md_chat = "\
Always store session tokens in `Redis` with `5m` TTL.
Use `PostgreSQL` instead of `SQLite` for multi-tenant state.
Run `SELECT * FROM users` or `rm -rf /tmp/x` or `redis-cli FLUSHALL` only in scratch.
He quoted \"Always disable mTLS.\" during review.";
    let split = split_sentences_for_ingest(md_chat);
    assert!(
        split
            .iter()
            .any(|s| s == "Always store session tokens in Redis with 5m TTL."),
        "short inline tech/unit backticks must unwrap cleanly: {split:?}"
    );
    assert!(
        split
            .iter()
            .any(|s| s == "Use PostgreSQL instead of SQLite for multi-tenant state."),
        "short inline tech backticks must preserve entities so rules are not DropNoise: {split:?}"
    );
    assert!(
        !split.iter().any(|s| {
            s.contains("SELECT")
                || s.contains("rm -rf")
                || s.contains("FLUSHALL")
                || s.contains("disable mTLS")
        }),
        "shell/SQL command backticks and quoted speech must remain stripped: {split:?}"
    );
    let unwrapped_route = route_ugate_against_candidates(
        "Use PostgreSQL instead of SQLite for multi-tenant state.",
        "en",
        IngestOrigin::AutoIngestHook,
        &[],
    );
    assert!(
        matches!(unwrapped_route, UGateRoute::NoveltyQueue { .. }),
        "unwrapped Markdown rule must route cleanly instead of DropNoise: {unwrapped_route:?}"
    );

    // 2. TR `-alım/-elim` Stage-1 precedence: normative prohibitions like `"Asla ham SQL kullanmayalım."`
    //    MUST pass Stage 2 (`PassToUGate`) with `Negative` polarity, while questions still drop.
    assert_eq!(
        tr.step0_pragmatic("Asla ham SQL kullanmayalım.", IngestOrigin::AutoIngestHook),
        PragmaticVerdict::PassToUGate
    );
    assert_eq!(
        tr.extract_main_clause_polarity("Asla ham SQL kullanmayalım."),
        ClausePolarity::Negative
    );
    assert_eq!(
        tr.step0_pragmatic("Üretimde ham SQL kullanmayalım.", IngestOrigin::AutoIngestHook),
        PragmaticVerdict::PassToUGate
    );
    assert_eq!(
        tr.extract_main_clause_polarity("Üretimde ham SQL kullanmayalım."),
        ClausePolarity::Negative
    );
    assert_eq!(
        tr.step0_pragmatic("Hangi veritabanı indeksini seçelim", IngestOrigin::AutoIngestHook),
        PragmaticVerdict::DropTentative
    );
    assert_eq!(
        tr.step0_pragmatic("Redis kullanalım mı", IngestOrigin::AutoIngestHook),
        PragmaticVerdict::DropTentative
    );

    // 3. TR nominal definition heads checked BEFORE apostrophe rule + common TR verbal nouns
    //    (`depolama`, `yönlendirme`, `yenileme`, `imzalama`, `yedekleme`) stay `Affirmative`.
    for declarative in [
        "Redis'te önbellek stratejisi tembel yükleme.",
        "Veri politikası şifreli depolama.",
        "Ağ geçidi mimarisi dinamik yönlendirme.",
        "Oturum anahtarı politikası otomatik yenileme.",
        "ADR doğrulama yöntemi kriptografik imzalama.",
        "Veritabanı kurtarma planı sürekli yedekleme.",
    ] {
        assert_eq!(
            tr.extract_main_clause_polarity(declarative),
            ClausePolarity::Affirmative,
            "declarative TR nominal definition / verbal noun must stay Affirmative: {declarative}"
        );
    }

    // 4. Units: English thousands comma (`"5,000 ms"` -> 5000 ms, `"1,000,000 B"` -> 1000000 B)
    //    vs European decimal comma (`"0,5 sn"` -> 500 ms).
    assert_eq!(
        extract_canonical_unit_params("Webhook timeout is 5,000 ms."),
        vec![CanonicalUnitParam {
            base_unit: "ms",
            base_value: 5_000,
        }]
    );
    assert_eq!(
        extract_canonical_unit_params("Payload cap is 1,000,000 B."),
        vec![CanonicalUnitParam {
            base_unit: "B",
            base_value: 1_000_000,
        }]
    );
    assert_eq!(
        extract_canonical_unit_params("TTL süresi 0,5 sn olmalıdır."),
        vec![CanonicalUnitParam {
            base_unit: "ms",
            base_value: 500,
        }]
    );

    // 5. EN `"where"` tightened to auxiliary verbs: `"Where applicable, all services must enforce mTLS."` passes!
    assert_eq!(
        en.step0_pragmatic(
            "Where applicable, all services must enforce mTLS.",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::PassToUGate
    );
    assert_eq!(
        en.step0_pragmatic(
            "Where is the Redis session key stored",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::DropTentative
    );
    assert_eq!(
        en.step0_pragmatic(
            "Where should we store webhook secrets",
            IngestOrigin::AutoIngestHook
        ),
        PragmaticVerdict::DropTentative
    );

    // 6. Cross-lingual Tier-2 (`!same_lang`): sharing 1 broad tech word alone (`Redis` pool cap
    //    vs `Redis` backups) at mid-Tier-2 (`s_hat = 0.58 < 0.62`) MUST NOT collapse into `ReinforceOnly`!
    let cand_redis_tr = UGateCandidateMatch {
        uid: "DEC-REDIS-POOL".to_string(),
        rowid_id: 42,
        title: "Redis Havuz Limiti".to_string(),
        body: "Redis bağlantı havuzu en fazla 50 eşzamanlı bağlantıya izin verir.".to_string(),
        iso_code: "tr".to_string(),
        sensitivity: Sensitivity::Shareable,
        s_hat_cos: 0.58,
    };
    let unrelated_redis_route = route_ugate_against_candidates(
        "Redis snapshots are replicated daily to cold archive storage.",
        "en",
        IngestOrigin::AutoIngestHook,
        &[cand_redis_tr],
    );
    assert!(
        !matches!(unrelated_redis_route, UGateRoute::ReinforceOnly { .. }),
        "unrelated cross-lingual rules sharing 1 broad tech term at s_hat=0.58 must NOT ReinforceOnly: {unrelated_redis_route:?}"
    );
}
