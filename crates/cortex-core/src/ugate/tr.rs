//! Turkish [`LanguageProfile`] (`TrProfile`): Step 0 pragmatic filter, SOV conditional/sanction/
//! comma clause isolation, 1st/2nd/3rd person & plural negative verb detection with `m`-stem
//! progressive shields, structural `-ma/-me` verbal-noun vs. imperative disambiguation,
//! apostrophe-free tech affix stripping, and native Turkish stemming.

use super::{
    ClausePolarity, IngestOrigin, LanguageProfile, PragmaticVerdict, normalize_tr_lower,
    tokenize_words_lower, trim_trailing_wrappers,
};

pub struct TrProfile;

const TR_QUESTION_PARTICLES: &[&str] = &[
    "mı", "mi", "mu", "mü", "mıyız", "miyiz", "muyuz", "müyüz", "mısın", "misin", "musun",
    "müsün", "mısınız", "misiniz", "musunuz", "müsünüz", "mıydı", "miydi", "muydu", "müydü",
    "mıdır", "midir", "mudur", "müdür",
];

const TR_POSITIVE_SIZ_SHIELD: &[&str] = &[
    "durumsuz", "bağımsız", "kesintisiz", "sunucusuz", "kayıpsız", "şemasız", "hatasız",
    "sorunsuz", "beklemesiz", "kilitsiz", "aralıksız", "kusursuz",
];

const TR_SA_SE_NOUN_EXCLUSIONS: &[&str] = &[
    "yasa", "masa", "kasa", "kısa", "kimse", "borsa", "arsa", "tasa", "piyasa", "anayasa", "ise",
];

/// Pure non-verb nouns and dative `-m+a/e` nouns ending in `-ma/-me`: always `Affirmative`.
const TR_PURE_NON_VERB_MA_ME_NOUNS: &[&str] = &[
    "şema", "sema", "tema", "küme", "kume", "düğme", "sekme", "ivme", "kademe", "kelime",
    "algoritma", "yama", "karma", "firma", "forma", "malzeme", "sisteme", "ortama", "kullanıma",
    "üretime", "oturuma", "yazılıma", "dağıtıma", "kuruluma", "sürüme", "erişime", "yönetime",
    "denetime", "çözüme", "bölüme", "birime", "duruma", "konuma", "adıma", "kapsama", "donanıma",
];

/// Engineering verbal nouns (`-mA` isim-fiil): `Affirmative` in declarative mode/strategy clauses,
/// `Negative` with explicit imperative cues (`!`, `"sakın"`, postposed adverb) or verbal arguments.
const TR_VERBAL_NOUN_MA_ME_EXCLUSIONS: &[&str] = &[
    "okuma", "yazma", "arama", "tarama", "doğrulama", "dogrulama", "şifreleme", "sifreleme",
    "önbellekleme", "onbellekleme", "yapılandırma", "yapilandirma", "yetkilendirme", "kodlama",
    "çözümleme", "cozumleme", "sıralama", "siralama", "filtreleme", "izleme", "güncelleme",
    "guncelleme", "kısıtlama", "kisitlama", "saklama", "sıkıştırma", "sikistirma", "eşleme",
    "esleme", "damgalama", "uygulama", "tasarlama", "yükleme", "yukleme", "işleme", "isleme",
    "silme", "ekleme", "dönüştürme", "donusturme", "başlatma", "baslatma", "kapatma", "kilitleme",
    "planlama", "dağıtma", "dagitma", "loglama", "temizleme", "ölçekleme", "olcekleme", "paylaşma",
    "kopyalama", "taşıma", "çalıştırma", "değiştirme", "depolama", "yönlendirme", "yonlendirme",
    "yenileme", "imzalama", "yedekleme",
];

/// Positive `m`-stem verbs whose progressive `-(I)yor` form ends in `-mıyor/-miyor/-muyor/-müyor`.
const TR_POSITIVE_M_STEM_PROGRESSIVE_PREFIXES: &[&str] = &[
    "umuyor", "emiyor", "gömüyor", "gomuyor", "tanımlıyor", "tanimliyor", "yumuyor",
];

const TR_NOMINAL_DEFINITION_HEADS: &[&str] = &[
    "strateji", "stratejisi", "model", "modeli", "kip", "kipi", "politika", "politikası",
    "politikasi", "amaç", "amacı", "amaci", "yöntem", "yöntemi", "yaklaşım", "yaklaşımı",
    "davranış", "davranışı", "tür", "türü", "mod", "modu", "desen", "deseni", "hedef", "hedefi",
    "ilke", "ilkesi", "prensip", "prensibi", "mimari", "mimarisi", "yönetim", "yönetimi",
    "yonetim", "yonetimi", "süreç", "süreci",
];

const TR_PREVERBAL_IMPERATIVE_ADVERBS: &[&str] = &[
    "sakın", "sakin", "lütfen", "lutfen", "doğrudan", "dogrudan", "direkt", "elle", "manuel",
    "yeniden", "tekrar", "rastgele", "sessizce", "onaysız", "doğrulanmadan", "kontrolsüz",
    "şifresiz", "yetkisiz",
];

const TR_POSTPOSED_IMPERATIVE_ADVERBS: &[&str] = &[
    "kesinlikle", "asla", "sakın", "sakin", "lütfen", "lutfen", "artık", "artik", "burada", "hiç",
    "hic",
];

const TR_NEG_VERB_SUFFIXES: &[&str] = &[
    "maz", "mez", "mayız", "meyiz", "mayiz", "mazsın", "mezsin", "mazsin", "mazsınız", "mezsiniz",
    "mazsiniz", "mazlar", "mezler", "mamalı", "memeli", "mamali", "mamalıdır", "memelidir",
    "mamalidir", "mamalıyız", "memeliyiz", "mamaliyiz", "mamalıyım", "memeliyim", "mamalısın",
    "memelisin", "mamalısınız", "memelisiniz", "mamalılar", "memeliler", "mayacak", "meyecek",
    "mayacaktır", "meyecektir", "mayacağız", "meyeceğiz", "mayacagiz", "meyecegiz", "mayacağım",
    "meyeceğim", "mayacaksın", "meyeceksin", "mayacaksınız", "meyeceksiniz", "mayacaklar",
    "meyecekler", "mıyor", "miyor", "muyor", "müyor", "mıyoruz", "miyoruz", "muyoruz", "müyoruz",
    "mıyorum", "miyorum", "muyorum", "müyorum", "mıyorsun", "miyorsun", "muyorsun", "müyorsun",
    "mıyorsunuz", "miyorsunuz", "muyorsunuz", "müyorsunuz", "mıyorlar", "miyorlar", "muyorlar",
    "müyorlar", "madı", "medi", "madi", "madık", "medik", "madik", "madım", "medim", "madın",
    "medin", "madınız", "mediniz", "madılar", "mediler", "mamıştır", "memiştir", "mamışız",
    "memişiz", "mamışlar", "memişler", "mayın", "meyin", "mayınız", "meyiniz", "masın", "mesin",
    "masin", "masınlar", "mesinler", "mayalım", "meyelim", "mayalim",
];

const TR_TECH_STEMS: &[&str] = &[
    "postgresql", "kubernetes", "prometheus", "serverless", "stateless", "memcached",
    "idempotency", "postgres", "rabbitmq", "mongodb", "graphql", "webhook", "timeout", "endpoint",
    "payload", "express", "sqlite3", "sqlite", "docker", "socket", "header", "tenant", "blake3",
    "nextjs", "nodejs", "nestjs", "oauth2", "redis", "kafka", "cache", "token", "https", "mysql",
    "mongo", "tokio", "rayon", "oauth", "grpc", "mtls", "oidc", "yaml", "json", "toml", "rest",
    "http", "cors", "fts5", "scip", "bola", "rbac", "tls", "aws", "gcs", "rds", "sqs", "sns",
    "kms", "dns", "jwt", "sql", "wal", "rcu", "ttl", "uds", "mcp", "k8s", "api", "pii", "iam",
];

const TR_ATTACHED_SUFFIXES: &[&str] = &[
    "te", "ta", "de", "da", "ten", "tan", "den", "dan", "le", "la", "yle", "yla", "in", "ın", "un",
    "ün", "nin", "nın", "nun", "nün", "i", "ı", "u", "ü", "yi", "yı", "yu", "yü", "e", "a", "ye",
    "ya", "ler", "lar", "lerde", "larda", "lerden", "lardan", "lere", "lara", "leri", "ları",
    "lerin", "ların", "lerle", "larla", "teki", "taki", "deki", "daki", "lamaya", "lemek", "lamak",
    "leme", "lama", "imiz", "ımız", "umuz", "ümüz", "ini", "ını", "unu", "ünü", "inde", "ında",
    "inden", "ından", "sız", "siz", "suz", "süz", "tır", "tir", "tur", "tür", "dır", "dir", "dur",
    "dür", "si", "sı", "su", "sü", "sini", "sını", "sinde", "sında",
];

fn is_tr_conditional_word(word: &str) -> bool {
    let clean = word.trim_matches(|c: char| !c.is_alphanumeric());
    if clean.chars().count() < 4 || TR_SA_SE_NOUN_EXCLUSIONS.contains(&clean) {
        return false;
    }
    if matches!(clean, "yoksa" | "varsa" | "değilse" | "degilse" | "olursa" | "gerekirse" | "istenirse") {
        return true;
    }
    const COND_ENDINGS: &[&str] = &[
        "arsa", "erse", "ırsa", "irse", "ursa", "ürse", "azsa", "ezse", "ysa", "yse", "dıysa",
        "diyse", "duysa", "düyse", "tıysa", "tiyse", "tuysa", "tüyse", "mışsa", "mişse", "muşsa",
        "müşse", "iksa", "ikse", "ıksa", "uksa", "ükse",
    ];
    (clean.ends_with("sa") || clean.ends_with("se")) && COND_ENDINGS.iter().any(|e| clean.ends_with(e))
}

fn is_tr_inflected_negative_verb(word: &str) -> bool {
    let clean = word.trim_matches(|c: char| !c.is_alphanumeric());
    if clean.chars().count() < 5 || TR_POSITIVE_SIZ_SHIELD.contains(&clean) {
        return false;
    }
    const GERUND_SHIELDS: &[&str] = &[
        "ması", "mesi", "masını", "mesini", "masına", "mesine", "masından", "mesinden", "madan", "meden",
    ];
    if GERUND_SHIELDS.iter().any(|s| clean.ends_with(s))
        || matches!(clean, "beklenmedik" | "istenmedik" | "umulmadık")
        || TR_POSITIVE_M_STEM_PROGRESSIVE_PREFIXES.iter().any(|p| clean.starts_with(p))
    {
        return false;
    }
    TR_NEG_VERB_SUFFIXES.iter().any(|s| clean.ends_with(s))
}

fn has_tr_imperative_verbal_context(raw_prev: &[&str], clean_prev: &[&str]) -> bool {
    if clean_prev.is_empty() {
        return false;
    }
    if clean_prev.iter().any(|w| TR_PREVERBAL_IMPERATIVE_ADVERBS.contains(w)) {
        return true;
    }
    // Check declarative nominal definition heads (`stratejisi`, `politikası`, `modeli`, ...)
    // BEFORE apostrophe/locative cues so `"Redis'te önbellek stratejisi tembel yükleme."`
    // stays `Affirmative`!
    if clean_prev.iter().any(|w| TR_NOMINAL_DEFINITION_HEADS.contains(w)) {
        return false;
    }
    const ACC_ENDINGS: &[&str] = &[
        "sını", "sini", "sunu", "sünü", "larını", "lerini", "ğını", "ğini", "ğunu", "ğünü", "yı", "yi", "yu", "yü",
    ];
    for (&raw_w, &clean_w) in raw_prev.iter().zip(clean_prev.iter()) {
        if let Some(pos) = raw_w.find(['\'', '’']) {
            let tail_start = pos + raw_w[pos..].chars().next().map_or(1, char::len_utf8);
            let tail = raw_w[tail_start..].trim_end_matches(|c: char| !c.is_alphanumeric());
            if matches!(tail, "i" | "ı" | "u" | "ü" | "yi" | "yı" | "yu" | "yü" | "ni" | "nı" | "da" | "de" | "ta" | "te" | "dan" | "den" | "tan" | "ten" | "ya" | "ye") {
                return true;
            }
        }
        if clean_w.chars().count() >= 5 && ACC_ENDINGS.iter().any(|e| clean_w.ends_with(e)) {
            return true;
        }
    }
    const OBLIQUE_ENDINGS: &[&str] = &["dan", "den", "tan", "ten", "nda", "nde", "ta", "ına", "ine", "una", "üne"];
    const NON_LOCATIVE_TE_NOUNS: &[&str] = &["kapasite", "kalite", "aktivite", "ünite", "komite", "liste"];
    clean_prev.iter().any(|&w| {
        w.chars().count() >= 5
            && (OBLIQUE_ENDINGS.iter().any(|e| w.ends_with(e))
                || (w.ends_with("te") && !NON_LOCATIVE_TE_NOUNS.contains(&w))
                || (w.ends_with("da") && w != "sadece")
                || (w.ends_with("de") && !matches!(w, "sadece" | "madde" | "yüzde"))
                || matches!(w, "diske" | "günlüğe" | "belleğe" | "ağa" | "üzerine"))
    })
}

fn is_bare_ma_me_negative_predicate(slice: &str) -> bool {
    let raw_words: Vec<&str> = slice.split_whitespace().collect();
    let clean_words: Vec<&str> = raw_words
        .iter()
        .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric()))
        .filter(|w| !w.is_empty())
        .collect();
    if clean_words.is_empty() {
        return false;
    }
    let (cand_idx, inverted) = if clean_words.len() >= 2
        && TR_POSTPOSED_IMPERATIVE_ADVERBS.contains(clean_words.last().unwrap())
    {
        (clean_words.len() - 2, true)
    } else {
        (clean_words.len() - 1, false)
    };
    let cand = clean_words[cand_idx];
    if cand.chars().count() < 4
        || !(cand.ends_with("ma") || cand.ends_with("me"))
        || TR_POSITIVE_SIZ_SHIELD.contains(&cand)
        || TR_PURE_NON_VERB_MA_ME_NOUNS.contains(&cand)
    {
        return false;
    }
    if !TR_VERBAL_NOUN_MA_ME_EXCLUSIONS.contains(&cand)
        || inverted
        || trim_trailing_wrappers(slice).ends_with('!')
        || clean_words.contains(&"sakın")
        || clean_words.contains(&"sakin")
    {
        return true;
    }
    let raw_prev: Vec<&str> = raw_words
        .into_iter()
        .filter(|w| !w.trim_matches(|c: char| !c.is_alphanumeric()).is_empty())
        .take(cand_idx)
        .collect();
    has_tr_imperative_verbal_context(&raw_prev, &clean_words[..cand_idx])
}

fn slice_tr_comma_main_clause(lower: &str) -> (&str, Option<&str>) {
    let Some(idx) = lower.rfind(',') else {
        return (lower.trim(), None);
    };
    let left = lower[..idx].trim();
    let right = lower[idx + 1..].trim();
    let right_sanction = right
        .strip_prefix("yoksa")
        .is_some_and(|r| r.is_empty() || !r.chars().next().unwrap_or(' ').is_alphanumeric())
        || right.starts_with("aksi halde")
        || right.starts_with("aksi takdirde");
    let right_trimmed = right.trim_end_matches(['.', '!', '?', ';', ' ', '"', '”']);
    let right_last = right_trimmed.split_whitespace().last().unwrap_or("");
    let right_inverted_eger = ["eğer ", "eger ", "şayet ", "sayet "].iter().any(|p| right.starts_with(p))
        && (right_trimmed.ends_with("yoksa") || right_trimmed.ends_with("değilse") || right_trimmed.ends_with("degilse") || is_tr_conditional_word(right_last));
    let left_last = left.trim_end_matches(['.', '!', '?', ';', ' ', '"', '”']).split_whitespace().last().unwrap_or("").trim_matches(|c: char| !c.is_alphanumeric());
    let left_cond = matches!(left_last, "yoksa" | "varsa" | "değilse" | "degilse" | "ise")
        || is_tr_conditional_word(left_last)
        || ["eğer ", "eger ", "şayet ", "sayet "].iter().any(|p| left.starts_with(p));

    if (right_sanction || right_inverted_eger) && !left_cond { return (left, None); }
    if left_cond { return (right, None); }
    let right_words = tokenize_words_lower(right);
    if let Some(ise_pos) = right_words.iter().position(|&w| w == "ise") && ise_pos >= 1 && ise_pos + 1 < right_words.len() {
        return (right, None);
    }
    (lower.trim(), Some(left))
}

fn isolate_tr_commaless_main_slice(comma_sliced: &str) -> &str {
    let total_words = comma_sliced.split_whitespace().count();
    if total_words < 2 { return comma_sliced; }
    let (mut word_idx, mut in_word, mut w_start, mut prev_word) = (0usize, false, 0usize, "");
    let mut last_cond_end: Option<usize> = None;
    for (b_idx, ch) in comma_sliced.char_indices() {
        if !ch.is_whitespace() {
            if !in_word { in_word = true; w_start = b_idx; }
        } else if in_word {
            in_word = false;
            let w = &comma_sliced[w_start..b_idx];
            let w_clean = w.trim_matches(|c: char| !c.is_alphanumeric());
            let prev_ob = ["malıdır", "melidir", "malı", "meli"].iter().any(|s| prev_word.ends_with(s))
                || matches!(prev_word, "zorunludur" | "zorunlu" | "şarttır" | "gerekir");
            if w_clean == "yoksa" && prev_ob && !comma_sliced.starts_with("eğer ") && !comma_sliced.starts_with("eger ") {
                let cand = comma_sliced[..w_start].trim();
                return if cand.is_empty() { comma_sliced } else { cand };
            }
            if word_idx + 1 < total_words && is_tr_conditional_word(w) { last_cond_end = Some(b_idx); }
            prev_word = w_clean;
            word_idx += 1;
        }
    }
    last_cond_end.and_then(|c| { let s = comma_sliced[c..].trim(); (!s.is_empty()).then_some(s) }).unwrap_or(comma_sliced)
}

impl LanguageProfile for TrProfile {
    fn iso_code(&self) -> &str {
        "tr"
    }

    fn step0_pragmatic(&self, sentence: &str, origin: IngestOrigin) -> PragmaticVerdict {
        if !matches!(origin, IngestOrigin::AutoIngestHook) {
            return PragmaticVerdict::PassToUGate;
        }
        let lower = normalize_tr_lower(sentence);
        let ascii_lower = sentence.to_ascii_lowercase();
        if trim_trailing_wrappers(&lower).ends_with('?') {
            return PragmaticVerdict::DropTentative;
        }
        let clean_words: Vec<&str> = tokenize_words_lower(&lower)
            .into_iter()
            .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric()))
            .filter(|w| !w.is_empty())
            .collect();

        const TR_WH_STARTERS: &[&str] = &[
            "neden", "niçin", "nicin", "niye", "hangi", "kim", "nerede", "nereye", "nereden",
            "kaç", "kac",
        ];
        const TR_Q_PHRASES: &[&str] = &["nasıl olur", "ne dersin", "ne dersiniz", "ne zaman"];
        const STAGE2_WORDS: &[&str] = &[
            "yasak", "yasaktır", "yasaktir", "yasaklanır", "yasaklanmıştır", "yasaklanmalıdır",
            "zorunlu", "zorunludur", "kesinlikle", "asla", "şarttır", "sarttir", "mecburi",
            "mecburidir",
        ];
        const STAGE2_DEONTIC_ENDINGS: &[&str] =
            &["maz", "mez", "mamalı", "memeli", "mamalıdır", "memelidir"];
        let has_deontic_neg = clean_words.last().is_some_and(|&w| {
            is_tr_inflected_negative_verb(w) && STAGE2_DEONTIC_ENDINGS.iter().any(|e| w.ends_with(e))
        });
        let has_stage2_normative = clean_words.iter().any(|w| STAGE2_WORDS.contains(w))
            || has_deontic_neg
            || lower.contains("kabul edilemez")
            || lower.contains("ihlal edilemez")
            || ["must not", "strictly forbidden", "shall not"]
                .iter()
                .any(|p| ascii_lower.contains(p));

        let first_wh = clean_words
            .first()
            .is_some_and(|w| TR_WH_STARTERS.contains(w));
        let last_word = clean_words.last().copied().unwrap_or("");
        let last_is_neg_optative = last_word.chars().count() >= 7
            && (last_word.ends_with("mayalım")
                || last_word.ends_with("meyelim")
                || last_word.ends_with("mayalim"));
        // Tentative positive optative (`-alım/-elim`) drops in Stage 1 ONLY when no Stage-2
        // normative prohibition is present (so `"Asla ham SQL kullanmayalım."` passes to Stage 2!).
        let last_tentative_optative = !has_stage2_normative
            && !last_is_neg_optative
            && last_word.chars().count() >= 5
            && (last_word.ends_with("alım") || last_word.ends_with("elim"));

        if first_wh
            || last_tentative_optative
            || clean_words.iter().any(|&w| {
                TR_QUESTION_PARTICLES.contains(&w)
                    || matches!(w, "acaba" | "sence" | "sizce" | "kaç" | "kac")
            })
            || TR_Q_PHRASES.iter().any(|p| lower.contains(p))
            || ["miyiz", "what if", "should we", "could we"]
                .iter()
                .any(|p| ascii_lower.contains(p))
        {
            return PragmaticVerdict::DropTentative;
        }

        if has_stage2_normative || last_is_neg_optative {
            return PragmaticVerdict::PassToUGate;
        }

        const TR_DEBUG_MARKERS: &[&str] = &[
            "şimdilik", "simdilik", "geçici olarak", "gecici olarak", "test için", "test icin",
            "deneme amaçlı", "lokalde denerken", "izole etmek için", "hata ayıklarken",
            "debug için", "yalnızca lokalde", "sadece testte",
        ];
        if TR_DEBUG_MARKERS.iter().any(|m| lower.contains(m))
            || ["for now", "temporarily", "while debugging", "quick hack"]
                .iter()
                .any(|p| ascii_lower.contains(p))
        {
            return PragmaticVerdict::DropTentative;
        }

        const TR_HEDGE_WORDS: &[&str] = &[
            "belki", "galiba", "sanırım", "sanirim", "herhalde", "muhtemelen", "olabilir",
            "belirsiz", "kararsız", "bence", "değişebilir", "düşünülebilir",
        ];
        const TR_HEDGE_PHRASES: &[&str] = &[
            "emin değilim", "net değil", "kesin değil", "gibi görünüyor", "duruma göre",
        ];
        if clean_words.iter().any(|w| TR_HEDGE_WORDS.contains(w))
            || TR_HEDGE_PHRASES.iter().any(|p| lower.contains(p))
        {
            return PragmaticVerdict::QuarantineProvisional;
        }
        PragmaticVerdict::PassToUGate
    }

    fn extract_main_clause_polarity(&self, sentence: &str) -> ClausePolarity {
        let lower = normalize_tr_lower(sentence);
        let (comma_sliced, preserved_left_opt) = slice_tr_comma_main_clause(&lower);
        let main_slice = isolate_tr_commaless_main_slice(comma_sliced);

        let main_words: Vec<&str> = main_slice
            .split_whitespace()
            .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric()))
            .filter(|w| !w.is_empty())
            .collect();

        let has_yerine_replacement = main_words.iter().enumerate().any(|(i, &w)| {
            w == "yerine" && !main_words.get(i + 1).copied().unwrap_or("").starts_with("getir")
        });
        const REVOCATION_MARKERS: &[&str] = &[
            "iptal", "vazgeçildi", "vazgecildi", "vazgeçilmiştir", "kaldırıldı", "kaldirildi",
            "kaldırılmıştır", "terk edildi",
        ];
        if has_yerine_replacement || REVOCATION_MARKERS.iter().any(|m| main_slice.contains(m)) {
            return ClausePolarity::MutatingRevocation;
        }

        const NEG_PHRASES: &[&str] = &[
            "kabul edilemez", "izin verilmez", "izin vermiyoruz", "izin vermeyiz",
        ];
        const NEG_WORDS: &[&str] = &[
            "yasak", "yasaktır", "yasaktir", "yasaklanır", "yasaklanmıştır", "yasaklanmalıdır",
            "yasaklandı", "yasakladık", "değil", "degil", "değildir", "degildir", "yok", "yoktur",
            "asla",
        ];
        if NEG_PHRASES.iter().any(|p| main_slice.contains(p))
            || main_words
                .iter()
                .any(|&w| NEG_WORDS.contains(&w) || is_tr_inflected_negative_verb(w))
        {
            return ClausePolarity::Negative;
        }

        if is_bare_ma_me_negative_predicate(main_slice)
            || preserved_left_opt.is_some_and(is_bare_ma_me_negative_predicate)
        {
            return ClausePolarity::Negative;
        }
        ClausePolarity::Affirmative
    }

    fn strip_tech_affixes(&self, token: &str) -> String {
        let trimmed = token.trim_matches(|c: char| {
            !c.is_alphanumeric() && c != '\'' && c != '’' && c != '_' && c != '-'
        });
        let has_apostrophe = trimmed.contains(['\'', '’']);
        let head = match trimmed.find(['\'', '’']) {
            Some(idx) => trimmed[..idx].trim(),
            None => trimmed.trim(),
        };
        let is_ascii_foreign = !head.is_empty()
            && head.is_ascii()
            && head.chars().any(|c| c.is_ascii_uppercase())
            && (has_apostrophe || head.chars().filter(|c| c.is_ascii_alphabetic()).all(|c| c.is_ascii_uppercase()));
        let lower_tr = if is_ascii_foreign { head.to_ascii_lowercase() } else { normalize_tr_lower(head) };
        let lower_ascii_i = lower_tr.replace('ı', "i");

        for &stem in TR_TECH_STEMS {
            if lower_ascii_i == stem
                || lower_tr.strip_prefix(stem).is_some_and(|s| TR_ATTACHED_SUFFIXES.contains(&s))
                || lower_ascii_i.strip_prefix(stem).is_some_and(|s| TR_ATTACHED_SUFFIXES.contains(&s))
            {
                return stem.to_string();
            }
        }
        lower_tr
    }
}

pub(crate) fn normalize_native_tr_stem(word: &str) -> String {
    const TR_STOPWORDS: &[&str] = &[
        "ve", "veya", "ile", "için", "bir", "bu", "şu", "her", "tüm", "olarak", "ise", "ama",
        "fakat", "ancak", "gibi", "kadar", "daha", "çok", "en",
    ];
    if TR_STOPWORDS.contains(&word) || word.chars().count() <= 2 {
        return String::new();
    }
    let mut s = word.to_string();
    for suf in [
        "larında", "lerinde", "lardan", "lerden", "larda", "lerde", "ların", "lerin", "ları",
        "leri", "lar", "ler", "ından", "inden", "undan", "ünden", "ında", "inde", "unda", "ünde",
        "dan", "den", "tan", "ten", "nın", "nin", "nun", "nün", "da", "de", "ta", "te",
        "malıdır", "melidir", "malı", "meli", "dır", "dir", "dur", "dür", "tır", "tir", "tur",
        "tür", "ılır", "ilir", "ulur", "ülür", "nır", "nir", "nur", "nür",
    ] {
        if s.chars().count() > suf.chars().count() + 3
            && let Some(head) = s.strip_suffix(suf)
        {
            s = head.to_string();
            break;
        }
    }
    if let Some(head) = s.strip_suffix('ğ') {
        s = format!("{head}k");
    }
    s
}
