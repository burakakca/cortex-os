//! Modular `LanguageProfile` epistemic U-Gate (`TrProfile`, `EnProfile`, `DefaultFallbackProfile`),
//! Step 0 sentence-level pragmatic filter (`1 -> 2 -> 3` strict order), `6` SOV/SVO main-clause
//! polarity edge rules, apostrophe-free Turkish & `-s`-protected English tech affix strippers,
//! canonical unit normalization (`5 sn == 5000 ms`, `2 MiB == 2097152 B`), and tiered `J_stem`
//! 4-way deterministic routing (`AC-02.1`, `AC-02.2`, `MF-V33-7`, `MF-V33-8`).

use crate::schema::Sensitivity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IngestOrigin {
    AutoIngestHook,
    McpTeachRule,
    CliHumanDecide,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PragmaticVerdict {
    DropTentative,
    PassToUGate,
    QuarantineProvisional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClausePolarity {
    Affirmative,
    Negative,
    MutatingRevocation,
    UnknownNeutral,
}

/// Modular U-Gate linguistic lexicon interface (`TrProfile`, `EnProfile`, and v3.4 declarative packs).
pub trait LanguageProfile: Send + Sync {
    fn iso_code(&self) -> &str;
    fn step0_pragmatic(&self, sentence: &str, origin: IngestOrigin) -> PragmaticVerdict;
    fn extract_main_clause_polarity(&self, sentence: &str) -> ClausePolarity;
    fn strip_tech_affixes(&self, token: &str) -> String;
}

pub struct TrProfile;
pub struct EnProfile;

pub struct DefaultFallbackProfile {
    iso: String,
}

impl DefaultFallbackProfile {
    pub fn new(iso: impl Into<String>) -> Self {
        Self { iso: iso.into() }
    }
}

/// Lowercase Turkish text while stripping the Unicode combining dot above (`\u{0307}`) produced
/// when Rust lowercases `'İ'` (`"İptal"` -> `"iptal"`, `"İmza"` -> `"imza"`, `"İse"` -> `"ise"`).
pub fn normalize_tr_lower(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            'İ' => out.push('i'),
            'I' => out.push('ı'),
            other => {
                for lc in other.to_lowercase() {
                    if lc != '\u{0307}' {
                        out.push(lc);
                    }
                }
            }
        }
    }
    out
}

fn tokenize_words_lower(s: &str) -> Vec<&str> {
    s.split(|c: char| !c.is_alphanumeric() && c != '\'' && c != '’' && c != '-')
        .filter(|w| !w.is_empty())
        .collect()
}

fn trim_trailing_wrappers(s: &str) -> &str {
    s.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '”' | '’' | ')' | ']' | '»')
    })
}

const TR_QUESTION_PARTICLES: &[&str] = &[
    "mı", "mi", "mu", "mü", "mıyız", "miyiz", "muyuz", "müyüz", "mısın", "misin", "musun",
    "müsün", "mısınız", "misiniz", "musunuz", "müsünüz", "mıydı", "miydi", "muydu", "müydü",
    "mıdır", "midir", "mudur", "müdür",
];

const TR_POSITIVE_SIZ_SHIELD: &[&str] = &[
    "durumsuz",
    "bağımsız",
    "kesintisiz",
    "sunucusuz",
    "kayıpsız",
    "şemasız",
    "hatasız",
    "sorunsuz",
    "beklemesiz",
    "kilitsiz",
    "aralıksız",
    "kusursuz",
];

const TR_SA_SE_NOUN_EXCLUSIONS: &[&str] = &[
    "yasa", "masa", "kasa", "kısa", "kimse", "borsa", "arsa", "tasa", "piyasa", "anayasa", "ise",
];

const TR_FINAL_MA_ME_NOUN_EXCLUSIONS: &[&str] = &[
    "şema",
    "tema",
    "küme",
    "düğme",
    "sekme",
    "ivme",
    "kademe",
    "kelime",
    "sisteme",
    "ortama",
    "kullanıma",
    "üretime",
    "belleğe",
    "diskte",
];

fn is_tr_conditional_word(word: &str) -> bool {
    let clean = word.trim_matches(|c: char| !c.is_alphanumeric());
    if clean.len() < 4 || TR_SA_SE_NOUN_EXCLUSIONS.contains(&clean) {
        return false;
    }
    if matches!(
        clean,
        "yoksa" | "varsa" | "değilse" | "olursa" | "gerekirse" | "istenirse"
    ) {
        return true;
    }
    (clean.ends_with("sa") || clean.ends_with("se"))
        && (clean.ends_with("arsa")
            || clean.ends_with("erse")
            || clean.ends_with("ırsa")
            || clean.ends_with("irse")
            || clean.ends_with("ursa")
            || clean.ends_with("ürse")
            || clean.ends_with("azsa")
            || clean.ends_with("ezse")
            || clean.ends_with("ysa")
            || clean.ends_with("yse")
            || clean.ends_with("dıysa")
            || clean.ends_with("diyse")
            || clean.ends_with("duysa")
            || clean.ends_with("düyse")
            || clean.ends_with("tıysa")
            || clean.ends_with("tiyse")
            || clean.ends_with("tuysa")
            || clean.ends_with("tüyse")
            || clean.ends_with("mışsa")
            || clean.ends_with("mişse")
            || clean.ends_with("muşsa")
            || clean.ends_with("müşse")
            || clean.ends_with("iksa")
            || clean.ends_with("ikse")
            || clean.ends_with("ıksa")
            || clean.ends_with("uksa")
            || clean.ends_with("ükse"))
}

fn is_tr_inflected_negative_verb(word: &str) -> bool {
    let clean = word.trim_matches(|c: char| !c.is_alphanumeric());
    if clean.len() < 5 || TR_POSITIVE_SIZ_SHIELD.contains(&clean) {
        return false;
    }
    // Shield gerunds (`-ması/-mesi`, `-madan/-meden`) and `m`-root progressives (`gömüyor`, `tanımlıyor`).
    if clean.ends_with("ması")
        || clean.ends_with("mesi")
        || clean.ends_with("masını")
        || clean.ends_with("mesini")
        || clean.ends_with("masına")
        || clean.ends_with("mesine")
        || clean.ends_with("masından")
        || clean.ends_with("mesinden")
        || clean.ends_with("madan")
        || clean.ends_with("meden")
        || matches!(clean, "gömüyor" | "tanımlıyor" | "dönüyor")
    {
        return false;
    }

    clean.ends_with("maz")
        || clean.ends_with("mez")
        || clean.ends_with("mamalı")
        || clean.ends_with("memeli")
        || clean.ends_with("mamalıdır")
        || clean.ends_with("memelidir")
        || clean.ends_with("mayacak")
        || clean.ends_with("meyecek")
        || clean.ends_with("mayacaktır")
        || clean.ends_with("meyecektir")
        || clean.ends_with("mıyor")
        || clean.ends_with("miyor")
        || clean.ends_with("muyor")
        || clean.ends_with("müyor")
        || clean.ends_with("madı")
        || clean.ends_with("medi")
        || clean.ends_with("mamıştır")
        || clean.ends_with("memiştir")
        || clean.ends_with("mayın")
        || clean.ends_with("meyin")
        || clean.ends_with("mayınız")
        || clean.ends_with("meyiniz")
        || clean.ends_with("masın")
        || clean.ends_with("mesin")
}

/// Edge Rule `(d)`: Split contrastive Turkish `"ise"` sentences
/// (e.g. `"Okumada Redis kullanılır, yazmada ise kullanılmaz"`) into independent propositions,
/// without splitting conditional `"eğer ... ise,"` clauses.
pub fn split_contrastive_propositions(sentence: &str) -> Vec<String> {
    let trimmed = sentence.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let lower = normalize_tr_lower(trimmed);
    // Look for `,` or `;` where the right side has `<topic> ise <predicate>` (not conditional `ise,` on left).
    for sep in [',', ';'] {
        if let Some(byte_idx_orig) = find_contrastive_ise_boundary(trimmed, &lower, sep) {
            let left = trimmed[..byte_idx_orig].trim().to_string();
            let right = trimmed[byte_idx_orig + sep.len_utf8()..].trim().to_string();
            if !left.is_empty() && !right.is_empty() {
                return vec![left, right];
            }
        }
    }
    vec![trimmed.to_string()]
}

fn find_contrastive_ise_boundary(orig: &str, lower: &str, sep: char) -> Option<usize> {
    // Only safe to slice `orig` at ASCII `,` / `;` if we match char index carefully.
    let orig_sep_indices: Vec<usize> = orig.match_indices(sep).map(|(i, _)| i).collect();
    let lower_sep_indices: Vec<usize> = lower.match_indices(sep).map(|(i, _)| i).collect();
    if orig_sep_indices.len() != lower_sep_indices.len() {
        return None;
    }
    for (pos_idx, &l_idx) in lower_sep_indices.iter().enumerate() {
        let left = lower[..l_idx].trim();
        let right = lower[l_idx + sep.len_utf8()..].trim();
        if left.starts_with("eğer ") || left.ends_with(" ise") {
            continue;
        }
        let right_words = tokenize_words_lower(right);
        // Contrastive `<topic> ise <predicate>`: `"ise"` appears after at least 1 topic word and before >= 1 predicate word.
        if let Some(ise_pos) = right_words.iter().position(|&w| w == "ise") {
            if ise_pos >= 1 && ise_pos + 1 < right_words.len() {
                return Some(orig_sep_indices[pos_idx]);
            }
        }
    }
    None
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
        let unwrapped = trim_trailing_wrappers(&lower);

        // Stage 1 (FIRST): Explicit question & tentative inquiry filter (`DROP_TENTATIVE`).
        if unwrapped.ends_with('?') {
            return PragmaticVerdict::DropTentative;
        }
        let words = tokenize_words_lower(&lower);
        if words.iter().any(|w| {
            let clean = w.trim_matches(|c: char| !c.is_alphanumeric());
            TR_QUESTION_PARTICLES.contains(&clean)
                || matches!(clean, "acaba" | "sence" | "sizce")
        }) || lower.contains("nasıl olur")
            || lower.contains("ne dersin")
            || lower.contains("ne dersiniz")
            || ascii_lower.contains("miyiz")
            || ascii_lower.contains("what if")
            || ascii_lower.contains("should we")
            || ascii_lower.contains("could we")
        {
            return PragmaticVerdict::DropTentative;
        }

        // Stage 2 (SECOND): Normative override (`PASS` -> U-Gate, overrides temporary debug adverbs).
        if lower.contains("yasak")
            || lower.contains("zorunlu")
            || lower.contains("kesinlikle")
            || words.iter().any(|w| w.trim_matches(|c: char| !c.is_alphanumeric()) == "asla")
            || lower.contains("kabul edilemez")
            || lower.contains("şarttır")
            || lower.contains("mecburi")
            || lower.contains("ihlal edilemez")
            || ascii_lower.contains("must not")
            || ascii_lower.contains("strictly forbidden")
            || ascii_lower.contains("shall not")
        {
            return PragmaticVerdict::PassToUGate;
        }

        // Stage 3 (THIRD): Temporary debugging / local experiment filter (`DROP_TENTATIVE`).
        if lower.contains("şimdilik")
            || lower.contains("geçici olarak")
            || lower.contains("test için")
            || lower.contains("deneme amaçlı")
            || lower.contains("lokalde denerken")
            || lower.contains("izole etmek için")
            || lower.contains("hata ayıklarken")
            || lower.contains("debug için")
            || lower.contains("yalnızca lokalde")
            || lower.contains("sadece testte")
            || ascii_lower.contains("for now")
            || ascii_lower.contains("temporarily")
            || ascii_lower.contains("while debugging")
            || ascii_lower.contains("quick hack")
        {
            return PragmaticVerdict::DropTentative;
        }

        PragmaticVerdict::PassToUGate
    }

    fn extract_main_clause_polarity(&self, sentence: &str) -> ClausePolarity {
        let lower = normalize_tr_lower(sentence);

        // Step A: Comma boundary analysis covering Edge Rules (b) inverted `, eğer ... yoksa.`
        // and (c) right-slice sanction `, yoksa ...` / `, aksi halde ...` (`MF-V33-7`).
        let comma_sliced = match lower.rfind(',') {
            Some(idx) => {
                let left = lower[..idx].trim();
                let right = lower[idx + 1..].trim();
                let right_starts_sanction = right
                    .strip_prefix("yoksa")
                    .is_some_and(|rest| {
                        rest.is_empty()
                            || !rest.chars().next().unwrap_or(' ').is_alphanumeric()
                    })
                    || right.starts_with("aksi halde")
                    || right.starts_with("aksi takdirde");

                let right_trimmed = right.trim_end_matches(['.', '!', '?', ';', ' ', '"', '”']);
                let right_last_word = right_trimmed
                    .split_whitespace()
                    .last()
                    .unwrap_or("");
                let right_inverted_eger = (right.starts_with("eğer ") || right.starts_with("şayet "))
                    && (right_trimmed.ends_with("yoksa")
                        || right_trimmed.ends_with("değilse")
                        || is_tr_conditional_word(right_last_word));

                let left_conditional_yoksa = left
                    .strip_suffix("yoksa")
                    .is_some_and(|head| {
                        head.is_empty()
                            || !head.chars().next_back().unwrap_or(' ').is_alphanumeric()
                    })
                    || left.starts_with("eğer ")
                    || left.starts_with("şayet ");

                if (right_starts_sanction || right_inverted_eger) && !left_conditional_yoksa {
                    left
                } else {
                    right
                }
            }
            None => lower.trim(),
        };

        // Step B: Edge Rule (a) — comma-less affixed conditional (`bulunamazsa`, `dönerse`, `olursa`, `yoksa`).
        // Cut after the last non-final conditional predicate word so subordinate negations don't taint main clause.
        let mut main_slice = comma_sliced;
        let mut last_cond_end_byte: Option<usize> = None;
        let mut sanction_left_end_byte: Option<usize> = None;
        let total_words = comma_sliced.split_whitespace().count();
        if total_words >= 2 {
            let mut word_idx = 0usize;
            let mut in_word = false;
            let mut w_start = 0usize;
            let mut prev_word = "";
            for (b_idx, ch) in comma_sliced.char_indices() {
                if !ch.is_whitespace() {
                    if !in_word {
                        in_word = true;
                        w_start = b_idx;
                    }
                } else if in_word {
                    in_word = false;
                    let w = &comma_sliced[w_start..b_idx];
                    let w_clean = w.trim_matches(|c: char| !c.is_alphanumeric());
                    let prev_is_obligation = prev_word.ends_with("malıdır")
                        || prev_word.ends_with("melidir")
                        || prev_word.ends_with("malı")
                        || prev_word.ends_with("meli")
                        || matches!(prev_word, "zorunludur" | "zorunlu" | "şarttır" | "gerekir");
                    if w_clean == "yoksa" && prev_is_obligation && !comma_sliced.starts_with("eğer ") {
                        sanction_left_end_byte = Some(w_start);
                        break;
                    }
                    if word_idx + 1 < total_words && is_tr_conditional_word(w) {
                        last_cond_end_byte = Some(b_idx);
                    }
                    prev_word = w_clean;
                    word_idx += 1;
                }
            }
        }
        if let Some(left_end) = sanction_left_end_byte {
            let candidate = comma_sliced[..left_end].trim();
            if !candidate.is_empty() {
                main_slice = candidate;
            }
        } else if let Some(cut_end) = last_cond_end_byte {
            let candidate = comma_sliced[cut_end..].trim();
            if !candidate.is_empty() {
                main_slice = candidate;
            }
        }

        // Step C: Evaluate polarity on `main_slice` with positive `-sız/-siz`, gerund, and bare `-ma/-me` shields.
        let main_words: Vec<&str> = main_slice
            .split_whitespace()
            .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric()))
            .filter(|w| !w.is_empty())
            .collect();

        // Check `MutatingRevocation` (`iptal`, `vazgeçildi`, `kaldırıldı`, `yerine` excluding `yerine getir*`).
        let has_yerine_replacement = main_words.iter().enumerate().any(|(i, &w)| {
            if w != "yerine" {
                return false;
            }
            let next = main_words.get(i + 1).copied().unwrap_or("");
            !next.starts_with("getir")
        });
        if main_slice.contains("iptal")
            || main_slice.contains("vazgeçildi")
            || main_slice.contains("vazgeçilmiştir")
            || main_slice.contains("kaldırıldı")
            || main_slice.contains("kaldırılmıştır")
            || main_slice.contains("terk edildi")
            || has_yerine_replacement
        {
            return ClausePolarity::MutatingRevocation;
        }

        // Explicit negative lexicon & inflected negative verbs (`-maz/-mez`, `-mamalı`, etc.).
        if main_slice.contains("yasak")
            || main_slice.contains("kabul edilemez")
            || main_slice.contains("izin verilmez")
            || main_words.iter().any(|&w| {
                matches!(w, "değil" | "değildir" | "yok" | "yoktur" | "asla")
                    || is_tr_inflected_negative_verb(w)
            })
        {
            return ClausePolarity::Negative;
        }

        // Edge Rule (f): Bare `-ma/-me` imperative ONLY when in clause-final predicate position (`kapatma!`, `kullanma!`).
        if let Some(&last_w) = main_words.last() {
            if last_w.len() >= 4
                && (last_w.ends_with("ma") || last_w.ends_with("me"))
                && !TR_FINAL_MA_ME_NOUN_EXCLUSIONS.contains(&last_w)
                && !TR_POSITIVE_SIZ_SHIELD.contains(&last_w)
            {
                return ClausePolarity::Negative;
            }
        }

        ClausePolarity::Affirmative
    }

    fn strip_tech_affixes(&self, token: &str) -> String {
        const TR_TECH_STEMS: &[&str] = &[
            "postgresql",
            "kubernetes",
            "prometheus",
            "serverless",
            "stateless",
            "memcached",
            "idempotency",
            "postgres",
            "rabbitmq",
            "webhook",
            "timeout",
            "endpoint",
            "payload",
            "sqlite",
            "docker",
            "socket",
            "header",
            "tenant",
            "redis",
            "kafka",
            "cache",
            "token",
            "https",
            "grpc",
            "mtls",
            "oidc",
            "oauth",
            "yaml",
            "json",
            "toml",
            "rest",
            "http",
            "cors",
            "tls",
            "aws",
            "jwt",
            "sql",
        ];
        const TR_ATTACHED_SUFFIXES: &[&str] = &[
            "te", "ta", "de", "da", "ten", "tan", "den", "dan", "le", "la", "yle", "yla",
            "in", "ın", "un", "ün", "nin", "nın", "nun", "nün", "i", "ı", "u", "ü", "yi", "yı",
            "yu", "yü", "e", "a", "ye", "ya", "ler", "lar", "lerde", "larda", "lerden", "lardan",
            "lere", "lara", "leri", "ları", "lerin", "ların", "lerle", "larla", "teki", "taki",
            "deki", "daki", "lemeye", "lamaya", "lemek", "lamak",
        ];

        let trimmed = token.trim_matches(|c: char| {
            !c.is_alphanumeric() && c != '\'' && c != '’' && c != '_' && c != '-'
        });
        let head = match trimmed.find(['\'', '’']) {
            Some(idx) => &trimmed[..idx],
            None => trimmed,
        };
        let lower = normalize_tr_lower(head.trim()).replace('ı', "i");
        let lower_tr = normalize_tr_lower(head.trim());

        for &stem in TR_TECH_STEMS {
            if lower == stem {
                return stem.to_string();
            }
            if let Some(suffix) = lower_tr.strip_prefix(stem) {
                if TR_ATTACHED_SUFFIXES.contains(&suffix) {
                    return stem.to_string();
                }
            }
            if let Some(suffix) = lower.strip_prefix(stem) {
                if TR_ATTACHED_SUFFIXES.contains(&suffix) {
                    return stem.to_string();
                }
            }
        }
        lower_tr
    }
}

fn find_en_leading_conditional_split(lower: &str) -> &str {
    // Edge Rule (e): `If A, B, or C, <main>` — find the closing comma before the main finite/imperative verb.
    let comma_positions: Vec<usize> = lower.match_indices(',').map(|(i, _)| i).collect();
    if comma_positions.is_empty() {
        return lower;
    }
    if comma_positions.len() == 1 {
        return lower[comma_positions[0] + 1..].trim();
    }

    const MAIN_STARTERS: &[&str] = &[
        "we ",
        "you ",
        "it ",
        "they ",
        "the system ",
        "the service ",
        "the server ",
        "the client ",
        "the caller ",
        "the request ",
        "services ",
        "clients ",
        "requests ",
        "queries ",
        "all ",
        "every ",
        "no ",
        "never ",
        "always ",
        "do not ",
        "don't ",
        "must ",
        "shall ",
        "reject ",
        "return ",
        "abort ",
        "deny ",
        "drop ",
        "use ",
        "fallback ",
        "retry ",
        "enforce ",
        "require ",
    ];

    for (idx_pos, &c_pos) in comma_positions.iter().enumerate() {
        let after = lower[c_pos + 1..].trim_start();
        if after.starts_with("or ") || after.starts_with("nor ") || after.starts_with("and ") {
            continue;
        }
        // Check if a subsequent comma starts `, or ` / `, and <adj>,` indicating we are still in `If A, B, or C,`
        let has_later_or_clause = comma_positions[idx_pos + 1..].iter().any(|&later_c| {
            let later_after = lower[later_c + 1..].trim_start();
            later_after.starts_with("or ") || later_after.starts_with("nor ")
        });
        if has_later_or_clause {
            continue;
        }
        if MAIN_STARTERS.iter().any(|p| after.starts_with(p)) {
            return after;
        }
    }

    let last = *comma_positions.last().unwrap();
    lower[last + 1..].trim()
}

impl LanguageProfile for EnProfile {
    fn iso_code(&self) -> &str {
        "en"
    }

    fn step0_pragmatic(&self, sentence: &str, origin: IngestOrigin) -> PragmaticVerdict {
        if !matches!(origin, IngestOrigin::AutoIngestHook) {
            return PragmaticVerdict::PassToUGate;
        }
        let lower = sentence.trim().to_ascii_lowercase();
        let unwrapped = trim_trailing_wrappers(&lower);

        // Stage 1 (FIRST): Explicit question & hypothetical inquiry (`DROP_TENTATIVE`).
        if unwrapped.ends_with('?')
            || lower.contains("what if")
            || lower.contains("should we")
            || lower.contains("could we")
            || lower.contains("must we")
            || lower.contains("can we")
            || lower.contains("can a ")
            || lower.contains("can i ")
            || lower.contains("shall we")
            || lower.contains("would we")
            || lower.contains("wonder if")
            || lower.contains("wondering if")
            || lower.contains("do you think")
            || lower.contains("how about we")
            || lower.contains("suppose we")
        {
            return PragmaticVerdict::DropTentative;
        }

        let words: Vec<&str> = lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();

        // Stage 2 (SECOND): Normative override (`PASS` -> U-Gate).
        if lower.contains("must not")
            || lower.contains("shall not")
            || lower.contains("strictly forbidden")
            || lower.contains("is forbidden")
            || lower.contains("are forbidden")
            || lower.contains("is prohibited")
            || lower.contains("are prohibited")
            || lower.contains("mandatory")
            || lower.contains("non-negotiable")
            || words.iter().any(|&w| matches!(w, "must" | "never" | "shall" | "forbidden"))
        {
            return PragmaticVerdict::PassToUGate;
        }

        // Stage 3 (THIRD): Temporary debugging / local workaround (`DROP_TENTATIVE`).
        if lower.contains("for now")
            || lower.contains("temporarily")
            || lower.contains("just to test")
            || lower.contains("quick hack")
            || lower.contains("quick workaround")
            || lower.contains("temporary workaround")
            || lower.contains("while debugging")
            || lower.contains("just for debugging")
            || lower.contains("for local testing")
        {
            return PragmaticVerdict::DropTentative;
        }

        PragmaticVerdict::PassToUGate
    }

    fn extract_main_clause_polarity(&self, sentence: &str) -> ClausePolarity {
        let lower = sentence.trim().to_ascii_lowercase();
        let main = if lower.starts_with("if ")
            || lower.starts_with("unless ")
            || lower.starts_with("when ")
            || lower.starts_with("whenever ")
            || lower.starts_with("in case ")
            || lower.starts_with("provided that ")
            || lower.starts_with("even if ")
        {
            find_en_leading_conditional_split(&lower)
        } else if let Some(idx) = lower.find(", otherwise ") {
            &lower[..idx]
        } else if let Some(idx) = lower.find("; otherwise ") {
            &lower[..idx]
        } else if let Some(idx) = (!lower.starts_with("what if ")
            && !lower.contains("wonder if ")
            && !lower.contains("wondering if "))
        .then(|| {
            lower
                .find(" if ")
                .or_else(|| lower.find(" unless "))
                .or_else(|| lower.find(" in case "))
                .or_else(|| lower.find(" provided that "))
        })
        .flatten()
        {
            &lower[..idx]
        } else {
            lower.as_str()
        };

        let main_words: Vec<&str> = main
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
            .filter(|w| !w.is_empty())
            .collect();

        if main.contains("deprecated")
            || main.contains("revoked")
            || main.contains("instead of")
            || main.contains("replaced by")
            || main.contains("superseded by")
            || main.contains("no longer used")
        {
            ClausePolarity::MutatingRevocation
        } else if main.contains("must not")
            || main.contains("shall not")
            || main.contains("should not")
            || main.contains("do not")
            || main.contains("does not")
            || main.contains("is not")
            || main.contains("are not")
            || main.contains("not allowed")
            || main.contains("not permitted")
            || main_words.iter().any(|&w| {
                matches!(
                    w,
                    "never"
                        | "forbidden"
                        | "prohibited"
                        | "disallowed"
                        | "disabled"
                        | "banned"
                        | "cannot"
                        | "can't"
                        | "mustn't"
                        | "shouldn't"
                        | "don't"
                        | "doesn't"
                        | "isn't"
                        | "aren't"
                )
            })
        {
            ClausePolarity::Negative
        } else {
            ClausePolarity::Affirmative
        }
    }

    fn strip_tech_affixes(&self, token: &str) -> String {
        pub const PROTECTED_S_STEMS: &[&str] = &[
            "redis",
            "postgres",
            "https",
            "kubernetes",
            "prometheus",
            "cors",
            "aws",
            "gcs",
            "rds",
            "sqs",
            "sns",
            "kms",
            "dns",
            "tls",
            "mtls",
            "nextjs",
            "nodejs",
            "nestjs",
            "express",
            "serverless",
            "stateless",
        ];

        let trimmed = token.trim_matches(|c: char| {
            !c.is_alphanumeric() && c != '\'' && c != '’' && c != '_' && c != '-'
        });
        let lower = trimmed.to_ascii_lowercase();
        let base = lower
            .strip_suffix("'s")
            .or_else(|| lower.strip_suffix("’s"))
            .or_else(|| lower.strip_suffix('\''))
            .or_else(|| lower.strip_suffix('’'))
            .unwrap_or(lower.as_str());

        if base.len() <= 3
            || base.ends_with("ss")
            || base.ends_with("is")
            || base.ends_with("us")
            || PROTECTED_S_STEMS.contains(&base)
        {
            return base.to_string();
        }
        if base.len() > 4 && base.ends_with("ies") {
            return format!("{}y", &base[..base.len() - 3]);
        }
        base.strip_suffix('s').unwrap_or(base).to_string()
    }
}

impl LanguageProfile for DefaultFallbackProfile {
    fn iso_code(&self) -> &str {
        &self.iso
    }

    fn step0_pragmatic(&self, _sentence: &str, origin: IngestOrigin) -> PragmaticVerdict {
        match origin {
            IngestOrigin::McpTeachRule | IngestOrigin::CliHumanDecide => {
                PragmaticVerdict::PassToUGate
            }
            IngestOrigin::AutoIngestHook => PragmaticVerdict::QuarantineProvisional,
        }
    }

    fn extract_main_clause_polarity(&self, _sentence: &str) -> ClausePolarity {
        ClausePolarity::UnknownNeutral
    }

    fn strip_tech_affixes(&self, token: &str) -> String {
        token
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .to_ascii_lowercase()
    }
}

/// Normalize a BCP-47 tag (`"tr-TR" -> "tr"`, `"en_US" -> "en"`, `"" -> "und"`) and select
/// the corresponding [`LanguageProfile`] (`DefaultFallbackProfile` for unconfigured locales).
pub fn select_language_profile(iso: &str) -> Box<dyn LanguageProfile> {
    let primary = iso
        .trim()
        .split(['-', '_'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match primary.as_str() {
        "tr" => Box::new(TrProfile),
        "en" => Box::new(EnProfile),
        "" => Box::new(DefaultFallbackProfile::new("und")),
        _ => Box::new(DefaultFallbackProfile::new(primary)),
    }
}

/// Heuristic `tr` vs `en` detector when an explicit ISO tag is omitted on local transcript text.
pub fn infer_tr_or_en_iso(sentence: &str) -> &'static str {
    if sentence
        .chars()
        .any(|c| matches!(c, 'ç' | 'Ç' | 'ğ' | 'Ğ' | 'ı' | 'İ' | 'ö' | 'Ö' | 'ş' | 'Ş' | 'ü' | 'Ü'))
    {
        return "tr";
    }
    let lower = sentence.to_ascii_lowercase();
    let tr_markers = [
        " yasak", " zorunlu", " kullanil", " olmali", " degil", " yoksa", " icin ", " veya ",
    ];
    if tr_markers.iter().any(|m| lower.contains(m)) {
        "tr"
    } else {
        "en"
    }
}

/// Split raw transcript / paragraph text into independent candidate sentences for Step 0 + U-Gate.
pub fn split_sentences_for_ingest(raw_block: &str) -> Vec<String> {
    let mut sentences = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = raw_block.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        cur.push(ch);
        let is_boundary = match ch {
            '\n' | '?' | '!' => true,
            '.' => {
                // Avoid splitting inside version numbers (`v3.3`), decimals (`0.98`), or `std::io`
                let prev_digit = i > 0 && chars[i - 1].is_ascii_digit();
                let next_digit = i + 1 < chars.len() && chars[i + 1].is_ascii_digit();
                let next_ws_or_end = i + 1 >= chars.len() || chars[i + 1].is_whitespace();
                !(prev_digit && next_digit) && next_ws_or_end
            }
            _ => false,
        };
        if is_boundary {
            let trimmed = cur.trim();
            if !trimmed.is_empty() {
                for prop in split_contrastive_propositions(trimmed) {
                    if !prop.trim().is_empty() {
                        sentences.push(prop);
                    }
                }
            }
            cur.clear();
        }
        i += 1;
    }
    let rem = cur.trim();
    if !rem.is_empty() {
        for prop in split_contrastive_propositions(rem) {
            if !prop.trim().is_empty() {
                sentences.push(prop);
            }
        }
    }
    sentences
}

// ============================================================================
// §3.3 Asymmetric E5 Normalization, Unit Canonicalization, Stem Jaccard & 4-Way U-Gate
// ============================================================================

/// Remove the `multilingual-e5-small` anisotropy floor (`0.72` -> `0.0`, `1.00` -> `1.0`):
/// `\hat{s}_{cos}(e, n_i) = max(0, (cos(v_e, v_{n_i}) - 0.72) / 0.28)`.
#[inline]
pub fn normalize_e5_anisotropic_cosine(raw_cos: f32) -> f32 {
    ((raw_cos - 0.72) / 0.28).clamp(0.0, 1.0)
}

/// Calibrate raw cosine similarity given an embedder's anisotropy baseline (`0.72` for neural E5,
/// `0.0` for zero-mean isotropic `DeterministicEmbedder`).
#[inline]
pub fn calibrate_embedder_similarity(raw_cos: f32, anisotropy_baseline: f32) -> f32 {
    let denom = (1.0 - anisotropy_baseline).max(1e-6);
    ((raw_cos - anisotropy_baseline) / denom).clamp(0.0, 1.0)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CanonicalUnitParam {
    pub base_unit: &'static str,
    pub base_value: u64,
}

/// Normalize duration and byte-size expressions (`5 sn == 5000 ms`, `2 MiB == 2097152 B`)
/// into canonical `(base_unit, base_value)` tuples (§3.3).
pub fn extract_canonical_unit_params(sentence: &str) -> Vec<CanonicalUnitParam> {
    let lower = normalize_tr_lower(sentence);
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_is_digit: Option<bool> = None;

    // Split adjacent number+unit (`"5sn"` -> `["5", "sn"]`, `"2MiB"` -> `["2", "mib"]`).
    for ch in lower.chars() {
        if ch.is_alphanumeric() {
            let is_d = ch.is_ascii_digit();
            if let Some(pd) = prev_is_digit {
                if pd != is_d && !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            cur.push(ch);
            prev_is_digit = Some(is_d);
        } else {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            prev_is_digit = None;
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    let mut out = BTreeSet::new();
    let mut i = 0usize;
    while i + 1 < tokens.len() {
        if let Ok(num) = tokens[i].parse::<u64>() {
            let u = tokens[i + 1].as_str();
            let mapped: Option<(&'static str, u64)> = match u {
                "ms" | "milisaniye" | "millisecond" | "milliseconds" => Some(("ms", num)),
                "s" | "sn" | "sec" | "secs" | "saniye" | "second" | "seconds" => {
                    Some(("ms", num.saturating_mul(1_000)))
                }
                "m" | "min" | "mins" | "dk" | "dakika" | "minute" | "minutes" => {
                    Some(("ms", num.saturating_mul(60_000)))
                }
                "h" | "hr" | "hrs" | "saat" | "hour" | "hours" => {
                    Some(("ms", num.saturating_mul(3_600_000)))
                }
                "d" | "day" | "days" | "gün" | "gun" => {
                    Some(("ms", num.saturating_mul(86_400_000)))
                }
                "b" | "byte" | "bytes" | "bayt" => Some(("B", num)),
                "kb" => Some(("B", num.saturating_mul(1_000))),
                "kib" => Some(("B", num.saturating_mul(1_024))),
                "mb" => Some(("B", num.saturating_mul(1_000_000))),
                "mib" => Some(("B", num.saturating_mul(1_048_576))),
                "gb" => Some(("B", num.saturating_mul(1_000_000_000))),
                "gib" => Some(("B", num.saturating_mul(1_073_741_824))),
                _ => None,
            };
            if let Some((base_unit, base_value)) = mapped {
                out.insert(CanonicalUnitParam {
                    base_unit,
                    base_value,
                });
                i += 2;
                continue;
            }
        }
        i += 1;
    }

    out.into_iter().collect()
}

fn canonicalize_tech_slot(stem: &str) -> Option<&'static str> {
    match stem {
        "redis" => Some("redis"),
        "postgres" | "postgresql" => Some("postgres"),
        "sqlite" | "sqlite3" => Some("sqlite"),
        "mysql" => Some("mysql"),
        "mongodb" | "mongo" => Some("mongodb"),
        "memcached" => Some("memcached"),
        "kafka" => Some("kafka"),
        "rabbitmq" => Some("rabbitmq"),
        "docker" => Some("docker"),
        "kubernetes" | "k8s" => Some("kubernetes"),
        "prometheus" => Some("prometheus"),
        "https" => Some("https"),
        "http" => Some("http"),
        "tls" => Some("tls"),
        "mtls" => Some("mtls"),
        "grpc" => Some("grpc"),
        "rest" => Some("rest"),
        "graphql" => Some("graphql"),
        "jwt" => Some("jwt"),
        "oidc" => Some("oidc"),
        "oauth" | "oauth2" => Some("oauth"),
        "cors" => Some("cors"),
        "aws" => Some("aws"),
        "gcs" => Some("gcs"),
        "rds" => Some("rds"),
        "sqs" => Some("sqs"),
        "sns" => Some("sns"),
        "kms" => Some("kms"),
        "dns" => Some("dns"),
        "webhook" => Some("webhook"),
        "cache" | "önbellek" | "onbellek" => Some("cache"),
        "sql" => Some("sql"),
        "fts5" => Some("fts5"),
        "scip" => Some("scip"),
        "uds" => Some("uds"),
        "mcp" => Some("mcp"),
        "tokio" => Some("tokio"),
        "rayon" => Some("rayon"),
        "blake3" => Some("blake3"),
        "idempotency" => Some("idempotency"),
        "timeout" => Some("timeout"),
        "ttl" => Some("ttl"),
        "wal" => Some("wal"),
        "rcu" => Some("rcu"),
        "bola" => Some("bola"),
        "rbac" => Some("rbac"),
        "nextjs" => Some("nextjs"),
        "nodejs" => Some("nodejs"),
        "nestjs" => Some("nestjs"),
        "express" => Some("express"),
        "serverless" | "sunucusuz" => Some("serverless"),
        "stateless" | "durumsuz" => Some("stateless"),
        _ => None,
    }
}

/// Extract canonical `T_tech` terms from `sentence` using `profile.strip_tech_affixes`.
pub fn extract_tech_terms(sentence: &str, profile: &dyn LanguageProfile) -> BTreeSet<String> {
    let mut tech = BTreeSet::new();
    for raw_tok in sentence.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '/' | ':')) {
        if raw_tok.is_empty() {
            continue;
        }
        let stripped = profile.strip_tech_affixes(raw_tok);
        if let Some(canon) = canonicalize_tech_slot(&stripped) {
            tech.insert(canon.to_string());
        }
    }
    tech
}

fn normalize_native_tr_stem(word: &str) -> String {
    const TR_STOPWORDS: &[&str] = &[
        "ve", "veya", "ile", "için", "bir", "bu", "şu", "her", "tüm", "olarak", "ise", "ama",
        "fakat", "ancak", "gibi", "kadar", "daha", "çok", "en",
    ];
    if TR_STOPWORDS.contains(&word) || word.len() <= 2 {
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
        if s.len() > suf.chars().count() + 3 {
            if let Some(head) = s.strip_suffix(suf) {
                s = head.to_string();
                break;
            }
        }
    }
    // Turkish consonant softening reversal (`önbelleği -> önbellek`, `anahtarı -> anahtar`)
    if let Some(head) = s.strip_suffix('ğ') {
        s = format!("{head}k");
    }
    s
}

/// Extract normalized content-word stems from `sentence` for `J_stem` Jaccard calculation.
pub fn extract_stem_set(sentence: &str, profile: &dyn LanguageProfile) -> BTreeSet<String> {
    const EN_STOPWORDS: &[&str] = &[
        "a", "an", "the", "in", "on", "at", "to", "for", "of", "with", "by", "from", "and", "or",
        "is", "are", "be", "been", "all", "every", "must", "shall", "should", "always",
    ];
    let mut stems = BTreeSet::new();
    for raw_tok in sentence.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '.' | '!' | '?' | '(' | ')' | '[' | ']' | ':' | '"' | '“' | '”')) {
        if raw_tok.is_empty() {
            continue;
        }
        let stripped = profile.strip_tech_affixes(raw_tok);
        if stripped.is_empty() || stripped.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Some(canon_tech) = canonicalize_tech_slot(&stripped) {
            stems.insert(canon_tech.to_string());
            continue;
        }
        if profile.iso_code() == "tr" {
            let tr_stem = normalize_native_tr_stem(&stripped);
            if tr_stem.chars().count() >= 3 {
                stems.insert(tr_stem);
            }
        } else if !EN_STOPWORDS.contains(&stripped.as_str()) && stripped.len() >= 3 {
            stems.insert(stripped);
        }
    }
    stems
}

/// Compute Jaccard similarity `|A ∩ B| / |A ∪ B|` (`0.0` if both empty).
pub fn jaccard_similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f32 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.union(b).count();
    if union == 0 {
        0.0
    } else {
        (inter as f32) / (union as f32)
    }
}

fn has_domain_signal(sentence: &str, stems: &BTreeSet<String>, tech: &BTreeSet<String>) -> bool {
    if !tech.is_empty() {
        return true;
    }
    if stems.len() >= 3 {
        let lower = normalize_tr_lower(sentence);
        let domain_markers = [
            "yasak", "zorunlu", "kural", "karar", "mimari", "servis", "sorgu", "veri", "veritaban",
            "oturum", "anahtar", "imza", "güvenlik", "yetki", "kiracı", "hata", "bağlantı",
            "işlem", "bellek", "dosya", "yol", "kuyruk", "sınır", "must", "never", "forbidden",
            "mandatory", "service", "query", "database", "session", "key", "auth", "payment",
            "tenant", "error", "connection", "transaction", "memory", "queue", "policy", "schema",
            "migration", "retry", "lock",
        ];
        return domain_markers.iter().any(|m| lower.contains(m));
    }
    false
}

fn unit_params_conflict(event_units: &[CanonicalUnitParam], node_units: &[CanonicalUnitParam]) -> bool {
    if event_units.is_empty() {
        return false;
    }
    // Every canonical unit stated in the incoming event must match the node's canonical unit of that dimension.
    for ev_u in event_units {
        let same_dim: Vec<&CanonicalUnitParam> = node_units
            .iter()
            .filter(|nu| nu.base_unit == ev_u.base_unit)
            .collect();
        if same_dim.is_empty() || !same_dim.iter().any(|nu| nu.base_value == ev_u.base_value) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq)]
pub struct UGateCandidateMatch {
    pub uid: String,
    pub rowid_id: i64,
    pub title: String,
    pub body: String,
    pub iso_code: String,
    pub sensitivity: Sensitivity,
    pub s_hat_cos: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UGateRoute {
    DropTentative,
    DropNoise,
    QuarantineProvisional {
        iso_code: String,
        polarity: ClausePolarity,
    },
    NoveltyQueue {
        polarity: ClausePolarity,
        max_s_hat_cos: f32,
        fills_new_tech_slot: bool,
    },
    ReinforceOnly {
        matched_uid: String,
        matched_rowid: i64,
        s_hat_cos: f32,
        j_stem: f32,
    },
    MutationQueue {
        target_uid: String,
        s_hat_cos: f32,
        j_stem: f32,
        reason: String,
    },
}

/// Deterministic 4-way U-Gate router (§3.3, `AC-02.1`, `AC-02.2`).
pub fn route_ugate_against_candidates(
    sentence: &str,
    iso_code: &str,
    origin: IngestOrigin,
    top_candidates: &[UGateCandidateMatch],
) -> UGateRoute {
    let profile = select_language_profile(iso_code);
    match profile.step0_pragmatic(sentence, origin) {
        PragmaticVerdict::DropTentative => return UGateRoute::DropTentative,
        PragmaticVerdict::QuarantineProvisional => {
            return UGateRoute::QuarantineProvisional {
                iso_code: profile.iso_code().to_string(),
                polarity: profile.extract_main_clause_polarity(sentence),
            };
        }
        PragmaticVerdict::PassToUGate => {}
    }

    let event_polarity = profile.extract_main_clause_polarity(sentence);
    let event_tech = extract_tech_terms(sentence, profile.as_ref());
    let event_stems = extract_stem_set(sentence, profile.as_ref());
    let event_units = extract_canonical_unit_params(sentence);

    if !has_domain_signal(sentence, &event_stems, &event_tech) {
        return UGateRoute::DropNoise;
    }

    let max_s_hat = top_candidates
        .iter()
        .fold(0.0f32, |m, c| m.max(c.s_hat_cos));

    let mut existing_tech_union = BTreeSet::new();
    for cand in top_candidates.iter().take(5) {
        let cand_prof = select_language_profile(&cand.iso_code);
        let combined = format!("{}. {}", cand.title, cand.body);
        existing_tech_union.extend(extract_tech_terms(&combined, cand_prof.as_ref()));
    }
    let fills_new_tech_slot = !event_tech.is_empty() && !event_tech.is_subset(&existing_tech_union);

    if top_candidates.is_empty()
        || max_s_hat < 0.35
        || (max_s_hat < 0.45 && fills_new_tech_slot)
    {
        return UGateRoute::NoveltyQueue {
            polarity: event_polarity,
            max_s_hat_cos: max_s_hat,
            fills_new_tech_slot,
        };
    }

    // Evaluate top-5 candidates for `REINFORCE_ONLY` vs `MUTATION_QUEUE`.
    let mut best_cand: Option<(&UGateCandidateMatch, f32, String)> = None;

    for cand in top_candidates.iter().take(5) {
        let cand_prof = select_language_profile(&cand.iso_code);
        let cand_text = format!("{}. {}", cand.title, cand.body);
        let cand_polarity = cand_prof.extract_main_clause_polarity(&cand.body);
        let cand_tech = extract_tech_terms(&cand_text, cand_prof.as_ref());
        let cand_stems = extract_stem_set(&cand_text, cand_prof.as_ref());
        let cand_units = extract_canonical_unit_params(&cand_text);

        let j_stem = jaccard_similarity(&event_stems, &cand_stems);
        let shared_tech_count = event_tech.intersection(&cand_tech).count();
        let same_lang = profile.iso_code() == cand_prof.iso_code();

        let polarity_matches = event_polarity != ClausePolarity::MutatingRevocation
            && cand_polarity != ClausePolarity::MutatingRevocation
            && event_polarity == cand_polarity;

        let tech_subset = event_tech.is_subset(&cand_tech);
        let units_conflict = unit_params_conflict(&event_units, &cand_units);

        let tiered_j_ok = if cand.s_hat_cos >= 0.72 {
            if same_lang {
                j_stem >= 0.25
            } else {
                shared_tech_count >= 1
            }
        } else if cand.s_hat_cos >= 0.55 {
            j_stem >= 0.45
        } else {
            false
        };

        if polarity_matches && tech_subset && !units_conflict && tiered_j_ok {
            return UGateRoute::ReinforceOnly {
                matched_uid: cand.uid.clone(),
                matched_rowid: cand.rowid_id,
                s_hat_cos: cand.s_hat_cos,
                j_stem,
            };
        }

        let reason = if !polarity_matches {
            format!("polarity_conflict({event_polarity:?} vs {cand_polarity:?})")
        } else if !tech_subset {
            "tech_slot_swap_or_expansion".to_string()
        } else if units_conflict {
            "canonical_unit_parameter_change".to_string()
        } else {
            format!("insufficient_j_stem({j_stem:.3})")
        };

        match &best_cand {
            Some((prev, _, _)) if prev.s_hat_cos >= cand.s_hat_cos => {}
            _ => best_cand = Some((cand, j_stem, reason)),
        }
    }

    let (top, top_j, reason) = best_cand.expect("non-empty candidates");
    UGateRoute::MutationQueue {
        target_uid: top.uid.clone(),
        s_hat_cos: top.s_hat_cos,
        j_stem: top_j,
        reason,
    }
}
