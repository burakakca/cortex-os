//! Modular `LanguageProfile` epistemic U-Gate (`TrProfile`, `EnProfile`, `DefaultFallbackProfile`),
//! Step 0 sentence-level pragmatic filter (`1 -> 2 -> 3 -> 4` strict order), SOV/SVO main-clause
//! polarity rules, apostrophe-free Turkish & `-s`-protected English tech affix strippers,
//! decimal-aware canonical unit normalization, transcript pre-filtering, and tiered `J_stem`
//! 4-way deterministic routing (`AC-02.1`, `AC-02.2`, `MF-V33-7`, `MF-V33-8`).

pub mod en;
pub mod route;
pub mod tr;
pub mod units;

#[cfg(test)]
mod tests;

pub use en::EnProfile;
pub use route::{
    UGateCandidateMatch, UGateRoute, calibrate_embedder_similarity, extract_stem_set,
    extract_tech_terms, jaccard_similarity, normalize_e5_anisotropic_cosine,
    route_ugate_against_candidates,
};
pub use tr::TrProfile;
pub use units::{CanonicalUnitParam, extract_canonical_unit_params};

use crate::gemini_transcript::GeminiMessageRole;
use serde::{Deserialize, Serialize};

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

/// Modular U-Gate linguistic lexicon interface (`TrProfile`, `EnProfile`, and declarative packs).
pub trait LanguageProfile: Send + Sync {
    fn iso_code(&self) -> &str;
    fn step0_pragmatic(&self, sentence: &str, origin: IngestOrigin) -> PragmaticVerdict;
    fn extract_main_clause_polarity(&self, sentence: &str) -> ClausePolarity;
    fn strip_tech_affixes(&self, token: &str) -> String;
}

pub struct DefaultFallbackProfile {
    iso: String,
}

impl DefaultFallbackProfile {
    pub fn new(iso: impl Into<String>) -> Self {
        Self { iso: iso.into() }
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

/// Lowercase Turkish text while stripping Unicode combining dot above (`\u{0307}`) from `'İ'`.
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

pub(crate) fn tokenize_words_lower(s: &str) -> Vec<&str> {
    s.split(|c: char| !c.is_alphanumeric() && c != '\'' && c != '’' && c != '-' && c != '_')
        .filter(|w| !w.is_empty())
        .collect()
}

pub(crate) fn trim_trailing_wrappers(s: &str) -> &str {
    s.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '”' | '’' | ')' | ']' | '»')
    })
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

/// Turkish apostrophe-attached case/inflection suffixes unambiguous against English contractions.
const TR_APOSTROPHE_SUFFIXES: &[&str] = &[
    "da", "de", "ta", "te", "dan", "den", "tan", "ten", "i", "ı", "u", "ü", "yi", "yı", "yu", "yü",
    "ya", "ye", "nin", "nın", "nun", "nün", "in", "ın", "un", "ün", "la", "le", "yla", "yle", "a",
    "e", "ki", "deki", "daki", "teki", "taki", "lar", "ler", "larda", "lerde", "lari", "leri",
    "si", "sı", "su", "sü", "na", "ne", "ni", "nı", "nu", "nü", "nda", "nde", "ndan", "nden",
    "dir", "dır", "tir", "tır", "dur", "dür", "tur", "tür", "leme", "lama", "lemeye", "lamaya",
    "lemek", "lamak", "miz", "mız", "muz", "müz", "imiz", "ımız", "umuz", "ümüz",
];

/// Unambiguous ASCII-Turkish and Turkish developer code-switching words (zero English homographs).
const TR_STRONG_ASCII_WORDS: &[&str] = &[
    "yasak", "yasaktir", "yasakli", "zorunlu", "zorunludur", "kesinlikle", "asla", "sakin",
    "degil", "degildir", "degilse", "yok", "yoktur", "yoksa", "varsa", "mecburi", "sarttir",
    "olmaz", "olmali", "olmalidir", "olmamali", "olmasin", "gerekir", "gerekiyor", "gereklidir",
    "gerekmez", "lazim", "izin", "verilmez", "vermiyoruz", "vermeyiz", "kullan", "kullanma",
    "kullanilmaz", "kullanilir", "kullanilmali", "kullanilmalidir", "kullanmiyoruz",
    "kullanmayacagiz", "kullanmayiz", "kullanmazlar", "etme", "etmeden", "etmeyin", "etmemeli",
    "etmeliyiz", "etmemeliyiz", "edilir", "edilmez", "edilmeli", "edilemez", "yapma", "yapmadan",
    "yapilir", "yapilmaz", "yapilmali", "silme", "silinmez", "silinmeli", "yazma", "yazilmaz",
    "yazilmali", "okuma", "okunur", "okunmaz", "tutma", "tutulur", "tutulmaz", "tutmayiz",
    "ekleme", "eklenmez", "kapatma", "kapatilmaz", "birakma", "birakilmaz", "gonderme",
    "gonderilmez", "guncelleme", "guncellenmez", "loglama", "loglanmaz", "loglamadik", "temizleme",
    "temizlememeliyiz", "saklanir", "saklanmaz", "dogrulanir", "dogrulanmaz", "iptal", "vazgecildi",
    "kaldirildi", "yerine", "icin", "veya", "ancak", "fakat", "eger", "sayet", "aksi", "halde",
    "takdirde", "sonra", "uzerinde", "uzerinden", "icinde", "disinda", "hakkinda", "sadece",
    "yalnizca", "butun", "herhangi", "hicbir", "simdilik", "gecici", "olarak", "artik", "henuz",
    "belki", "galiba", "sanirim", "herhalde", "muhtemelen", "olabilir", "bence", "sence", "sizce",
    "acaba", "neden", "nasil", "hangi", "miyiz", "misin", "midir", "mudur", "ozellikle",
    "dogrudan", "otomatik", "yerel", "kalici", "gecerli", "ortaminda", "ortamda", "uretimde",
    "veritabani", "onbellek", "oturum", "kuyruk", "kiraci", "baglanti", "sorgu", "sorgusu",
    "sorgular", "gunluk", "islem", "hata", "zaman", "saniye", "dakika", "saat", "olan",
];

const TR_WEAK_ASCII_WORDS: &[&str] = &["ve", "ile", "ama", "ise", "tum", "bir", "bu", "et", "kac"];

const TR_ASCII_VERB_SUFFIXES: &[&str] = &[
    "miyoruz", "muyoruz", "mayacagiz", "meyecegiz", "memeliyiz", "mamaliyiz", "mayiz", "meyiz",
    "madik", "medik", "mazlar", "mezler", "miyorlar", "muyorlar", "ilmaz", "ilmez", "ilmali",
    "ilmeli", "madan", "meden", "mamali", "memeli", "mayin", "meyin", "masin", "mesin",
];

fn has_tr_apostrophe_case_suffix(raw_token: &str) -> bool {
    let trimmed = raw_token.trim_matches(|c: char| {
        !c.is_alphanumeric() && c != '\'' && c != '’' && c != '_' && c != '-'
    });
    let Some(pos) = trimmed.find(['\'', '’']) else {
        return false;
    };
    let head = &trimmed[..pos];
    let tail_start = pos + trimmed[pos..].chars().next().map_or(1, char::len_utf8);
    let tail = trimmed[tail_start..]
        .trim_end_matches(|c: char| !c.is_alphanumeric())
        .to_ascii_lowercase();
    head.chars().count() >= 2
        && !tail.is_empty()
        && head.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-')
        && TR_APOSTROPHE_SUFFIXES.contains(&tail.as_str())
}

/// Heuristic `tr` vs `en` detector when an explicit ISO tag is omitted on local transcript text.
/// Detects Turkish diacritics, code-switching (`"production'da raw SQL kullanma"`), and ASCII-TR.
pub fn infer_tr_or_en_iso(sentence: &str) -> &'static str {
    if sentence.chars().any(|c| {
        matches!(c, 'ç' | 'Ç' | 'ğ' | 'Ğ' | 'ı' | 'İ' | 'ö' | 'Ö' | 'ş' | 'Ş' | 'ü' | 'Ü')
    }) {
        return "tr";
    }
    let mut weak_hits = 0usize;
    for raw_tok in sentence.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | ':' | '(' | ')' | '[' | ']' | '"' | '“' | '”')
    }) {
        if raw_tok.is_empty() {
            continue;
        }
        if has_tr_apostrophe_case_suffix(raw_tok) {
            return "tr";
        }
        let clean = raw_tok
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '\'' && c != '’')
            .to_ascii_lowercase();
        if TR_STRONG_ASCII_WORDS.contains(&clean.as_str())
            || (clean.chars().count() >= 5
                && !clean.contains('_')
                && TR_ASCII_VERB_SUFFIXES.iter().any(|s| clean.ends_with(s)))
        {
            return "tr";
        }
        if TR_WEAK_ASCII_WORDS.contains(&clean.as_str()) {
            weak_hits += 1;
            if weak_hits >= 2 {
                return "tr";
            }
        }
    }
    "en"
}

/// Resolve stored candidate ISO from title `(iso)` tag if present, else infer across `body` + `title`.
pub fn resolve_candidate_iso(title: &str, body: &str) -> String {
    if let Some(open) = title.rfind('(')
        && let Some(rel_close) = title[open + 1..].find(')')
    {
        let tag = title[open + 1..open + 1 + rel_close].trim();
        if (2..=5).contains(&tag.chars().count())
            && tag.chars().all(|c| c.is_ascii_alphabetic() || c == '-' || c == '_')
        {
            let norm = select_language_profile(tag).iso_code().to_string();
            if !norm.is_empty() && norm != "und" {
                return norm;
            }
        }
    }
    let body_iso = infer_tr_or_en_iso(body);
    if body_iso == "tr" || (!title.trim().is_empty() && infer_tr_or_en_iso(title) == "tr") {
        "tr".to_string()
    } else {
        body_iso.to_string()
    }
}

/// Deterministic BLAKE3 content-hash for deduplicating `PROVISIONAL` U-Gate nodes, `outbox_queue`
/// rows, and `pending_hitl_mutations` rows across repeated transcript/sentence ingestions.
pub fn provisional_sentence_dedup_hash(namespace: &str, normalized_sentence: &str) -> String {
    let collapsed: String = normalize_tr_lower(normalized_sentence)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-os:ugate:provisional-dedup:v1\0");
    hasher.update(namespace.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(collapsed.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Return `true` iff a transcript turn role is eligible for automated U-Gate ingestion (`User` only).
#[inline]
pub fn is_ingestible_transcript_turn(role: &GeminiMessageRole) -> bool {
    matches!(role, GeminiMessageRole::User)
}

/// Edge Rule `(d)`: Split contrastive Turkish `"ise"` and English `"whereas"` sentences
/// into independent propositions without splitting conditional `"eğer ... ise,"` or leading `"Whereas"`.
pub fn split_contrastive_propositions(sentence: &str) -> Vec<String> {
    let trimmed = sentence.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Some((left_end, right_start)) = find_contrastive_whereas_boundary(trimmed) {
        let left = trimmed[..left_end].trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ',' | ';')).trim().to_string();
        let right = trimmed[right_start..].trim_start_matches(|c: char| c.is_whitespace() || c == ',').trim().to_string();
        if !left.is_empty() && !right.is_empty() {
            return vec![left, right];
        }
    }
    let lower = normalize_tr_lower(trimmed);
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

fn find_contrastive_whereas_boundary(orig: &str) -> Option<(usize, usize)> {
    let ascii_lower = orig.to_ascii_lowercase();
    let needle = "whereas";
    let mut search_from = 0usize;
    while let Some(rel_idx) = ascii_lower[search_from..].find(needle) {
        let start = search_from + rel_idx;
        let end = start + needle.len();
        let before_ok = start > 0 && ascii_lower[..start].chars().next_back().is_some_and(|c| c.is_whitespace() || matches!(c, ',' | ';'));
        let after_ok = ascii_lower[end..].chars().next().is_some_and(|c| c.is_whitespace() || c == ',');
        if before_ok && after_ok {
            let left = orig[..start].trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ',' | ';')).trim();
            let right = orig[end..].trim_start_matches(|c: char| c.is_whitespace() || c == ',').trim();
            if !left.is_empty() && right.split_whitespace().count() >= 2 {
                return Some((start, end));
            }
        }
        search_from = end;
    }
    None
}

fn find_contrastive_ise_boundary(orig: &str, lower: &str, sep: char) -> Option<usize> {
    let orig_seps: Vec<usize> = orig.match_indices(sep).map(|(i, _)| i).collect();
    let lower_seps: Vec<usize> = lower.match_indices(sep).map(|(i, _)| i).collect();
    if orig_seps.len() != lower_seps.len() {
        return None;
    }
    for (pos_idx, &l_idx) in lower_seps.iter().enumerate() {
        let left = lower[..l_idx].trim();
        let right = lower[l_idx + sep.len_utf8()..].trim();
        if left.starts_with("eğer ") || left.starts_with("eger ") || left.ends_with(" ise") {
            continue;
        }
        let right_words = tokenize_words_lower(right);
        if let Some(ise_pos) = right_words.iter().position(|&w| w == "ise")
            && ise_pos >= 1
            && ise_pos + 1 < right_words.len()
        {
            return Some(orig_seps[pos_idx]);
        }
    }
    None
}

fn is_code_or_command_backtick_span(inner: &str, ticks: usize) -> bool {
    if ticks >= 2 {
        return true;
    }
    let trimmed = inner.trim();
    if trimmed.is_empty() || trimmed.contains(['\n', '\r']) {
        return true;
    }
    // Strip spans containing shell/SQL/code operators or syntax punctuation.
    if trimmed.chars().any(|c| {
        matches!(
            c,
            '|' | ';' | '&' | '>' | '<' | '$' | '(' | ')' | '{' | '}' | '[' | ']' | '=' | '*'
                | '\\' | '"' | '\'' | '~'
        )
    }) {
        return true;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() > 3 {
        return true;
    }
    if tokens.len() >= 2 {
        const CMD_HEADS: &[&str] = &[
            "select", "insert", "update", "delete", "drop", "alter", "create", "grant", "revoke",
            "truncate", "exec", "execute", "run", "rm", "cp", "mv", "chmod", "chown", "sudo",
            "curl", "wget", "bash", "sh", "zsh", "python", "python3", "node", "npm", "npx",
            "cargo", "git", "docker", "kubectl", "psql", "mysql", "sqlite3", "redis-cli", "ssh",
            "scp", "cat", "grep", "sed", "awk", "find", "xargs", "kill", "pkill", "export",
            "unset", "eval", "source", "tar", "zip", "unzip", "openssl", "systemctl", "launchctl",
            "cortex",
        ];
        let head_lower = tokens[0].to_ascii_lowercase();
        if CMD_HEADS.contains(&head_lower.as_str()) {
            return true;
        }
        if tokens[1..].iter().any(|t| {
            t.starts_with('-')
                || matches!(
                    *t,
                    "FLUSHALL" | "FLUSHDB" | "DROP" | "DELETE" | "TRUNCATE" | "SELECT" | "FROM"
                        | "WHERE" | "SET"
                )
        }) {
            return true;
        }
    }
    false
}

fn strip_inline_backticks_and_quotes(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let (mut out, mut i) = (String::with_capacity(line.len()), 0usize);
    while i < chars.len() {
        match chars[i] {
            '`' => {
                let ticks = chars[i..].iter().take_while(|&&c| c == '`').count();
                let mut j = i + ticks;
                let mut close_start = None;
                while j + ticks <= chars.len() {
                    if chars[j..j + ticks].iter().all(|&c| c == '`')
                        && (j + ticks == chars.len() || chars[j + ticks] != '`')
                    {
                        close_start = Some(j);
                        break;
                    }
                    j += 1;
                }
                if let Some(end_content) = close_start {
                    let inner: String = chars[i + ticks..end_content].iter().collect();
                    if is_code_or_command_backtick_span(&inner, ticks) {
                        out.push(' ');
                    } else {
                        // Unwrap short inline tech/unit backticks (`Redis`, `5m`, `PostgreSQL`)
                        // so normal Markdown engineering prose keeps its entities and units!
                        out.push_str(inner.trim());
                    }
                    i = end_content + ticks;
                } else {
                    i += ticks;
                }
            }
            '"' | '“' | '«' => {
                let close_ch = match chars[i] { '"' => '"', '“' => '”', _ => '»' };
                if let Some(rel) = chars[i + 1..].iter().position(|&c| c == close_ch) {
                    out.push(' ');
                    i += 2 + rel;
                } else {
                    out.push(chars[i]);
                    i += 1;
                }
            }
            ch => { out.push(ch); i += 1; }
        }
    }
    out
}

fn strip_fenced_code_and_quotes(raw_block: &str) -> String {
    let mut cleaned = String::with_capacity(raw_block.len());
    let mut in_fence: Option<&str> = None;

    for raw_line in raw_block.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim_start();
        if let Some(fence) = in_fence {
            if trimmed.starts_with(fence) {
                in_fence = None;
            }
            cleaned.push('\n');
            continue;
        }
        let open_match = ["```", "~~~"]
            .into_iter()
            .filter_map(|f| line.find(f).map(|idx| (idx, f)))
            .min_by_key(|&(idx, _)| idx);

        if let Some((idx, fence)) = open_match {
            let before = &line[..idx];
            if !before.trim().is_empty() {
                cleaned.push_str(&strip_inline_backticks_and_quotes(before));
            }
            let after = &line[idx + fence.len()..];
            if let Some(close_rel) = after.find(fence) {
                let tail = &after[close_rel + fence.len()..];
                if !tail.trim().is_empty() {
                    cleaned.push(' ');
                    cleaned.push_str(&strip_inline_backticks_and_quotes(tail));
                }
            } else {
                in_fence = Some(fence);
            }
        } else {
            cleaned.push_str(&strip_inline_backticks_and_quotes(line));
        }
        cleaned.push('\n');
    }
    cleaned
}

fn is_abbreviation_dot(cur: &str) -> bool {
    let head = cur.strip_suffix('.').unwrap_or(cur);
    let last_tok = head
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | '[' | ',' | ';'))
        .next_back()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        last_tok.as_str(),
        "e.g" | "i.e" | "vs" | "etc" | "dr" | "mr" | "ms" | "mrs" | "prof" | "inc" | "ltd" | "st"
    )
}

fn push_normalized_propositions(raw_sentence: &str, out: &mut Vec<String>) {
    let collapsed: String = raw_sentence.split_whitespace().collect::<Vec<_>>().join(" ");
    if !collapsed.chars().any(|c| c.is_alphanumeric()) {
        return;
    }
    for prop in split_contrastive_propositions(&collapsed) {
        let p = prop.trim();
        if p.chars().any(|c| c.is_alphanumeric()) {
            out.push(p.to_string());
        }
    }
}

/// Split raw transcript / paragraph text into candidate sentences for Step 0 + U-Gate.
/// Strips fenced code blocks (`` ```...``` `` / `~~~...~~~`), inline backtick spans, and double-quoted
/// speech before splitting, and preserves decimals, versions, and abbreviations (`e.g.`, `i.e.`).
pub fn split_sentences_for_ingest(raw_block: &str) -> Vec<String> {
    let sanitized = strip_fenced_code_and_quotes(raw_block);
    let mut sentences = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = sanitized.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        cur.push(ch);
        let is_boundary = match ch {
            '\n' | '?' | '!' => true,
            '.' => {
                let prev_d = i > 0 && chars[i - 1].is_ascii_digit();
                let next_d = i + 1 < chars.len() && chars[i + 1].is_ascii_digit();
                let next_ws = i + 1 >= chars.len() || chars[i + 1].is_whitespace();
                !(prev_d && next_d) && next_ws && !is_abbreviation_dot(&cur)
            }
            _ => false,
        };
        if is_boundary {
            push_normalized_propositions(&cur, &mut sentences);
            cur.clear();
        }
    }
    push_normalized_propositions(&cur, &mut sentences);
    sentences
}
