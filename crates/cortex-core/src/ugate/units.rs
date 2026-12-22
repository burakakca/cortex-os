//! Bounded physical-quantity duration (`ms`) and byte-size (`B`) canonical unit normalizer
//! (`ADR-0015` §1, `ADR-0030` §3). Matches only international SI/IEC unit symbols and documented
//! localized duration/byte aliases immediately preceded by an ASCII numeric literal.

#![forbid(unsafe_code)]

use crate::util::normalize_unicode_lower;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CanonicalUnitParam {
    pub base_unit: &'static str,
    pub base_value: u64,
}

#[derive(Debug, Clone)]
struct UnitToken {
    raw: String,
    lower: String,
    is_numeric: bool,
    preceded_by_ws: bool,
    start: usize,
    end: usize,
}

fn is_valid_thousands_groups(parts: &[&str]) -> bool {
    parts.len() >= 2
        && (1..=3).contains(&parts[0].len())
        && !parts[0].starts_with('0')
        && parts[1..].iter().all(|p| p.len() == 3)
}

fn normalize_unit_numeric_literal(raw: &str) -> Option<String> {
    let normalized = match (raw.contains(','), raw.contains('.')) {
        (false, false) => raw.to_string(),
        (false, true) if raw.matches('.').count() == 1 => raw.to_string(),
        (false, true) => return None,
        (true, false) => {
            let parts: Vec<&str> = raw.split(',').collect();
            if is_valid_thousands_groups(&parts) {
                parts.concat()
            } else if parts.len() == 2 {
                format!("{}.{}", parts[0], parts[1])
            } else {
                return None;
            }
        }
        (true, true) => {
            let (sep_int, sep_dec) = if raw.rfind(',')? < raw.rfind('.')? {
                (',', '.')
            } else {
                ('.', ',')
            };
            let (int_part, frac_part) = raw.split_once(sep_dec)?;
            if frac_part.contains(['.', ',']) {
                return None;
            }
            let groups: Vec<&str> = int_part.split(sep_int).collect();
            if !is_valid_thousands_groups(&groups) {
                return None;
            }
            format!("{}.{frac_part}", groups.concat())
        }
    };
    normalized.parse::<f64>().ok().map(|_| normalized)
}

fn is_cjk_kana_hangul_unit_char(c: char) -> bool {
    matches!(
        c as u32,
        0x1100..=0x11FF
            | 0x3040..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0xFF65..=0xFF9F
    )
}

fn tokenize_unit_stream(sentence: &str) -> Vec<UnitToken> {
    let chars: Vec<(usize, char)> = sentence.char_indices().collect();
    let (mut tokens, mut i, mut saw_ws) = (Vec::new(), 0usize, true);
    let end_byte = |idx: usize| chars.get(idx).map_or(sentence.len(), |&(b, _)| b);
    while i < chars.len() {
        if chars[i].1.is_ascii_digit() {
            let s = i;
            while i < chars.len()
                && (chars[i].1.is_ascii_digit()
                    || (matches!(chars[i].1, '.' | ',')
                        && i + 1 < chars.len()
                        && chars[i + 1].1.is_ascii_digit()))
            {
                i += 1;
            }
            let (start, end) = (chars[s].0, end_byte(i));
            let raw = sentence[start..end].to_string();
            let parsed = normalize_unit_numeric_literal(&raw);
            tokens.push(UnitToken {
                is_numeric: parsed.is_some(),
                lower: parsed.unwrap_or_else(|| raw.clone()),
                raw,
                preceded_by_ws: saw_ws,
                start,
                end,
            });
            saw_ws = false;
        } else if chars[i].1.is_alphabetic() {
            let s = i;
            let starts_cjk = is_cjk_kana_hangul_unit_char(chars[i].1);
            while i < chars.len()
                && (chars[i].1.is_alphabetic() || crate::util::is_combining_mark(chars[i].1))
            {
                if !crate::util::is_combining_mark(chars[i].1)
                    && is_cjk_kana_hangul_unit_char(chars[i].1) != starts_cjk
                {
                    break;
                }
                i += 1;
            }
            let (start, end) = (chars[s].0, end_byte(i));
            let raw = sentence[start..end].to_string();
            tokens.push(UnitToken {
                lower: normalize_unicode_lower(&raw),
                raw,
                is_numeric: false,
                preceded_by_ws: saw_ws,
                start,
                end,
            });
            saw_ws = false;
        } else {
            saw_ws = true;
            i += 1;
        }
    }
    tokens
}

fn map_canonical_unit_span(unit_tok: &UnitToken) -> Option<(&'static str, f64, usize)> {
    let (attached, s, raw, full) = (
        !unit_tok.preceded_by_ws,
        unit_tok.lower.as_str(),
        unit_tok.raw.as_str(),
        unit_tok.raw.len(),
    );
    match s {
        "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" | "milisaniye"
        | "milisegundo" | "milisegundos" | "мс" | "миллисекунда" | "миллисекунды"
        | "миллисекунд" | "مللي" | "ミリ秒" | "毫秒" | "밀리초" => Some(("ms", 1.0, full)),
        "s" | "sn" | "sec" | "secs" | "sek" | "seg" | "second" | "seconds" | "saniye"
        | "sekunde" | "sekunden" | "seconde" | "secondes" | "segundo" | "segundos" | "сек"
        | "секунда" | "секунды" | "секунд" | "секунду" | "ثانية" | "ثوان" | "ثواني" | "秒"
        | "초" => Some(("ms", 1_000.0, full)),
        "min" | "mins" | "dk" | "minute" | "minutes" | "minuten" | "dakika" | "minuto"
        | "minutos" | "мин" | "минута" | "минуты" | "минут" | "минуту" | "دقيقة" | "دقائق"
        | "分" | "分間" | "分钟" | "분" => Some(("ms", 60_000.0, full)),
        "m" if attached && raw == "m" => Some(("ms", 60_000.0, full)),
        "h" | "hr" | "hrs" | "std" | "hour" | "hours" | "saat" | "stunde" | "stunden"
        | "heure" | "heures" | "hora" | "horas" | "час" | "часа" | "часов" | "ساعة"
        | "ساعات" | "時間" | "小时" | "시간" => Some(("ms", 3_600_000.0, full)),
        "d" | "day" | "days" | "tag" | "tage" | "jour" | "jours" | "gün" | "gun" | "día"
        | "días" | "dia" | "dias" | "день" | "дня" | "дней" | "сутки" | "суток" | "يوم"
        | "أيام" | "ايام" | "日" | "天" | "일" => Some(("ms", 86_400_000.0, full)),
        "b" if raw == "B" => Some(("B", 1.0, full)),
        "byte" | "bytes" | "bayt" | "octet" | "octets" | "байт" | "байта" | "байтов"
        | "بايت" | "바이트" => Some(("B", 1.0, full)),
        "kb" | "кб" => Some(("B", 1_000.0, full)),
        "kib" | "киб" => Some(("B", 1_024.0, full)),
        "mb" | "мб" => Some(("B", 1_000_000.0, full)),
        "mib" | "миб" => Some(("B", 1_048_576.0, full)),
        "gb" | "гб" => Some(("B", 1_000_000_000.0, full)),
        "gib" | "гиб" => Some(("B", 1_073_741_824.0, full)),
        "tb" | "тб" => Some(("B", 1_000_000_000_000.0, full)),
        "tib" | "тиб" => Some(("B", 1_099_511_627_776.0, full)),
        _ if attached => {
            // Match non-cased CJK and Korean attached prefixes directly on NFC `raw` so returned
            // byte lengths always align to exact UTF-8 character boundaries of the source string.
            const ATTACHED_CJK_KO: &[(&str, &str, f64)] = &[
                ("ミリ秒", "ms", 1.0),
                ("毫秒", "ms", 1.0),
                ("밀리초", "ms", 1.0),
                ("秒", "ms", 1_000.0),
                ("초", "ms", 1_000.0),
                ("分間", "ms", 60_000.0),
                ("分钟", "ms", 60_000.0),
                ("分", "ms", 60_000.0),
                ("분", "ms", 60_000.0),
                ("時間", "ms", 3_600_000.0),
                ("小时", "ms", 3_600_000.0),
                ("시간", "ms", 3_600_000.0),
                ("日", "ms", 86_400_000.0),
                ("天", "ms", 86_400_000.0),
                ("일", "ms", 86_400_000.0),
                ("바이트", "B", 1.0),
            ];
            ATTACHED_CJK_KO
                .iter()
                .find(|&&(p, _, _)| raw.starts_with(p))
                .map(|&(p, u, m)| (u, m, p.len()))
        }
        _ => None,
    }
}

pub(crate) fn find_canonical_unit_spans(sentence: &str) -> Vec<(usize, usize, CanonicalUnitParam)> {
    let (tokens, mut spans, mut i) = (tokenize_unit_stream(sentence), Vec::new(), 0usize);
    while i + 1 < tokens.len() {
        let gap = &sentence[tokens[i].end..tokens[i + 1].start];
        if tokens[i].is_numeric
            && gap.chars().all(|c| c.is_whitespace() || c == '-')
            && let Ok(num) = tokens[i].lower.parse::<f64>()
            && let Some((base_unit, mult, ulen)) = map_canonical_unit_span(&tokens[i + 1])
        {
            let scaled = (num * mult).round();
            if scaled.is_finite() && scaled >= 0.0 && scaled < (u64::MAX as f64) {
                let candidate_end = (tokens[i + 1].start + ulen).min(tokens[i + 1].end);
                let safe_end = if sentence.is_char_boundary(candidate_end) {
                    candidate_end
                } else {
                    tokens[i + 1].end
                };
                spans.push((
                    tokens[i].start,
                    safe_end,
                    CanonicalUnitParam {
                        base_unit,
                        base_value: scaled as u64,
                    },
                ));
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    spans
}

/// Extract language-neutral canonical `(base_unit, base_value)` duration (`ms`) & byte-size (`B`) params.
pub fn extract_canonical_unit_params(sentence: &str) -> Vec<CanonicalUnitParam> {
    let nfc = crate::util::nfc_cow(sentence);
    find_canonical_unit_spans(&nfc)
        .into_iter()
        .map(|(_, _, p)| p)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Trim strictly a single benign trailing Unicode full stop (`.`, `。`, `।`, `։`, `።`) while
/// preserving doubled terminators (`..`, `。。`, `।।`, `։։`, `።።`) and every negation,
/// comparison, or punctuation operator (`!`, `！`, `?`, `？`, `؟`, `;`, `፧`, `!=`, `=`, `<`, `>`,
/// `-`, quotes) per `ADR-0015` §1 and `ADR-0030` §3.
fn trim_benign_trailing_period(normalized: String) -> String {
    for (single, doubled) in [
        (".", ".."),
        ("。", "。。"),
        ("।", "।।"),
        ("։", "։։"),
        ("።", "።።"),
    ] {
        if normalized.ends_with(single) && !normalized.ends_with(doubled) {
            return normalized
                .strip_suffix(single)
                .unwrap_or(&normalized)
                .trim_end()
                .to_string();
        }
    }
    normalized
}

/// Canonicalize recognized duration/byte spans into uniform markers for zero-negation-risk verbatim
/// dedup (`ADR-0015` §1, `ADR-0030` §3), trimming strictly benign single trailing full stops.
pub fn canonicalize_units_for_verbatim_eq(text: &str) -> String {
    let nfc = crate::util::nfc_cow(text);
    let spans = find_canonical_unit_spans(&nfc);
    if spans.is_empty() {
        return trim_benign_trailing_period(normalize_unicode_lower(&nfc));
    }
    let (mut out, mut cursor) = (String::with_capacity(nfc.len() + 16), 0usize);
    for (start, end, p) in spans {
        out.push_str(&nfc[cursor..start]);
        out.push_str(&format!(" __u{}{}__ ", p.base_value, p.base_unit));
        cursor = end;
    }
    out.push_str(&nfc[cursor..]);
    trim_benign_trailing_period(normalize_unicode_lower(&out))
}

/// Return `true` iff two sets of canonical unit parameters diverge symmetrically
/// (value change, added unit, or dropped unit).
pub fn unit_params_conflict(
    event_units: &[CanonicalUnitParam],
    node_units: &[CanonicalUnitParam],
) -> bool {
    if event_units.is_empty() && node_units.is_empty() {
        return false;
    }
    if event_units.is_empty() || node_units.is_empty() {
        return true;
    }
    let all_matched_in = |lhs: &[CanonicalUnitParam], rhs: &[CanonicalUnitParam]| {
        lhs.iter().all(|lu| {
            rhs.iter()
                .any(|ru| ru.base_unit == lu.base_unit && ru.base_value == lu.base_value)
        })
    };
    !all_matched_in(event_units, node_units) || !all_matched_in(node_units, event_units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_params_conflict_is_symmetric_for_dropped_units() {
        let two = extract_canonical_unit_params("timeout 30s and body cap 5MB");
        let one = extract_canonical_unit_params("timeout 30s");
        assert!(unit_params_conflict(&one, &two), "dropping 5MB must conflict");
        assert!(unit_params_conflict(&two, &one), "adding 5MB must conflict");
        assert!(!unit_params_conflict(&two, &two), "identical sets must not conflict");
    }

    #[test]
    fn nfd_multilingual_units_and_verbatim_eq_match_nfc_equivalents() {
        let nfd_tr = "Saklama su\u{0308}resi 7 gu\u{0308}n olmal\u{0131}";
        let nfc_tr = "Saklama süresi 7 gün olmalı";
        assert_eq!(
            extract_canonical_unit_params(nfd_tr),
            extract_canonical_unit_params(nfc_tr)
        );
        assert_eq!(
            canonicalize_units_for_verbatim_eq(nfd_tr),
            canonicalize_units_for_verbatim_eq(nfc_tr)
        );
        assert_eq!(
            canonicalize_units_for_verbatim_eq("か\u{3099}っこう 30秒"),
            canonicalize_units_for_verbatim_eq("がっこう 30s")
        );
        assert_eq!(
            canonicalize_units_for_verbatim_eq("\u{1112}\u{1161}\u{11AB}\u{1100}\u{1173}\u{11AF} 5MB"),
            canonicalize_units_for_verbatim_eq("한글 5000KB")
        );
        let lowered_tr = "500 MİLİSANIYE".to_lowercase();
        assert_eq!(
            extract_canonical_unit_params(&lowered_tr),
            extract_canonical_unit_params("500 ms")
        );
    }
}
